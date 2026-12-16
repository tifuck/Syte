#!/bin/sh
# Disposable VM test runner for kernel and installer tests (ADR-0019).
#
# Usage: sh scripts/vm-test.sh [options] <entry> [<artifact>...] [-- <command> [<arg>...]]
#        sh scripts/vm-test.sh --list
#
# One invocation is one disposable VM and one command. It downloads the
# vendor cloud image of <entry> once into the cache, verifies it on every run
# (checksum always, signature where the vendor signs), boots a qcow2 overlay
# with a fresh SSH key and a NoCloud seed, copies the artifacts in, runs the
# command as root, and destroys the VM.
#
# Options (environment variable in parentheses):
#   --cache DIR          image cache and run directories (VM_TEST_CACHE;
#                        default ${XDG_CACHE_HOME:-$HOME/.cache}/antimalware-test-vms)
#   --cpus N             vCPUs (VM_TEST_CPUS; default 2)
#   --memory SIZE        RAM, QEMU syntax such as 4G (VM_TEST_MEMORY; default 4G)
#   --boot-timeout SEC   wait for SSH (VM_TEST_BOOT_TIMEOUT; default 300 with
#                        KVM, 1200 with TCG)
#   --timeout SEC        command timeout (VM_TEST_TIMEOUT; default 600)
#   --accel kvm|tcg|auto (VM_TEST_ACCEL; default auto: kvm if /dev/kvm is
#                        readable and writable)
#   --pin SHA            require SHA in addition to the table checks
#   --check              run the in-VM checks of tests/README.md first
#   --keep               keep the VM running; print how to connect and clean up
#   --list               print the image table and exit
#
# Artifacts are copied with scp into ~tester/artifacts in the guest,
# modes kept. The command runs there as root (sudo), stdin closed. Each word
# after -- is one argument in the guest: the words are single-quoted on the
# host and the guest shell removes exactly those quotes, so nothing is split
# or expanded again. For pipes or redirections pass a shell yourself:
#   -- sh -c 'dmesg | tail -n 5'
#
# Exit status: the command's, or 2 usage, 90 image download or verification,
# 91 boot failure or boot timeout, 92 command timeout, 93 other runner error.
# A runner failure and a command that exits with the same number are told
# apart by the summary line on stderr (result=...).
set -eu

LC_ALL=C
export LC_ALL

EX_USAGE=2
EX_IMAGE=90
EX_BOOT=91
EX_TIMEOUT=92
EX_RUNNER=93

# Image table, the single source of truth. Fields:
# name|image URL|checksum file URL|algorithm|verification|signature URL|key URL|pin
# detached and clearsigned pin the vendor key fingerprint; pinned requires
# a repository digest as well as the live HTTPS checksum; none is HTTPS only.
# Unused fields are -. See docs/research/2026-12-12-test-vm-images.md and
# docs/research/2026-12-16-installer-vm-images.md.
images() {
	cat <<'EOF'
rocky9|https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2|https://dl.rockylinux.org/pub/rocky/9/images/x86_64/CHECKSUM|sha256|detached|https://dl.rockylinux.org/pub/rocky/9/images/x86_64/CHECKSUM.asc|https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9|21CB256AE16FC54C6E652949702D426D350D275D
ubuntu2204|https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img|https://cloud-images.ubuntu.com/jammy/current/SHA256SUMS|sha256|detached|https://cloud-images.ubuntu.com/jammy/current/SHA256SUMS.gpg|https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xD2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81|D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81
ubuntu2404|https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img|https://cloud-images.ubuntu.com/noble/current/SHA256SUMS|sha256|detached|https://cloud-images.ubuntu.com/noble/current/SHA256SUMS.gpg|https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xD2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81|D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81
debian12|https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2|https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS|sha512|none|-|-|-
debian13|https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2|https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS|sha512|none|-|-|-
fedora|https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2|https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-45-1.4-x86_64-CHECKSUM|sha256|clearsigned|-|https://fedoraproject.org/fedora.gpg|4F50A6114CD5C6976A7F1179655A4B02F577861E
arch|https://geo.mirror.pkgbuild.com/images/v20261215.640028/Arch-Linux-x86_64-cloudimg-20261215.640028.qcow2|https://geo.mirror.pkgbuild.com/images/v20261215.640028/Arch-Linux-x86_64-cloudimg-20261215.640028.qcow2.SHA256|sha256|detached|https://geo.mirror.pkgbuild.com/images/v20261215.640028/Arch-Linux-x86_64-cloudimg-20261215.640028.qcow2.SHA256.sig|https://gitlab.archlinux.org/archlinux/arch-boxes/-/raw/master/README.md|1B9A16984A4E8CB448712D2AE0B78BF4326C6F8F
centos9|https://cloud.centos.org/centos/9-stream/x86_64/images/CentOS-Stream-GenericCloud-9-20261215.0.x86_64.qcow2|https://cloud.centos.org/centos/9-stream/x86_64/images/CentOS-Stream-GenericCloud-9-20261215.0.x86_64.qcow2.SHA256SUM|sha256|pinned|-|-|fd6b277f092cef6552f7163b8bcafa51e89e7b0524f029fea09f76e845afc7ca
EOF
}

# In-VM checks of tests/README.md ("Checks before testing"), run as root.
# shellcheck disable=SC2016 # expanded by the guest shell, not here
checks='r=$(uname -r)
echo "kernel: $r"
. /etc/os-release && echo "os: $PRETTY_NAME"
if [ -r /sys/kernel/btf/vmlinux ]; then echo "btf: /sys/kernel/btf/vmlinux present"; else echo "btf: missing"; fi
echo "cgroup: $(stat -fc %T /sys/fs/cgroup/)"
for c in "/boot/config-$r" "/lib/modules/$r/config"; do
	if [ -r "$c" ]; then echo "fanotify: $(grep -E "^CONFIG_FANOTIFY(_ACCESS_PERMISSIONS)?=" "$c" | tr "\n" " ")($c)"; break; fi
done
echo "lsm: $(cat /sys/kernel/security/lsm)"
echo "lockdown: $(cat /sys/kernel/security/lockdown 2>/dev/null || echo unavailable)"
echo "systemd: $(systemctl --version | head -n 1)"'

msg() {
	printf 'vm-test: %s\n' "$*" >&2
}

die() {
	code=$1
	shift
	msg "$*"
	exit "$code"
}

usage() {
	msg "$*"
	msg "usage: vm-test.sh [options] <entry> [<artifact>...] [-- <command> [<arg>...]]"
	msg "       vm-test.sh --list; see the header of scripts/vm-test.sh"
	exit "$EX_USAGE"
}

# Prints the image table row of entry $1, or fails.
image_row() {
	images | awk -F'|' -v n="$1" '$1 == n { print; found = 1 } END { exit !found }'
}

# Single-quotes $1 for a POSIX shell.
squote() {
	printf "'"
	printf '%s' "$1" | sed "s/'/'\\\\''/g"
	printf "'"
}

# sums_hash FILE NAME ALGO: prints the checksum of NAME listed in checksum
# file FILE, GNU (`hash  name`, `hash *name`) or BSD (`ALGO (name) = hash`)
# format. Fails unless exactly one well-formed checksum is listed.
sums_hash() {
	case $3 in
	sha256) len=64 ;;
	sha512) len=128 ;;
	*) return 1 ;;
	esac
	A=$(printf '%s' "$3" | tr '[:lower:]' '[:upper:]') F=$2 awk -v len="$len" '
	$1 == ENVIRON["A"] && $2 == "(" ENVIRON["F"] ")" && $3 == "=" && NF == 4 { h[$4] = 1 }
	NF == 2 && ($2 == ENVIRON["F"] || $2 == "*" ENVIRON["F"]) { h[$1] = 1 }
	END {
		n = 0
		for (k in h) { n++; v = k }
		if (n != 1 || length(v) != len || v ~ /[^0-9a-f]/) exit 1
		print v
	}' "$1"
}

# file_hash ALGO FILE
file_hash() {
	case $1 in
	sha256) sha256sum <"$2" | cut -d' ' -f1 ;;
	sha512) sha512sum <"$2" | cut -d' ' -f1 ;;
	*) return 1 ;;
	esac
}

# verify_sig KIND SUMS SIG KEYRING FPR OUT: checks the signature over checksum
# file SUMS with gpgv against KEYRING and requires a valid signature by the
# key with fingerprint FPR (primary key or the signing key itself). Writes the
# signed text to OUT. KIND is detached (SIG is the signature file) or
# clearsigned (SIG is ignored).
verify_sig() {
	vdir=$(mktemp -d)
	mkdir -m 700 "$vdir/home"
	rc=0
	case $1 in
	detached)
		gpgv --homedir "$vdir/home" --status-fd 1 --keyring "$4" "$3" "$2" \
			>"$vdir/status" 2>"$vdir/log" || rc=$?
		[ "$rc" -ne 0 ] || cp "$2" "$6" || rc=$? ;;
	clearsigned)
		rm -f "$6"
		gpgv --homedir "$vdir/home" --status-fd 1 --keyring "$4" --output "$6" "$2" \
			>"$vdir/status" 2>"$vdir/log" || rc=$? ;;
	*) rc=1 ;;
	esac
	if [ "$rc" -eq 0 ] && FPR=$5 awk '
		$1 == "[GNUPG:]" && $2 == "VALIDSIG" && ($3 == ENVIRON["FPR"] || $NF == ENVIRON["FPR"]) { ok = 1 }
		END { exit !ok }' "$vdir/status"; then
		rm -rf "$vdir"
		return 0
	fi
	sed 's/^/    /' "$vdir/log" >&2
	rm -rf "$vdir" "$6"
	return 1
}

# Bound retries together. Metadata defaults to 120 s and 4 MiB; disks
# get a larger budget. Keep curl's size check even on HTTPS redirects.
fetch() {
	timeout -k 10 "${3:-120}" curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 \
		--connect-timeout 30 --max-filesize "${4:-4194304}" -o "$2" "$1"
}

# keyring URL FPR OUT: OUT is the vendor key file, dearmored, after checking
# that it holds the key FPR. Cached; the fingerprint check in verify_sig
# decides which key may sign.
keyring() {
	[ -s "$3" ] && return 0
	kdir=$(mktemp -d)
	mkdir -m 700 "$kdir/home"
	if fetch "$1" "$kdir/key" &&
		{ if grep -q -- '-----BEGIN PGP PUBLIC KEY BLOCK-----' "$kdir/key"; then
			gpg --homedir "$kdir/home" --batch --quiet --dearmor -o "$kdir/key.gpg" "$kdir/key"
		else cp "$kdir/key" "$kdir/key.gpg"; fi; } &&
		gpg --homedir "$kdir/home" --batch --with-colons --show-keys "$kdir/key.gpg" \
			2>/dev/null | FPR=$2 awk -F: '$1 == "fpr" && $10 == ENVIRON["FPR"] { ok = 1 } END { exit !ok }' &&
		mv "$kdir/key.gpg" "$3"; then
		rm -rf "$kdir"
		return 0
	fi
	rm -rf "$kdir"
	return 1
}

# Prints a TCP port in 20000-59999 that nothing listens on (per ss), scanning
# from a random start. QEMU's bind is the final check: start_vm retries on
# a collision.
free_port() {
	start=$(od -An -N2 -tu2 /dev/urandom | tr -d ' \n')
	{ ss -Htln 2>/dev/null || :; } | awk -v s="$start" '
	{ n = split($4, a, ":"); used[a[n]] = 1 }
	END {
		for (i = 0; i < 40000; i++) {
			p = 20000 + (s + i) % 40000
			if (!(p in used)) { print p; exit 0 }
		}
		exit 1
	}'
}

# Fetches and verifies the image of the current entry; sets base, sha.
prepare_image() {
	file=${img_url##*/}
	dir=$cache/images/$entry
	mkdir -p "$dir" "$cache/keys"
	exec 9>"$dir.lock"
	flock -w 3600 9 || die "$EX_IMAGE" "timed out waiting for $dir.lock"
	sums=$run/${sums_url##*/}
	fetch "$sums_url" "$sums" || die "$EX_IMAGE" "cannot fetch $sums_url"
	case $sig in
	none | pinned)
		if [ "$sig" = pinned ]; then
			msg "$entry: no vendor signature; requiring the repository $algo pin"
		else
			msg "$entry: no vendor signature; checksum file trusted over HTTPS only"
		fi
		cp "$sums" "$run/sums.txt" ;;
	detached | clearsigned)
		fpr=$trust
		kr=$cache/keys/$fpr.gpg
		keyring "$key_url" "$fpr" "$kr" ||
			die "$EX_IMAGE" "key $fpr not found in $key_url"
		if [ "$sig" = detached ]; then
			fetch "$sig_url" "$run/sums.sig" || die "$EX_IMAGE" "cannot fetch $sig_url"
		fi
		verify_sig "$sig" "$sums" "$run/sums.sig" "$kr" "$fpr" "$run/sums.txt" ||
			die "$EX_IMAGE" "bad signature on $sums_url (key $fpr)"
		msg "$entry: checksum file signature good (key $fpr)" ;;
	*) die "$EX_IMAGE" "unsupported verification mode '$sig'" ;;
	esac
	sha=$(sums_hash "$run/sums.txt" "$file" "$algo") ||
		die "$EX_IMAGE" "no unique $algo checksum for $file in $sums_url"
	if [ "$sig" = pinned ] && [ "$sha" != "$trust" ]; then
		die "$EX_IMAGE" "$file: $algo $sha does not match repository pin $trust"
	fi
	if [ -n "$pin" ] && [ "$sha" != "$pin" ]; then
		die "$EX_IMAGE" "checksum file lists $algo $sha for $file, pinned $pin"
	fi
	base=$dir/$sha/$file
	if [ ! -f "$base" ] || [ "$(file_hash "$algo" "$base")" != "$sha" ]; then
		rm -rf "${dir:?}/$sha"
		mkdir -p "$dir/$sha"
		msg "$entry: downloading $img_url"
		fetch "$img_url" "$base.part" 1800 4294967296 || die "$EX_IMAGE" "cannot fetch $img_url"
		got=$(file_hash "$algo" "$base.part")
		if [ "$got" != "$sha" ]; then
			rm -rf "${dir:?}/$sha"
			die "$EX_IMAGE" "$file: $algo $got does not match $sha"
		fi
		mv "$base.part" "$base"
		chmod a-w "$base"
		for old in "$dir"/*; do
			[ "$old" = "$dir/$sha" ] || rm -rf "$old"
		done
	fi
	exec 9>&-
	msg "$entry: image $file $algo $sha verified"
}

# ssh_wrap: empty, or a timeout(1) prefix of validated numbers only.
ssh_wrap=
vm_ssh() {
	$ssh_wrap ssh -F /dev/null -i "$run/id_ed25519" -p "$port" -o IdentitiesOnly=yes \
		-o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR \
		-o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
		-o UserKnownHostsFile="$run/known_hosts" \
		-o StrictHostKeyChecking=accept-new tester@127.0.0.1 "$@"
}

# Builds the overlay, key and seed, and starts QEMU in the background; sets
# port. Retries with another port if the chosen one was taken meanwhile.
start_vm() {
	qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$run/disk.qcow2" 20G ||
		die "$EX_RUNNER" "qemu-img create failed"
	ssh-keygen -q -t ed25519 -N '' -C vm-test -f "$run/id_ed25519" ||
		die "$EX_RUNNER" "ssh-keygen failed"
	printf 'instance-id: %s\nlocal-hostname: testvm\n' "${run##*/}" >"$run/meta-data"
	cat >"$run/user-data" <<EOF
#cloud-config
users:
  - name: tester
    shell: /bin/bash
    lock_passwd: true
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - $(cat "$run/id_ed25519.pub")
ssh_pwauth: false
EOF
	if command -v xorriso >/dev/null 2>&1; then
		(cd "$run" && xorriso -as mkisofs -quiet -output seed.iso -volid cidata \
			-joliet -rock user-data meta-data) 2>"$run/seed.err"
	elif command -v genisoimage >/dev/null 2>&1; then
		(cd "$run" && genisoimage -quiet -output seed.iso -volid cidata \
			-joliet -rock user-data meta-data) 2>"$run/seed.err"
	elif command -v cloud-localds >/dev/null 2>&1; then
		(cd "$run" && cloud-localds seed.iso user-data meta-data) 2>"$run/seed.err"
	else
		die "$EX_RUNNER" "need xorriso, genisoimage or cloud-localds for the seed"
	fi || die "$EX_RUNNER" "seed image failed: $(cat "$run/seed.err")"
	tries=0
	while :; do
		port=$(free_port) || die "$EX_RUNNER" "no free TCP port"
		# shellcheck disable=SC2086 # accel_args is a fixed option list, split on purpose
		if qemu-system-x86_64 -machine q35 $accel_args -smp "$cpus" -m "$memory" \
			-drive file="$run/disk.qcow2",if=virtio,format=qcow2 \
			-drive file="$run/seed.iso",if=virtio,format=raw,readonly=on \
			-nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:"$port"-:22 \
			-display none -serial file:"$run/console.log" \
			-daemonize -pidfile "$run/qemu.pid" 2>"$run/qemu.err"; then
			return 0
		fi
		tries=$((tries + 1))
		if [ "$tries" -lt 5 ] && grep -qi forwarding "$run/qemu.err"; then
			continue
		fi
		sed 's/^/    /' "$run/qemu.err" >&2
		die "$EX_BOOT" "QEMU did not start"
	done
}

qemu_pid() {
	[ -s "$run/qemu.pid" ] || return 1
	qpid=$(cat "$run/qemu.pid")
	case $qpid in '' | *[!0-9]*) return 1 ;; esac
	# Only a process started for this run: its command line names the run
	# directory. A recycled pid is left alone.
	grep -aqF "$run/" "/proc/$qpid/cmdline" 2>/dev/null
}

stop_vm() {
	qemu_pid || return 0
	kill "$qpid" 2>/dev/null || return 0
	i=0
	while kill -0 "$qpid" 2>/dev/null && [ "$i" -lt 20 ]; do
		sleep 1
		i=$((i + 1))
	done
	kill -9 "$qpid" 2>/dev/null || :
}

console_tail() {
	if [ -s "$run/console.log" ]; then
		msg "last lines of the serial console:"
		tail -n 40 "$run/console.log" | sed 's/^/    /' >&2
	fi
}

wait_ssh() {
	deadline=$(($(date +%s) + boot_timeout))
	until vm_ssh true </dev/null >/dev/null 2>&1; do
		if ! qemu_pid || ! kill -0 "$qpid" 2>/dev/null; then
			console_tail
			die "$EX_BOOT" "QEMU exited before SSH came up"
		fi
		if [ "$(date +%s)" -ge "$deadline" ]; then
			console_tail
			die "$EX_BOOT" "no SSH within ${boot_timeout}s"
		fi
		sleep 2
	done
	# Let cloud-init finish so the command does not race it; its status
	# (errors in unrelated modules) does not fail the run.
	left=$((deadline - $(date +%s)))
	[ "$left" -gt 10 ] || left=10
	vm_ssh "timeout $left cloud-init status --wait" </dev/null >/dev/null 2>&1 || :
}

finish() {
	st=$?
	trap - EXIT
	[ -n "${run:-}" ] || exit "$st"
	end=$(date +%s)
	msg "summary entry=$entry kernel=${kernel:-unknown} os=\"${os:-unknown}\" image=${file:-?} $algo=${sha:-?} accel=$accel result=$result duration=$((end - t0))s"
	if [ "$keep" = 1 ] && qemu_pid; then
		msg "kept VM (pid $qpid), run directory $run"
		msg "connect: ssh -F /dev/null -i $run/id_ed25519 -p $port -o UserKnownHostsFile=$run/known_hosts tester@127.0.0.1"
		msg "clean up: kill \"\$(cat $run/qemu.pid)\" && rm -rf $run"
	else
		stop_vm
		rm -rf "$run"
	fi
	exit "$st"
}

check_uint() {
	case $2 in
	'' | *[!0-9]* | 0) usage "$1 needs a positive integer, got '$2'" ;;
	esac
}

main() {
	cache=${VM_TEST_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/antimalware-test-vms}
	cpus=${VM_TEST_CPUS:-2}
	memory=${VM_TEST_MEMORY:-4G}
	boot_timeout=${VM_TEST_BOOT_TIMEOUT:-}
	cmd_timeout=${VM_TEST_TIMEOUT:-600}
	accel=${VM_TEST_ACCEL:-auto}
	pin=
	check=0
	keep=0
	while [ $# -gt 0 ]; do
		case $1 in
		--cache | --cpus | --memory | --boot-timeout | --timeout | --accel | --pin)
			[ $# -ge 2 ] || usage "$1 needs a value"
			case $1 in
			--cache) cache=$2 ;;
			--cpus) cpus=$2 ;;
			--memory) memory=$2 ;;
			--boot-timeout) boot_timeout=$2 ;;
			--timeout) cmd_timeout=$2 ;;
			--accel) accel=$2 ;;
			--pin) pin=$2 ;;
			esac
			shift 2 ;;
		--check) check=1; shift ;;
		--keep) keep=1; shift ;;
		--list) [ $# -eq 1 ] || usage "--list takes no arguments"
			images | awk -F'|' '{ print $1 "\t" $2 }'
			exit 0 ;;
		-h | --help) sed -n '2,/^set -eu/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
		--) usage "missing <entry>" ;;
		-*) usage "unknown option $1" ;;
		*) break ;;
		esac
	done
	[ $# -ge 1 ] || usage "missing <entry>"
	entry=$1
	shift
	row=$(image_row "$entry") || usage "unknown entry '$entry' (see --list)"
	IFS='|' read -r _ img_url sums_url algo sig sig_url key_url trust <<EOF
$row
EOF
	check_uint --cpus "$cpus"
	check_uint --timeout "$cmd_timeout"
	[ -z "$boot_timeout" ] || check_uint --boot-timeout "$boot_timeout"
	case $memory in
	'' | *[!0-9KMGT]* | [!0-9]* | *[KMGT]?*) usage "--memory needs a size such as 4G, got '$memory'" ;;
	esac
	case $pin in
	'' ) ;;
	*[!0-9a-f]*) usage "--pin needs a lowercase hex checksum" ;;
	esac
	case $accel in
	auto) if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then accel=kvm; else accel=tcg; fi ;;
	kvm | tcg) ;;
	*) usage "--accel must be kvm, tcg or auto" ;;
	esac
	case $accel in
	kvm) accel_args="-accel kvm -cpu host" ; : "${boot_timeout:=300}" ;;
	tcg) accel_args="-accel tcg -cpu max" ; : "${boot_timeout:=1200}" ;;
	esac
	nart=0
	for a in "$@"; do
		[ "$a" != -- ] || break
		[ -e "$a" ] || usage "artifact not found: $a"
		nart=$((nart + 1))
	done
	[ "$nart" -lt $# ] || [ "$check" = 1 ] || usage "missing -- <command> (or --check)"
	[ "$nart" -lt $# ] && [ $((nart + 1)) -ge $# ] && usage "missing <command> after --"
	[ "$(uname -m)" = x86_64 ] ||
		die "$EX_RUNNER" "x86_64 hosts only for now (aarch64: tests/README.md)"
	for t in qemu-system-x86_64 qemu-img ssh scp ssh-keygen curl gpg gpgv flock timeout; do
		command -v "$t" >/dev/null 2>&1 || die "$EX_RUNNER" "missing tool: $t"
	done

	mkdir -p "$cache"
	cache=$(cd "$cache" && pwd)
	t0=$(date +%s)
	result=runner-error
	kernel='' os='' sha='' file='' port=''
	run=$(mktemp -d "$cache/run.XXXXXX")
	trap finish EXIT
	trap 'result=signal; exit 129' HUP
	trap 'result=signal; exit 130' INT
	trap 'result=signal; exit 143' TERM

	result=image-error
	prepare_image
	result=boot-error
	start_vm
	msg "$entry: booting (accel $accel, ssh port $port, console $run/console.log)"
	wait_ssh
	# shellcheck disable=SC2016 # expanded by the guest shell, not here
	info=$(vm_ssh 'uname -r; . /etc/os-release; echo "$PRETTY_NAME"' </dev/null) ||
		die "$EX_BOOT" "cannot read the guest kernel release"
	kernel=$(printf '%s\n' "$info" | sed -n 1p)
	os=$(printf '%s\n' "$info" | sed -n 2p)
	msg "$entry: up, kernel $kernel ($os)"

	result=runner-error
	vm_ssh 'mkdir -p artifacts' </dev/null || die "$EX_RUNNER" "cannot create ~/artifacts"
	i=0
	for a in "$@"; do
		i=$((i + 1))
		[ "$i" -le "$nart" ] || break
		# A ./ prefix keeps scp from reading host:path out of a name.
		case $a in /*) ;; *) a=./$a ;; esac
		scp -F /dev/null -i "$run/id_ed25519" -P "$port" -o IdentitiesOnly=yes \
			-o BatchMode=yes -o LogLevel=ERROR \
			-o UserKnownHostsFile="$run/known_hosts" \
			-q -p -r "$a" tester@127.0.0.1:artifacts/ ||
			die "$EX_RUNNER" "scp of $a failed"
	done
	[ "$nart" -eq 0 ] || msg "$entry: copied $nart artifact(s) to ~tester/artifacts"
	shift "$nart"

	if [ "$check" = 1 ]; then
		msg "$entry: checks before testing (tests/README.md)"
		vm_ssh "cd artifacts && sudo -n sh -c $(squote "$checks")" </dev/null ||
			die "$EX_RUNNER" "the in-VM checks failed"
	fi
	if [ $# -eq 0 ]; then
		result=exit:0
		exit 0
	fi
	shift
	line="cd artifacts && exec sudo -n --"
	for w in "$@"; do
		line="$line $(squote "$w")"
	done
	result=running
	c0=$(date +%s)
	rc=0
	ssh_wrap="timeout -k 10 $cmd_timeout"
	vm_ssh "$line" </dev/null || rc=$?
	ssh_wrap=
	if { [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; } &&
		[ $(($(date +%s) - c0)) -ge "$cmd_timeout" ]; then
		result=command-timeout
		die "$EX_TIMEOUT" "command timed out after ${cmd_timeout}s"
	fi
	result=exit:$rc
	exit "$rc"
}

[ -n "${VM_TEST_LIB:-}" ] || main "$@"
