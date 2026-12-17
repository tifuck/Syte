#!/bin/sh
# Installed Ubuntu graphical desktop acceptance runner (ADR-0019 pattern).
# Boots one disposable overlay of the verified Ubuntu 24.04 cloud image with
# KVM, user-mode networking and a 1280x800 virtio display, provisions the
# signed Ubuntu desktop packages inside the guest, copies the authenticated
# test stage in with scp, runs tests/desktop/guest.sh as guest root, drives
# the real GNOME session only through private QMP input and framebuffer
# captures, copies sanitized results out, and destroys the VM. No host
# directory is shared and no host display, bus or session is used.
#
# Usage: sh tests/desktop/installation.sh [options] --bundle TAR \
#          --archive-sha SHA --manifest-sha SHA --sensor-sha SHA EVIDENCE
#   --bundle TAR       guarded --desktop bundle tar.gz built from this revision
#   --archive-sha SHA  trusted SHA-256 of TAR, independent of the file
#   --manifest-sha SHA trusted SHA-256 of release.manifest in TAR
#   --sensor-sha SHA   trusted SHA-256 of the production exec-sensor object
#   --cache DIR        private cache; default
#                      ${XDG_CACHE_HOME:-$HOME/.cache}/antimalware/target/$(basename "$PWD")/vm-cache
#   --pin SHA          required Ubuntu 24.04 image SHA-256; also checked
#                      against the signed vendor SHA256SUMS fetched in this run
#   --boot-timeout SEC wait for SSH (default 300)
#   --timeout SEC      whole guest session budget (default 690)
#   --keep             keep the VM on exit and print how to clean it up
#   --screens DIR      private directory to keep sanitized screenshots in
#                      (default: EVIDENCE/screens)
#
# The runner builds a private stage from tests/desktop, tests/scenarios and
# the authenticated bundle inside the run directory. EVIDENCE is a private
# output directory for logs and screenshots.
# Exit status: 0 pass, 1 test failure, 2 usage, 90 image verification,
# 91 boot failure, 92 timeout, 93 runner error.
set -eu
LC_ALL=C
export LC_ALL
umask 077
die() {
	code=$1
	shift
	printf 'desktop-vm: %s\n' "$*" >&2
	exit "$code"
}
usage() {
	die 2 "usage: installation.sh [options] --bundle TAR --archive-sha SHA --manifest-sha SHA --sensor-sha SHA EVIDENCE"
}
cache=
pin=
boot_timeout=300
timeout_s=690
keep=0
screens=
bundle_in=
archive_sha=
manifest_sha=
sensor_sha=
while [ $# -gt 0 ]; do
	case $1 in
	--cache | --pin | --boot-timeout | --timeout | --screens | --bundle | --archive-sha | --manifest-sha | --sensor-sha)
		[ $# -ge 2 ] || usage
		case $1 in
		--cache) cache=$2 ;;
		--pin) pin=$2 ;;
		--boot-timeout) boot_timeout=$2 ;;
		--timeout) timeout_s=$2 ;;
		--screens) screens=$2 ;;
		--bundle) bundle_in=$2 ;;
		--archive-sha) archive_sha=$2 ;;
		--manifest-sha) manifest_sha=$2 ;;
		--sensor-sha) sensor_sha=$2 ;;
		esac
		shift 2
		;;
	--keep) keep=1; shift ;;
	--) shift; break ;;
	-*) usage ;;
	*) break ;;
	esac
done
[ $# -eq 1 ] || usage
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
mkdir -p "$1"
evidence=$(cd "$1" && pwd)
case $pin in '' | *[!0-9a-f]*) usage ;; esac
[ "${#pin}" = 64 ] || usage
for h in "$archive_sha" "$manifest_sha" "$sensor_sha"; do
	case $h in '' | *[!0-9a-f]*) usage ;; esac
	[ "${#h}" = 64 ] || usage
done
[ -f "$bundle_in" ] || usage
bundle_in=$(cd "$(dirname "$bundle_in")" && pwd)/$(basename "$bundle_in")
case $boot_timeout$timeout_s in *[!0-9]*) usage ;; esac
[ -n "$cache" ] || cache="${XDG_CACHE_HOME:-$HOME/.cache}/antimalware/target/$(basename "$PWD")/vm-cache"
[ -n "$screens" ] || screens=$evidence/screens
mkdir -p "$screens"
screens=$(cd "$screens" && pwd)
for t in qemu-system-x86_64 qemu-img ssh scp ssh-keygen curl gpg gpgv flock timeout socat ffmpeg; do
	command -v "$t" >/dev/null 2>&1 || die 93 "missing tool: $t"
done
command -v xorriso >/dev/null 2>&1 || command -v genisoimage >/dev/null 2>&1 ||
	die 93 'need xorriso or genisoimage for the NoCloud seed'
[ "$(uname -m)" = x86_64 ] || die 93 'x86_64 host only'
[ -r /dev/kvm ] && [ -w /dev/kvm ] || die 93 'KVM required'
for f in "$here/guest.sh" "$here/qmp.sh" "$repo/tests/scenarios/LNX-EXEC-0004.sh" "$repo/rules/pack.manifest"; do
	[ -f "$f" ] || die 93 "missing input $f"
done
got=$(sha256sum <"$bundle_in" | cut -d' ' -f1)
[ "$got" = "$archive_sha" ] || die 93 "bundle SHA-256 $got does not match --archive-sha"

entry=ubuntu2404
img=noble-server-cloudimg-amd64.img
sums_url=https://cloud-images.ubuntu.com/noble/current/SHA256SUMS
sig_url=https://cloud-images.ubuntu.com/noble/current/SHA256SUMS.gpg
fpr=D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81
base=$cache/images/$entry/$pin/$img
t0=$(date +%s)
run=
qpid=
port=
kernel= os= sha=''
ssh_timeout=15
result=runner-error
finish() {
	st=$?
	trap - EXIT
	[ -n "$run" ] || exit "$st"
	end=$(date +%s)
	printf 'desktop-vm: summary entry=%s kernel=%s os="%s" image=%s sha256=%s accel=kvm result=%s duration=%ss\n' \
		"$entry" "${kernel:-unknown}" "${os:-unknown}" "$img" "$sha" "$result" $((end - t0)) >&2
	if [ "$keep" = 1 ]; then
		printf 'desktop-vm: kept VM pid %s, run directory %s\n' "${qpid:-none}" "$run" >&2
		printf 'desktop-vm: clean up: kill "%s" && rm -rf "%s"\n' "$(cat "$run/qemu.pid" 2>/dev/null || echo none)" "$run" >&2
	else
		stop_vm
		rm -rf "$run"
	fi
	exit "$st"
}
trap finish EXIT
trap 'result=signal; exit 143' TERM
trap 'result=signal; exit 130' INT

vm_ssh() {
	timeout -k 5 "$ssh_timeout" ssh -F /dev/null -i "$run/id_ed25519" -p "$port" \
		-o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR \
		-o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
		-o UserKnownHostsFile="$run/known_hosts" -o StrictHostKeyChecking=accept-new \
		driver@127.0.0.1 "$@"
}
guest_root() {
	# Runs tests/desktop/guest.sh as root in the guest inside a bounded time.
	ssh_timeout=$1
	vm_ssh "sudo -n timeout -k 5 $1 sh \"\$HOME/stage/guest.sh\" $2"
}
stop_vm() {
	[ -s "$run/qemu.pid" ] || return 0
	qpid=$(cat "$run/qemu.pid")
	case $qpid in '' | *[!0-9]*) return 0 ;; esac
	grep -aqF "$run/" "/proc/$qpid/cmdline" 2>/dev/null || return 0
	kill "$qpid" 2>/dev/null || return 0
	i=0
	while kill -0 "$qpid" 2>/dev/null && [ "$i" -lt 20 ]; do
		sleep 1
		i=$((i + 1))
	done
	kill -9 "$qpid" 2>/dev/null || :
}
free_port() {
	start=$(od -An -N2 -tu2 /dev/urandom | tr -d ' \n')
	{
		ss -Htln 2>/dev/null || :
	} | awk -v s="$start" '
		{ n = split($4, a, ":"); used[a[n]] = 1 }
		END {
			for (i = 0; i < 40000; i++) {
				p = 20000 + (s + i) % 40000
				if (!(p in used)) { print p; exit 0 }
			}
			exit 1
		}'
}

# --- Image: cached sha-pinned base, checked against the day's signed sums.
result=image-error
mkdir -p "$cache/keys" "$cache/images/$entry/$pin"
kr=$cache/keys/$fpr.gpg
if [ ! -s "$kr" ]; then
	kdir=$(mktemp -d "$cache/keys/.key.XXXXXX")
	mkdir -m 700 "$kdir/home"
	timeout -k 5 90 curl -fsSL --proto '=https' --max-filesize 1048576 \
		-o "$kdir/key" "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xD2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81" ||
		die 90 'cannot fetch the Ubuntu image key'
	gpg --homedir "$kdir/home" --batch --quiet --dearmor -o "$kdir/key.gpg" "$kdir/key"
	gpg --homedir "$kdir/home" --batch --with-colons --show-keys "$kdir/key.gpg" 2>/dev/null |
		FPR=$fpr awk -F: '$1 == "fpr" && $10 == ENVIRON["FPR"] { ok = 1 } END { exit !ok }' ||
		die 90 'Ubuntu image key fingerprint mismatch'
	mv "$kdir/key.gpg" "$kr"
	rm -rf "$kdir"
fi
vdir=$(mktemp -d "$cache/keys/.verify.XXXXXX")
mkdir -m 700 "$vdir/home"
timeout -k 5 90 curl -fsSL --proto '=https' --max-filesize 1048576 -o "$vdir/sums" "$sums_url" ||
	die 90 'cannot fetch Ubuntu SHA256SUMS'
timeout -k 5 90 curl -fsSL --proto '=https' --max-filesize 1048576 -o "$vdir/sums.gpg" "$sig_url" ||
	die 90 'cannot fetch Ubuntu SHA256SUMS.gpg'
gpgv --homedir "$vdir/home" --status-fd 1 --keyring "$kr" "$vdir/sums.gpg" "$vdir/sums" \
	>"$vdir/status" 2>"$vdir/log" || {
	sed 's/^/    /' "$vdir/log" >&2
	rm -rf "$vdir"
	die 90 'bad signature on Ubuntu SHA256SUMS'
}
FPR=$fpr awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && ($3 == ENVIRON["FPR"] || $NF == ENVIRON["FPR"]) { ok = 1 } END { exit !ok }' \
	"$vdir/status" || { rm -rf "$vdir"; die 90 'SHA256SUMS not signed by the pinned Ubuntu image key'; }
sha=$(awk -v f="$img" '($2 == f || $2 == "*" f) && NF == 2 { print $1 }' "$vdir/sums")
rm -rf "$vdir"
[ "${#sha}" = 64 ] || die 90 'no unique checksum for the image in SHA256SUMS'
case $sha in *[!0-9a-f]*) die 90 'malformed image checksum' ;; esac
[ "$sha" = "$pin" ] || die 90 "checksum file lists $sha, pinned $pin"
[ -f "$base" ] && [ ! -L "$base" ] || die 90 "verified image missing at $base"
got=$(sha256sum <"$base" | cut -d' ' -f1)
[ "$got" = "$sha" ] || die 90 "cached image SHA-256 $got does not match $sha"
chmod a-w "$base"
printf 'desktop-vm: %s: checksum signature good (key %s); %s sha256 %s verified\n' "$entry" "$fpr" "$img" "$sha" >&2
{ printf 'image_sha256=%s\nvendor_sums_signature=good key=%s\n' "$sha" "$fpr"; } >"$evidence/image-verification"

# --- Disposable overlay, ephemeral key, NoCloud seed.
result=boot-error
run=$(mktemp -d "$cache/run.XXXXXX")
qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$run/disk.qcow2" 24G || die 93 'overlay create failed'
ssh-keygen -q -t ed25519 -N '' -C desktop-vm -f "$run/id_ed25519" || die 93 'ssh-keygen failed'
printf 'instance-id: %s\nlocal-hostname: desktopvm\n' "${run##*/}" >"$run/meta-data"
{
	cat <<'EOF'
#cloud-config
users:
  - name: tester
    shell: /bin/bash
    lock_passwd: true
  - name: driver
    shell: /bin/bash
    lock_passwd: true
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
EOF
	printf '      - %s\n' "$(cat "$run/id_ed25519.pub")"
	printf 'ssh_pwauth: false\n'
} >"$run/user-data"
if command -v xorriso >/dev/null 2>&1; then
	(cd "$run" && xorriso -as mkisofs -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data) 2>"$run/seed.err"
else
	(cd "$run" && genisoimage -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data) 2>"$run/seed.err"
fi || die 93 "seed image failed: $(cat "$run/seed.err")"
started=0
tries=0
while [ "$started" = 0 ]; do
	port=$(free_port) || die 93 'no free localhost TCP port'
	if qemu-system-x86_64 -machine q35 -accel kvm -cpu host -smp 2 -m 4G \
		-drive file="$run/disk.qcow2",if=virtio,format=qcow2 \
		-drive file="$run/seed.iso",if=virtio,format=raw,readonly=on \
		-device virtio-vga,xres=1280,yres=800,edid=on \
		-device virtio-tablet-pci \
		-nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:"$port"-:22 \
		-display none -serial file:"$run/console.log" \
		-qmp unix:"$run/qmp.sock",server=on,wait=off \
		-daemonize -pidfile "$run/qemu.pid" 2>"$run/qemu.err"; then
		started=1
	else
		tries=$((tries + 1))
		if [ "$tries" -lt 5 ] && grep -qiE 'forwarding|address already in use' "$run/qemu.err"; then
			continue
		fi
		sed 's/^/    /' "$run/qemu.err" >&2
		die 91 'QEMU did not start'
	fi
done
qemu_pid() {
	[ -s "$run/qemu.pid" ] || return 1
	qpid=$(cat "$run/qemu.pid")
	case $qpid in '' | *[!0-9]*) return 1 ;; esac
	grep -aqF "$run/" "/proc/$qpid/cmdline" 2>/dev/null
}
console_tail() {
	[ ! -s "$run/console.log" ] || tail -n 30 "$run/console.log" | sed 's/^/    /' >&2
}
deadline=$(($(date +%s) + boot_timeout))
until vm_ssh true </dev/null >/dev/null 2>&1; do
	if ! qemu_pid || ! kill -0 "$qpid" 2>/dev/null; then
		console_tail
		die 91 'QEMU exited before SSH came up'
	fi
	if [ "$(date +%s)" -ge "$deadline" ]; then
		console_tail
		die 91 "no SSH within ${boot_timeout}s"
	fi
	sleep 2
done
num_ssh() { ssh_timeout=$1; shift; vm_ssh "$@"; }
num_ssh $((deadline - $(date +%s) + 10)) "timeout $((deadline - $(date +%s) + 10)) cloud-init status --wait" </dev/null >/dev/null 2>&1 || :
info=$(num_ssh 20 'uname -r; . /etc/os-release; echo "$PRETTY_NAME"' </dev/null) || die 91 'cannot read guest version'
kernel=$(printf '%s\n' "$info" | sed -n 1p)
os=$(printf '%s\n' "$info" | sed -n 2p)
printf 'desktop-vm: up, kernel %s (%s), ssh port %s\n' "$kernel" "$os" "$port" >&2
result=runner-error
num_ssh 30 'mkdir -p ~/stage' </dev/null || die 93 'cannot create guest stage directory'
stage=$run/stage
mkdir -m 0700 "$stage"
cp "$here/guest.sh" "$here/qmp.sh" "$repo/tests/scenarios/LNX-EXEC-0004.sh" \
	"$repo/rules/pack.manifest" "$stage/"
cp "$bundle_in" "$stage/bundle.tar.gz"
( cd "$stage" && sha256sum guest.sh qmp.sh LNX-EXEC-0004.sh pack.manifest bundle.tar.gz >stage.sha256 )
scp -F /dev/null -i "$run/id_ed25519" -P "$port" -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR \
	-o UserKnownHostsFile="$run/known_hosts" -q -p "$stage"/* driver@127.0.0.1:stage/ || die 93 'scp of the stage failed'

# --- Guest provisioning: signed Ubuntu desktop packages; GDM stays stopped
# until the product is installed and an alert is stored, so the first
# graphical login sees the login helper start from XDG autostart and catch up.
result=test-failed
log=$evidence
guest_start=$(date +%s)
left() { printf '%s' $((timeout_s - ($(date +%s) - guest_start))); }
say() { printf 'desktop-vm: %s\n' "$*" >&2; }
run_guest() {
	op=$1
	shift
	say "guest $op $* ($(left)s left)"
	rc=0
	printf '### %s %s\n' "$op" "$*" >>"$log/$op.log"
	guest_root "$(left)" "$op $*" >>"$log/$op.log" 2>&1 || rc=$?
	[ "$rc" = 0 ] || {
		tail -n 40 "$log/$op.log" >&2
		# timeout(1) reports 124 (and 137 after SIGKILL) both for the whole
		# guest budget and for an inner bounded command. Only the former is
		# a budget overrun; an inner timeout is an ordinary test failure.
		if { [ "$rc" = 124 ] || [ "$rc" = 137 ]; } && [ "$(left)" -le 15 ]; then
			die 92 "guest $op exceeded the ${timeout_s}s budget"
		fi
		die 1 "guest $op failed with exit $rc"
	}
	tail -n 12 "$log/$op.log" >&2
}
index=$screens/index.tsv
printf 'file\tsession\tshows\n' >"$index"
shoot() {
	sh "$here/qmp.sh" "$run/qmp.sock" screendump "$1"
	ffmpeg -nostdin -v error -y -i "$run/$1.ppm" -frames:v 1 -update 1 "$screens/$1.png"
	rm -f "$run/$1.ppm"
	[ -s "$screens/$1.png" ] || die 1 "screenshot $1 failed"
	printf '%s.png\t%s\t%s\n' "$1" "${1%%-*}" "$2" >>"$index"
}
kp() { sh "$here/qmp.sh" "$run/qmp.sock" key "$@"; }
kt() { sh "$here/qmp.sh" "$run/qmp.sock" type "$1"; }
click() { sh "$here/qmp.sh" "$run/qmp.sock" click "$1" "$2" "${3:-left}"; }
# Changed pixels between two captures at 320x200 (gray difference > 24);
# true when under 1%, which leaves room for the top bar clock.
same_frame() {
	ffmpeg -nostdin -v error -i "$screens/$1.png" -i "$screens/$2.png" -filter_complex \
		'[0:v]format=gray,scale=320:200[a];[1:v]format=gray,scale=320:200[b];[a][b]blend=all_mode=difference,format=gray' \
		-frames:v 1 -f rawvideo - | od -An -v -tu1 |
		awk '{ for (i = 1; i <= NF; i++) if ($i > 24) d++ } END { printf "%d changed\n", d; exit !(d < 640) }'
}
session_up() {
	guest_root 15 "up tester $1" </dev/null >/dev/null 2>&1
}
wait_session() {
	tries=0
	until session_up "$1"; do
		tries=$((tries + 1))
		if [ "$tries" -ge 60 ]; then
			num_ssh 20 'sudo -n journalctl -b -u gdm3 --no-pager -n 40; sudo -n loginctl list-sessions; sudo -n journalctl -b _COMM=gdm-wayland-ses _COMM=gdm-x-session _COMM=gnome-shell --no-pager -n 40' \
				</dev/null >>"$log/session-fail.log" 2>&1 || :
			return 1
		fi
		sleep 2
	done
}
# GNOME Shell application search, then a click on the launcher tile.
menu_result() {
	sh "$here/qmp.sh" "$run/qmp.sock" screendump menu-probe || return 1
	ffmpeg -nostdin -v error -y -i "$run/menu-probe.ppm" -frames:v 1 -vf 'crop=140:140:602:120,format=gray' \
		-f rawvideo - 2>/dev/null | od -An -v -tu1 | awk '
		{ for (i = 1; i <= NF; i++) if ($i > 90) bright++ }
		END { exit !(bright > 300) }'
}
menu_launch() {
	say "$1: open the GNOME overview, search for antimalware and launch it"
	kp super
	sleep 1.5
	kt antimalware
	tries=0
	until menu_result; do
		tries=$((tries + 1))
		if [ "$tries" -ge 40 ]; then
			shoot "$1-menu-launch-failed" 'launcher not found'
			die 1 'antimalware launcher did not appear in the GNOME application search'
		fi
		# GNOME Shell only re-runs its search when the query changes.
		if [ $((tries % 8)) = 0 ]; then
			kp backspace
			sleep 0.3
			kt e
		fi
		sleep 0.5
	done
	rm -f "$run/menu-probe.ppm"
	sleep 0.5
	shoot "$1-menu-search" 'GNOME application search for antimalware: Watcher launcher icon'
	# Pointer click on Xorg; Return (first result) on Wayland, where the
	# virtio tablet click on the tile did not activate it.
	if [ "$1" = x11 ]; then click 672 190; else kp ret; fi
	tries=0
	until num_ssh 15 'pgrep -u tester -x antimalware-des >/dev/null' </dev/null >/dev/null 2>&1; do
		tries=$((tries + 1))
		if [ "$tries" -ge 25 ]; then
			shoot "$1-menu-launch-failed" 'no client after the click'
			num_ssh 20 'sudo -n journalctl -b --no-pager -n 200 _UID=$(id -u tester)' </dev/null >"$log/menu-launch-failed.log" 2>&1 || :
			die 1 'menu launch did not start antimalware-desktop'
		fi
		sleep 1
	done
	sleep 6
}
# Drive the app through its own keyboard command search (Ctrl K): type a
# command title and press Return. Needs no coordinates.
palette() {
	kp ctrl+k
	sleep 1
	kt "$1"
	sleep 0.8
	kp ret
	sleep "$2"
}

if [ "${SKIP_PROVISION:-0}" != 1 ]; then
	run_guest provision
else
	say 'SKIP_PROVISION=1 (existing kept guest only)'
fi
stage_sha=$(sha256sum <"$stage/stage.sha256" | cut -d' ' -f1)
run_guest install "$stage_sha" "$archive_sha" "$manifest_sha" "$sensor_sha" tester
run_guest severity tester
run_guest trigger "$stage_sha" tester

# --- First graphical login: GNOME on Xorg.
ssh_timeout=20 vm_ssh 'sudo -n systemctl start gdm3' </dev/null || die 1 'could not start gdm3'
wait_session x11 || die 1 'GNOME on Xorg session did not start within 120s of GDM start'
say 'GNOME on Xorg session is running'
sleep 8
shoot x11-login-desktop 'first login on Xorg: top bar Watcher indicator'
run_guest session tester x11
# The logged-out alert must be in the message tray (catch-up at login).
kp super+v
sleep 1.5
shoot x11-login-catchup 'message tray: catch-up notification for the alert stored while logged out'
kp esc
sleep 1
run_guest cli tester
[ "$(left)" -gt 300 ] || die 92 'insufficient time left for the desktop interaction'

menu_launch x11
shoot x11-00-window 'as launched (GNOME maximizes the 1280x800 request): dark titlebar, Watcher dock icon'
run_guest confirm tester x11
# Ubuntu's tiling assistant makes Super+Up toggle: restore, then maximize.
kp super+up
sleep 2
shoot x11-00-restored 'restored window: unclipped sidebar Response mode at the smaller size'
kp super+up
sleep 2
n=0
for screen in overview alerts processes network files quarantine allowlist response rules settings; do
	n=$((n + 1))
	# The Alerts view probes administrator acknowledgement for up to 6s.
	wait=3
	[ "$screen" != alerts ] || wait=7
	palette "$screen" "$wait"
	shot=$(printf 'x11-%02d-%s' "$n" "$screen")
	shoot "$shot" "$screen screen, maximized, live agent data"
	# A dialog that takes focus would leave the previous screen in place.
	if [ -n "${previous:-}" ] && same_frame "$previous" "$shot" >&2; then die 1 "$shot shows the previous screen"; fi
	previous=$shot
done
kp ctrl+k
sleep 1.2
shoot x11-ctrlk-search 'Ctrl K command search over Settings'
kp esc
sleep 1.2
shoot x11-ctrlk-dismissed 'after Escape: back to Settings'
if same_frame x11-10-settings x11-ctrlk-search >&2; then die 1 'Ctrl K did not open the command search'; fi
same_frame x11-10-settings x11-ctrlk-dismissed >&2 || die 1 'Escape did not return cleanly to the screen'
kp alt+f4
sleep 2
shoot x11-after-close 'after Alt+F4: window gone, session helper and agent running'
run_guest close tester x11
run_guest live tester
shoot x11-live-notification 'live notification with the app closed'

# --- Relogin on native Wayland.
run_guest relogin tester
wayland=0
if wait_session wayland; then
	wayland=1
	say 'GNOME on native Wayland session is running'
	sleep 8
	shoot wayland-login-desktop 'relogin on native Wayland: top bar Watcher indicator'
	run_guest session tester wayland
	menu_launch wayland
	shoot wayland-00-window 'default window size on Wayland'
	run_guest confirm tester wayland
	palette overview 3
	shoot wayland-overview 'overview screen on native Wayland'
	palette alerts 7
	shoot wayland-alerts 'alerts screen on native Wayland'
	kp alt+f4
	sleep 2
	shoot wayland-after-close 'after Alt+F4 on Wayland'
	run_guest close tester wayland
else
	shoot wayland-login-failed 'no native Wayland session after relogin'
	if session_up x11; then echo 'x11 fallback' >"$evidence/wayland-status"; else echo 'no session' >"$evidence/wayland-status"; fi
	say "native Wayland session not reached: $(cat "$evidence/wayland-status")"
fi
run_guest reconnect tester
run_guest remove tester
kp super
sleep 1.5
kt antimalware
sleep 2.5
shoot after-remove-search 'application search after remove.sh --desktop: no launcher'
kp esc

# Keep final guest facts and sanitized logs in the private evidence directory.
run_guest collect tester
num_ssh 30 'sudo -n tar -C /root -czf - desktop-acceptance' </dev/null >"$run/guest-state.tar.gz" &&
	tar -C "$evidence" -xzf "$run/guest-state.tar.gz" --no-same-owner ||
	die 93 'could not copy guest state out'
num_ssh 30 'sudo -n rm -rf /root/desktop-acceptance /run/desktop-acceptance-fixture "$HOME/stage"' </dev/null || die 93 'could not clean guest state'
[ "$wayland" = 1 ] || die 1 'native Wayland relogin not reached'
result=pass
say "pass: installed desktop verified in ${os} kernel ${kernel}"
exit 0
