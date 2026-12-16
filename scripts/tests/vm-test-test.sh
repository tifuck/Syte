#!/bin/sh
# Tests for scripts/vm-test.sh: everything that needs no network and no VM.
#
# Usage: sh scripts/tests/vm-test-test.sh
#
# Usage errors, the image table, checksum and signature verification with
# throwaway files and a throwaway GnuPG key made at runtime, free-port
# selection, quoting of the guest command, and a whole run against fake
# qemu-system-x86_64, qemu-img, ssh and scp: exit status, command timeout,
# boot timeout and cleanup on failure and on a signal. Prints PASS or FAIL per
# case; exits 1 on any failure.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
script=$here/../vm-test.sh
[ -f "$script" ] || {
	echo "vm-test-test: scripts/vm-test.sh not found next to $here" >&2
	exit 2
}

tmp=$(mktemp -d)
cleanup() {
	if [ -d "$tmp/gnupg" ]; then
		gpgconf --homedir "$tmp/gnupg" --kill all 2>/dev/null || :
	fi
	rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM

fails=0

pass() {
	echo "PASS $1"
}

fail() {
	echo "FAIL $1"
	[ ! -s "$tmp/out" ] || sed 's/^/    /' "$tmp/out"
	fails=$((fails + 1))
}

# expect NAME WANT_EXIT NEEDLE CMD...: runs CMD; passes when the exit status
# is WANT_EXIT and the output contains NEEDLE (if not empty).
expect() {
	name=$1 want=$2 needle=$3
	shift 3
	got=0
	"$@" >"$tmp/out" 2>&1 || got=$?
	if [ "$got" -eq "$want" ] &&
		{ [ -z "$needle" ] || grep -qF -e "$needle" "$tmp/out"; }; then
		pass "$name"
	else
		echo "    exit $got, want $want${needle:+, want \"$needle\"}" >>"$tmp/out"
		fail "$name"
	fi
}

# Runs the script's functions in a subshell: lib CODE.
lib() {
	# shellcheck source=/dev/null disable=SC2034 # VM_TEST_LIB is read by the sourced script
	(VM_TEST_LIB=1 && . "$script" && eval "$1")
}

# 1. Syntax and usage errors (exit 2, before any download).
expect "sh -n" 0 "" sh -n "$script"
expect "no arguments" 2 "missing <entry>" sh "$script"
expect "unknown entry" 2 "unknown entry 'nosuch'" sh "$script" nosuch -- true
expect "unknown option" 2 "unknown option --bogus" sh "$script" --bogus rocky9 -- true
expect "option without value" 2 "--cpus needs a value" sh "$script" --cpus
expect "no command" 2 "missing -- <command>" sh "$script" rocky9
expect "empty command" 2 "missing <command> after --" sh "$script" rocky9 --
expect "bad --cpus" 2 "--cpus needs a positive integer" sh "$script" --cpus 0 rocky9 -- true
expect "bad --timeout" 2 "--timeout needs a positive integer" sh "$script" --timeout 1m rocky9 -- true
expect "bad --boot-timeout" 2 "--boot-timeout needs" sh "$script" --boot-timeout x rocky9 -- true
expect "bad --memory" 2 "--memory needs a size" sh "$script" --memory 4GB rocky9 -- true
expect "bad --accel" 2 "--accel must be" sh "$script" --accel hvf rocky9 -- true
expect "bad --pin" 2 "--pin needs" sh "$script" --pin XYZ rocky9 -- true
expect "missing artifact" 2 "artifact not found" sh "$script" rocky9 "$tmp/none" -- true
expect "--list" 0 "fedora" sh "$script" --list
expect "--help" 0 "Exit status" sh "$script" --help

# 2. Image table: six kernel entries and two installer guests.
lib images >"$tmp/table"
bad=$(awk -F'|' '
function vendor(u) {
	return u ~ /^https:\/\/(dl\.rockylinux\.org|cloud-images\.ubuntu\.com|keyserver\.ubuntu\.com|cloud\.debian\.org|dl\.fedoraproject\.org|fedoraproject\.org|geo\.mirror\.pkgbuild\.com|gitlab\.archlinux\.org|cloud\.centos\.org)\//
}
{
	e = ""
	if (NF != 8) e = e " fields=" NF
	if (seen[$1]++) e = e " duplicate"
	if (!vendor($2) || !vendor($3)) e = e " url"
	if ($4 != "sha256" && $4 != "sha512") e = e " algorithm"
	if ($1 == "arch" && ($2 !~ /Arch-Linux-x86_64-cloudimg-[0-9.]+\.qcow2$/ ||
	    $3 != $2 ".SHA256" || $5 != "detached" || $6 != $3 ".sig" ||
	    $8 != "1B9A16984A4E8CB448712D2AE0B78BF4326C6F8F")) e = e " arch-signature"
	if ($1 == "centos9" && ($2 !~ /CentOS-Stream-GenericCloud-9-[0-9.]+\.x86_64\.qcow2$/ ||
	    $3 != $2 ".SHA256SUM" || $5 != "pinned")) e = e " centos-pin"
	if ($5 == "none") {
		if ($1 !~ /^debian(12|13)$/ || $6 != "-" || $7 != "-" || $8 != "-") e = e " unsigned-fields"
	} else if ($5 == "pinned") {
		if ($1 != "centos9" || $4 != "sha256" || $6 != "-" || $7 != "-" ||
		    length($8) != 64 || $8 !~ /^[0-9a-f]+$/) e = e " digest-pin"
	} else if ($5 == "detached" || $5 == "clearsigned") {
		if ($5 == "detached" && !vendor($6)) e = e " signature-url"
		if ($5 == "clearsigned" && $6 != "-") e = e " signature-url"
		if (!vendor($7)) e = e " key-url"
		if ($8 !~ /^[0-9A-F]+$/ || length($8) != 40) e = e " fingerprint"
	} else e = e " signature"
	if (e != "") print $1 ":" e
}' "$tmp/table")
names=$(cut -d'|' -f1 "$tmp/table" | sort | tr '\n' ' ')
if [ -z "$bad" ] &&
	[ "$names" = "arch centos9 debian12 debian13 fedora rocky9 ubuntu2204 ubuntu2404 " ]; then
	pass "image table complete, https vendor URLs"
else
	printf '%s\n' "$bad" "entries: $names" >"$tmp/out"
	fail "image table complete, https vendor URLs"
fi

# 3. Checksums: GNU and BSD formats, a good image and a tampered one.
printf 'pretend image\n' >"$tmp/img.qcow2"
h256=$(sha256sum <"$tmp/img.qcow2" | cut -d' ' -f1)
h512=$(sha512sum <"$tmp/img.qcow2" | cut -d' ' -f1)
printf '%s *other.img\n%s *img.qcow2\n' "$h256" "$h256" >"$tmp/gnu256"
printf '%s  img.qcow2\n' "$h512" >"$tmp/gnu512"
printf '# img.qcow2: 14 bytes\nSHA256 (img.qcow2) = %s\nSHA256 (img.qcow2.x) = 00\n' \
	"$h256" >"$tmp/bsd256"
printf '%s *img.qcow2\n%s *img.qcow2\n' "$h256" "$h512" >"$tmp/conflict"
for f in gnu256:sha256 gnu512:sha512 bsd256:sha256; do
	file=${f%:*} algo=${f#*:}
	expect "checksum $file lists the image" 0 "" lib \
		"[ \"\$(sums_hash '$tmp/$file' img.qcow2 $algo)\" = \"\$(file_hash $algo '$tmp/img.qcow2')\" ]"
done
expect "checksum missing name fails" 1 "" lib "sums_hash '$tmp/gnu256' none.qcow2 sha256"
expect "checksum wrong algorithm length fails" 1 "" lib "sums_hash '$tmp/gnu256' img.qcow2 sha512"
expect "checksum conflicting lines fail" 1 "" lib "sums_hash '$tmp/conflict' img.qcow2 sha256"
printf 'tampered\n' >>"$tmp/img.qcow2"
expect "tampered image does not match" 1 "" lib \
	"[ \"\$(sums_hash '$tmp/gnu256' img.qcow2 sha256)\" = \"\$(file_hash sha256 '$tmp/img.qcow2')\" ]"

# Exercise prepare_image with local files only, including cache hits.
mkdir "$tmp/vendor" "$tmp/run"
printf 'pretend image\n' >"$tmp/vendor/img.qcow2"
# shellcheck disable=SC2016 # evaluated inside lib
fixture='fetch() { cp "$1" "$2"; }
cache=$tmp/image-cache run=$tmp/run pin=
img_url=$tmp/vendor/img.qcow2 algo=sha256
entry=centos9 sig=pinned trust=$h256 sums_url=$tmp/bsd256'
expect "CentOS: matching repository pin" 0 "image img.qcow2 sha256 $h256 verified" lib \
	"$fixture; prepare_image"
expect "CentOS: missing sums even on cache hit" 90 "cannot fetch" lib \
	"$fixture; sums_url=\$tmp/missing; prepare_image"
changed=$(sha256sum <"$tmp/img.qcow2" | cut -d' ' -f1)
printf 'SHA256 (img.qcow2) = %s\n' "$changed" >"$tmp/changed"
expect "CentOS: --pin cannot override repository pin" 90 "does not match repository pin" lib \
	"$fixture; sums_url=\$tmp/changed pin=$changed; prepare_image"
expect "CentOS: --pin also enforced" 90 "pinned $changed" lib \
	"$fixture; pin=$changed; prepare_image"

# 4. Signatures with throwaway keys made now (never committed).
if command -v gpg >/dev/null 2>&1 && command -v gpgv >/dev/null 2>&1; then
	G=$tmp/gnupg
	mkdir -m 700 "$G"
	gk() {
		gpg --homedir "$G" --batch --quiet --passphrase '' --pinentry-mode loopback "$@"
	}
	gk --quick-gen-key 'vm-test good <good@example.com>' ed25519 sign never
	gk --quick-gen-key 'vm-test other <other@example.com>' ed25519 sign never
	fpr() {
		gpg --homedir "$G" --batch --with-colons --list-keys "$1" 2>/dev/null |
			awk -F: '$1 == "fpr" { print $10; exit }'
	}
	good=$(fpr good@example.com)
	other=$(fpr other@example.com)
	gpg --homedir "$G" --batch --export --armor "$good" >"$tmp/good.asc"
	gpg --homedir "$G" --batch --export "$good" "$other" >"$tmp/both.gpg"
	cp "$tmp/gnu256" "$tmp/sums"
	gk --local-user "$good" --detach-sign -o "$tmp/sums.sig" "$tmp/sums"
	gk --local-user "$other" --detach-sign -o "$tmp/sums.other" "$tmp/sums"
	gk --local-user "$good" --clearsign -o "$tmp/sums.clear" "$tmp/sums"
	kr=$tmp/both.gpg
	expect "detached signature good" 0 "" lib \
		"verify_sig detached '$tmp/sums' '$tmp/sums.sig' '$kr' $good '$tmp/o1' && cmp '$tmp/sums' '$tmp/o1'"
	expect "clearsigned checksum good" 0 "" lib \
		"verify_sig clearsigned '$tmp/sums.clear' - '$kr' $good '$tmp/o2' && cmp '$tmp/sums' '$tmp/o2'"
	expect "signature by another key in the keyring fails" 1 "" lib \
		"verify_sig detached '$tmp/sums' '$tmp/sums.other' '$kr' $good '$tmp/o3'"
	sed 's/^/0/' "$tmp/sums" >"$tmp/sums.bad"
	expect "tampered checksum file fails" 1 "" lib \
		"verify_sig detached '$tmp/sums.bad' '$tmp/sums.sig' '$kr' $good '$tmp/o4'"
	sed 's/img/imx/' "$tmp/sums.clear" >"$tmp/sums.clear.bad"
	expect "tampered clearsigned file fails" 1 "" lib \
		"verify_sig clearsigned '$tmp/sums.clear.bad' - '$kr' $good '$tmp/o5'"
	expect "no output left after a failure" 1 "" test -e "$tmp/o5"
	# Like arch-boxes, publish the armored key inside a README.
	{ printf '# Releases\n```\n'; cat "$tmp/good.asc"; printf '```\n'; } >"$tmp/README.md"
	arch="$fixture; entry=arch sig=detached trust=$good key_url=\$tmp/README.md
	sums_url=\$tmp/sums sig_url=\$tmp/sums.sig"
	expect "Arch: signed sums and embedded key" 0 "image img.qcow2 sha256 $h256 verified" lib \
		"$arch; prepare_image"
	expect "Arch: cached disk still needs signature" 90 "cannot fetch" lib \
		"$arch; sig_url=\$tmp/missing; prepare_image"
	expect "Arch: altered sums rejected before cache reuse" 90 "bad signature" lib \
		"$arch; sums_url=\$tmp/sums.bad; prepare_image"
	# keyring() with fetch replaced by a local copy.
	expect "keyring keeps a key with the pinned fingerprint" 0 "" lib \
		"fetch() { cp \"\$1\" \"\$2\"; }; keyring '$tmp/good.asc' $good '$tmp/k1.gpg' && test -s '$tmp/k1.gpg'"
	expect "keyring refuses a key without the pinned fingerprint" 1 "" lib \
		"fetch() { cp \"\$1\" \"\$2\"; }; keyring '$tmp/good.asc' $other '$tmp/k2.gpg'"
else
	echo "SKIP signatures (gpg or gpgv missing)"
fi

# 5. Free port: skips listening ports.
mkdir "$tmp/bin"
cat >"$tmp/bin/ss" <<'EOF'
#!/bin/sh
awk 'BEGIN { for (p = 20000; p < 60000; p++) if (p != 43210) print "LISTEN 0 4096 127.0.0.1:" p " 0.0.0.0:*" }'
EOF
chmod +x "$tmp/bin/ss"
expect "free port skips listening ports" 0 "" lib \
	"PATH='$tmp/bin':\$PATH; [ \"\$(free_port)\" = 43210 ]"
expect "free port in range" 0 "" lib \
	"p=\$(free_port) && [ \"\$p\" -ge 20000 ] && [ \"\$p\" -lt 60000 ]"
rm "$tmp/bin/ss"

# 6. Quoting: each word reaches the guest shell unchanged.
nl='
'
ok=1
# shellcheck disable=SC2016 # the words must reach the guest unexpanded
for w in 'a b' "it's" '$(touch x)' '*' '"q"' "line1${nl}line2" '\n' ''; do
	q=$(VM_TEST_LIB=1 sh -c '. "$1"; squote "$2"' _ "$script" "$w")
	got=$(sh -c "printf '%s|' $q")
	[ "$got" = "$w|" ] || { ok=0; printf 'word [%s] came back as [%s]\n' "$w" "$got" >"$tmp/out"; }
done
if [ "$ok" = 1 ]; then pass "guest command words survive quoting"; else fail "guest command words survive quoting"; fi

# 7. Whole runs against fake QEMU, ssh and scp. The fake ssh runs the guest
# command line with sh in $tmp/guest, with a fake sudo.
F=$tmp/fake
mkdir -p "$F" "$tmp/guest" "$tmp/cache"
cat >"$F/qemu-system-x86_64" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do
	[ "$1" != -pidfile ] || pf=$2
	shift
done
sh -c 'while :; do sleep 1; done' fake-qemu "$pf" </dev/null >/dev/null 2>&1 &
echo $! >"$pf"
EOF
cat >"$F/qemu-img" <<'EOF'
#!/bin/sh
for last; do :; done
: >"$(dirname "$last")/disk.qcow2"
EOF
cat >"$F/xorriso" <<'EOF'
#!/bin/sh
: >seed.iso
EOF
cat >"$F/ssh" <<'EOF'
#!/bin/sh
[ -z "${FAKE_SSH_DOWN:-}" ] || exit 255
for last; do :; done
cd "$FAKE_GUEST" && PATH=$FAKE_BIN:$PATH exec sh -c "$last"
EOF
cat >"$F/scp" <<'EOF'
#!/bin/sh
n=$#
i=0
for a; do
	i=$((i + 1))
	[ "$i" -ne $((n - 1)) ] || src=$a
done
cp -p -R "$src" "$FAKE_GUEST/artifacts/"
EOF
mkdir "$tmp/fakebin"
cat >"$tmp/fakebin/sudo" <<'EOF'
#!/bin/sh
[ "$1" != -n ] || shift
[ "$1" != -- ] || shift
exec "$@"
EOF
cat >"$tmp/fakebin/cloud-init" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod +x "$F"/* "$tmp/fakebin"/*
FAKE_GUEST=$tmp/guest FAKE_BIN=$tmp/fakebin
export FAKE_GUEST FAKE_BIN

# frun ARGS...: a run with the fake tools and the image step replaced, in its
# own process so that a signal reaches the runner's traps.
cat >"$tmp/frun.sh" <<'EOF'
PATH=$F:$PATH
VM_TEST_LIB=1
. "$script"
prepare_image() {
	file=fake.qcow2 sha=0
	base=$tmp/img.qcow2
}
main --cache "$tmp/cache" --accel tcg "$@"
EOF
frun() {
	# shellcheck disable=SC2097,SC2098 # tmp=$tmp passes the same value to the child
	F=$F script=$script tmp=$tmp sh "$tmp/frun.sh" "$@"
}

# leftovers: passes when no run directory and no fake QEMU is left.
leftovers() {
	sleep 1
	if ls -d "$tmp/cache"/run.* >/dev/null 2>&1 ||
		pgrep -f "fake-qemu $tmp/cache/" >/dev/null 2>&1; then
		echo "    leftover run directory or fake QEMU" >>"$tmp/out"
		return 1
	fi
}

printf '#!/bin/sh\necho artifact-ran\n' >"$tmp/tool.sh"
chmod +x "$tmp/tool.sh"
expect "run: command output and exit 0" 0 "artifact-ran" frun rocky9 "$tmp/tool.sh" -- ./tool.sh
expect "run: artifact copied executable" 0 "" test -x "$tmp/guest/artifacts/tool.sh"
expect "run: exit status propagated" 7 "result=exit:7" frun rocky9 -- sh -c 'exit 7'
expect "run: words passed unchanged" 0 "[a b]['c']" frun rocky9 -- printf '[%s]' 'a b' "'c'"
expect "run: --check prints the checks" 0 "kernel: " frun --check rocky9
expect "run: command timeout" 92 "result=command-timeout" frun --timeout 2 rocky9 -- sleep 5
expect "run: no leftovers after success and timeout" 0 "" leftovers
FAKE_SSH_DOWN=1
export FAKE_SSH_DOWN
expect "run: boot timeout" 91 "no SSH within 3s" frun --boot-timeout 3 rocky9 -- true
expect "run: no leftovers after boot timeout" 0 "" leftovers
# shellcheck disable=SC2097,SC2098 # tmp=$tmp passes the same value to the child
F=$F script=$script tmp=$tmp sh "$tmp/frun.sh" --boot-timeout 60 rocky9 -- true \
	>"$tmp/out" 2>&1 &
bg=$!
sleep 3
kill -TERM "$bg"
got=0
wait "$bg" || got=$?
if [ "$got" -eq 143 ] && leftovers; then
	pass "run: SIGTERM cleans up"
else
	echo "    exit $got, want 143" >>"$tmp/out"
	fail "run: SIGTERM cleans up"
fi
unset FAKE_SSH_DOWN

if [ "$fails" -ne 0 ]; then
	echo "$fails failure(s)"
	exit 1
fi
echo "all passed"
