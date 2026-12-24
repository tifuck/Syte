#!/bin/sh
# P3.3.3, exec checks against SHA-256 IOC lists. Run only in a disposable
# guest under vm-test.sh, with these artifacts in one directory: this
# script, exec-sensor-lib.sh, and release builds of syte-agent (with the
# embedded sensor) and syte-ctl.
#
#   sh scripts/vm-test.sh --accel kvm fedora "$B/syte-agent" "$B/syte-ctl" \
#       tests/integration/exec-ioc.sh tests/integration/exec-sensor-lib.sh \
#       -- timeout --foreground -k 32 120 sh exec-ioc.sh --in-disposable-vm
#
# The "listed" files are copies of the guest's sleep with random trailing
# bytes, made and hashed here. No malware and no public indicator is used.
set -eu
fail() { echo "FAIL $*" >&2; exit 1; }
if [ "$#" != 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh exec-ioc.sh --in-disposable-vm' >&2
	exit 2
fi
[ "$(id -u)" = 0 ] || fail 'not root'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh

umask 077
art=$PWD
W=$(mktemp -d /tmp/exec-ioc.XXXXXXXX)
disk=$(mktemp -d /var/tmp/exec-ioc.XXXXXXXX)
cleanup() {
	rc=$?
	trap - EXIT
	trap '' HUP INT TERM
	set +e
	stop_all 6
	if [ "$rc" != 0 ]; then
		tail -n 25 "$W/agent.log" >&2
		grep -E 'exec_ioc|alerts\.(raised|stored)|queue' "$W/status" >&2
	fi
	cd / || exit 1
	! mountpoint -q "$disk/merged" || umount "$disk/merged"
	rm -rf "$W" "$disk"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

cd "$W"
mkdir state rules.d pack
cat >agent.toml <<EOF
[agent]
state_dir = "$W/state"
[control]
socket_path = "$W/ctl.sock"
[response]
mode = "audit"
[rules]
packaged_dir = "$W/pack"
local_dir = "$W/rules.d"
EOF

ctl() { timeout -k 1 5 "$art/syte-ctl" --socket "$W/ctl.sock" "$@"; }
value() {
	ctl status >status || fail 'ctl status'
	awk -v name="$1" '$1 == name {print $2; found = 1} END {exit !found}' status || fail "no counter $1"
}
wait_for() {
	n=0
	until "$@"; do
		n=$((n + 1))
		[ "$n" -lt 100 ] || fail "timeout: $*"
		sleep 0.1
	done
}
at_least() { [ "$(value "$1")" -ge "$2" ]; }
is() { [ "$(value "$1")" = "$2" ] || fail "$1: expected $2, got $(value "$1")"; }
# make DIR: a runnable file with its own digest.
make() {
	mkdir -p "$1"
	cp "$(readlink -f "$(command -v sleep)")" "$1/sleep"
	head -c 32 /dev/urandom >>"$1/sleep"
	chmod 0700 "$1/sleep"
}
digest() { sha256sum "$1/sleep" | cut -d' ' -f1; }
# list DIGEST...
list() {
	{
		printf '#ioc-list 1\n#type: sha256\n#id: local-guest\n#source: in-house\n'
		printf '#license: MIT OR Apache-2.0\n#severity: high\n'
		for d in "$@"; do echo "$d Benign.Test"; done
	} >rules.d/guest.ioc.txt
}
reload() {
	reloads=$(value config.reloads)
	kill -HUP "$agent"
	wait_for at_least config.reloads $((reloads + 1))
}
run() {
	"$1/sleep" 60 &
	pid=$!
	track "$pid"
}
alive() { [ "$(readlink "/proc/$1/exe")" = "$2/sleep" ] || fail "pid $1 was stopped"; }

make "$W/tmpfs"
make "$disk/listed"
make "$W/clean"
make "$W/large"
truncate -s 65M "$W/large/sleep"
list "$(digest "$W/tmpfs")" "$(digest "$disk/listed")" "$(digest "$W/large")"

"$art/syte-agent" --config "$W/agent.toml" >agent.log 2>&1 &
agent=$!
track "$agent"
wait_for grep -qF 'agent ready' agent.log
wait_for at_least sensor.process.attached 1
before=$(value alerts.stored)

checked=$(value alerts.exec_ioc_checked)
run "$W/clean"
wait_for at_least alerts.exec_ioc_checked $((checked + 1))
is alerts.exec_ioc_matched 0
echo 'PASS an unlisted executable is hashed and raises nothing'

n=0
for dir in "$W/tmpfs" "$disk/listed"; do
	run "$dir"
	n=$((n + 1))
	wait_for at_least alerts.exec_ioc_matched "$n"
	wait_for at_least alerts.stored $((before + n))
	alive "$pid" "$dir"
	ctl alerts list --json >alerts.json
	sha=$(digest "$dir")
	line=$(grep -F "\"sha256\":\"$sha\"" alerts.json) || fail "no alert with digest of $dir"
	for want in '"rule_id":"ioc:local-guest"' "\"key\":{\"pid\":$pid," '"category":"malware"'; do
		printf '%s\n' "$line" | grep -qF "$want" || fail "alert without $want"
	done
	# The first event id of the line is the alert's own.
	seq=$(printf '%s\n' "$line" | grep -o '"event_id":"[0-9]*"' | head -n 1 | tr -dc 0-9)
	boot=$(awk '/^boot id / {print $3}' status)
	ctl alerts show "$boot/$seq" --json >show.json
	grep -F '"kind":"process.exec"' show.json | grep -qF "\"pid\":$pid," || fail 'the exec is not cited'
done
echo 'PASS listed files on /tmp and /var/tmp are raised, cite their exec and keep running'

run "$W/large"
wait_for at_least alerts.exec_ioc_too_large 1
alive "$pid" "$W/large"

mkdir "$disk/upper" "$disk/work" "$disk/merged"
mount -t overlay overlay -o "lowerdir=$disk/listed,upperdir=$disk/upper,workdir=$disk/work" "$disk/merged"
unverified=$(value alerts.exec_ioc_unverified)
run "$disk/merged"
overlay=$pid
wait_for at_least alerts.exec_ioc_unverified $((unverified + 1))
is alerts.exec_ioc_matched 2
echo 'PASS an oversized file and an overlayfs file are counted, not guessed'

# Short-lived processes end before or during their check.
total() {
	ctl status >status || fail 'ctl status'
	awk '$1 ~ /^alerts\.exec_ioc_/ && $1 !~ /_matched$/ {n += $2} END {print n + 0}' status
}
start=$(total)
i=0
while [ "$i" -lt 500 ]; do
	/bin/true &
	/bin/true &
	/bin/true &
	/bin/true &
	wait $!
	i=$((i + 1))
done
settled() { [ "$(($(total) - start))" -ge 2000 ]; }
wait_for settled
is alerts.exec_ioc_matched 2
is queue.evicted 0
is queue.refused 0
grep -E 'alerts\.exec_ioc_' status
echo 'PASS 2000 short execs are all accounted for, no event lost'

list "$(digest "$W/clean")"
reload
run "$W/tmpfs"
run "$W/clean"
wait_for at_least alerts.exec_ioc_matched 3
sleep 1
is alerts.exec_ioc_matched 3
echo 'PASS a reload removes and adds indicators'

kill -TERM "$overlay"
wait "$overlay" || true
untrack "$overlay"
umount "$disk/merged"
run "$W/clean"
kill -TERM "$agent"
code=0
wait "$agent" || code=$?
untrack "$agent"
[ "$code" = 0 ] || fail "agent exited $code"
alive "$pid" "$W/clean"
echo 'PASS clean stop right after an exec'
