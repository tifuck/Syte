#!/bin/sh
# P1.4.10: run the same packaged agent and ctl in three namespace pairs.
# Loads eBPF as root. Disposable VM only; see tests/integration/README.md.
set -u

usage() {
	echo 'usage: sh namespace-readiness.sh --in-disposable-vm <embedded object sha256>' >&2
	exit 2
}
fail() { echo "FAIL $*" >&2; exit 1; }
[ "${1-}" = --in-disposable-vm ] && [ $# -ge 2 ] && [ $# -le 3 ] || usage
SHA=$2
[ "${#SHA}" -eq 64 ] || usage
case $SHA in *[!0-9a-f]*) usage ;; esac
[ "$(id -u)" = 0 ] || fail 'not root'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
[ -r /sys/kernel/btf/vmlinux ] || fail 'kernel BTF unreadable'

# Fork the whole worker, not just the agent: ctl must be visible to the
# server, and the PID worker needs its own /proc for child bookkeeping.
if [ $# -eq 2 ]; then
	sha256sum antimalware-agent antimalware-ctl || exit 1
	sh "$0" "$@" initial || exit 1
	unshare --fork --kill-child --pid --mount-proc sh "$0" "$@" pid || fail 'PID namespace case'
	unshare --fork --kill-child --time sh "$0" "$@" time || fail 'time namespace case'
	exit 0
fi

mode=$3
pid=available
time=available
attached=0
case $mode in
initial) attached=1 ;;
pid) pid=missing ;;
time) time=missing ;;
*) usage ;;
esac
echo "--- $mode"
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh
umask 077
W=$(mktemp -d /tmp/namespace-readiness.XXXXXX) || exit 1
cleanup() {
	stop_all 8
	tail -n 20 "$W/agent.log" 2>/dev/null
	rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$W/state" "$W/rules.d" || exit 1
cat >"$W/agent.toml" <<EOF || exit 1
[agent]
state_dir = "$W/state"
log_level = "info"

[control]
socket_path = "$W/ctl.sock"

[rules]
packaged_dir = "$W/no-pack"
local_dir = "$W/rules.d"
EOF

ctl() { timeout -k 1 3 ./antimalware-ctl --socket "$W/ctl.sock" "$@"; }
value() { awk -v name="$1" '$1 == name { print $2 }' "$W/status"; }
wait_for() {
	n=40
	until "$@"; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || fail "timeout: $*"
		sleep 0.25
	done
}
ready() { grep -qF 'agent ready' "$W/agent.log"; }
status() {
	ctl status >"$W/status" || fail 'same-namespace ctl status'
	actual=$(value sensor.process.attached)
	[ "$actual" = "$attached" ] && return 0
	[ "$attached" = 1 ] && [ "$actual" = 0 ] || fail "sensor.process.attached $actual, expected $attached"
	return 1
}
stored() {
	ctl alerts list --json >"$W/alerts" || fail 'same-namespace ctl alerts list'
	grep -qF '"rule_id":"agent:sensor-failed"' "$W/alerts"
}

: >"$W/agent.log"
./antimalware-agent --config "$W/agent.toml" >"$W/agent.log" 2>&1 &
agent=$!
track "$agent"
wait_for ready
if [ "$mode" = initial ]; then
	grep -qF "process sensor: exec-sensor object sha256 $SHA" "$W/agent.log" || fail 'wrong embedded object'
else
	# Missing capability alone could also mean the probe failed to read it.
	ino=$(stat -Lc %i "/proc/self/ns/$mode") || fail "cannot read $mode namespace"
	grep -F 'process sensor not started:' "$W/agent.log" |
		grep -qF "$mode namespace not the initial namespace (inode $ino)" || fail "wrong $mode gate reason"
	wait_for stored
	echo "PASS $mode: stored agent:sensor-failed"
fi
wait_for status
[ "$(value namespace.pid.initial)" = "$pid" ] || fail "expected namespace.pid.initial $pid"
[ "$(value namespace.time.initial)" = "$time" ] || fail "expected namespace.time.initial $time"
[ "$(value sensor.process.built_in)" = 1 ] || fail 'expected sensor.process.built_in 1'

# reap discards the exit status. On success wait ourselves after the
# bounded poll; on any failure the EXIT trap stops remaining children.
kill -TERM "$agent" || fail 'agent already gone'
wait_for done_or_zombie "$agent"
wait "$agent"
rc=$?
untrack "$agent"
[ "$rc" = 0 ] && [ ! -e "$W/ctl.sock" ] || fail "unclean shutdown (exit $rc)"
echo "PASS $mode: pid $pid, time $time, built_in 1, attached $attached, clean stop"
