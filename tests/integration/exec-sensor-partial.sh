#!/bin/sh
# P1.3.2: current reader with the compatible, exec-only v2 object.
# Loads eBPF as root in a disposable VM only. See tests/integration/README.md.
set -u

SHA=d1ab906d6cf7c0f247461dda5080ab30f998bc510c9dfad9080549d107766540
if [ "${1-}" != --in-disposable-vm ] || [ $# -ne 2 ] || [ "$2" != "$SHA" ]; then
	echo "usage: sh exec-sensor-partial.sh --in-disposable-vm $SHA" >&2
	exit 2
fi
fail() { echo "FAIL $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail 'not root'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
[ -r /sys/kernel/btf/vmlinux ] || fail 'kernel BTF unreadable'
[ "$(getconf CLK_TCK)" = 100 ] || fail 'expected 10 ms process ticks'
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh

umask 077
W=$(mktemp -d /tmp/exec-sensor-partial.XXXXXX) || exit 1
cleanup() {
	stop_all 8
	tail -n 20 "$W/agent.log" 2>/dev/null
	if [ -s "$W/tail.err" ]; then head -c 2048 "$W/tail.err" >&2; fi
	rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
uname -r
sha256sum antimalware-agent-partial antimalware-ctl || exit 1
mkdir "$W/state" "$W/rules.d" || exit 1
cat >"$W/agent.toml" <<EOF || exit 1
[agent]
state_dir = "$W/state"
log_level = "info"

[control]
socket_path = "$W/ctl.sock"

[response]
mode = "audit"

[rules]
packaged_dir = "$W/no-pack"
local_dir = "$W/rules.d"
EOF

wait_for() {
	n=40
	until "$@"; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || fail "timeout: $*"
		sleep 0.25
	done
}
wait_ok() {
	wait_for done_or_zombie "$1"
	wait "$1"
	rc=$?
	untrack "$1"
	[ "$rc" = 0 ] || fail "pid $1 exited $rc"
}
ctl() { timeout -k 1 3 ./antimalware-ctl --socket "$W/ctl.sock" "$@"; }
status() { ctl status >"$W/status" || fail 'ctl status'; }
value() { awk -v name="$1" '$1 == name { print $2 }' "$W/status"; }
expect() {
	actual=$(value "$1")
	[ "$actual" = "$2" ] || fail "$1 expected $2, got '$actual'"
}
coverage() {
	status
	expect sensor.process.built_in 1
	expect sensor.process.attached 1
	for hook in fork exit; do
		expect "sensor.process.$hook.attached" 0
		expect "sensor.process.$hook.attach_failed" 1
	done
}
stored() {
	ctl alerts list --json >"$W/alerts" || fail 'ctl alerts list'
	grep -qF '"rule_id":"agent:sensor-failed"' "$W/alerts"
}
subscribed() { status; [ "$(value control.subscribers)" = 1 ]; }

: >"$W/agent.log"
./antimalware-agent-partial --config "$W/agent.toml" >"$W/agent.log" 2>&1 &
agent=$!
track "$agent"
wait_for grep -qF 'agent ready' "$W/agent.log"
grep -qF "process sensor: exec-sensor object sha256 $SHA" "$W/agent.log" || fail 'wrong embedded object'
wait_for stored
for hook in fork exit; do
	grep -F "process.$hook not attached:" "$W/agent.log" | grep -qF 'no map LIFECYCLE_COUNTS' ||
		fail "missing map not reported for $hook"
done
coverage
echo 'PASS exec attached; fork and exit each failed once; stored agent:sensor-failed'

./antimalware-ctl --socket "$W/ctl.sock" events tail --kind process.exec --json >"$W/events" 2>"$W/tail.err" &
stream=$!
track "$stream"
wait_for subscribed
marker=partial$$x$(date +%s)
start=$(($(sed 's/.*) //' /proc/$$/stat | awk '{ print $20 }') * 10000000))
/bin/true "$marker" &
child=$!
track "$child"
wait_ok "$child"
seen() {
	line=$(exec_events "$W/events" "$child") && has_parent "$line" "$$" "$start" &&
		argv_starts "$line" /bin/true "$marker"
}
wait_for seen
coverage
echo "PASS process.exec pid $child, parent $$:$start, /bin/true $marker; exec still attached"
kill -TERM "$stream" || fail 'stream ended early'
reap "$stream" 5
[ ! -s "$W/tail.err" ] || fail 'events tail stderr'
kill -TERM "$agent" || fail 'agent ended early'
wait_ok "$agent"
