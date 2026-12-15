#!/bin/sh
# P1.3.1 negative check: an agent whose embedded exec-sensor object writes
# another record layout than its reader must refuse the object before
# attaching, report the process sensor failed and store exactly one
# agent:sensor-failed health alert. The agent is a test-only build (current
# reader, an object of record layout version 1), never shipped. Read-only
# towards the system; every file in one private temp directory. Disposable
# VMs only (tests/README.md):
#
#   sh scripts/vm-test.sh <entry> <antimalware-agent-mismatch> <ctl> \
#       tests/integration/exec-sensor-mismatch.sh tests/integration/exec-sensor-lib.sh \
#       -- sh exec-sensor-mismatch.sh --in-disposable-vm <sha256 of the embedded object>
#
# Prints PASS or FAIL per check; exit status 0 all passed, 1 any failed or
# a precondition failed, 2 usage. A generic startup failure is a FAIL: each
# check needs its specific evidence.
set -u

if [ "${1-}" != --in-disposable-vm ] || [ $# -ne 2 ]; then
	echo "usage: sh exec-sensor-mismatch.sh --in-disposable-vm <sha256 of the embedded object>" >&2
	echo "loads eBPF and runs the agent as root: disposable VMs only (tests/README.md)" >&2
	exit 2
fi
SHA=$2
case $SHA in
*[!0-9a-f]* | '') bad=1 ;;
*) bad=$((${#SHA} != 64)) ;;
esac
if [ "$bad" -ne 0 ]; then
	echo "usage: the SHA-256 must be 64 lowercase hex digits" >&2
	exit 2
fi
if [ "$(id -u)" != 0 ]; then
	echo "FAIL not root"
	exit 1
fi
if [ ! -r /sys/kernel/btf/vmlinux ]; then
	echo "FAIL kernel BTF /sys/kernel/btf/vmlinux not readable"
	exit 1
fi
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh

fails=0
pass() { printf 'PASS %s\n' "$1"; }
fail() {
	printf 'FAIL %s\n' "$1"
	fails=$((fails + 1))
}
show() { sed 's/^/    /'; }
wait_for() {
	n=$(($1 * 2))
	shift
	until "$@"; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || return 1
		sleep 0.5
	done
}

W=$(mktemp -d /tmp/exec-sensor-mismatch.XXXXXX) || exit 1
SOCK=$W/ctl.sock
AGENT=
ctl() { ./antimalware-ctl --socket "$SOCK" "$@"; }
counter() { ctl status 2>/dev/null | awk -v n="$1" '$1 == n { print $2 }'; }

cleanup() {
	stop_all 5
	if [ -n "$AGENT" ]; then
		kill -TERM "$AGENT" 2>/dev/null
		reap "$AGENT" 10
	fi
	echo "--- last 30 agent log lines"
	tail -n 30 "$W/agent.log" 2>/dev/null
	echo "--- $fails check(s) failed"
	rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "--- system"
grep '^PRETTY_NAME=' /etc/os-release
echo "kernel: $(uname -r)"
sha256sum antimalware-agent-mismatch antimalware-ctl

mkdir -m 0700 "$W/state" "$W/rules.d"
umask 077
cat >"$W/agent.toml" <<EOF
[agent]
state_dir = "$W/state"
log_level = "info"

[control]
socket_path = "$SOCK"

[rules]
packaged_dir = "$W/no-pack"
local_dir = "$W/rules.d"
EOF
# Create the log before the background start: its redirect opens the file
# only when the job runs, and the ready poll must not read a missing file.
: >"$W/agent.log"
./antimalware-agent-mismatch --config "$W/agent.toml" >"$W/agent.log" 2>&1 &
AGENT=$!
ready() { grep -q 'agent ready' "$W/agent.log"; }
if wait_for 20 ready; then
	pass "agent ready (the agent runs; only the sensor may fail)"
else
	fail "agent not ready in 20 s"
	exit 1
fi
if grep -q "process sensor: exec-sensor object sha256 $SHA" "$W/agent.log"; then
	pass "agent embeds the mismatched object $SHA"
else
	fail "startup line does not name $SHA"
	exit 1
fi

refused() { grep -q 'exec program and reader do not match: the object.s largest record is' "$W/agent.log"; }
if wait_for 15 refused; then
	pass "object refused before attaching, with both layout sizes"
	grep 'do not match' "$W/agent.log" | show
else
	fail "no layout mismatch refusal in 15 s"
fi
if grep -q 'sensor process failed' "$W/agent.log"; then
	pass "the runner records the process sensor as failed"
else
	fail "no 'sensor process failed' line"
fi
if [ "$(counter sensor.process.built_in)" = 1 ] && [ "$(counter sensor.process.attached)" = 0 ]; then
	pass "sensor.process.built_in 1, sensor.process.attached 0"
else
	fail "built_in '$(counter sensor.process.built_in)', attached '$(counter sensor.process.attached)'"
fi

alert_count() {
	ctl alerts list --json 2>/dev/null | grep -c -F '"rule_id":"agent:sensor-failed"'
}
stored() { [ "$(alert_count)" -ge 1 ]; }
if wait_for 15 stored; then
	n=$(alert_count)
	if [ "$n" = 1 ]; then
		pass "exactly one stored agent:sensor-failed alert"
	else
		fail "$n agent:sensor-failed alerts, expected 1"
	fi
	ctl alerts list | grep -F 'agent:sensor-failed' | show
else
	fail "no stored agent:sensor-failed alert in 15 s"
fi
# No exec event can come from a refused object.
echo "sensor status line:"
ctl status | grep -E '^ *process ' | show

[ "$fails" -eq 0 ] || exit 1
exit 0
