#!/bin/sh
# P1.4.3: run the same packaged agent and ctl with kernel BTF and with it
# hidden, and check the capability probe in ctl status.
# Loads eBPF as root. Disposable VM only; see tests/integration/README.md.
set -u

usage() {
	echo 'usage: sh capability-probe.sh --in-disposable-vm <embedded object sha256>' >&2
	exit 2
}
fail() { echo "FAIL $*" >&2; exit 1; }
[ "${1-}" = --in-disposable-vm ] && [ $# -ge 2 ] && [ $# -le 3 ] || usage
SHA=$2
[ "${#SHA}" -eq 64 ] || usage
case $SHA in *[!0-9a-f]*) usage ;; esac
[ "$(id -u)" = 0 ] || fail 'not root'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'

# A private mount namespace hides BTF and keeps the initial pid and time
# namespaces.
if [ $# -eq 2 ]; then
	[ -r /sys/kernel/btf/vmlinux ] || fail 'kernel BTF unreadable'
	sha256sum syte-agent syte-ctl || exit 1
	sh "$0" "$@" btf || exit 1
	unshare --mount sh -c 'mount -t tmpfs none /sys/kernel/btf && exec sh "$@"' \
		sh "$0" "$@" nobtf || fail 'hidden BTF case'
	exit 0
fi

mode=$3
case $mode in
btf) btf=available health=ok attached=1 ;;
nobtf) btf=unavailable health=degraded attached=0 ;;
*) usage ;;
esac
echo "--- $mode"
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh
umask 077
W=$(mktemp -d /tmp/capability-probe.XXXXXX) || exit 1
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

ctl() { timeout -k 1 3 ./syte-ctl --socket "$W/ctl.sock" "$@"; }
value() { awk -v name="$1" '$1 == name { print $2 }' "$W/status"; }
# The state and the required mark of one capability line.
capability() { awk -v name="$1" '$1 == name { print $2, $3 }' "$W/status"; }
# The state of a capability line without the required mark.
optional() { awk -v name="$1" '$1 == name && $3 != "required" { print $2 }' "$W/status"; }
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
	ctl status >"$W/status" || fail 'ctl status'
	actual=$(value sensor.process.attached)
	[ "$actual" = "$attached" ] && return 0
	[ "$attached" = 1 ] && [ "$actual" = 0 ] || fail "sensor.process.attached $actual, expected $attached"
	return 1
}
stored() {
	ctl alerts list --json >"$W/alerts" || fail 'ctl alerts list'
	grep -qF '"rule_id":"agent:sensor-failed"' "$W/alerts"
}

: >"$W/agent.log"
./syte-agent --config "$W/agent.toml" >"$W/agent.log" 2>&1 &
agent=$!
track "$agent"
wait_for ready
grep -F 'capabilities: kernel.btf ' "$W/agent.log" || fail 'no capability log line'
if [ "$mode" = btf ]; then
	grep -qF "process sensor: exec-sensor object sha256 $SHA" "$W/agent.log" || fail 'wrong embedded object'
else
	grep -F 'process sensor not started:' "$W/agent.log" |
		grep -qF '(kernel.btf: no /sys/kernel/btf/vmlinux)' || fail 'wrong gate reason'
	wait_for stored
	echo "PASS $mode: stored agent:sensor-failed"
fi
wait_for status
sed -n '/^health/,/^$/p;/^capabilities/,$p' "$W/status"
[ "$(value health)" = "$health" ] || fail "expected health $health"
[ "$(capability kernel.btf)" = "$btf required" ] || fail "expected kernel.btf $btf required"
for name in namespace.pid.initial namespace.time.initial bpf.ring_buffer; do
	[ "$(capability "$name")" = 'available required' ] || fail "expected $name available required"
done
# Host support, not required by any sensor: any state, never required.
for name in bpf.lsm cgroup.v2 fanotify systemd; do
	case $(optional "$name") in
	available | unavailable) ;;
	*) fail "unexpected $name line" ;;
	esac
done
if [ "$mode" = nobtf ]; then
	grep -qxF '  required capability kernel.btf unavailable' "$W/status" || fail 'no health reason'
fi
[ "$(value sensor.process.built_in)" = 1 ] || fail 'expected sensor.process.built_in 1'

kill -TERM "$agent" || fail 'agent already gone'
wait_for done_or_zombie "$agent"
wait "$agent"
rc=$?
untrack "$agent"
[ "$rc" = 0 ] && [ ! -e "$W/ctl.sock" ] || fail "unclean shutdown (exit $rc)"
echo "PASS $mode: kernel.btf $btf, health $health, attached $attached, clean stop"
