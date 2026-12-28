#!/bin/sh
# P1.4.3: run the same packaged agent and ctl with kernel BTF and with it
# hidden, and check the capability probe in ctl status.
# Loads eBPF as root. Disposable VM only; see tests/integration/README.md.
set -u

usage() {
	echo 'usage: sh capability-probe.sh --in-disposable-vm <embedded object sha256> <pack.manifest sha256>' >&2
	exit 2
}
fail() { echo "FAIL $*" >&2; exit 1; }
[ "${1-}" = --in-disposable-vm ] && [ $# -ge 3 ] && [ $# -le 4 ] || usage
SHA=$2
PACK_SHA=$3
for digest in "$SHA" "$PACK_SHA"; do
	[ "${#digest}" -eq 64 ] || usage
	case $digest in *[!0-9a-f]*) usage ;; esac
done
[ "$(id -u)" = 0 ] || fail 'not root'
timeout -k 1 5 systemd-detect-virt --quiet --vm || fail 'disposable VM required'
for bin in syte-agent syte-ctl; do
	[ ! -L "$bin" ] && [ -f "$bin" ] && [ "$(stat -c %h "$bin")" = 1 ] || fail "unsafe $bin"
done

# A private mount namespace hides BTF and keeps the initial pid and time
# namespaces.
if [ $# -eq 3 ]; then
	[ -r /sys/kernel/btf/vmlinux ] || fail 'kernel BTF unreadable'
	timeout -k 1 5 sha256sum syte-agent syte-ctl || exit 1
	sh "$0" "$@" btf || exit 1
	unshare --mount sh -c 'mount -t tmpfs none /sys/kernel/btf && exec sh "$@"' \
		sh "$0" "$@" nobtf || fail 'hidden BTF case'
	exit 0
fi

mode=$4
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
# Only directories and single-link regular files, at most 1 MiB each.
# Check again on the root-private copy before opening its manifest.
check_pack() {
	[ ! -L "$1" ] && [ -d "$1" ] && [ ! -L "$1/pack.manifest" ] && [ -f "$1/pack.manifest" ] ||
		fail 'supply the matching rules directory with a regular pack.manifest'
	timeout -k 1 5 find -P "$1" \( -type d -o \( -type f -links 1 -size -1048577c \) \) \
		-printf . -o -printf '!' -quit >"$W/inventory" || fail 'cannot inspect pack'
	grep -Eqx '[.]{1,64}' "$W/inventory" || fail 'unsafe or oversized pack'
}
check_pack rules
timeout -k 1 5 cp -RP rules "$W/pack" || fail 'cannot stage pack'
check_pack "$W/pack"
printf '%s  %s\n' "$PACK_SHA" "$W/pack/pack.manifest" | timeout -k 1 5 sha256sum --strict -c - ||
	fail 'unexpected manifest digest'
cat >"$W/agent.toml" <<EOF || exit 1
[agent]
state_dir = "$W/state"
log_level = "info"

[control]
socket_path = "$W/ctl.sock"

[rules]
packaged_dir = "$W/pack"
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
	if [ "$actual" = "$attached" ]; then
		[ "$(value health)" = "$health" ]
		return
	fi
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
	# Opening the store alone is not a verified alert write. Never run this test file.
	printf '%s%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' 'EICAR-STANDARD-' "ANTIVIRUS-TEST-FILE!\$H+H*" >"$W/test.sh" || exit 1
	scan_rc=0
	ctl scan "$W/test.sh" --json >"$W/scan" || scan_rc=$?
	if [ "$scan_rc" != 13 ] || ! grep -qF '"matches":["yara:syte-test:eicar_test_file"]' "$W/scan"; then
		fail 'missing scan match'
	fi
else
	grep -F 'process sensor not started:' "$W/agent.log" |
		grep -qF '(kernel.btf: no /sys/kernel/btf/vmlinux)' || fail 'wrong gate reason'
	wait_for stored
	echo "PASS $mode: stored agent:sensor-failed"
fi
wait_for status
grep -qF "rules loaded: pack default version 12 (manifest SHA-256 $PACK_SHA, 13 rules)" "$W/agent.log" || fail 'wrong pack'
[ "$(value rules.loaded)" = 13 ] && [ "$(value rules.pack_refusals)" = 0 ] &&
	[ "$(value ioc.sha256)" = 311 ] && [ "$(value yara.rules)" = 67 ] &&
	[ "$(value yara.public_rules)" = 56 ] || fail 'missing detectors'
sed -n '/^health/,/^$/p;/^capabilities/,$p' "$W/status"
[ "$(value health)" = "$health" ] || fail "expected health $health"
[ "$(capability kernel.btf)" = "$btf required" ] || fail "expected kernel.btf $btf required"
for name in namespace.pid.initial namespace.time.initial bpf.ring_buffer fanotify; do
	[ "$(capability "$name")" = 'available required' ] || fail "expected $name available required"
done
# Host support, not required by any sensor: any state, never required.
for name in bpf.lsm cgroup.v2 systemd; do
	case $(optional "$name") in
	available | unavailable) ;;
	*) fail "unexpected $name line" ;;
	esac
done
if [ "$mode" = nobtf ]; then
	grep -qxF '  required capability kernel.btf unavailable' "$W/status" || fail 'no health reason'
else
	ctl alerts list --json >"$W/alerts" || fail 'ctl alerts list'
	grep -qF '"rule_id":"yara:syte-test:eicar_test_file"' "$W/alerts" || fail 'missing stored detection'
fi
[ "$(value sensor.process.built_in)" = 1 ] || fail 'expected sensor.process.built_in 1'

kill -TERM "$agent" || fail 'agent already gone'
wait_for done_or_zombie "$agent"
wait "$agent"
rc=$?
untrack "$agent"
[ "$rc" = 0 ] && [ ! -e "$W/ctl.sock" ] || fail "unclean shutdown (exit $rc)"
echo "PASS $mode: kernel.btf $btf, health $health, attached $attached, clean stop"
