#!/bin/sh
# P1.3.2: observe a real creator, worker thread and short-lived child on
# one unfiltered event stream. Loads eBPF as root in a disposable VM only.
# Build and run: tests/integration/README.md.
set -u

usage() {
	echo 'usage: sh exec-sensor-lifecycle.sh --in-disposable-vm <embedded object sha256>' >&2
	exit 2
}
fail() { echo "FAIL $*" >&2; exit 1; }
[ "${1-}" = --in-disposable-vm ] && [ $# -eq 2 ] || usage
SHA=$2
[ "${#SHA}" -eq 64 ] || usage
case $SHA in *[!0-9a-f]*) usage ;; esac
[ "$(id -u)" = 0 ] || fail 'not root'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
[ -r /sys/kernel/btf/vmlinux ] || fail 'kernel BTF unreadable'
[ "$(getconf CLK_TCK)" = 100 ] || fail 'expected 10 ms process ticks'
[ -x ./exec_lifecycle ] || fail 'missing exec_lifecycle'
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh

umask 077
W=$(mktemp -d /tmp/exec-sensor-lifecycle.XXXXXX) || exit 1
EVENTS=$W/events.jsonl
cleanup() {
	if [ "$?" -ne 0 ]; then
		for report in before after; do
			[ ! -s "$W/$report" ] || grep -F sensor.process. "$W/$report"
		done
	fi
	# Let the helper finish reaping its own child on cancellation, then
	# leave the release loop. Its 3 + 2 s deadlines fit this grace period.
	: >"$W/release"
	stop_all 8
	tail -n 20 "$W/agent.log" 2>/dev/null
	if [ -s "$W/tail.err" ]; then head -c 2048 "$W/tail.err" >&2; fi
	rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
uname -r
sha256sum antimalware-agent antimalware-ctl exec_lifecycle || exit 1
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
status() { timeout -k 1 3 ./antimalware-ctl --socket "$W/ctl.sock" status >"$1" || fail 'ctl status'; }
ready() { grep -qF 'agent ready' "$W/agent.log"; }
attached() { status "$W/status"; process_status "$W/status"; }
subscribed() {
	status "$W/status"
	grep -qE '^ *control\.subscribers +1$' "$W/status"
}
# Read a live process key from stat (start time is field 22).
live_key() {
	read -r stat <"/proc/$1/stat" || return 1
	pid=$1
	# shellcheck disable=SC2086
	set -- ${stat##*') '}
	case $1 in Z | X) return 1 ;; esac
	key_text "$pid" "$((${20} * 10000000))"
}
# Bound the wait but keep the actual status (reap discards it).
wait_code() {
	wait_for done_or_zombie "$1"
	code=0
	wait "$1" || code=$?
	untrack "$1"
	[ "$code" = "$2" ] || fail "pid $1 exited $code, expected $2"
}

: >"$W/agent.log"
./antimalware-agent --config "$W/agent.toml" >"$W/agent.log" 2>&1 &
agent=$!
track "$agent"
wait_for ready
grep -qF "process sensor: exec-sensor object sha256 $SHA" "$W/agent.log" || fail 'wrong embedded object'
wait_for attached
echo "PASS object $SHA, exec, fork and exit attached"

./antimalware-ctl --socket "$W/ctl.sock" events tail --json >"$EVENTS" 2>"$W/tail.err" &
stream=$!
track "$stream"
wait_for subscribed
run=life$$x$(date +%s)
/bin/true "$run-canary" &
canary=$!
track "$canary"
wait_code "$canary" 0
canary_seen() { exec_events "$EVENTS" "$canary" | grep -qF "\"$run-canary\""; }
wait_for canary_seen
echo 'PASS subscription and marked canary'

# Let startup thread counts reach status before taking the baseline.
sleep 2
status "$W/before"
process_status "$W/before" || fail 'baseline coverage or loss'
self=$(live_key "$$") || fail 'script key'
# Ignore cancellation only in the helper subtree: stop_all must not
# terminate the helper while it owns an unreaped child. Keep the same pid.
(
	trap '' HUP INT TERM
	exec ./exec_lifecycle "$run" "$W/release"
) >"$W/report" &
helper=$!
track "$helper"
wait_for test -s "$W/report"
read -r tid child ticks rc <"$W/report" || fail 'helper report'
for v in "$tid" "$child" "$ticks"; do
	case $v in '' | 0* | *[!0-9]*) fail 'invalid helper report' ;; esac
done
[ "$rc" = 0 ] && [ "$tid" != "$helper" ] && [ "$tid" != "$child" ] || fail 'worker tid or child status'
creator=$(live_key "$helper") || fail 'helper exited before release'
key=$(key_text "$child" "$((ticks * 10000000))")
echo "script $self helper $creator worker $tid child $key wait $rc"
trace() { lifecycle_trace "$EVENTS" "$run" "$self" "$creator" "$tid" "$key" "$rc" "$@"; }
wait_for trace
[ "$(live_key "$helper")" = "$creator" ] || fail 'helper not alive under original key'
echo 'PASS ordered fork, exec and exit of child; no worker lifecycle or early helper exit'

: >"$W/release"
wait_code "$helper" 37
# A later exec in the same ring must arrive after the one helper death.
/bin/true "$run-drain" &
drain=$!
track "$drain"
wait_code "$drain" 0
wait_for trace 37 "$drain"
kill -TERM "$stream" || fail 'stream ended early'
reap "$stream" 5
[ ! -s "$W/tail.err" ] || fail 'events tail stderr'
trace 37 "$drain" || fail 'wrong final trace'
echo 'PASS one helper exit matching wait (37), then marked drain barrier'

# Kernel counters are sampled once a second. Allow a full sample after
# the barrier and retry boundedly if the reader is still catching up.
sleep 2
sampled() { status "$W/after"; lifecycle_deltas "$W/before" "$W/after"; }
wait_for sampled
for report in before after; do
	echo "--- $report"
	grep -E 'sensor\.process\.|^ *process ' "$W/$report"
done
process_status "$W/after" || fail 'coverage or losses'
echo 'PASS fork and exit accepted and filtered thread counts grew; no observed loss'
kill -TERM "$agent" || fail 'agent ended early'
wait_code "$agent" 0
