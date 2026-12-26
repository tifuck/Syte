#!/bin/sh
# P1.6.1. Run only under vm-test.sh, with the release artifacts and
# disposable guest timeout in tests/integration/README.md.
set -eu
usage() {
	echo 'usage: sh live-alert.sh --in-disposable-vm <object sha256> <artifact manifest sha256>' >&2
	exit 2
}
fail() { echo "FAIL $*" >&2; exit 1; }
[ "$#" = 3 ] && [ "$1" = --in-disposable-vm ] || usage
for hash in "$2" "$3"; do
	[ "${#hash}" = 64 ] || usage
	case $hash in *[!0-9a-f]*) usage ;; esac
done
[ "$(id -u)" = 0 ] || fail 'not root'
command -v setpriv >/dev/null 2>&1 || fail 'setpriv required'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
[ -r /sys/kernel/btf/vmlinux ] || fail 'kernel BTF unreadable'
[ "$(getconf CLK_TCK)" = 100 ] || fail 'expected 10 ms process ticks'
object=$2
printf '%s  live.sha256\n' "$3" | sha256sum -c -
sha256sum --strict -c live.sha256
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh

umask 077
art=$PWD
root=$(mktemp -d /tmp/live-alert.XXXXXXXX)
W=$root/private
fixture=
cleanup() {
	rc=$?
	trap - EXIT
	trap '' HUP INT TERM
	set +e
	for pid in $CHILDREN; do kill -CONT "$pid" 2>/dev/null; done
	# Let the fixture's own bounded timeout and traps reap its reader.
	if [ -n "$fixture" ]; then reap "$fixture" 12; fi
	stop_all 3
	if [ "$rc" != 0 ]; then
		for file in "$W"/*.err "$W"/*.log "$W/status"; do
			[ ! -s "$file" ] || tail -n 25 "$file" >&2
		done
	fi
	cd / || exit 1
	rm -rf "$root" || exit 1
	[ ! -e "$root" ] || exit 1
	[ "$rc" != 0 ] || echo 'PASS children reaped, private guest tree removed'
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# scp preserves basenames and modes, not root ownership. Only the fixture
# is readable by its group; the runner's artifacts directory need not be.
mkdir "$W" "$W/state" "$W/rules.d" "$W/pack" "$W/pack/behavior" "$W/pack/behavior/execution" \
	"$W/pack/behavior/persistence" "$W/pack/behavior/command-and-control" "$W/pack/fim" \
	"$W/pack/ioc" "$W/pack/yara"
install -m 0440 -g 65534 LNX-EXEC-0004.sh "$root/fixture.sh"
install -m 0440 -g 65534 LNX-EXEC-0001.sh LNX-EXEC-0008.sh "$root/"
chgrp 65534 "$root"
chmod 0710 "$root"
install -m 0600 pack.manifest "$W/pack/"
install -m 0600 LNX-EXEC-*.yaml "$W/pack/behavior/execution/"
install -m 0600 LNX-PERSIST-*.yaml "$W/pack/behavior/persistence/"
install -m 0600 LNX-C2-*.yaml "$W/pack/behavior/command-and-control/"
install -m 0600 sensitive.yaml system.yaml "$W/pack/fim/"
install -m 0600 eset-linux.ioc.txt "$W/pack/ioc/"
install -m 0600 eset-linux.yar reversinglabs-linux.yar syte-test.yar "$W/pack/yara/"
cd "$W"
manifest=$(sha256sum pack/pack.manifest | cut -d' ' -f1)
for rule in pack/behavior/*/*.yaml; do
	grep -qx 'response: \[\]' "$rule" && grep -qx 'status: experimental' "$rule" || fail "not audit only: $rule"
done
sock=$W/ctl.sock
cat >agent.toml <<EOF
[agent]
state_dir = "$W/state"
log_level = "info"
[control]
socket_path = "$sock"
[response]
mode = "audit"
[rules]
packaged_dir = "$W/pack"
local_dir = "$W/rules.d"
EOF

ctl() { timeout -k 1 3 "$art/syte-ctl" --socket "$sock" "$@"; }
json() { timeout -k 1 3 "$art/live-alert-json" "$@"; }
# Centiseconds of guest uptime, not a retry count times the poll interval.
clock() {
	read -r up rest </proc/uptime
	now=$((${up%.*} * 100 + 1${up#*.} - 100))
}
wait_for() {
	clock
	end=$((now + 1000))
	until "$@"; do
		clock
		[ "$now" -lt "$end" ] || fail "timeout: $*"
		sleep 0.1
	done
	clock
	[ "$now" -le "$end" ] || fail "late: $*"
}
wait_code() {
	wait_for done_or_zombie "$1"
	code=0
	wait "$1" || code=$?
	untrack "$1"
	if [ "$fixture" = "$1" ]; then fixture=; fi
	[ "$code" = "$2" ] || fail "pid $1 exited $code, expected $2"
}
stopped() { grep -q '^State:[[:space:]]*T' "/proc/$1/status"; }
freeze() {
	[ "$(readlink "/proc/$1/exe")" = "$art/syte-ctl" ] || fail 'not the ctl process'
	kill -STOP "$1"
	wait_for stopped "$1"
}
status() { ctl status >status || fail 'ctl status'; }
value() { awk -v name="$1" '$1 == name {print $2}' status; }
slots() {
	status
	[ "$(value control.subscribers)" = "$1" ] && [ "$(value control.clients)" = "$(($1 + 1))" ]
}
# Reuse the lifecycle sensor checks; require committed and published
# counts separately. A store with no alert subscribers publishes nothing.
health() {
	process_status status || fail 'hook coverage or observed loss'
	awk -v stored="$1" -v published="$2" '
	function check(k, v) {
		if (!(k in c) || c[k] != v) {print k, "expected", v, "got", c[k]; bad=1}
	}
	{c[$1]=$2}
	END {
		check("rules.pack.default.version", 10); check("rules.loaded", 10)
		check("sensor.process.built_in", 1); check("alerts.store_available", 1)
		check("alerts.raised", stored); check("alerts.stored", stored); check("alerts.published", published)
		n=split("rules.pack_refusals rules.local_skipped rules.overrides evaluations_exhausted " \
			"tree.evicted tree.refused tree.guard_overflow tree.seed_incomplete " \
			"control.alerts.lost control.alerts.store_timeouts control.timeouts control.panics " \
			"alerts.failed alerts.unstamped alerts.store_refused alerts.store_failed alerts.publish_failed " \
			"alerts.update_refused alerts.update_failed alerts.read_refused alerts.forget_lost " \
			"alerts.merged alerts.updated alerts.suppressed alerts.incidents_record_failed " \
			"alerts.incidents_record_lost alerts.incidents_restart_failed", zero)
		for (i=1; i<=n; i++) check(zero[i], 0)
		exit bad
	}' status || fail 'pack, pipeline or storage counters'
}
attached() {
	status
	[ "$(value sensor.process.attached)" = 1 ] && [ "$(value sensor.process.fork.attached)" = 1 ] &&
		[ "$(value sensor.process.exit.attached)" = 1 ]
}
start() {
	log=$1.log
	: >"$log"
	"$art/syte-agent" --config "$W/agent.toml" >"$log" 2>&1 &
	agent=$!
	track "$agent"
	wait_for grep -qF 'agent ready' "$log"
	grep -F "process sensor: exec-sensor object sha256 $object" "$log" || fail 'object mismatch'
	grep -F "rules loaded: pack default version 10 (manifest SHA-256 $manifest, 10 rules), 0 local rules, 0 overrides, 0 local files skipped" "$log" || fail 'wrong pack'
	wait_for attached
	health 0 0
	host=$(awk '/^host id / {print $3}' status)
	boot=$(awk '/^boot id / {print $3}' status)
	[ -n "$boot" ] && [ -n "$host" ] || fail 'missing identity'
	echo "PASS $1: host=$host boot=$boot audit, full sensor, empty local rules"
}
stop() {
	# Allow a full kernel counter sampling interval after the last case.
	sleep 2
	status
	health "$1" "$2"
	grep -E 'lost|failed|refused|evicted|^ +process |alerts\.(raised|stored|published)|control\.subscribers' status
	kill -TERM "$agent"
	wait_code "$agent" 0
	[ ! -e "$sock" ] || fail 'stale socket'
	grep -E 'stopped: ([0-9]+) events accepted, \1 consumed, 0 evicted, 0 refused, 0 left$' "$log" || fail 'queue not drained'
}
canary() {
	mark="live-$$-$boot-$1"
	/bin/true "$mark" &
	probe=$!
	track "$probe"
	wait_code "$probe" 0
	wait_for marked_exec events "$probe" "$$" "$self_start" "$mark"
	exec_events events "$probe" | grep -F "\"$mark\"" | grep -qF "\"boot_id\":\"$boot\"" || fail 'wrong canary boot'
}
run_fixture() {
	clock
	began=$now
	# Change directory before dropping privileges. The fixture independently
	# checks the VM and uid, owns the FIFO and sends EOF only.
	(
		cd / || exit 1
		exec setpriv --reuid=65534 --regid=65534 --clear-groups sh "$root/fixture.sh" --in-disposable-vm
	) >"$1.report" 2>"$1.err" &
	fixture=$!
	track "$fixture"
	wait_for test -s "$1.report"
	json observe "$1" "$host" "$boot" >"$1.proc"
}
finish_fixture() {
	wait_code "$fixture" 0
	read -r ignored path <"$1.report"
	path=${path#fifo=}
	[ ! -e "$path" ] && [ ! -e "${path%/*}" ] || fail 'fixture not cleaned up'
}
# A full list for A, then exactly the new change since the prior cursor.
inspect() {
	label=$1
	shift
	ctl alerts list --json "$@" >"$label.list"
	json id "$label" >"$label.id"
	read -r id cursor <"$label.id"
	ctl alerts show "$id" --json >"$label.show"
	json check "$label"
}
received() { [ "$(wc -l <alerts)" -ge "$1" ]; }
# One observations sample offers the whole live list, past the former
# 128-key window: 160 idle sleepers join the guest's own processes.
listed() {
	ctl processes --json >processes || return 1
	grep -Eq '"seeding": *false' processes && [ "$(grep -o '"key":' processes | wc -l)" -gt 128 ]
}
coverage() {
	sleepers=
	n=0
	while [ "$n" -lt 160 ]; do
		sleep 60 &
		track "$!"
		sleepers="$sleepers $!"
		n=$((n + 1))
	done
	wait_for listed
	ctl observations --json >observations || fail 'ctl observations'
	eligible=$(sed -n 's/.*"eligible":\([0-9]*\),.*/\1/p' observations)
	offered=$(sed -n 's/.*"offered":\([0-9]*\),.*/\1/p' observations)
	detailed=$(grep -o '"key":' observations | wc -l)
	[ "${eligible:-0}" -gt 128 ] && [ "$offered" = "$eligible" ] && [ "$detailed" -gt 128 ] ||
		fail "observations offered ${offered:-?} of ${eligible:-?}, $detailed with details"
	echo "PASS observations: offered $offered of $eligible live processes, $detailed with details" \
		"$(grep -o '"gaps":{[^}]*}' observations) $(grep -o '"socket_gaps":{[^}]*}' observations)"
	for pid in $sleepers; do kill -TERM "$pid"; done
	for pid in $sleepers; do wait_code "$pid" 143; done
}
resumed() {
	grep -F "reconnected (agent boot id $boot); sending the latest state of each alert changed after '$cursor_a'" alerts.err
}

start first
coverage
host_a=$host
boot_a=$boot
self_start=$(($(sed 's/.*) //' /proc/$$/stat | awk '{print $20}') * 10000000))
"$art/syte-ctl" --socket "$sock" events tail --json --reconnect >events 2>events.err &
events=$!
track "$events"
wait_for slots 1
"$art/syte-ctl" --socket "$sock" alerts tail --json --reconnect >alerts 2>alerts.err &
alerts=$!
track "$alerts"
wait_for slots 2
canary ready
[ ! -s alerts ] && [ ! -s alerts.err ] && [ ! -s events.err ] || fail 'unexpected initial stream output'
freeze "$events"
run_fixture A
wait_for received 1
clock
elapsed=$((now - began))
[ "$elapsed" -le 300 ] || fail "late A delivery: $elapsed centiseconds"
inspect A
id_a=$id
cursor_a=$cursor
json stream A
finish_fixture A
slots 2 || fail 'subscriber gone while frozen'
health 1 1
stopped "$events" || fail 'event client resumed early'
echo "PASS A live in $elapsed centiseconds, stored and shown with events ctl stopped"
kill -CONT "$events"
canary drain
# Copy a complete prefix through the canary while the stream is active.
head -n "$(wc -l <events)" events >drained
json tap drained
stop 1 1

start second
boot_b=$boot
[ "$host" = "$host_a" ] && [ "$boot_b" != "$boot_a" ] || fail 'first restart identity'
wait_for slots 2
wait_for resumed
wait_for grep -E "reconnected: the agent restarted \(boot id $boot_a, now $boot_b\); events of the previous run from id [0-9]+ on and events of this run before id [0-9]+ were not received; their number is unknown$" events.err
canary restarted
ctl alerts show "$id_a" --json >old.show
[ "$(sha256sum <A.show)" = "$(sha256sum <old.show)" ] || fail 'stored A changed across restart'
kill -TERM "$events"
wait_code "$events" 143
wait_for slots 1
json tap events
# Count only new disconnect notices, not the first restart's retries.
lines=$(wc -l <alerts.err)
stop 0 0
disconnected() { tail -n "+$((lines + 1))" alerts.err | grep -qF '; reconnecting (--reconnect)'; }
wait_for disconnected
freeze "$alerts"

start third
[ "$host" = "$host_a" ] && [ "$boot" != "$boot_a" ] && [ "$boot" != "$boot_b" ] || fail 'second restart identity'
wait_for slots 0
accepted=$(value control.accepted)
# No ctl invocation between this completed status and the end of B.
run_fixture B
finish_fixture B
stopped "$alerts" || fail 'alert client resumed early'
slots 0 || fail 'unexpected client'
[ "$(value control.accepted)" = "$((accepted + 1))" ] || fail 'another client connected during B'
echo "PASS B: subscribers=0, accepted=$accepted before and $((accepted + 1)) including the post-fixture status"
health 1 0
inspect B --since "$cursor_a"
cursor_b=$cursor
json stream A
stopped "$alerts" || fail 'alert client resumed before replay'
kill -CONT "$alerts"
wait_for slots 1
wait_for resumed
wait_for received 2
json stream AB
echo 'PASS B stored without clients, replayed once from A'

run_fixture C
wait_for received 3
inspect C --since "$cursor_b"
finish_fixture C
slots 1 || fail 'alert subscription lost'
health 2 1
ctl alerts list --json >final.list
json stream ABC
kill -TERM "$alerts"
wait_code "$alerts" 143
wait_for slots 0
json stream ABC
[ "$(grep -c 'reconnected' events.err)" = 1 ] && [ "$(grep -c 'reconnected' alerts.err)" = 2 ] || fail 'unexpected reconnect'
if grep -E 'dropped|too slowly|too_slow' events.err alerts.err; then fail 'stream loss'; fi
stop 2 1
echo 'PASS C live after replay, three distinct stored alerts, no observed loss'

# The other exec rules, one alert each from its own scenario and no more.
scenario() {
	(
		cd / || exit 1
		exec setpriv --reuid=65534 --regid=65534 --clear-groups sh "$root/$1.sh" --in-disposable-vm
	) >"$1.report" 2>"$1.err" &
	fixture=$!
	track "$fixture"
	wait_code "$fixture" 0
}
raised() { status; [ "$(value alerts.stored)" = "$1" ]; }
start fourth
scenario LNX-EXEC-0001
wait_for raised 1
scenario LNX-EXEC-0008
wait_for raised 2
program=$(sed -n 's/^program=//p' LNX-EXEC-0008.report)
[ -n "$program" ] && [ ! -e "$program" ] && [ ! -e "${program%/*}" ] || fail 'scenario not cleaned up'
ctl alerts list --since "$cursor" --json >rules.list
[ "$(wc -l <rules.list)" = 2 ] || fail 'expected two alerts'
for rule in LNX-EXEC-0001 LNX-EXEC-0008; do
	[ "$(grep -c "\"rule_id\":\"$rule\"" rules.list)" = 1 ] || fail "missing $rule alert"
done
shell=$(sed -n 's/^pid=//p' LNX-EXEC-0001.report)
grep '"rule_id":"LNX-EXEC-0001"' rules.list | grep -F "\"pid\":$shell," | grep -qF '"severity":"high"' || fail 'wrong shell alert'
grep '"rule_id":"LNX-EXEC-0008"' rules.list | grep -F "\"$program\"" | grep -qF '"severity":"medium"' || fail 'wrong program alert'
stop 2 0
echo 'PASS socket shell and /dev/shm program scenarios: one stored alert each'
