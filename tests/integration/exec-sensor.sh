#!/bin/sh
# P1.3.1: runs the release agent with its built-in exec sensor (the
# embedded exec-sensor object, not the spike, not the mock) on a private
# configuration, follows `antimalware-ctl events tail --json` and checks
# the process.exec events of benign commands it starts against /proc.
# Read-only towards the system: no enforcement, nothing installed, every
# file in one private temp directory. Disposable VMs only (tests/README.md):
#
#   sh scripts/vm-test.sh <entry> <agent> <ctl> \
#       tests/integration/exec-sensor.sh tests/integration/exec-sensor-lib.sh \
#       -- sh exec-sensor.sh --in-disposable-vm <object sha256>
#
# Runs as root in the artifacts directory, which holds antimalware-agent
# (built with the require-exec-sensor feature), antimalware-ctl, this
# script and exec-sensor-lib.sh. The SHA-256 is the embedded object's,
# recorded when it was built; the agent's startup line must name it.
#
# Each check prints PASS, FAIL or GAP with its evidence. GAP is a known,
# documented limit (LINUX-SENSORS.md, live exec records), never a pass:
# an exe path the reader left out, or a volume number that differs from
# stat(2). Exit status: 2 usage, 1 any FAIL or a failed precondition,
# 3 no FAIL but at least one GAP, 0 every check passed.
set -u

if [ "${1-}" != --in-disposable-vm ] || [ $# -ne 2 ]; then
	echo "usage: sh exec-sensor.sh --in-disposable-vm <sha256 of the embedded exec-sensor object>" >&2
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
gaps=0
pass() { printf 'PASS %s\n' "$1"; }
fail() {
	printf 'FAIL %s\n' "$1"
	fails=$((fails + 1))
}
gap() {
	printf 'GAP  %s\n' "$1"
	gaps=$((gaps + 1))
}
# check VERDICT TEXT: PASS, GAP or FAIL as exe_verdict gives it.
verdict() {
	case $1 in
	PASS) pass "$2" ;;
	GAP) gap "$2" ;;
	*) fail "$2" ;;
	esac
}
show() { sed 's/^/    /'; }
# Event lines can hold long command lines: evidence shows their start.
show_short() { cut -c 1-400 | show; }

# wait_for SECONDS COMMAND...: runs COMMAND every half second until it
# succeeds; fails after SECONDS.
wait_for() {
	n=$(($1 * 2))
	shift
	until "$@"; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || return 1
		sleep 0.5
	done
}

W=$(mktemp -d /tmp/exec-sensor.XXXXXX) || exit 1
SOCK=$W/ctl.sock
EVENTS=$W/events.jsonl
AGENT=
TAIL=
CHILDREN=
# Every background process is recorded here the moment it starts.
track() { CHILDREN="$CHILDREN $1"; }

ctl() { ./antimalware-ctl --socket "$SOCK" "$@"; }

counter() {
	ctl status 2>/dev/null | awk -v n="$1" '$1 == n { print $2 }'
}

# wait_bounded SECONDS PID: reaps a child of this shell, killing it if
# it is still there after SECONDS (kill -0 cannot tell, it sees zombies).
wait_bounded() {
	(
		sleep "$1"
		kill -KILL "$2" 2>/dev/null && echo "pid $2 did not stop in $1 s; killed"
	) &
	guard=$!
	wait "$2" 2>/dev/null
	kill "$guard" 2>/dev/null
	wait "$guard" 2>/dev/null
}

# Stops everything this script started, within bounded waits.
cleanup() {
	for p in $CHILDREN $TAIL; do
		kill "$p" 2>/dev/null
		wait_bounded 5 "$p"
	done
	if [ -n "$AGENT" ]; then
		kill -TERM "$AGENT" 2>/dev/null
		wait_bounded 10 "$AGENT"
	fi
	echo "--- last 40 agent log lines"
	tail -n 40 "$W/agent.log" 2>/dev/null
	echo "--- $fails check(s) failed, $gaps known gap(s)"
	rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "--- system"
grep '^PRETTY_NAME=' /etc/os-release
echo "kernel: $(uname -r)"
sha256sum antimalware-agent antimalware-ctl

echo "--- agent"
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
./antimalware-agent --config "$W/agent.toml" >"$W/agent.log" 2>&1 &
AGENT=$!
ready() { grep -q 'agent ready' "$W/agent.log"; }
if ! wait_for 20 ready; then
	echo "FAIL agent not ready in 20 s"
	exit 1
fi
if grep -q "process sensor: exec-sensor object sha256 $SHA" "$W/agent.log"; then
	pass "agent runs the embedded exec-sensor object $SHA"
else
	fail "embedded object: the startup line does not name $SHA"
	grep 'process sensor' "$W/agent.log" | show
	exit 1
fi
attached() { [ "$(counter sensor.process.attached)" = 1 ]; }
if wait_for 15 attached; then
	pass "sensor.process.attached is 1"
else
	fail "process sensor not attached in 15 s"
	ctl status | show
	exit 1
fi

echo "--- subscription"
ctl events tail --kind process.exec --json >"$EVENTS" 2>"$W/tail.err" &
TAIL=$!
subscribed() { [ "$(counter control.subscribers)" -ge 1 ] 2>/dev/null; }
if ! wait_for 10 subscribed; then
	fail "events tail not subscribed in 10 s"
	exit 1
fi
# Positive proof that the stream carries exec events: a benign canary
# with a per-run marker, retried until its event arrives (bounded).
RUN=es$$x$(date +%s)
SELF_START=$(($(sed 's/.*) //' /proc/$$/stat | awk '{ print $20 }') * 10000000))
canary_seen() {
	/bin/true "$RUN-canary" &
	c=$!
	track "$c"
	wait "$c"
	sleep 0.3
	exec_events "$EVENTS" "$c" | grep -q -F "\"$RUN-canary\""
}
if wait_for 10 canary_seen; then
	pass "stream live: canary exec event received"
else
	fail "no canary event in 10 s"
	exit 1
fi

echo "--- events"
# A long-lived command with known stdio: stdin /dev/null, stdout and
# stderr a regular file.
/bin/sleep 57 </dev/null >"$W/long.out" 2>&1 &
LONG=$!
track "$LONG"
# A fast command, identified by a per-run marker argument.
/bin/true "$RUN-fast" &
FAST=$!
track "$FAST"
wait "$FAST"
# A pipe on stdin.
: | /bin/sleep 58 &
PIPED=$!
track "$PIPED"
# The same process execs twice (shell, then sleep): one key, two events.
sh -c 'exec /bin/sleep 59' &
REEXEC=$!
track "$REEXEC"
# A marker, then one argument over the 8448-byte argument area: cut and
# flagged, the marker inside the kept prefix.
/bin/true "$RUN-long" "$(head -c 9000 /dev/zero | tr '\0' a)" &
LONGARG=$!
track "$LONGARG"
wait "$LONGARG"
# Bounded wait for the last expected event, then stop reading.
long_seen() { exec_events "$EVENTS" "$LONGARG" | grep -q -F "\"$RUN-long\""; }
wait_for 10 long_seen || true
sleep 1
kill "$TAIL" 2>/dev/null
wait_bounded 5 "$TAIL"
TAIL=
echo "events read: $(wc -l <"$EVENTS")"

# stat_field PID N: field N of /proc/PID/stat (N >= 3, after the name).
stat_field() {
	sed 's/.*) //' "/proc/$1/stat" | awk -v n="$2" '{ print $(n - 2) }'
}
start_of() { echo $(($(stat_field "$1" 22) * 10000000)); }

echo "--- long-lived /bin/sleep 57 (pid $LONG)"
line=$(exec_events "$EVENTS" "$LONG" "$(start_of "$LONG")" | head -n 1)
if [ -z "$line" ]; then
	fail "no process.exec event with the subject key from /proc"
else
	pass "event with the subject key from /proc"
	printf '%s\n' "$line" | show_short
	snap=$(snapshot_of "$line")
	ppid=$(stat_field "$LONG" 4)
	if has_parent "$line" "$ppid" "$(start_of "$ppid")"; then pass "parent key"; else fail "parent key"; fi
	read -r _ ruid euid suid fsuid <<EOF
$(grep '^Uid:' "/proc/$LONG/status")
EOF
	creds=$(printf '"creds":{"uid":"%s","euid":"%s","suid":"%s","fsuid":"%s"' "$ruid" "$euid" "$suid" "$fsuid")
	case $snap in *"$creds"*) pass "real, effective, saved and fs uid" ;; *) fail "uids, expected $creds" ;; esac
	if [ "$(text_field "$snap" name)" = sleep ]; then pass "name"; else fail "name"; fi
	case $snap in *"\"session_id\":$(stat_field "$LONG" 6),"*) pass "session id" ;; *) fail "session id" ;; esac
	if [ "$(stat_field "$LONG" 7)" = 0 ]; then tty=false; else tty=true; fi
	case $snap in *"\"has_tty\":$tty"*) pass "has_tty $tty" ;; *) fail "has_tty, expected $tty" ;; esac
	case $(payload_of "$line") in
	*'"stdio":{"stdin":"other","stdout":"file","stderr":"file"}'*) pass "stdio other/file/file" ;;
	*) fail "stdio, expected other/file/file" ;;
	esac
	if argv_starts "$line" /bin/sleep 57; then pass "argv"; else fail "argv"; fi

	exe=$(readlink "/proc/$LONG/exe")
	ident=$(stat -L -c '%d:%i' "/proc/$LONG/exe")
	echo "exe $exe, stat dev:ino $ident, filesystem $(findmnt -n -o FSTYPE,SOURCE --target "$exe")" | show
	got_id=$(text_field "$snap" exe_id)
	if [ "$got_id" = "$ident" ]; then
		pass "exe_id equals stat(2) of the running exe"
	elif [ -n "$got_id" ] && [ "${got_id#*:}" = "${ident#*:}" ]; then
		gap "exe_id $got_id: same inode, superblock device differs from st_dev (P2.1.1)"
	else
		fail "exe_id ${got_id:-absent}, stat gives $ident"
	fi
	got=$(text_field "$snap" exe)
	verdict "$(exe_verdict "$got" "$exe")" "exe path: event '${got:-absent}', /proc '$exe'"
fi

echo "--- fast /bin/true (pid $FAST)"
line=$(exec_events "$EVENTS" "$FAST" | grep -F "\"$RUN-fast\"" | head -n 1)
if [ -z "$line" ]; then
	fail "no event with this subject pid and the run's fast marker"
else
	pass "event for a process that already exited"
	printf '%s\n' "$line" | show_short
	if has_parent "$line" "$$" "$SELF_START"; then pass "parent is this script"; else fail "parent key"; fi
	if argv_starts "$line" /bin/true "$RUN-fast"; then pass "argv"; else fail "argv"; fi
	if [ "$(text_field "$(snapshot_of "$line")" name)" = true ]; then pass "name"; else fail "name"; fi
	got=$(text_field "$(snapshot_of "$line")" exe)
	case $(exe_verdict "$got" "$(readlink -f /bin/true)") in
	FAIL) fail "exe path '$got' for /bin/true: wrong attribution" ;;
	*) pass "no wrong exe path ('${got:-absent}'; absent is expected for a fast exit)" ;;
	esac
fi

echo "--- stdin from a pipe (pid $PIPED)"
line=$(exec_events "$EVENTS" "$PIPED" "$(start_of "$PIPED")" | head -n 1)
case $(payload_of "$line") in
*'"stdin":"pipe"'*) pass "stdin pipe" ;;
*) fail "stdin, expected pipe${line:+ in the event}" ;;
esac

echo "--- re-exec of one process (pid $REEXEC)"
lines=$(exec_events "$EVENTS" "$REEXEC" "$(start_of "$REEXEC")")
printf '%s\n' "$lines" | show_short
first=$(printf '%s\n' "$lines" | sed -n 1p)
second=$(printf '%s\n' "$lines" | sed -n 2p)
if [ "$(printf '%s\n' "$lines" | grep -c .)" -eq 2 ]; then
	pass "two events with one key"
else
	fail "expected exactly two events for the re-exec"
fi
if argv_starts "$first" sh -c 'exec /bin/sleep 59' &&
	[ "$(text_field "$(snapshot_of "$first")" name)" = sh ]; then
	pass "first event: the shell (argv, name)"
else
	fail "first event is not the shell"
fi
if argv_starts "$second" /bin/sleep 59 &&
	[ "$(text_field "$(snapshot_of "$second")" name)" = sleep ]; then
	pass "second event: sleep (argv, name)"
else
	fail "second event is not sleep"
fi
sh_exe=$(readlink -f "$(command -v sh)")
sleep_exe=$(readlink "/proc/$REEXEC/exe")
verdict "$(exe_verdict "$(text_field "$(snapshot_of "$first")" exe)" "$sh_exe")" \
	"shell event exe path (expected '$sh_exe' or absent)"
verdict "$(exe_verdict "$(text_field "$(snapshot_of "$second")" exe)" "$sleep_exe")" \
	"sleep event exe path (expected '$sleep_exe' or absent)"

echo "--- argument over 8448 bytes (pid $LONGARG)"
line=$(exec_events "$EVENTS" "$LONGARG" | grep -F "\"$RUN-long\"" | head -n 1)
if [ -z "$line" ]; then
	fail "no event with this subject pid and the run's long marker"
elif argv_starts "$line" /bin/true "$RUN-long" &&
	payload_of "$line" | grep -q '^"argv":{"items":\[.*\],"truncated":true}'; then
	pass "argv cut and flagged, marker kept"
else
	fail "argv not cut and flagged as expected"
fi

echo "--- counters"
ctl status | grep -E 'sensor\.process\.|^ *process ' | show
for c in records.malformed records.no_key lost.ring lost.assembly shutdown.backlog_unknown; do
	v=$(counter "sensor.process.$c")
	if [ "$v" = 0 ]; then
		pass "sensor.process.$c 0"
	else
		fail "sensor.process.$c ${v:-missing}"
	fi
done
if [ -s "$W/tail.err" ]; then
	echo "events tail stderr:"
	show <"$W/tail.err"
fi

[ "$fails" -eq 0 ] || exit 1
[ "$gaps" -eq 0 ] || exit 3
exit 0
