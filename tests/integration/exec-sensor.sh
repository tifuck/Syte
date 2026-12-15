#!/bin/sh
# P1.3.1: runs the release agent with its built-in exec sensor (the
# embedded exec-sensor object, not the spike, not the mock) on a private
# configuration, follows `antimalware-ctl events tail --json` and checks
# the process.exec events of benign commands it starts against /proc.
# Read-only towards the system: no enforcement, nothing installed, every
# file in one private temp directory. Disposable VMs only (tests/README.md):
#
#   sh scripts/vm-test.sh <entry> <agent> <ctl> \
#       tests/integration/exec-sensor.sh -- sh exec-sensor.sh <object sha256>
#
# Runs as root in the artifacts directory, which holds antimalware-agent
# (built with ANTIMALWARE_EXEC_SENSOR_OBJECT/_SHA256), antimalware-ctl and
# this script. The SHA-256 is the embedded object's, recorded when it was
# built; the agent's startup line must name it.
#
# Each check prints PASS, FAIL or GAP with its evidence. GAP is a known,
# documented limit (LINUX-SENSORS.md, live exec records), never a pass:
# an exe path the reader left out, or a volume number that differs from
# stat(2). Exit status: 2 usage, 1 any FAIL or a failed precondition,
# 3 no FAIL but at least one GAP, 0 every check passed.
set -u

case ${1-} in
*[!0-9a-f]* | '') bad=1 ;;
*) bad=$((${#1} != 64)) ;;
esac
if [ $# -ne 1 ] || [ "$bad" -ne 0 ]; then
	echo "usage: sh exec-sensor.sh <sha256 of the embedded exec-sensor object>" >&2
	exit 2
fi
SHA=$1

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
AGENT=
TAIL=
CHILDREN=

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
		kill "$p" 2>/dev/null && wait_bounded 5 "$p"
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
if [ "$(id -u)" != 0 ]; then
	echo "FAIL not root"
	exit 1
fi
if [ ! -r /sys/kernel/btf/vmlinux ]; then
	echo "FAIL kernel BTF /sys/kernel/btf/vmlinux not readable"
	exit 1
fi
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

echo "--- events"
ctl events tail --kind process.exec --json >"$W/events.jsonl" 2>"$W/tail.err" &
TAIL=$!
# The tail sends nothing before the first event; give the subscription
# time to start.
sleep 2

# A long-lived command with known stdio: stdin /dev/null, stdout and
# stderr a regular file.
/bin/sleep 57 </dev/null >"$W/long.out" 2>&1 &
LONG=$!
# A fast command, identified by a marker argument.
MARK=exec-sensor-$$-fast
/bin/true "$MARK" &
FAST=$!
wait "$FAST"
# A pipe on stdin.
: | /bin/sleep 58 &
PIPED=$!
# The same process execs twice (shell, then sleep): one key, two events.
sh -c 'exec /bin/sleep 59' &
REEXEC=$!
# One argument over the 8448-byte argument area: cut and flagged.
/bin/true "$(head -c 9000 /dev/zero | tr '\0' a)" &
LONGARG=$!
wait "$LONGARG"
CHILDREN="$LONG $PIPED $REEXEC"
sleep 3
kill "$TAIL" 2>/dev/null && wait_bounded 5 "$TAIL"
TAIL=
echo "events read: $(wc -l <"$W/events.jsonl")"

# stat_field PID N: field N of /proc/PID/stat (N >= 3, after the name).
stat_field() {
	sed 's/.*) //' "/proc/$1/stat" | awk -v n="$2" '{ print $(n - 2) }'
}
key_of() {
	printf '"proc":{"key":{"pid":%s,"start_ns":"%s"}' "$1" "$(($(stat_field "$1" 22) * 10000000))"
}
events_of() {
	grep -F "$1" "$W/events.jsonl"
}
# json_text LINE NAME: the string value of the first "NAME":"..." in LINE.
json_text() {
	printf '%s\n' "$1" | sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p" | head -n 1
}

echo "--- long-lived /bin/sleep 57 (pid $LONG)"
key=$(key_of "$LONG")
line=$(events_of "$key" | head -n 1)
if [ -z "$line" ]; then
	fail "no process.exec event with the key from /proc ($key)"
else
	pass "event with the /proc process key"
	printf '%s\n' "$line" | show_short
	ppid=$(stat_field "$LONG" 4)
	parent=$(printf '"parent":{"pid":%s,"start_ns":"%s"}' "$ppid" "$(($(stat_field "$ppid" 22) * 10000000))")
	case $line in *"$parent"*) pass "parent key" ;; *) fail "parent key, expected $parent" ;; esac
	read -r _ ruid euid suid fsuid <<EOF
$(grep '^Uid:' "/proc/$LONG/status")
EOF
	creds=$(printf '"creds":{"uid":"%s","euid":"%s","suid":"%s","fsuid":"%s"' "$ruid" "$euid" "$suid" "$fsuid")
	case $line in *"$creds"*) pass "real, effective, saved and fs uid" ;; *) fail "uids, expected $creds" ;; esac
	case $line in *'"name":"sleep"'*) pass "name" ;; *) fail "name" ;; esac
	case $line in *"\"session_id\":$(stat_field "$LONG" 6),"*) pass "session id" ;; *) fail "session id" ;; esac
	if [ "$(stat_field "$LONG" 7)" = 0 ]; then tty=false; else tty=true; fi
	case $line in *"\"has_tty\":$tty"*) pass "has_tty $tty" ;; *) fail "has_tty, expected $tty" ;; esac
	case $line in
	*'"stdio":{"stdin":"other","stdout":"file","stderr":"file"}'*) pass "stdio other/file/file" ;;
	*) fail "stdio, expected other/file/file" ;;
	esac
	case $line in *'"argv":["/bin/sleep","57"]'*) pass "argv" ;; *) fail "argv" ;; esac

	exe=$(readlink "/proc/$LONG/exe")
	ident=$(stat -L -c '%d:%i' "/proc/$LONG/exe")
	echo "exe $exe, stat dev:ino $ident, filesystem $(findmnt -n -o FSTYPE,SOURCE --target "$exe")" | show
	got_id=$(json_text "$line" exe_id)
	if [ "$got_id" = "$ident" ]; then
		pass "exe_id equals stat(2) of /proc/$LONG/exe"
	elif [ "${got_id#*:}" = "${ident#*:}" ]; then
		gap "exe_id $got_id: same inode, superblock device differs from st_dev (P2.1.1)"
	else
		fail "exe_id $got_id, stat gives $ident"
	fi
	got_exe=$(json_text "$line" exe)
	if [ "$got_exe" = "$exe" ]; then
		pass "exe path from /proc matches"
	elif [ -z "$got_exe" ]; then
		gap "exe path missing (enrichment skipped; see sensor.process.exe.*)"
	else
		fail "exe path $got_exe, /proc says $exe: wrong attribution"
	fi
fi

echo "--- fast /bin/true (pid $FAST)"
line=$(events_of "\"pid\":$FAST," | grep -F "$MARK" | head -n 1)
if [ -z "$line" ]; then
	fail "no event for the fast command"
else
	pass "event for a process that already exited"
	printf '%s\n' "$line" | show_short
	case $line in *'"name":"true"'*) pass "name" ;; *) fail "name" ;; esac
	got_exe=$(json_text "$line" exe)
	if [ -z "$got_exe" ] || [ "$got_exe" = "$(readlink -f /bin/true)" ]; then
		pass "no wrong exe path (\"$got_exe\")"
	else
		fail "exe path $got_exe for /bin/true: wrong attribution"
	fi
fi

echo "--- stdin from a pipe (pid $PIPED)"
line=$(events_of "$(key_of "$PIPED")" | head -n 1)
case $line in
*'"stdin":"pipe"'*) pass "stdin pipe" ;;
'') fail "no event" ;;
*) fail "stdin, expected pipe" ;;
esac

echo "--- re-exec of one process (pid $REEXEC)"
lines=$(events_of "$(key_of "$REEXEC")")
printf '%s\n' "$lines" | show_short
if [ "$(printf '%s\n' "$lines" | grep -c .)" -ge 2 ]; then
	pass "two events with one key"
	first=$(printf '%s\n' "$lines" | head -n 1)
	sleep_exe=$(readlink "/proc/$REEXEC/exe")
	if [ "$(json_text "$first" exe)" = "$sleep_exe" ]; then
		fail "the shell's event carries the later exe $sleep_exe: wrong attribution"
	else
		pass "the shell's event does not carry the later exe"
	fi
else
	fail "expected two events for the re-exec"
fi

echo "--- argument over 8448 bytes (pid $LONGARG)"
line=$(events_of "\"pid\":$LONGARG," | head -n 1)
case $line in
*'"argv":{"items":['*'"truncated":true}'*) pass "argv cut and flagged" ;;
'') fail "no event" ;;
*) fail "argv not flagged as cut" ;;
esac

echo "--- counters"
status=$(ctl status)
printf '%s\n' "$status" | grep -E 'sensor\.process\.|^ *process ' | show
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
