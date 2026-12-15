#!/bin/sh
# P1.3.1: execution context the first exec-sensor.sh runs did not cover:
# an exec under a real non-root uid and gid, standard input on a local
# unix socket, and an exec through a file descriptor of the installed
# /usr/bin/sleep. Runs the release agent with its built-in exec sensor
# (the embedded exec-sensor object) on a private configuration, follows
# `antimalware-ctl events tail --json` and compares the events of three
# benign `sleep` processes with /proc. All three are started through the
# test helper `exec_context` (crates/sensor-linux/examples/exec_context.rs),
# which execs in place, so each process has two events under one key:
# the helper's, then sleep's. No network, no remote endpoint, no shell on
# a socket: the socket is one end of a fresh socketpair whose other end
# closes at the exec, and sleep never reads it. Read-only towards the
# system: no enforcement, nothing installed, every file in one private
# temp directory. Disposable VMs only (tests/README.md):
#
#   sh scripts/vm-test.sh <entry> <agent> <ctl> <exec_context> \
#       tests/integration/exec-sensor-context.sh tests/integration/exec-sensor-lib.sh \
#       -- sh exec-sensor-context.sh --in-disposable-vm <object sha256>
#
# Runs as root in the artifacts directory, which holds antimalware-agent
# (built with the require-exec-sensor feature), antimalware-ctl,
# exec_context, this script and exec-sensor-lib.sh. Prints PASS or FAIL
# per check with its evidence; exit status 0 all passed, 1 any failed or
# a precondition failed, 2 usage.
set -u

if [ "${1-}" != --in-disposable-vm ] || [ $# -ne 2 ]; then
	echo "usage: sh exec-sensor-context.sh --in-disposable-vm <sha256 of the embedded exec-sensor object>" >&2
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
HELPER=./exec_context
if [ ! -x "$HELPER" ]; then
	echo "FAIL test helper $HELPER missing or not executable"
	exit 1
fi
# The unprivileged ids: nobody's on both test images; numeric, so no
# account is needed.
NOBODY=65534
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh

fails=0
pass() { printf 'PASS %s\n' "$1"; }
fail() {
	printf 'FAIL %s\n' "$1"
	fails=$((fails + 1))
}
show() { sed 's/^/    /'; }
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

W=$(mktemp -d /tmp/exec-sensor-context.XXXXXX) || exit 1
SOCK=$W/ctl.sock
EVENTS=$W/events.jsonl
AGENT=
TAIL=

ctl() { ./antimalware-ctl --socket "$SOCK" "$@"; }

counter() {
	ctl status 2>/dev/null | awk -v n="$1" '$1 == n { print $2 }'
}

# Stops everything this script started, within bounded waits.
cleanup() {
	stop_all 5
	if [ -n "$AGENT" ]; then
		kill -TERM "$AGENT" 2>/dev/null
		reap "$AGENT" 10
	fi
	echo "--- last 40 agent log lines"
	tail -n 40 "$W/agent.log" 2>/dev/null
	echo "--- $fails check(s) failed"
	rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

echo "--- system"
grep '^PRETTY_NAME=' /etc/os-release
echo "kernel: $(uname -r)"
sha256sum antimalware-agent antimalware-ctl "$HELPER"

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
# Create the log before the background start: its redirect opens the file
# only when the job runs, and the ready poll must not read a missing file.
: >"$W/agent.log"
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
track "$TAIL"
subscribed() { [ "$(counter control.subscribers)" -ge 1 ] 2>/dev/null; }
if ! wait_for 10 subscribed; then
	fail "events tail not subscribed in 10 s"
	exit 1
fi
RUN=esc$$x$(date +%s)
SELF_START=$(($(sed 's/.*) //' /proc/$$/stat | awk '{ print $20 }') * 10000000))
canary_seen() {
	/bin/true "$RUN-canary" &
	c=$!
	track "$c"
	reap "$c" 5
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
# The helper drops to uid and gid 65534 (supplementary groups cleared)
# and execs sleep: stdin /dev/null, stdout and stderr a regular file.
"$HELPER" --uid "$NOBODY" --gid "$NOBODY" -- /bin/sleep 61 </dev/null >"$W/user.out" 2>&1 &
USERP=$!
track "$USERP"
# The helper puts one end of a fresh socketpair on stdin and execs sleep
# as this script's user.
"$HELPER" --stdin-unix-socket -- /bin/sleep 62 >"$W/sock.out" 2>&1 &
SOCKP=$!
track "$SOCKP"
# The helper opens the installed /usr/bin/sleep (fixed in the helper) and
# execs it through that descriptor (/dev/fd/<n>, argv[0] /usr/bin/sleep):
# the path form of fexecve, not the execveat system call.
FD_PROGRAM=/usr/bin/sleep
"$HELPER" --exec-fd -- "$FD_PROGRAM" 63 </dev/null >"$W/fd.out" 2>&1 &
FDP=$!
track "$FDP"
# Bounded wait for all three second (sleep) events, then stop reading.
all_seen() {
	[ "$(exec_events "$EVENTS" "$USERP" | grep -c .)" -ge 2 ] &&
		[ "$(exec_events "$EVENTS" "$SOCKP" | grep -c .)" -ge 2 ] &&
		[ "$(exec_events "$EVENTS" "$FDP" | grep -c .)" -ge 2 ]
}
wait_for 10 all_seen || true
sleep 1
kill -TERM "$TAIL" 2>/dev/null
reap "$TAIL" 5
TAIL=
echo "events read: $(wc -l <"$EVENTS")"

# stat_field PID N: field N of /proc/PID/stat (N >= 3, after the name).
stat_field() {
	sed 's/.*) //' "/proc/$1/stat" | awk -v n="$2" '{ print $(n - 2) }'
}
start_of() { echo $(($(stat_field "$1" 22) * 10000000)); }
# creds_of PID: the snapshot's credentials as the wire writes them, from
# the Uid and Gid lines of /proc/PID/status (real, effective, saved, fs).
creds_of() {
	read -r _ u eu su fu <<EOF
$(grep '^Uid:' "/proc/$1/status")
EOF
	read -r _ g eg sg fg <<EOF
$(grep '^Gid:' "/proc/$1/status")
EOF
	printf '"creds":{"uid":"%s","euid":"%s","suid":"%s","fsuid":"%s","gid":"%s","egid":"%s","sgid":"%s","fsgid":"%s"}' \
		"$u" "$eu" "$su" "$fu" "$g" "$eg" "$sg" "$fg"
}
# running_sleep PID: whether PID has exec'd sleep and still runs it.
running_sleep() {
	[ "$(cat "/proc/$1/comm" 2>/dev/null)" = sleep ]
}
# two_events PID NAME ARGV...: checks the helper's and sleep's events
# under the subject key from /proc, both with this script as parent; sets
# FIRST and SECOND. NAME and ARGV are the second event's name and command
# line.
two_events() {
	p=$1
	name=$2
	shift 2
	lines=$(exec_events "$EVENTS" "$p" "$(start_of "$p")")
	printf '%s\n' "$lines" | show_short
	FIRST=$(printf '%s\n' "$lines" | sed -n 1p)
	SECOND=$(printf '%s\n' "$lines" | sed -n 2p)
	if [ "$(printf '%s\n' "$lines" | grep -c .)" -eq 2 ]; then
		pass "two events with the subject key from /proc"
	else
		fail "expected exactly two events with the subject key from /proc"
	fi
	if [ -n "$FIRST" ] && [ "$(text_field "$(snapshot_of "$FIRST")" name)" = exec_context ]; then
		pass "first event: the helper (name)"
	else
		fail "first event is not the helper"
	fi
	if [ -n "$SECOND" ] && argv_starts "$SECOND" "$@" &&
		[ "$(text_field "$(snapshot_of "$SECOND")" name)" = "$name" ]; then
		pass "second event: sleep (argv, name $name)"
	else
		fail "second event is not sleep with argv $* and name $name"
	fi
	for l in "$FIRST" "$SECOND"; do
		[ -n "$l" ] || continue
		if has_parent "$l" "$$" "$SELF_START"; then pass "parent is this script"; else fail "parent key"; fi
	done
}

echo "--- non-root exec (pid $USERP)"
if ! running_sleep "$USERP"; then
	fail "pid $USERP is not running sleep: no /proc to compare with"
else
	grep -E '^(Uid|Gid|Groups):' "/proc/$USERP/status" | show
	want=$(creds_of "$USERP")
	self=$(creds_of "$$")
	n=$NOBODY
	case $want in
	"\"creds\":{\"uid\":\"$n\",\"euid\":\"$n\",\"suid\":\"$n\",\"fsuid\":\"$n\",\"gid\":\"$n\",\"egid\":\"$n\",\"sgid\":\"$n\",\"fsgid\":\"$n\"}")
		pass "/proc: all eight ids are $n (setup)"
		;;
	*) fail "/proc ids are not all $n: setup did not drop privileges" ;;
	esac
	two_events "$USERP" sleep /bin/sleep 61
	case $(snapshot_of "$SECOND") in
	*"$want"*) pass "sleep event: uids and gids equal /proc ($n)" ;;
	*) fail "sleep event credentials, expected $want" ;;
	esac
	case $(snapshot_of "$FIRST") in
	*"$self"*) pass "helper event: this script's credentials, before the drop" ;;
	*) fail "helper event credentials, expected $self" ;;
	esac
	case $(payload_of "$SECOND") in
	*'"stdio":{"stdin":"other","stdout":"file","stderr":"file"}'*) pass "stdio other/file/file" ;;
	*) fail "stdio, expected other/file/file" ;;
	esac
fi

echo "--- stdin on a unix socket (pid $SOCKP)"
if ! running_sleep "$SOCKP"; then
	fail "pid $SOCKP is not running sleep: no /proc to compare with"
else
	fd0=$(readlink "/proc/$SOCKP/fd/0")
	ino=$(printf '%s\n' "$fd0" | sed -n 's/^socket:\[\([0-9]*\)\]$/\1/p')
	unix_line=
	[ -z "$ino" ] || unix_line=$(awk -v i="$ino" 'NR > 1 && $7 == i' /proc/net/unix)
	echo "fd 0: $fd0; /proc/net/unix: ${unix_line:-no line}" | show
	if [ -n "$unix_line" ]; then
		pass "/proc: stdin is a unix socket (setup)"
	else
		fail "/proc: stdin is not a socket listed in /proc/net/unix"
	fi
	two_events "$SOCKP" sleep /bin/sleep 62
	case $(payload_of "$SECOND") in
	*'"stdio":{"stdin":"unix_socket","stdout":"file","stderr":"file"}'*) pass "sleep event: stdio unix_socket/file/file" ;;
	*) fail "sleep event stdio, expected unix_socket/file/file" ;;
	esac
	case $(payload_of "$FIRST") in
	*'"stdin":"unix_socket"'*) fail "helper event already shows the socket on stdin" ;;
	*) pass "helper event: no socket on stdin before the exec" ;;
	esac
	want=$(creds_of "$SOCKP")
	case $(snapshot_of "$SECOND") in
	*"$want"*) pass "sleep event: credentials equal /proc" ;;
	*) fail "sleep event credentials, expected $want" ;;
	esac
fi

echo "--- exec through a descriptor (pid $FDP)"
installed=$(readlink -f "$FD_PROGRAM")
ident=$(stat -L -c '%d:%i' "$FD_PROGRAM")
# start_or_empty PID: the start time as the wire writes it, or nothing
# when PID is gone; read before and after the other /proc readings, so a
# process that ended or a reused pid in between fails instead of comparing.
start_or_empty() {
	_s=$(stat_field "$1" 22 2>/dev/null)
	case $_s in
	'' | *[!0-9]*) ;;
	*) echo $((_s * 10000000)) ;;
	esac
}
# fd_set PID: the open descriptor numbers, sorted, space-separated.
fd_set() { ls "/proc/$1/fd" 2>/dev/null | sort -n | tr '\n' ' '; }
fd_start=$(start_or_empty "$FDP")
ctl_start=$(start_or_empty "$USERP")
comm=$(cat "/proc/$FDP/comm" 2>/dev/null)
fd_exe=$(readlink "/proc/$FDP/exe" 2>/dev/null)
fd_stat=$(stat -L -c '%d:%i' "/proc/$FDP/exe" 2>/dev/null)
fds=$(fd_set "$FDP")
# The control: the non-root sleep above, started by this shell with the
# same redirections but without --exec-fd, so its descriptors are the
# inherited set.
ctl_fds=$(fd_set "$USERP")
echo "exe $installed, stat $ident; /proc/$FDP: exe '$fd_exe', stat '$fd_stat', comm '$comm', fds $fds; control pid $USERP fds $ctl_fds" | show
case $comm in
'' | *[!0-9]*) n= ;;
*) n=$comm ;;
esac
if [ -z "$fd_start" ] || [ -z "$n" ] || [ "$(start_or_empty "$FDP")" != "$fd_start" ]; then
	# The kernel names the task after the last part of the exec'd path,
	# /dev/fd/<n>: a name other than a number means no exec through a
	# descriptor ran (the helper failed, or the exec has not happened).
	fail "pid $FDP is not running a program exec'd through /dev/fd/<n> (name '$comm'): no /proc to compare with"
	echo "helper output (first 2 KiB):"
	head -c 2048 "$W/fd.out" | show
else
	pass "/proc: name '$n', the descriptor number of /dev/fd/$n (setup)"
	if [ "$fd_exe" = "$installed" ]; then
		pass "/proc: the running exe path is $installed (setup)"
	else
		fail "/proc: the running exe path is '$fd_exe', not $installed"
	fi
	if [ "$fd_stat" = "$ident" ]; then
		pass "/proc: the running exe's stat id equals $FD_PROGRAM, $ident (setup)"
	else
		fail "/proc: the running exe's stat id is '$fd_stat', not $FD_PROGRAM ($ident)"
	fi
	case " $fds" in
	*" $n "*) fail "/proc: descriptor $n, the one exec'd through, is still open" ;;
	*) pass "/proc: descriptor $n, the one exec'd through, was closed at the exec (setup)" ;;
	esac
	if [ -n "$ctl_start" ] && [ "$(start_or_empty "$USERP")" = "$ctl_start" ] &&
		[ "$fds" = "$ctl_fds" ]; then
		pass "/proc: descriptors $fds, the same as the control exec without a descriptor (setup)"
	else
		fail "/proc: descriptors $fds, the control exec (pid $USERP) has '$ctl_fds'"
	fi
	if [ "$fds" = "0 1 2 " ]; then
		pass "/proc: only descriptors 0 1 2 open, nothing else inherited (setup)"
	else
		fail "/proc: descriptors $fds, expected 0 1 2"
	fi
	# The event's name is the task name, so it is the descriptor number.
	# The exec'd file name (/dev/fd/<n>) itself is not in the wire event.
	two_events "$FDP" "$n" "$FD_PROGRAM" 63
	snap=$(snapshot_of "$SECOND")
	got_id=$(text_field "$snap" exe_id)
	if [ "$got_id" = "$ident" ]; then
		pass "sleep event: exe_id $got_id equals stat(2) of $FD_PROGRAM"
	else
		fail "sleep event: exe_id ${got_id:-absent}, stat gives $ident"
	fi
	got=$(text_field "$snap" exe)
	case $(exe_verdict "$got" "$installed") in
	PASS) pass "sleep event: exe path $got" ;;
	GAP) echo "NOTE sleep event: no exe path (enrichment skipped it; see the counters)" ;;
	*) fail "sleep event: exe path $got, expected $installed" ;;
	esac
	want=$(creds_of "$FDP")
	case $snap in
	*"$want"*) pass "sleep event: credentials equal /proc" ;;
	*) fail "sleep event credentials, expected $want" ;;
	esac
	case $(payload_of "$SECOND") in
	*'"stdio":{"stdin":"other","stdout":"file","stderr":"file"}'*) pass "sleep event: stdio other/file/file" ;;
	*) fail "sleep event stdio, expected other/file/file" ;;
	esac
	if [ "$(start_or_empty "$FDP")" != "$fd_start" ]; then
		fail "pid $FDP ended or changed during the checks: /proc readings above may not be its own"
	fi
fi

echo "--- counters"
ctl status | grep -E 'sensor\.process\.|^ *process ' | show
for c in records.malformed records.no_key lost.ring lost.assembly shutdown.detach_failed shutdown.backlog_unknown; do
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
exit 0
