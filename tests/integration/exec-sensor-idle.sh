#!/bin/sh
# P1.3.1, P1.3.2: idle CPU and memory with all process hooks attached
# (the embedded exec-sensor object, not the spike, not the
# mock), over one short window with no client connected. Same method as
# the idle check (k) of systemd-unit.sh (P5.3.1): settle 5 s, measure one
# window, read the memory after it. No load, no flood. Read-only towards
# the system: no enforcement, nothing installed, every file in one private
# temp directory. Disposable VMs only (tests/README.md):
#
#   sh scripts/vm-test.sh --timeout <window + 90> <entry> <agent> <ctl> \
#       tests/integration/exec-sensor-idle.sh tests/integration/exec-sensor-lib.sh \
#       -- sh exec-sensor-idle.sh --in-disposable-vm <object sha256> [<window s>]
#
# Runs as root in the artifacts directory, which holds antimalware-agent
# (built with the require-exec-sensor feature), antimalware-ctl, this
# script and exec-sensor-lib.sh. The window is 10 to 120 s (default 60).
#
# Inside the window this script runs only `sleep`: no ctl request, no
# events subscriber, no /proc read by another program. CPU is the sum of
# the live agent threads' on-CPU time (/proc/<pid>/task/*/schedstat, ns);
# the process-wide utime + stime of /proc/<pid>/stat (clock ticks, includes
# threads that exited) must agree with it within the clock granularity and
# the thread set (tid and start time) must be the same at both ends, else
# FAIL. Wall time from /proc/uptime. The seen count between status reads
# now covers fork, exec and exit, including this script and guest activity.
#
# Prints PASS or FAIL per check with its evidence. Budgets (docs/PLAN.md
# section 8): idle under 1 % of one core, RSS under 150 MB. Exit status:
# 0 all passed, 1 any failed or a precondition failed, 2 usage.
set -u

usage() {
	echo "usage: sh exec-sensor-idle.sh --in-disposable-vm <sha256 of the embedded exec-sensor object> [<window seconds, 10-120>]" >&2
	echo "loads eBPF and runs the agent as root: disposable VMs only (tests/README.md)" >&2
	exit 2
}
if [ "${1-}" != --in-disposable-vm ] || [ $# -lt 2 ] || [ $# -gt 3 ]; then
	usage
fi
SHA=$2
WINDOW=${3-60}
case $SHA in
*[!0-9a-f]* | '') bad=1 ;;
*) bad=$((${#SHA} != 64)) ;;
esac
[ "$bad" -eq 0 ] || usage
case $WINDOW in
*[!0-9]* | '' | 0*) usage ;;
*) ;;
esac
{ [ "${#WINDOW}" -le 3 ] && [ "$WINDOW" -ge 10 ] && [ "$WINDOW" -le 120 ]; } || usage
if [ "$(id -u)" != 0 ]; then
	echo "FAIL not root"
	exit 1
fi
systemd-detect-virt --quiet --vm || { echo 'FAIL disposable VM required'; exit 1; }
if [ ! -r /sys/kernel/btf/vmlinux ]; then
	echo "FAIL kernel BTF /sys/kernel/btf/vmlinux not readable"
	exit 1
fi
if [ ! -r "/proc/$$/schedstat" ]; then
	echo "FAIL /proc/<pid>/schedstat not readable (kernel without CONFIG_SCHED_INFO)"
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

W=$(mktemp -d /tmp/exec-sensor-idle.XXXXXX) || exit 1
SOCK=$W/ctl.sock
AGENT=
ctl() { timeout --foreground -k 1 3 ./antimalware-ctl --socket "$SOCK" "$@"; }
# value FILE NAME [COLUMN]: column (default 2) of the row NAME in a saved
# status output.
value() { awk -v n="$2" -v c="${3-2}" '$1 == n { print $c }' "$1"; }

cleanup() {
	stop_all 5
	if [ -n "$AGENT" ]; then
		kill -TERM "$AGENT" 2>/dev/null
		reap "$AGENT" 10
	fi
	echo "--- last 20 agent log lines"
	tail -n 20 "$W/agent.log" 2>/dev/null
	echo "--- $fails check(s) failed"
	rm -rf "$W"
}
trap cleanup EXIT
# A signal during the window takes effect when `sleep` returns (at most
# WINDOW seconds); the runner's own timeout bounds the whole run.
trap 'exit 1' INT TERM

# Shell builtins only, so sampling starts no process (no exec event).
# cpu_sample: CPU_NS (sum of schedstat over the agent's live threads),
# THREADS, IDS (tid:starttime of each thread), TICKS (process-wide
# utime + stime, exited threads included), UP_CS (uptime in centiseconds).
# Fails on a missing or non-numeric counter.
num() {
	case $1 in
	'' | *[!0-9]*) return 1 ;;
	*) return 0 ;;
	esac
}
cpu_sample() {
	CPU_NS=0
	THREADS=0
	IDS=
	for _d in /proc/"$AGENT"/task/*; do
		read -r _ns _rest <"$_d/schedstat" || return 1
		read -r _stat <"$_d/stat" || return 1
		# shellcheck disable=SC2086
		set -- ${_stat##*') '}
		num "$_ns" && num "${20-}" || return 1
		CPU_NS=$((CPU_NS + _ns))
		THREADS=$((THREADS + 1))
		IDS="$IDS ${_d##*/}:${20}"
	done
	read -r _stat <"/proc/$AGENT/stat" || return 1
	# shellcheck disable=SC2086
	set -- ${_stat##*') '}
	num "${12-}" && num "${13-}" || return 1
	TICKS=$((${12} + ${13}))
	read -r _up _rest </proc/uptime || return 1
	num "${_up%.*}" && num "${_up#*.}" || return 1
	UP_CS=$((${_up%.*} * 100 + 1${_up#*.} - 100))
	[ "$THREADS" -gt 0 ]
}

echo "--- system"
grep '^PRETTY_NAME=' /etc/os-release
echo "kernel: $(uname -r)"
# Clock ticks of /proc/<pid>/stat: the kernel's USER_HZ, as AT_CLKTCK (17)
# in the auxiliary vector; getconf must agree.
HZ=$(od -An -v -tu8 /proc/self/auxv | awk '{ for (i = 1; i < NF; i += 2) if ($i == 17) print $(i + 1) }')
echo "cpus: $(getconf _NPROCESSORS_ONLN); clock ticks: AT_CLKTCK $HZ, getconf CLK_TCK $(getconf CLK_TCK)"
sha256sum antimalware-agent antimalware-ctl
if ! num "$HZ" || [ "$HZ" -eq 0 ] || [ "$HZ" != "$(getconf CLK_TCK)" ]; then
	echo "FAIL clock ticks per second unknown or inconsistent"
	exit 1
fi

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
attached() { ctl status >"$W/status" && process_status "$W/status"; }
if wait_for 15 attached; then
	pass "exec, fork and exit attached without losses"
else
	fail "process sensor coverage or losses after 15 s"
	ctl status | show
	exit 1
fi

echo "--- idle window ($WINDOW s)"
# Settle: startup work (rules, host id, first drains) ends before the window.
sleep 5
read -r load0 </proc/loadavg
ctl status >"$W/status0" 2>&1 || {
	fail "ctl status before the window"
	exit 1
}
cpu_sample || {
	fail "agent threads not readable before the window"
	exit 1
}
cpu0=$CPU_NS ticks0=$TICKS threads0=$THREADS ids0=$IDS up0=$UP_CS
/bin/sleep "$WINDOW" || { fail 'idle sleep'; exit 1; }
cpu_sample || {
	fail "agent threads not readable after the window (agent gone or a thread exited while sampled)"
	exit 1
}
cpu1=$CPU_NS ticks1=$TICKS threads1=$THREADS ids1=$IDS up1=$UP_CS
mem=$(grep -E '^(VmRSS|VmHWM|RssAnon|RssFile|RssShmem|Threads):' "/proc/$AGENT/status")
read -r load1 </proc/loadavg
ctl status >"$W/status1" 2>&1 || fail "ctl status after the window"

wall_ns=$(((up1 - up0) * 10000000))
dcpu=$((cpu1 - cpu0))
dticks=$((ticks1 - ticks0))
{
	echo "wall $((wall_ns / 1000000)) ms (/proc/uptime), threads $threads0 -> $threads1"
	echo "threads (tid:start ticks) before:$ids0"
	echo "threads (tid:start ticks) after: $ids1"
	awk -v d="$dcpu" -v w="$wall_ns" 'BEGIN { if (w > 0) printf "CPU (schedstat, live threads) %.3f ms, %.4f%% of one core\n", d / 1e6, d / w * 100 }'
	awk -v t="$dticks" -v hz="$HZ" -v w="$wall_ns" 'BEGIN { if (w > 0) printf "CPU (utime+stime, whole process) %d ticks of %.0f ms = %.0f ms, %.4f%% of one core\n", t, 1000 / hz, t * 1000 / hz, t * 1e9 / hz / w * 100 }'
	printf '%s\n' "$mem"
	echo "loadavg before: $load0"
	echo "loadavg after:  $load1"
} | show

if [ "$ids0" = "$ids1" ]; then
	pass "same agent threads (tid and start time) before and after"
else
	fail "agent threads changed ($threads0 -> $threads1 or other ids): the schedstat sum misses or double counts"
fi
if [ "$wall_ns" -gt 0 ] && [ "$dcpu" -ge 0 ] && [ "$dticks" -ge 0 ]; then
	pass "wall, schedstat and tick deltas valid (wall > 0, CPU not negative)"
else
	fail "bad counter deltas: wall $wall_ns ns, schedstat $dcpu ns, ticks $dticks"
fi
# Agreement bound, 3 ticks: utime and stime are each truncated to whole
# ticks at both samples (< 2 ticks on the delta), and a thread on a CPU
# shows schedstat up to one scheduler tick stale (CONFIG_HZ >= USER_HZ, so
# < 1 tick of HZ).
if awk -v d="$dcpu" -v t="$dticks" -v hz="$HZ" 'BEGIN { x = t * 1e9 / hz - d; if (x < 0) x = -x; exit !(x < 3 * 1e9 / hz) }'; then
	pass "schedstat and utime+stime agree within 3 clock ticks"
else
	fail "schedstat $dcpu ns and utime+stime $dticks ticks differ by 3 clock ticks or more"
fi
if awk -v d="$dcpu" -v t="$dticks" -v hz="$HZ" -v w="$wall_ns" 'BEGIN { exit !(w > 0 && d * 100 < w && t * 1e9 / hz * 100 < w) }'; then
	pass "idle CPU under 1% of one core by both measures (PLAN section 8)"
else
	fail "idle CPU not under 1% of one core by both measures"
fi
# /proc status "kB" is KiB; the budget is 150 MB = 150 000 000 bytes.
rss=$(printf '%s\n' "$mem" | awk '$1 == "VmRSS:" && $3 == "kB" { print $2 }')
if num "$rss" && [ $((rss * 1024)) -lt 150000000 ]; then
	pass "VmRSS $rss KiB ($((rss * 1024 / 1000000)) MB) under 150 MB (PLAN section 8)"
else
	fail "VmRSS '${rss:-missing}' KiB, budget 150 MB (146484 KiB)"
fi

echo "--- activity between the two status reads"
served0=$(value "$W/status0" control.requests.served)
served1=$(value "$W/status1" control.requests.served)
subs0=$(value "$W/status0" control.subscribers)
subs1=$(value "$W/status1" control.subscribers)
dserved=$((${served1:-0} - ${served0:-0}))
echo "control.requests.served $served0 -> $served1, control.subscribers $subs0 -> $subs1" | show
if [ -n "$served0" ] && [ -n "$served1" ] && [ "$dserved" -ge 0 ] && [ "$dserved" -le 2 ] &&
	[ "$subs0" = 0 ] && [ "$subs1" = 0 ]; then
	pass "no client request or subscriber in the window (only this script's two status reads)"
else
	fail "other control activity during the window"
fi
seen0=$(value "$W/status0" process 2)
seen1=$(value "$W/status1" process 2)
num "$seen0" && num "$seen1" || { fail 'missing or invalid process seen'; exit 1; }
dseen=$((seen1 - seen0))
{
	echo "process seen $seen0 -> $seen1: $dseen between status reads (fork, exec, exit)"
	awk -v n="$dseen" -v w="$wall_ns" 'BEGIN { if (w > 0) printf "%.2f process records per second\n", n / w * 1e9 }'
	for c in exe.enriched exe.gone exe.busy exe.id_unverified fork.records.accepted exit.records.accepted fork.records.threads exit.records.threads; do
		echo "sensor.process.$c $(value "$W/status0" "sensor.process.$c") -> $(value "$W/status1" "sensor.process.$c")"
	done
} | show
# Each external sleep gives the reader a fork, exec and exit. Require fresh
# evidence again after the window, not just activity before a reader stall.
# The second sleep also lets the last kernel loss sample reach status.
/bin/sleep 2 || { fail 'sampling sleep'; exit 1; }
ctl status >"$W/status2" || fail "ctl status after kernel sampling"
# Process seen covers all ring records, including rejects. Exec enrichment
# outcomes prove exec activity independently; do not sum overlapping counters.
activity() {
	awk '
	FILENAME == ARGV[1] { before[$1] = $2; next }
	{ after[$1] = $2 }
	function grew(name) {
		if (before[name] !~ /^[0-9]+$/ || after[name] !~ /^[0-9]+$/ || after[name] < before[name]) bad = 1
		if (after[name] > before[name]) {
			print "    " name, before[name], "->", after[name]
			return 1
		}
		return 0
	}
	END {
		n = split("enriched unverifiable gone reused changed volume_unverified", outcomes, " ")
		for (i = 1; i <= n; i++) if (grew("sensor.process.exe." outcomes[i])) image = 1
		seen = grew("process")
		forked = grew("sensor.process.fork.records.accepted")
		exited = grew("sensor.process.exit.records.accepted")
		exit (bad || !seen || !forked || !image || !exited)
	}' "$W/status$1" "$W/status$2"
}
for start in 0 1; do
	end=$((start + 1))
	if activity "$start" "$end"; then
		pass "samples $start -> $end: process seen, fork, exec and exit activity grew"
	else
		fail "samples $start -> $end: missing process, fork, exec or exit growth"
	fi
done
for sample in 0 1 2; do
	if process_status "$W/status$sample"; then
		pass "sample $sample: exec, fork and exit attached, no observed loss"
	else
		fail "sample $sample: process coverage or losses"
	fi
done

[ "$fails" -eq 0 ] || exit 1
exit 0
