#!/bin/sh
# P1.3.1: idle CPU and memory of the release agent with its built-in exec
# sensor attached (the embedded exec-sensor object, not the spike, not the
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
# the agent threads' on-CPU time (/proc/<pid>/task/*/schedstat, ns), with
# utime + stime in clock ticks as a cross-check; wall time from
# /proc/uptime. Every exec in the guest during the window is an event the
# agent handles, so the process sensor's seen count between the two status
# reads is printed: it includes up to three execs of this script (the ctl
# before, `sleep`, the ctl after) and the guest's own background execs.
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
ctl() { ./antimalware-ctl --socket "$SOCK" "$@"; }
counter() { ctl status 2>/dev/null | awk -v n="$1" '$1 == n { print $2 }'; }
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
# cpu_sample: CPU_NS (sum of schedstat over the agent's threads), TICKS
# (utime + stime), THREADS, UP_CS (uptime in centiseconds).
cpu_sample() {
	CPU_NS=0
	THREADS=0
	for _t in /proc/"$AGENT"/task/*/schedstat; do
		read -r _ns _rest <"$_t" || return 1
		CPU_NS=$((CPU_NS + _ns))
		THREADS=$((THREADS + 1))
	done
	read -r _stat <"/proc/$AGENT/stat" || return 1
	# shellcheck disable=SC2086
	set -- ${_stat##*') '}
	TICKS=$((${12} + ${13}))
	read -r _up _rest </proc/uptime || return 1
	UP_CS=$((${_up%.*} * 100 + 1${_up#*.} - 100))
	[ "$THREADS" -gt 0 ]
}

echo "--- system"
grep '^PRETTY_NAME=' /etc/os-release
echo "kernel: $(uname -r)"
echo "cpus: $(getconf _NPROCESSORS_ONLN); clock ticks: $(getconf CLK_TCK)"
sha256sum antimalware-agent antimalware-ctl
HZ=$(getconf CLK_TCK)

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
cpu0=$CPU_NS ticks0=$TICKS threads0=$THREADS up0=$UP_CS
sleep "$WINDOW"
cpu_sample || {
	fail "agent gone during the window"
	exit 1
}
cpu1=$CPU_NS ticks1=$TICKS threads1=$THREADS up1=$UP_CS
mem=$(grep -E '^(VmRSS|VmHWM|RssAnon|RssFile|RssShmem|Threads):' "/proc/$AGENT/status")
read -r load1 </proc/loadavg
ctl status >"$W/status1" 2>&1 || fail "ctl status after the window"

wall_ns=$(((up1 - up0) * 10000000))
dcpu=$((cpu1 - cpu0))
dticks=$((ticks1 - ticks0))
{
	echo "wall $((wall_ns / 1000000)) ms (/proc/uptime), threads $threads0 -> $threads1"
	awk -v d="$dcpu" -v w="$wall_ns" 'BEGIN { printf "CPU (schedstat) %.1f ms, %.4f%% of one core\n", d / 1e6, d / w * 100 }'
	awk -v t="$dticks" -v hz="$HZ" -v w="$wall_ns" 'BEGIN { printf "CPU (utime+stime) %d ticks = %.0f ms, %.4f%% of one core\n", t, t * 1000 / hz, t * 1e9 / hz / w * 100 }'
	printf '%s\n' "$mem"
	echo "loadavg before: $load0"
	echo "loadavg after:  $load1"
} | show

if [ "$threads0" = "$threads1" ]; then
	pass "same agent threads before and after (CPU sum complete)"
else
	fail "agent thread count changed $threads0 -> $threads1: CPU sum misses exited threads"
fi
if awk -v d="$dcpu" -v w="$wall_ns" 'BEGIN { exit !(w > 0 && d >= 0 && d * 100 < w) }'; then
	pass "idle CPU under 1% of one core (PLAN section 8)"
else
	fail "idle CPU not under 1% of one core"
fi
rss=$(printf '%s\n' "$mem" | awk '$1 == "VmRSS:" { print $2 }')
if [ -n "$rss" ] && [ "$rss" -lt 153600 ]; then
	pass "VmRSS $rss kB under 150 MB (PLAN section 8)"
else
	fail "VmRSS '${rss:-missing}' kB, budget 150 MB"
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
dseen=$((${seen1:-0} - ${seen0:-0}))
{
	echo "process.exec seen $seen0 -> $seen1: $dseen in the window, up to 3 of them this script's (ctl, sleep, ctl)"
	awk -v n="$dseen" -v w="$wall_ns" 'BEGIN { if (w > 0) printf "%.2f exec events per second\n", n / w * 1e9 }'
	for c in exe.enriched exe.gone exe.busy exe.id_unverified; do
		echo "sensor.process.$c $(value "$W/status0" "sensor.process.$c") -> $(value "$W/status1" "sensor.process.$c")"
	done
} | show
for c in attached records.malformed records.no_key lost.ring lost.assembly; do
	v=$(value "$W/status1" "sensor.process.$c")
	want=0
	[ "$c" = attached ] && want=1
	if [ "$v" = "$want" ]; then
		pass "sensor.process.$c $want after the window"
	else
		fail "sensor.process.$c ${v:-missing}, expected $want"
	fi
done

[ "$fails" -eq 0 ] || exit 1
exit 0
