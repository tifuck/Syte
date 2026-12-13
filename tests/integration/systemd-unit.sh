#!/bin/sh
# Installs the agent and its systemd unit by hand and checks the unit's
# behaviour as root (P5.3.1), including `systemctl reload` (P1.4.6).
# Disposable VMs only (tests/README.md):
#
#   sh scripts/vm-test.sh <entry> <agent> <ctl> <unit> <agent.toml> \
#       tests/integration/systemd-unit.sh -- sh systemd-unit.sh
#
# Runs in the artifacts directory, which holds antimalware-agent,
# antimalware-ctl, antimalware-agent.service, agent.toml and this script.
# Each check prints PASS or FAIL with its evidence; the exit status is 1 if
# any check failed. The last 50 journal lines of the unit are always
# printed at the end. Takes about two and a half minutes.
set -u

UNIT=antimalware-agent.service
STATE=/var/lib/antimalware
RUN=/run/antimalware
SOCK=$RUN/ctl.sock
CONF=/etc/antimalware/agent.toml
fails=0

pass() {
	printf 'PASS %s\n' "$1"
}

fail() {
	printf 'FAIL %s\n' "$1"
	fails=$((fails + 1))
}

# Prints its input indented, as evidence under a PASS or FAIL line.
show() {
	sed 's/^/    /'
}

prop() {
	systemctl show -p "$1" --value "$UNIT"
}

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

is_active() {
	[ "$(systemctl is-active "$UNIT")" = active ]
}

new_pid() {
	p=$(prop MainPID)
	[ "$p" != 0 ] && [ "$p" != "$1" ] && is_active
}

journal_since() {
	journalctl -u "$UNIT" --no-pager -o short-iso --since "@$1"
}

summary() {
	echo "--- last 50 journal lines of $UNIT"
	journalctl -u "$UNIT" --no-pager -o short-iso -n 50
	echo "--- $fails check(s) failed"
}
trap summary EXIT

echo "--- system"
grep '^PRETTY_NAME=' /etc/os-release
echo "kernel: $(uname -r)"
systemctl --version | head -n 1
ldd --version | head -n 1

echo "--- install"
unitdir=/usr/lib/systemd/system
[ -d "$unitdir" ] || unitdir=/lib/systemd/system
install -m 0755 -o root -g root antimalware-agent /usr/bin/antimalware-agent
install -m 0755 -o root -g root antimalware-ctl /usr/bin/antimalware-ctl
install -m 0644 -o root -g root antimalware-agent.service "$unitdir/$UNIT"
install -d -m 0755 -o root -g root /etc/antimalware
install -m 0600 -o root -g root agent.toml "$CONF"
# The admin group the packages will create (P5.3.2).
getent group antimalware >/dev/null || groupadd --system antimalware
if command -v restorecon >/dev/null; then
	restorecon /usr/bin/antimalware-agent /usr/bin/antimalware-ctl "$unitdir/$UNIT" \
		/etc/antimalware "$CONF"
fi
ls -l /usr/bin/antimalware-agent /usr/bin/antimalware-ctl "$unitdir/$UNIT" "$CONF"
systemctl daemon-reload

if out=$(systemd-analyze verify "$unitdir/$UNIT" 2>&1); then
	pass "systemd-analyze verify accepts the unit"
else
	fail "systemd-analyze verify"
fi
printf '%s\n' "$out" | grep -v '^$' | show

# (a) start returns only after READY=1
t=$(date +%s)
if systemctl start "$UNIT" && is_active && [ "$(prop StatusText)" = "running, 0 sensors" ]; then
	pass "(a) systemctl start returns after READY=1; active"
else
	fail "(a) start"
fi
systemctl show -p Type -p ActiveState -p SubState -p MainPID -p StatusText "$UNIT" | show

# (b) the ready line is in the journal at level info
ready_line() {
	journalctl -u "$UNIT" --no-pager -o cat -p 6..6 --since "@$t" | grep 'agent ready'
}
if wait_for 10 ready_line >/dev/null; then
	pass "(b) ready line at priority info (6), prefix stripped"
else
	fail "(b) ready line at priority info"
fi
ready_line | show
journalctl -u "$UNIT" --no-pager -o cat --since "@$t" | grep '<[0-9]>' | show

# (c) directories, host id and socket
stat_line() {
	stat -c '%n %U:%G %a %F' "$1"
}
expect_stat() {
	[ "$(stat_line "$1")" = "$1 $2" ]
}
if expect_stat "$STATE" "root:root 700 directory" &&
	expect_stat "$STATE/host-id" "root:root 600 regular file" &&
	expect_stat "$RUN" "root:root 711 directory" &&
	expect_stat "$SOCK" "root:antimalware 660 socket"; then
	pass "(c) state directory, host id, runtime directory and socket"
else
	fail "(c) owners and modes"
fi
for p in "$STATE" "$STATE/host-id" "$RUN" "$SOCK"; do stat_line "$p"; done | show

# (d) ctl status as root shows the identity
host_id=$(cat "$STATE/host-id")
if out=$(antimalware-ctl status 2>&1) && printf '%s\n' "$out" | grep -q "$host_id"; then
	pass "(d) antimalware-ctl status prints the host id"
else
	fail "(d) antimalware-ctl status"
fi
printf '%s\n' "$out" | head -n 8 | show

# (e) limits, watchdog and restart policy are applied
props=$(systemctl show -p MemoryHigh -p MemoryMax -p WatchdogUSec -p TasksMax -p Restart \
	-p LimitNOFILE -p OOMScoreAdjust -p NotifyAccess "$UNIT")
expected="MemoryHigh=335544320
MemoryMax=536870912
WatchdogUSec=10s
TasksMax=512
Restart=always
LimitNOFILE=65536
OOMScoreAdjust=-900
NotifyAccess=main"
if [ "$(printf '%s\n' "$props" | sort)" = "$(printf '%s\n' "$expected" | sort)" ]; then
	pass "(e) memory, tasks, watchdog, restart, descriptors, OOM score"
else
	fail "(e) properties"
fi
printf '%s\n' "$props" | show
pid=$(prop MainPID)
grep -E '^(VmRSS|Threads)' "/proc/$pid/status" | show
echo "oom_score_adj=$(cat "/proc/$pid/oom_score_adj")" | show

# (r) systemctl reload (P1.4.6): a valid file applies without a restart; an
# invalid one changes nothing. ExecReload only sends SIGHUP, so systemctl
# reload succeeds in both cases; the journal, the status text and the
# config.* counters of ctl status tell them apart.
counter() {
	antimalware-ctl status | awk -v n="$1" '$1 == n { print $2 }'
}
journal_has() {
	journal_since "$t" | grep -q -e "$1"
}
same_process() {
	[ "$(prop MainPID)" = "$1" ] && [ "$(prop NRestarts)" = "$2" ] && is_active
}
pid=$(prop MainPID)
restarts=$(prop NRestarts)
cp "$CONF" "$CONF.orig"
printf '[agent]\nlog_level = "debug"\n' >"$CONF"
t=$(date +%s)
if antimalware-ctl config check >/dev/null && systemctl reload "$UNIT" &&
	wait_for 10 journal_has 'reload: agent.log_level changed from info to debug' &&
	wait_for 10 journal_has 'configuration reloaded from' &&
	same_process "$pid" "$restarts" &&
	prop StatusText | grep -q 'configuration reloaded' &&
	[ "$(counter config.reloads)" = 1 ] && [ "$(counter config.last_reload_failed)" = 0 ]; then
	pass "(r) systemctl reload applies a valid file: same pid $pid, NRestarts $restarts, active"
else
	fail "(r) reload of a valid file"
fi
systemctl show -p MainPID -p NRestarts -p ActiveState -p StatusText "$UNIT" | show
journal_since "$t" | grep -e reload -e RELOAD | show

echo 'bogus = 1' >>"$CONF"
line=$(wc -l <"$CONF")
check=$(antimalware-ctl config check 2>&1)
check_status=$?
t=$(date +%s)
systemctl reload "$UNIT"
reload_status=$?
if [ "$check_status" = 8 ] && [ "$reload_status" = 0 ] &&
	wait_for 10 journal_has "reload: configuration refused: $CONF: line $line, key \`agent.bogus\`" &&
	same_process "$pid" "$restarts" &&
	prop StatusText | grep -q 'reload failed' &&
	[ "$(counter config.reload_failures)" = 1 ] && [ "$(counter config.last_reload_failed)" = 1 ] &&
	[ "$(counter config.reloads)" = 1 ]; then
	pass "(r) invalid file: ctl config check exits 8, systemctl reload exits 0, agent keeps running on the old configuration"
else
	fail "(r) reload of an invalid file"
fi
echo "ctl config check exit $check_status: $check" | show
echo "systemctl reload exit $reload_status" | show
systemctl show -p MainPID -p NRestarts -p ActiveState -p StatusText "$UNIT" | show
journal_since "$t" | grep -e reload -e RELOAD | show
antimalware-ctl status | grep 'config\.' | show

mv "$CONF.orig" "$CONF"
t=$(date +%s)
systemctl reload "$UNIT"
if wait_for 10 journal_has 'reload: agent.log_level changed from debug to info' &&
	same_process "$pid" "$restarts" && [ "$(counter config.last_reload_failed)" = 0 ]; then
	pass "(r) original file reloaded"
else
	fail "(r) reload of the original file"
fi

# (f) kill -9: restarted, the socket works again
pid1=$(prop MainPID)
inode1=$(stat -c %i "$SOCK")
t=$(date +%s)
kill -9 "$pid1"
if wait_for 30 new_pid "$pid1" && [ "$(prop NRestarts)" = 1 ] &&
	wait_for 10 antimalware-ctl status >/dev/null 2>&1 &&
	[ "$(stat -c %i "$SOCK")" != "$inode1" ]; then
	pass "(f) kill -9: new main pid, NRestarts=1, new socket answers"
else
	fail "(f) restart after kill -9"
fi
echo "old pid $pid1, new pid $(prop MainPID), NRestarts=$(prop NRestarts), socket inode $inode1 -> $(stat -c %i "$SOCK" 2>/dev/null)" | show
journal_since "$t" | show

# (g) kill -STOP: the watchdog kills and restarts the hung agent
pid2=$(prop MainPID)
t=$(date +%s)
kill -STOP "$pid2"
if wait_for 30 new_pid "$pid2"; then
	took=$(($(date +%s) - t))
	if [ "$(prop NRestarts)" = 2 ] && [ "$took" -le 20 ] &&
		journal_since "$t" | grep -q -i 'watchdog timeout'; then
		pass "(g) SIGSTOP: watchdog timeout after ${took}s, restarted, NRestarts=2"
	else
		fail "(g) watchdog (took ${took}s)"
	fi
else
	fail "(g) no restart within 30 s of SIGSTOP"
fi
echo "stopped pid $pid2, new pid $(prop MainPID), NRestarts=$(prop NRestarts)" | show
journal_since "$t" | show

# (h) a configuration error: exit 3, no restart loop
cp "$CONF" "$CONF.orig"
echo 'bogus_key = 1' >>"$CONF"
line=$(wc -l <"$CONF")
t=$(date +%s)
systemctl restart "$UNIT" 2>&1 | show
restarts=$(prop NRestarts)
sleep 10
if [ "$(prop ActiveState)" = failed ] && [ "$(prop ExecMainStatus)" = 3 ] &&
	[ "$(prop NRestarts)" = "$restarts" ] &&
	journal_since "$t" | grep -q "line $line, key \`rules.bogus_key\`"; then
	pass "(h) unknown key: exit status 3, failed, not restarted (NRestarts stays $restarts)"
else
	fail "(h) configuration error"
fi
systemctl show -p ActiveState -p Result -p ExecMainStatus -p NRestarts "$UNIT" | show
journal_since "$t" | show
mv "$CONF.orig" "$CONF"
systemctl start "$UNIT"
is_active && echo "restored config: active again" | show

# (i) stop: clean, in time, socket gone, STOPPING=1 seen. systemd clears
# the status text once the unit is inactive, so the notifications are read
# from systemd's own debug log for a few seconds around the stop; the same
# lines show the keep-alive cadence.
level=$(systemd-analyze log-level)
systemd-analyze log-level debug
t=$(date +%s)
sleep 6
systemctl stop "$UNIT"
took=$(($(date +%s) - t - 6))
systemd-analyze log-level "$level"
if [ "$took" -lt 15 ] && [ "$(prop ExecMainStatus)" = 0 ] &&
	[ "$(prop Result)" = success ] && [ ! -e "$SOCK" ] &&
	journal_since "$t" | grep -q 'SIGTERM: shutting down'; then
	pass "(i) stop in ${took}s, exit status 0, socket gone"
else
	fail "(i) stop (took ${took}s)"
fi
systemctl show -p ActiveState -p Result -p ExecMainStatus "$UNIT" | show
if [ -e "$RUN" ]; then stat_line "$RUN"; else echo "$RUN: removed"; fi | show
notes=$(journal_since "$t" | grep 'notification message')
if printf '%s\n' "$notes" | grep -q 'STOPPING=1' &&
	printf '%s\n' "$notes" | grep -q 'WATCHDOG=1'; then
	pass "(i) systemd received WATCHDOG=1 keep-alives and STOPPING=1"
else
	fail "(i) notifications not seen in systemd's debug log"
fi
printf '%s\n' "$notes" | show
journal_since "$t" | grep -v -e 'notification message' -e 'systemd\[1\]: [^a]' | show

# (j) enabled under multi-user.target, ordered before logins
systemctl enable "$UNIT" 2>&1 | show
link=/etc/systemd/system/multi-user.target.wants/$UNIT
if [ -L "$link" ] && [ "$(systemctl is-enabled "$UNIT")" = enabled ] &&
	prop Before | grep -q systemd-user-sessions.service &&
	prop After | grep -q basic.target &&
	! prop After | grep -q network; then
	pass "(j) enabled (wants symlink), after basic.target, before logins, no network ordering"
else
	fail "(j) enable and ordering"
fi
echo "$link -> $(readlink "$link")" | show
systemctl show -p WantedBy -p After -p Before -p Requires "$UNIT" | show
echo "reboot not tested here (one SSH session); left to P5.3.6" | show

# (k) idle cost over a minute with the watchdog active
systemctl start "$UNIT"
sleep 5
pid=$(prop MainPID)
cpu0=$(prop CPUUsageNSec)
sleep 60
cpu1=$(prop CPUUsageNSec)
mem=$(prop MemoryCurrent)
if is_active && [ "$(prop MainPID)" = "$pid" ]; then
	pass "(k) idle for 60 s with the watchdog, no restart"
else
	fail "(k) idle run"
fi
{
	awk -v d="$((cpu1 - cpu0))" 'BEGIN { printf "CPU over 60 s: %.1f ms, %.4f%% of one core\n", d / 1e6, d / 60e9 * 100 }'
	echo "MemoryCurrent=$mem ($((mem / 1024)) KiB, cgroup, includes page cache)"
	grep -E '^(VmRSS|Threads)' "/proc/$pid/status"
} | show
systemctl stop "$UNIT"

[ "$fails" -eq 0 ]
