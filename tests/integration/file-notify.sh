#!/bin/sh
# P2.1.1: run the agent and check the file sensor's events for direct
# children of /etc/cron.d and /etc/systemd/system: writes, atomic
# replacement, moves, deletion, a missing and a replaced directory, and a
# kernel queue overflow. Changes /etc as root. Disposable VM only:
#
#   sh scripts/vm-test.sh <entry> <agent> <ctl> \
#       tests/integration/exec-sensor-lib.sh tests/integration/file-notify.sh \
#       -- sh file-notify.sh --in-disposable-vm
#
# The agent is a release build; it needs no eBPF object.
set -u

fail() { echo "FAIL $*" >&2; exit 1; }
if [ "$*" != --in-disposable-vm ]; then
	echo 'usage: sh file-notify.sh --in-disposable-vm' >&2
	exit 2
fi
[ "$(id -u)" = 0 ] || fail 'not root'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh

umask 077
W=$(mktemp -d /tmp/file-notify.XXXXXX) || exit 1
CRON=/etc/cron.d
SYSTEM=/etc/systemd/system
# On the filesystem of the roots, but not watched.
AWAY=/etc/syte-away.d
cleanup() {
	rc=$?
	stop_all 8
	if [ "$rc" != 0 ]; then
		tail -n 25 "$W/agent.log" "$W/events" "$W/events.err"
		grep -F sensor.file. "$W/status"
	fi 2>/dev/null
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
wait_for() {
	n=40
	until "$@"; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || fail "timeout: $*"
		sleep 0.25
	done
}
value() {
	ctl status >"$W/status" || fail 'ctl status'
	awk -v name="$1" '$1 == name { print $2 }' "$W/status"
}
is() { [ "$(value "sensor.file.$1")" = "$2" ]; }
at_least() { [ "$(value "sensor.file.$1")" -ge "$2" ]; }
ready() { grep -qF 'agent ready' "$W/agent.log"; }
start() {
	: >"$W/agent.log"
	./syte-agent --config "$W/agent.toml" >"$W/agent.log" 2>&1 &
	agent=$!
	track "$agent"
	wait_for ready
	wait_for is systemd_system.watched 1
	timeout 120 ./syte-ctl --socket "$W/ctl.sock" events tail --json >"$W/events" 2>"$W/events.err" &
	tail=$!
	track "$tail"
	wait_for subscribed
}
subscribed() { [ "$(value control.subscribers)" = 1 ]; }
stop() {
	kill -TERM "$agent" || fail 'agent already gone'
	wait_for done_or_zombie "$agent"
	wait "$agent"
	rc=$?
	untrack "$agent"
	reap "$tail" 4
	[ "$rc" = 0 ] || fail "unclean shutdown (exit $rc)"
}

# The whole payload: a path, no identity and no metadata, and no process.
plain() { printf '"kind":"file.%s","proc":null,"payload":{"path":"%s"}' "$1" "$2"; }
seen() { grep -qF "$(plain "$1" "$2")" "$W/events"; }
line() { grep -nF "$(plain "$1" "$2")" "$W/events" | head -n 1 | cut -d: -f1; }
expect() {
	wait_for seen "$1" "$2"
	echo "PASS file.$1 $2"
}
# renamed FROM TO: the pair, or without FAN_RENAME its two ends.
renamed() {
	if [ "$pairs" = 1 ]; then
		text="\"kind\":\"file.rename_to\",\"proc\":null,\"payload\":{\"path\":\"$2\",\"from\":\"$1\"}"
		wait_for grep -qF "$text" "$W/events"
		echo "PASS file.rename_to $2 from $1"
	else
		expect create "$2"
	fi
}
absent() {
	! grep -F '"kind":"file.' "$W/events" | grep -F "$1" || fail "unexpected event for $1"
}

grep '^PRETTY_NAME=' /etc/os-release
echo "kernel: $(uname -r), /etc on $(stat -fc %T /etc)"
mkdir -p "$CRON" "$AWAY" || exit 1
mv "$CRON" "$AWAY/cron.d" || exit 1

echo '--- one directory missing at start'
start
ctl status >"$W/status" || fail 'ctl status'
[ "$(awk '$1 == "fanotify" { print $2, $3 }' "$W/status")" = 'available required' ] || fail 'fanotify capability'
is cron_d.watched 0 || fail 'a missing directory counts as watched'
pairs=$(value sensor.file.rename_pairs)
echo "PASS watching $SYSTEM only, rename_pairs $pairs"

a=$SYSTEM/syte-a.service
echo '[Unit]' >"$a"
expect create "$a"
expect write_close "$a"
[ "$(line create "$a")" -lt "$(line write_close "$a")" ] || fail 'write before create'
chmod 0644 "$a"
expect attr_change "$a"

echo '--- atomic replacement'
echo '[Service]' >"$SYSTEM/.syte-a.tmp"
expect write_close "$SYSTEM/.syte-a.tmp"
mv -f "$SYSTEM/.syte-a.tmp" "$a"
renamed "$SYSTEM/.syte-a.tmp" "$a"
echo '[Service]' >/etc/syte-b
mv /etc/syte-b "$SYSTEM/syte-b.service"
renamed /etc/syte-b "$SYSTEM/syte-b.service"

echo '--- moves over the edge'
echo '[Service]' >"$AWAY/c"
mv "$AWAY/c" "$SYSTEM/syte-c.service"
expect create "$SYSTEM/syte-c.service"
wait_for at_least renames.source_unknown "$pairs"
mv "$SYSTEM/syte-c.service" "$AWAY/c"
expect delete "$SYSTEM/syte-c.service"
rm "$a"
expect delete "$a"
ln -s /dev/null "$SYSTEM/syte-d.service"
expect create "$SYSTEM/syte-d.service"

echo '--- directory appears'
mkdir "$CRON"
wait_for is cron_d.watched 1
is roots.late 1 || fail 'late directory not counted'
echo x >"$CRON/syte-job"
expect create "$CRON/syte-job"
expect write_close "$CRON/syte-job"

echo '--- directory replaced'
mv "$CRON" "$AWAY/old"
mv "$AWAY/cron.d" "$CRON"
wait_for is roots.late 2
wait_for is cron_d.watched 1
echo x >"$AWAY/old/syte-stale"
mkdir "$SYSTEM/syte-e.service.d"
echo x >"$SYSTEM/syte-e.service.d/syte-nested"
echo x >/etc/syte-other
echo x >"$CRON/syte-new"
expect write_close "$CRON/syte-new"
absent syte-stale
absent syte-e.service.d
absent syte-nested
absent syte-other
echo 'PASS nothing from the old directory, subdirectories or /etc'

echo '--- directory replaced by a symbolic link'
mv "$CRON" "$AWAY/cron.d"
ln -s "$AWAY/cron.d" "$CRON"
wait_for at_least marks.failed 1
is cron_d.watched 0 || fail 'a symbolic link counts as watched'
stored() { ctl alerts list --json | grep -qF '"rule_id":"agent:sensor-failed"'; }
wait_for stored
echo x >"$CRON/syte-linked"
rm "$CRON"
mv "$AWAY/cron.d" "$CRON"
wait_for is cron_d.watched 1
echo x >"$CRON/syte-back"
expect write_close "$CRON/syte-back"
absent syte-linked
if grep -F '"kind":"file.' "$W/events" | grep -vF '"proc":null'; then fail 'a process was attributed'; fi
for name in lost.overflow records.malformed records.unmatched marks.unsupported_filesystem; do
	is "$name" 0 || fail "$name not 0"
done
grep -F sensor.file. "$W/status"
stop
echo 'PASS clean stop'

echo '--- kernel queue overflow'
limit=/proc/sys/fs/fanotify/max_queued_events
[ -w "$limit" ] || fail "no $limit"
echo 16 >"$limit"
start
kill -STOP "$agent"
n=0
while [ "$n" -lt 100 ]; do
	: >"$CRON/syte-flood-$n"
	n=$((n + 1))
done
kill -CONT "$agent"
wait_for at_least lost.overflow 1
echo x >"$CRON/syte-after"
expect write_close "$CRON/syte-after"
lost() { ctl alerts list --json | grep -qF '"rule_id":"agent:queue-loss"'; }
wait_for lost
is cron_d.watched 1 || fail 'coverage lost after the overflow'
stop
echo 'PASS overflow counted, sensor still delivers, clean stop'
