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
[ "$(uname -n)" = testvm ] || fail 'test VM required'
command -v python3 >/dev/null 2>&1 || fail 'python3 required'
for dir in /etc /etc/cron.d /etc/systemd /etc/systemd/system; do
	[ ! -L "$dir" ] || fail "symlinked fixture directory: $dir"
done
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

# Wait for delivery here; validate the complete JSON after the stream stops.
matching() {
	grep -nF "\"kind\":\"file.$1\"" "$W/events" | grep -F "\"path\":\"$2\""
}
seen() { matching "$1" "$2" >/dev/null; }
line() { matching "$1" "$2" | head -n 1 | cut -d: -f1; }
paired() { matching rename_to "$2" | grep -qF "\"from\":\"$1\""; }
expect() {
	wait_for seen "$1" "$2"
	echo "PASS file.$1 $2"
}
# renamed FROM TO: the pair, or without FAN_RENAME its two ends.
renamed() {
	if [ "$pairs" = 1 ]; then
		wait_for paired "$1" "$2"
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
for path in "$SYSTEM"/syte-* "$SYSTEM"/.syte-a.tmp "$CRON"/syte-* /etc/syte-b /etc/syte-other; do
	[ ! -e "$path" ] && [ ! -L "$path" ] || fail "existing fixture: $path"
done
mkdir "$AWAY" || exit 1
mkdir -p "$CRON" || exit 1
mv "$CRON" "$AWAY/cron.d" || exit 1

echo '--- one directory missing at start'
start
ctl status >"$W/status" || fail 'ctl status'
[ "$(awk '$1 == "fanotify" { print $2, $3 }' "$W/status")" = 'available required' ] || fail 'fanotify capability'
is cron_d.watched 0 || fail 'a missing directory counts as watched'
pairs=$(value sensor.file.rename_pairs)
echo "PASS watching $SYSTEM only, rename_pairs $pairs"

a=$SYSTEM/syte-a.service
echo '# no unit' >"$a"
expect create "$a"
expect write_close "$a"
[ "$(line create "$a")" -lt "$(line write_close "$a")" ] || fail 'write before create'
chmod 0644 "$a"
expect attr_change "$a"

echo '--- atomic replacement'
echo '# no unit' >"$SYSTEM/.syte-a.tmp"
expect write_close "$SYSTEM/.syte-a.tmp"
mv -f "$SYSTEM/.syte-a.tmp" "$a"
renamed "$SYSTEM/.syte-a.tmp" "$a"
echo '# no unit' >/etc/syte-b
mv /etc/syte-b "$SYSTEM/syte-b.service"
renamed /etc/syte-b "$SYSTEM/syte-b.service"

echo '--- moves over the edge'
echo '# no unit' >"$AWAY/c"
mv "$AWAY/c" "$SYSTEM/syte-c.service"
expect create "$SYSTEM/syte-c.service"
wait_for at_least renames.source_unknown "$pairs"
mv "$SYSTEM/syte-c.service" "$AWAY/c"
expect delete "$SYSTEM/syte-c.service"
rm "$a"
expect delete "$a"
ln -s syte-b.service "$SYSTEM/syte-link"
expect create "$SYSTEM/syte-link"

echo '--- directory appears'
mkdir "$CRON"
wait_for is cron_d.watched 1
is roots.late 1 || fail 'late directory not counted'
echo '# no job' >"$CRON/syte-job"
expect create "$CRON/syte-job"
expect write_close "$CRON/syte-job"

echo '--- directory replaced'
mv "$CRON" "$AWAY/old"
mv "$AWAY/cron.d" "$CRON"
wait_for is roots.late 2
wait_for is cron_d.watched 1
echo '# no job' >"$AWAY/old/syte-stale"
mkdir "$SYSTEM/syte-e.service.d"
echo '# no job' >"$SYSTEM/syte-e.service.d/syte-nested"
echo '# no job' >/etc/syte-other
echo '# no job' >"$CRON/syte-new"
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
echo '# no job' >"$CRON/syte-linked"
rm "$CRON"
mv "$AWAY/cron.d" "$CRON"
wait_for is cron_d.watched 1
echo '# no job' >"$CRON/syte-back"
expect write_close "$CRON/syte-back"
absent syte-linked
ctl status --json >"$W/status.json" || fail 'ctl status --json'
for name in lost.overflow records.malformed records.unmatched marks.unsupported_filesystem; do
	is "$name" 0 || fail "$name not 0"
done
grep -F sensor.file. "$W/status"
stop
python3 -I - "$W" "$$" <<'EOF' || fail 'file evidence'
import json
import os
import stat
import sys
from pathlib import Path

work, pid = Path(sys.argv[1]), int(sys.argv[2])
ticks = int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19])
actor = {'key': {'pid': pid, 'start_ns': str(ticks * 1_000_000_000 // os.sysconf('SC_CLK_TCK'))}}
path = '/etc/cron.d/syte-back'
s = os.stat(path, follow_symlinks=False)
meta = {'mode': s.st_mode, 'owner': str(s.st_uid), 'group': str(s.st_gid),
        'size': str(s.st_size), 'mtime': str(s.st_mtime_ns), 'ctime': str(s.st_ctime_ns)}
status = json.loads((work / 'status.json').read_text())
counts = {row['name']: int(row['value']) for row in status['pipeline']}
features = {row['name']: row['available'] for row in status['capabilities']}
modern = tuple(map(int, os.uname().release.split('.')[:2])) >= (5, 17)
targets = modern or features['fanotify.report_target_fid']
if not modern:
    print('Legacy kernel: checking attribution when available')
seen = set()
for line in (work / 'events').read_text().splitlines():
    row = json.loads(line)
    if row['type'] != 'event' or not row['body']['kind'].startswith('file.'):
        continue
    event = row['body']
    kind, proc, data = event['kind'], event['proc'], event['payload']
    if proc is not None:
        key = proc['key']
        assert proc == {'key': key} and set(key) == {'pid', 'start_ns'}
        assert key['pid'] > 0 and 0 < int(key['start_ns']) <= int(event['ts_mono_ns'])
    fields = {'path', 'from'} if kind == 'file.rename_to' else {'path'}
    if 'id' in data:
        assert kind != 'file.delete' and data['path'] != '/etc/systemd/system/syte-link'
        assert stat.S_ISREG(data['meta']['mode'])
        fields.update(('id', 'meta'))
    assert set(data) == fields, data
    if data['path'] == path and kind == 'file.write_close':
        if modern or proc is not None:
            assert proc == actor and counts['sensor.file.records.actor_known'] > 0, proc
        if targets or 'id' in data:
            assert data['id'] == f'{s.st_dev}:{s.st_ino}' and data['meta'] == meta, data
            assert counts['sensor.file.records.target_known'] > 0
    # A move from an unwatched source is a create. After the move back
    # the inode is unchanged, but ctime may have advanced.
    if kind == 'file.create' and data['path'] == '/etc/systemd/system/syte-c.service':
        moved = os.stat('/etc/syte-away.d/c', follow_symlinks=False)
        if targets or 'id' in data:
            assert data['id'] == f'{moved.st_dev}:{moved.st_ino}' and 'meta' in data, data
    seen.add((kind, data['path']))
assert ('file.write_close', path) in seen and ('file.create', '/etc/systemd/system/syte-link') in seen
assert counts['sensor.file.records.target_unknown'] > 0  # symlink
assert counts['sensor.file.records.actor_known'] + counts['sensor.file.records.actor_unknown'] > 0
EOF
echo 'PASS file evidence, clean stop'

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
echo '# no job' >"$CRON/syte-after"
expect write_close "$CRON/syte-after"
lost() { ctl alerts list --json | grep -qF '"rule_id":"agent:queue-loss"'; }
wait_for lost
is cron_d.watched 1 || fail 'coverage lost after the overflow'
stop
echo 'PASS overflow counted, sensor still delivers, clean stop'
