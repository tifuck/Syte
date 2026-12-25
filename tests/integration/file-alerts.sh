#!/bin/sh
# P2.1.1: file sensor events to stored alerts. Runs the agent with the
# default pack and checks LNX-PERSIST-0001 (/etc/cron.d), LNX-PERSIST-0002
# (/etc/systemd/system) and LNX-PERSIST-0003 (/etc/ld.so.preload): one
# stored alert per changed path, citing its event and no process, and none
# for anything else. Changes /etc as root.
# Disposable VM only:
#
#   sh scripts/vm-test.sh <entry> <agent> <ctl> rules \
#       tests/scenarios/LNX-PERSIST-0001.sh tests/scenarios/LNX-PERSIST-0002.sh \
#       tests/scenarios/LNX-PERSIST-0003.sh \
#       tests/integration/exec-sensor-lib.sh tests/integration/file-alerts.sh \
#       -- sh file-alerts.sh --in-disposable-vm
#
# The agent is a release build; it needs no eBPF object. Fixtures are empty
# or comment only: no job, no unit, no systemctl call, no library. Needs
# the guest's Python 3 for the preload scenario and JSON checks.
set -u

fail() { echo "FAIL $*" >&2; exit 1; }
if [ "$*" != --in-disposable-vm ]; then
	echo 'usage: sh file-alerts.sh --in-disposable-vm' >&2
	exit 2
fi
[ "$(id -u)" = 0 ] || fail 'not root'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
[ "$(uname -n)" = testvm ] || fail 'test VM required'
[ ! -L /etc ] && [ ! -L /etc/cron.d ] || fail 'symlinked fixture directory'
[ ! -e /etc/ld.so.preload ] && [ ! -L /etc/ld.so.preload ] || fail 'existing preload path'
command -v python3 >/dev/null 2>&1 || fail 'python3 required'
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh

umask 077
W=$(mktemp -d /tmp/file-alerts.XXXXXX) || exit 1
CRON=/etc/cron.d
SYSTEM=/etc/systemd/system
cleanup() {
	rc=$?
	stop_all 8
	if [ "$rc" != 0 ]; then
		tail -n 25 "$W/agent.log" "$W/events" "$W/events.err" "$W/alerts.err"
		grep -E '^(sensor\.file|alerts)\.' "$W/status"
	fi 2>/dev/null
	rm -rf "$W" "$CRON"/syte-fa-* "$SYSTEM"/syte-fa-* /etc/syte-fa-*
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$W/state" "$W/rules.d" "$W/show" || exit 1
# Copied without -p: root owns the pack, as the agent requires.
cp -R rules "$W/pack" || exit 1
for rule in LNX-PERSIST-0001 LNX-PERSIST-0002 LNX-PERSIST-0003; do
	grep -qx 'response: \[\]' "$W/pack/behavior/persistence/$rule.yaml" || fail "$rule is not audit only"
done
manifest=$(sha256sum <"$W/pack/pack.manifest" | cut -d' ' -f1)
cat >"$W/agent.toml" <<EOF || exit 1
[agent]
state_dir = "$W/state"

[control]
socket_path = "$W/ctl.sock"

[response]
mode = "audit"

[rules]
packaged_dir = "$W/pack"
local_dir = "$W/rules.d"
EOF

# check.py EXPECTED ABSENT PAIRS: compares the stored alerts (list, show/<n>), the
# alert tail and the event tap. EXPECTED lines: rule, path, kind of the first
# event, source of the rename or -, number of matches or -.
cat >"$W/check.py" <<'EOF' || exit 1
import json
import sys

KINDS = {"file.create", "file.write_close", "file.rename_to", "file.delete"}
RULES = ("LNX-PERSIST-0001", "LNX-PERSIST-0002", "LNX-PERSIST-0003")


def check(ok, what):
    if not ok:
        sys.exit(f"FAIL {what}")


def same(got, want, what):
    check(got == want, f"{what}: got {got!r}, want {want!r}")


def rows(name):
    with open(name, encoding="utf-8") as f:
        # A stream still running may end in a partial line.
        return [json.loads(line) for line in f if line.endswith("\n")]


def rule_file(rule):
    with open(f"pack/behavior/persistence/{rule}.yaml", encoding="utf-8") as f:
        return dict(line.rstrip("\n").split(": ", 1) for line in f if ": " in line and line[0] != " ")


events = [row["body"] for row in rows("events") if row["type"] == "event"]
listed = rows("list")
# The stream holds every change of an alert; the last one is its state.
tail = {}
for row in rows("alerts"):
    same(row["type"], "alert", "alert stream")
    tail[row["body"]["alert"]["event_id"]] = row["body"]
stored = {}
for number, row in enumerate(listed, 1):
    alert = row["body"]["alert"]
    if alert["payload"]["rule_id"] in RULES:
        key = (alert["payload"]["rule_id"], *(f["path"] for f in alert["payload"]["evidence"]["files"]))
        check(key not in stored, f"two alerts for {key}")
        stored[key] = (row, number)

wanted = set()
for line in open(sys.argv[1], encoding="utf-8"):
    rule, path, kind, source, matches = line.split()
    wanted.add((rule, path))
    kinds = KINDS | {"file.attr_change"} if rule == "LNX-PERSIST-0003" else KINDS
    mine = [e for e in events if e["kind"] in kinds and e["payload"]["path"] == path]
    check(mine, f"no event for {path}")
    first = mine[0]
    same(first["kind"], kind, f"first event of {path}")
    payload = {"path": path} if source == "-" else {"path": path, "from": source}
    same(first["payload"], payload, f"event payload of {path}")
    check(all(e["proc"] is None for e in mine), f"a process was attributed to {path}")
    check(matches == "-" or len(mine) == int(matches), f"{path}: {len(mine)} events, want {matches}")

    check((rule, path) in stored, f"no {rule} alert for {path}")
    row, number = stored[rule, path]
    alert, facts = row["body"]["alert"], rule_file(rule)
    same(alert["kind"], "alert.raise", path)
    same(alert.get("proc"), None, f"alert process of {path}")
    same((alert["host_id"], alert["boot_id"]), (first["host_id"], first["boot_id"]), path)
    payload = alert["payload"]
    for field in ("title", "severity", "confidence"):
        same(payload[field], facts[field], f"{field} of {path}")
    same(payload["attack"], facts["attack"].strip("[]").split(", "), path)
    same(payload["category"], "behavior", path)
    if rule == "LNX-PERSIST-0003":
        same(payload["severity"], "high", path)
        moved = "file.rename_to" if sys.argv[3] == "1" else "file.create"
        expected = ["file.create", "file.attr_change", "file.write_close", "file.delete", moved, "file.delete"]
        # The kernel may combine the chmod and close in either read.
        same(sorted(e["kind"] for e in mine), sorted(expected), path)
        if moved == "file.rename_to":
            same([e["payload"] for e in mine if e["kind"] == moved],
                 [{"path": path, "from": "/etc/cron.d/syte-preload-stage"}], "rename source")
    same(payload["count"], len(mine), f"count of {path}")
    # The whole evidence: the first event, the file, no process or user.
    same(
        payload["evidence"],
        {
            "events": [{"boot_id": first["boot_id"], "event_id": first["event_id"]}],
            "processes": [],
            "files": [{"path": path}],
            "connections": [],
            "first_seen": first["ts_wall"],
            "last_seen": mine[-1]["ts_wall"],
            "dedupe": {"object": [{"field": "file.path", "value": path}]},
        },
        f"evidence of {path}",
    )
    show = rows(f"show/{number}")
    same([r["type"] for r in show], ["alert", "event"], f"show {path}")
    same(show[0]["body"], row["body"], f"shown alert of {path}")
    same(show[1]["body"], first, f"cited event of {path}")
    same(tail.get(alert["event_id"]), row["body"], f"alert stream for {path}")
    print(f"PASS {rule} {kind} {path}: one stored alert, count {len(mine)}, no process")
same(set(stored), wanted, "alerts of all three rules")

for line in open(sys.argv[2], encoding="utf-8"):
    path, kind = line.split()
    text = json.dumps(path)[1:-1]
    # A source is named only as the `from` of a rename.
    kinds = {e["kind"] for e in events if e["payload"].get("path", "").startswith(path)}
    same(kinds, set() if kind == "-" else {kind}, f"events of {path}")
    check(all(text not in json.dumps(row) for row, _ in stored.values()), f"an alert names {path}")
    print(f"PASS no alert for {path}" + ("" if kind == "-" else f", only {kind}"))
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
is() { [ "$(value "$1")" = "$2" ]; }
ready() { grep -qF 'agent ready' "$W/agent.log"; }
start() {
	: >"$W/agent.log"
	./syte-agent --config "$W/agent.toml" >"$W/agent.log" 2>&1 &
	agent=$!
	track "$agent"
	wait_for ready
	grep -F "rules loaded: pack default version 8 (manifest SHA-256 $manifest, 8 rules)" "$W/agent.log" || fail 'wrong pack'
	wait_for is sensor.file.cron_d.watched 1
	wait_for is sensor.file.systemd_system.watched 1
	wait_for is sensor.file.ld_so_preload.watched 1
}
stop() {
	kill -TERM "$agent" || fail 'agent already gone'
	wait_for done_or_zombie "$agent"
	wait "$agent"
	rc=$?
	untrack "$agent"
	[ "$rc" = 0 ] || fail "unclean shutdown (exit $rc)"
}
list() { ctl alerts list --limit 1000 --json >"$1" || fail 'ctl alerts list'; }
# show_all LIST DIR: shows each listed alert into DIR/<line number>.
show_all() {
	python3 -c 'import json, sys
for line in sys.stdin:
    alert = json.loads(line)["body"]["alert"]
    print(alert["boot_id"] + "/" + alert["event_id"])' <"$1" >"$W/ids" || fail 'alert list'
	number=0
	while read -r id; do
		number=$((number + 1))
		ctl alerts show "$id" --json >"$2/$number" </dev/null || fail "ctl alerts show $id"
	done <"$W/ids"
}
expect() { printf '%s %s %s %s %s\n' "$@" >>"$W/expected"; }
absent() { printf '%s %s\n' "$1" "${2:--}" >>"$W/absent"; }
note() { echo '# syte file-alerts: nothing to run'; }

grep '^PRETTY_NAME=' /etc/os-release
echo "kernel: $(uname -r), /etc on $(stat -fc %T /etc)"
# What exists before the start raises nothing by itself.
mkdir -p "$CRON" || exit 1
for root in "$SYSTEM" "$CRON"; do
	mkdir "$root/syte-fa-old.d" || exit 1
	for name in write replace delete mode read old.d/nested; do
		note >"$root/syte-fa-$name" || exit 1
	done
done
start
pairs=$(value sensor.file.rename_pairs)
echo "PASS both directories and preload path watched, rename_pairs $pairs"
timeout 120 ./syte-ctl --socket "$W/ctl.sock" events tail --json >"$W/events" 2>"$W/events.err" &
events=$!
track "$events"
timeout 120 ./syte-ctl --socket "$W/ctl.sock" alerts tail --json >"$W/alerts" 2>"$W/alerts.err" &
alerts=$!
track "$alerts"
wait_for is control.subscribers 2

echo '--- nothing to raise'
for root in "$SYSTEM" "$CRON"; do
	note >>"$root/syte-fa-old.d/nested"
	note >"$root/syte-fa-old.d/staged"
	mv -f "$root/syte-fa-old.d/staged" "$root/syte-fa-old.d/nested"
	mkdir "$root/syte-fa-new.d"
	note >"$root/syte-fa-new.d/nested"
	rm "$root/syte-fa-new.d/nested"
	cat "$root/syte-fa-read" >/dev/null
	chmod 0644 "$root/syte-fa-mode"
	for name in old.d new.d read; do absent "$root/syte-fa-$name"; done
	absent "$root/syte-fa-mode" file.attr_change
done
note >/etc/syte-fa-outside
absent /etc/syte-fa-outside

echo '--- packaged scenarios'
for rule in LNX-PERSIST-0001 LNX-PERSIST-0002; do
	path=$(sh "$rule.sh" --in-disposable-vm) || fail "$rule.sh"
	expect "$rule" "${path#path=}" file.create - -
done

path=$(sh LNX-PERSIST-0003.sh --in-disposable-vm) || fail 'LNX-PERSIST-0003.sh'
[ "$path" = path=/etc/ld.so.preload ] || fail 'wrong preload path'
expect LNX-PERSIST-0003 /etc/ld.so.preload file.create - 6
expect LNX-PERSIST-0001 "$CRON/syte-preload-stage" file.create - 3
absent /etc/ld.so.preload.syte-test
for path in /etc/ld.so.preload /etc/ld.so.preload.syte-test "$CRON/syte-preload-stage"; do
	[ ! -e "$path" ] && [ ! -L "$path" ] || fail "leftover fixture: $path"
done

echo '--- one change per file'
for rule in LNX-PERSIST-0002 LNX-PERSIST-0001; do
	root=$SYSTEM
	[ "$rule" = LNX-PERSIST-0002 ] || root=$CRON
	note >"$root/syte-fa-create"
	expect "$rule" "$root/syte-fa-create" file.create - 2
	note >>"$root/syte-fa-write"
	expect "$rule" "$root/syte-fa-write" file.write_close - 1
	staged=/etc/syte-fa-staged-$rule
	note >"$staged"
	mv -f "$staged" "$root/syte-fa-replace"
	if [ "$pairs" = 1 ]; then
		expect "$rule" "$root/syte-fa-replace" file.rename_to "$staged" 1
	else
		expect "$rule" "$root/syte-fa-replace" file.create - 1
	fi
	absent "$staged"
	rm "$root/syte-fa-delete"
	expect "$rule" "$root/syte-fa-delete" file.delete - 1
done
# The last change is delivered last, through the sensor, the store and both
# streams, so nothing before it is still on its way.
last=$CRON/syte-fa-delete
arrived() {
	list "$W/list"
	grep -qF "\"$last\"" "$W/list" && grep -qF "\"$last\"" "$W/alerts" && grep -qF "\"$last\"" "$W/events"
}
wait_for arrived
show_all "$W/list" "$W/show"
(cd "$W" && python3 check.py expected absent "$pairs") || fail 'stored alerts'

ctl status >"$W/status" || fail 'ctl status'
for name in sensor.file.lost.overflow sensor.file.records.malformed sensor.file.records.unmatched \
	queue.evicted queue.refused control.events.lost control.alerts.lost alerts.failed alerts.store_failed \
	alerts.store_refused alerts.publish_failed alerts.update_failed alerts.update_refused; do
	[ "$(awk -v name="$name" '$1 == name { print $2 }' "$W/status")" = 0 ] || fail "$name not 0"
done
grep -E '^ *(sensor\.file\.|rules\.loaded|alerts\.(raised|merged|stored|published))' "$W/status"
stop
reap "$events" 4
reap "$alerts" 4
echo 'PASS no loss, clean stop'

echo '--- restart on the same store'
start
mkdir "$W/kept" || exit 1
show_all "$W/list" "$W/kept"
diff -r "$W/show" "$W/kept" || fail 'stored alerts changed across the restart'
stop
echo 'PASS every alert and cited event unchanged after a restart, clean stop'
