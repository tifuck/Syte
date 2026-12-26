#!/bin/sh
# P3.5: the pack rules LNX-C2-0001 and LNX-EXEC-0009 through the real agent
# and store. Loads eBPF as root in a disposable VM only. Needs python3
# with SQLite 3.37 or later in the guest. Artifacts and call: README.md, ioc-first-seen.sh.
#
#   sh ioc-first-seen.sh --in-disposable-vm <embedded object sha256>
#
# Only loopback addresses and copies of the guest's sleep are used. The
# 24-hour learning period is not waited for: between two runs the stopped
# agent's own baseline is moved 25 hours back in its database. The guest's
# clock is never set and the agent has no test hook.
set -eu
usage() {
	echo 'usage: sh ioc-first-seen.sh --in-disposable-vm <embedded object sha256>' >&2
	exit 2
}
fail() { echo "FAIL $*" >&2; exit 1; }
if [ "$#" != 2 ] || [ "$1" != --in-disposable-vm ]; then usage; fi
object=$2
[ "${#object}" = 64 ] || usage
case $object in *[!0-9a-f]*) usage ;; esac
[ "$(id -u)" = 0 ] || fail 'not root'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
[ -r /sys/kernel/btf/vmlinux ] || fail 'kernel BTF unreadable'
python3 -c 'import sqlite3, sys; sys.exit(sqlite3.sqlite_version_info < (3, 37))' ||
	fail 'python3 with SQLite 3.37 or later required (STRICT tables)'
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh

umask 077
art=$PWD
root=$(mktemp -d /tmp/ioc-first-seen.XXXXXXXX)
W=$root/work
cleanup() {
	rc=$?
	trap - EXIT
	trap '' HUP INT TERM
	set +e
	stop_all 6
	if [ "$rc" != 0 ]; then
		tail -n 25 "$W/agent.log" >&2
		grep -E 'first_seen|connect|ioc\.|alerts\.(raised|stored)' "$W/status" >&2
		cut -c1-400 "$W/alerts.json" >&2
	fi
	cd / || exit 1
	rm -rf "$root"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# scp preserves basenames only: rebuild the pack's directories. Only the
# scenarios are readable by the unprivileged user.
mkdir "$W" "$W/state" "$W/rules.d" "$W/pack" "$W/pack/behavior" "$W/pack/fim" "$W/pack/ioc" "$W/pack/yara" \
	"$W/learned" "$W/later"
install -m 0440 -g 65534 LNX-C2-0001.sh LNX-EXEC-0009.sh "$root/"
chgrp 65534 "$root"
chmod 0710 "$root"
install -m 0600 pack.manifest "$W/pack/"
awk '/^[0-9a-f]/ { print $3 }' pack.manifest >"$W/members"
while read -r member; do
	mkdir -p "$W/pack/${member%/*}"
	install -m 0600 "${member##*/}" "$W/pack/$member"
done <"$W/members"
cd "$W"
manifest=$(sha256sum pack/pack.manifest | cut -d' ' -f1)
for rule in pack/behavior/*/*.yaml; do
	grep -qx 'response: \[\]' "$rule" && grep -qx 'status: experimental' "$rule" || fail "not audit only: $rule"
done
cat >agent.toml <<EOF
[agent]
state_dir = "$W/state"
log_level = "info"
[control]
socket_path = "$W/ctl.sock"
[response]
mode = "audit"
[rules]
packaged_dir = "$W/pack"
local_dir = "$W/rules.d"
EOF

ctl() { timeout -k 1 5 "$art/syte-ctl" --socket "$W/ctl.sock" "$@"; }
value() {
	ctl status >status || fail 'ctl status'
	awk -v name="$1" '$1 == name {print $2; found = 1} END {exit !found}' status || fail "no counter $1"
}
wait_for() {
	n=0
	until "$@"; do
		n=$((n + 1))
		[ "$n" -lt 100 ] || fail "timeout: $*"
		sleep 0.1
	done
}
at_least() { [ "$(value "$1")" -ge "$2" ]; }
is() {
	got=$(value "$1")
	[ "$got" = "$2" ] || fail "$1: expected $2, got $got"
}
# count RULE [TEXT]: stored alerts of the rule, with TEXT in them.
count() {
	ctl alerts list --json >alerts.json || fail 'ctl alerts'
	grep -F "\"rule_id\":\"$1\"" alerts.json | grep -cF -- "${2-}" || :
}
has() { [ "$(count "$2" "$3")" -ge "$1" ]; }
exactly() {
	got=$(count "$2" "${3-}")
	[ "$got" = "$1" ] || fail "$2 ${3-}: expected $1 alerts, got $got"
}
# The alert of RULE with TEXT must hold every other argument.
holds() {
	line=$(grep -F "\"rule_id\":\"$1\"" alerts.json | grep -F -- "$2")
	shift 2
	for want in "$@"; do
		printf '%s\n' "$line" | grep -qF -- "$want" || fail "alert without $want"
	done
}
start() {
	: >agent.log
	"$art/syte-agent" --config "$W/agent.toml" >agent.log 2>&1 &
	agent=$!
	track "$agent"
	wait_for grep -qF 'agent ready' agent.log
	grep -qF "process sensor: exec-sensor object sha256 $object" agent.log || fail 'object mismatch'
	grep -qF "pack default version 10 (manifest SHA-256 $manifest, 10 rules)" agent.log || fail 'wrong pack'
	wait_for at_least sensor.process.attached 1
	wait_for at_least sensor.process.connect.attached 1
	is rules.pack_refusals 0
	is ioc.local_skipped 0
}
stop() {
	sleep 2
	ctl status >status || fail 'ctl status'
	process_status status || fail 'coverage or losses'
	for name in sensor.process.connect.lost.ring sensor.process.connect.lost.unreadable \
		alerts.failed alerts.store_failed alerts.first_seen_failed alerts.first_seen_saturated; do
		is "$name" 0
	done
	kill -TERM "$agent"
	wait_for done_or_zombie "$agent"
	code=0
	wait "$agent" || code=$?
	untrack "$agent"
	[ "$code" = 0 ] || fail "agent exited $code"
}
scenario() {
	(
		cd / || exit 1
		exec setpriv --reuid=65534 --regid=65534 --clear-groups sh "$root/$1.sh" --in-disposable-vm
	) >report || fail "$1 failed"
	cat report
}
novel() {
	scenario LNX-EXEC-0009
	program=$(sed -n 's/^program=//p' report)
	[ -n "$program" ] && [ ! -e "$program" ] && [ ! -e "${program%/*}" ] || fail 'scenario not cleaned up'
}
# Two connects per scenario, seen by the agent before the alerts are counted.
connects() {
	before=$(value sensor.process.connect.records.accepted)
	scenario LNX-C2-0001
	client=$(sed -n 's/^pid=//p' report)
	wait_for at_least sensor.process.connect.records.accepted $((before + 2))
	sleep 1
}

uname -r
sha256sum "$art/syte-agent" "$art/syte-ctl" pack/pack.manifest
for dir in learned later; do cp "$(readlink -f /usr/bin/sleep)" "$dir/sleep"; done

# 1. No list, then a list, then none again. The baseline is learned meanwhile.
start
is ioc.ip 0
connects
exactly 0 LNX-C2-0001
echo 'PASS without an IP list the connects raise nothing'
reload() {
	reloads=$(value config.reloads)
	kill -HUP "$agent"
	wait_for at_least config.reloads $((reloads + 1))
}
printf '#ioc-list 1\n#type: ip\n#id: local-guest\n#source: in-house\n#license: MIT OR Apache-2.0\n\n127.0.0.2\n' \
	>rules.d/local-guest.ioc.txt
reload
is ioc.ip 1
connects
wait_for has 1 LNX-C2-0001 '127.0.0.2:9'
exactly 1 LNX-C2-0001
exactly 0 LNX-C2-0001 '127.0.0.1:9'
holds LNX-C2-0001 '127.0.0.2:9' "\"pid\":$client," '"severity":"high"' '"confidence":"medium"' '"category":"malware"'
echo 'PASS a refused connect to the listed address raises one alert, the unlisted address none'
rm rules.d/local-guest.ioc.txt
reload
is ioc.ip 0
connects
exactly 1 LNX-C2-0001
echo 'PASS no alert once the list is removed'

learned/sleep 1
novel
learnt() { [ "$(value alerts.first_seen_learning)" = 1 ] && at_least alerts.first_seen_paths 3; }
wait_for learnt
is alerts.first_seen_new 0
exactly 0 LNX-EXEC-0009
stop
echo 'PASS new paths raise nothing while learning'

# 2. Age the baseline the agent has written.
cat >age.py <<'EOF'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
back = 25 * 3600 * 10**9
with db:
    n = db.execute("UPDATE first_seen SET first_seen_ns = first_seen_ns - ?, "
                   "last_seen_ns = last_seen_ns - ? WHERE kind = 'exe_path'", (back, back)).rowcount
paths = {bytes(p): bool(l) for p, l in
         db.execute("SELECT CAST(subject AS BLOB), learned FROM first_seen WHERE kind = 'exe_path'")}
db.close()
assert paths.get(sys.argv[2].encode()) is True, 'learned path missing'
assert sys.argv[3].encode() not in paths, 'later path known'
assert all(paths.values()), 'not a learning baseline'
print('aged', n, 'paths')
EOF
python3 age.py state/store.db "$W/learned/sleep" "$W/later/sleep"
start
# Events are consumed in order: the later path's alert shows that the known
# one before it has been evaluated.
learned/sleep 1
later/sleep 1
wait_for has 1 LNX-EXEC-0009 "\"$W/later/sleep\""
is alerts.first_seen_learning 0
novel
first=$program
wait_for has 1 LNX-EXEC-0009 "\"$first\""
later/sleep 1
sleep 2
for path in "$W/later/sleep" "$first"; do exactly 1 LNX-EXEC-0009 "\"$path\""; done
exactly 0 LNX-EXEC-0009 "\"$W/learned/sleep\""
holds LNX-EXEC-0009 "\"$first\"" '"severity":"low"' '"confidence":"low"' '"category":"anomaly"'
stop
echo 'PASS after learning a new path raises one alert for two runs, a learned path none'

# 3. The store decides across a restart too.
start
later/sleep 1
novel
wait_for has 1 LNX-EXEC-0009 "\"$program\""
sleep 2
exactly 1 LNX-EXEC-0009 "\"$program\""
exactly 1 LNX-EXEC-0009 "\"$W/later/sleep\""
exactly 1 LNX-EXEC-0009 "\"$first\""
exactly 1 LNX-C2-0001
stop
echo 'PASS a restart repeats nothing and still raises a new path'
if grep -vE '"rule_id":"LNX-(EXEC-0009|C2-0001)"' alerts.json | cut -c1-300 | grep .; then fail 'alert of another rule'; fi
echo "PASS no alert of another rule, $(grep -c '"rule_id":"LNX-EXEC-0009"' alerts.json) LNX-EXEC-0009 alerts with the guest's own programs"
