#!/bin/sh
# Tests the matching helpers of exec-sensor.sh (exec-sensor-lib.sh) on
# hand-written event lines: no agent, no root, no kernel, safe anywhere.
#
#   sh tests/integration/exec-sensor-lib-test.sh
#
# Prints PASS or FAIL per case; exits 1 if any failed.
set -u
here=$(dirname "$0")
# shellcheck source=tests/integration/exec-sensor-lib.sh
. "$here/exec-sensor-lib.sh"

fails=0
ok() {
	if "$@"; then
		printf 'PASS %s\n' "$label"
	else
		printf 'FAIL %s\n' "$label"
		fails=$((fails + 1))
	fi
}
not() { ! "$@"; }
# done_or_zombie_live PID: whether PID is still a live process.
done_or_zombie_live() { [ -e "/proc/$1/stat" ] && ! done_or_zombie "$1"; }
eq() { [ "$1" = "$2" ]; }

# line KIND PID START PARENT_PID PARENT_START SNAPSHOT_EXTRA PAYLOAD
line() {
	printf '{"v":1,"type":"event","body":{"event_id":"7","boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","host_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","ts_mono_ns":"1","ts_wall":"2","kind":"%s","proc":{"key":{"pid":%s,"start_ns":"%s"},"snapshot":{"parent":{"pid":%s,"start_ns":"%s"}%s}},"payload":{%s}}}\n' \
		"$1" "$2" "$3" "$4" "$5" "$6" "$7"
}

dir=$(mktemp -d) || exit 1
trap 'rm -rf "$dir"' EXIT
f=$dir/events.jsonl
{
	# The process of interest: pid 500, a child of 400.
	line process.exec 500 5000 400 4000 ',"name":"sleep","exe":"/usr/bin/sleep"' '"argv":["/bin/sleep","57"]'
	# Misleading: pid 500 only as the parent of another process.
	line process.exec 600 6000 500 5000 ',"name":"x","exe":"/usr/bin/x"' '"argv":["x","500"]'
	# Same subject, another kind.
	line process.exit 500 5000 400 4000 '' '"code":0'
	# A reused pid: same pid, another start.
	line process.exec 500 9000 400 4000 ',"name":"y"' '"argv":["y"]'
	# A cut argument list with a marker first.
	line process.exec 700 7000 400 4000 ',"name":"true"' '"argv":{"items":["/bin/true","mark-1","aaa"],"truncated":true}'
} >"$f"

label="exact key finds one exec line"
ok eq "$(exec_events "$f" 500 5000 | wc -l | tr -d ' ')" 1
label="a pid that is only a parent elsewhere is not a subject"
ok not exec_events "$f" 600 5000
label="pid without start: exec lines of that subject pid only"
ok eq "$(exec_events "$f" 500 | wc -l | tr -d ' ')" 2
label="another kind with the same key is not an exec"
ok not exec_events "$f" 500 1234

l=$(exec_events "$f" 500 5000)
label="known parent key"
ok has_parent "$l" 400 4000
label="a wrong parent start is refused"
ok not has_parent "$l" 400 4001
label="a misleading parent pid (the subject's own) is refused"
ok not has_parent "$(exec_events "$f" 600 6000)" 400 4000
label="exe and name from the snapshot"
ok eq "$(text_field "$(snapshot_of "$l")" exe)/$(text_field "$(snapshot_of "$l")" name)" "/usr/bin/sleep/sleep"
label="no exe gives nothing"
ok eq "$(text_field "$(snapshot_of "$(exec_events "$f" 500 9000)")" exe)" ""
label="argv exact"
ok argv_starts "$l" /bin/sleep 57
label="argv with another value is refused"
ok not argv_starts "$l" /bin/sleep 58
cut=$(exec_events "$f" 700 7000)
label="marker inside a cut argument list"
ok argv_starts "$cut" /bin/true mark-1
label="another marker is refused"
ok not argv_starts "$cut" /bin/true mark-2
label="cut flag present"
ok eq "$(payload_of "$cut" | grep -c '"truncated":true}$')" 1

label="exe verdicts: equal, absent, wrong"
ok eq "$(exe_verdict /usr/bin/sleep /usr/bin/sleep) $(exe_verdict '' /usr/bin/sleep) $(exe_verdict /usr/bin/dash /usr/bin/sleep)" "PASS GAP FAIL"

# Child bookkeeping, with benign sleep children only.
CHILDREN=
sleep 30 &
long=$!
track "$long"
sleep 0 &
short=$!
track "$short"
reap "$short" 5
label="a reaped child leaves the list at once"
ok eq "$(echo $CHILDREN)" "$long"
stop_all 2 >/dev/null
label="stop_all stops and reaps the live child and leaves the list empty"
ok eq "[$(echo $CHILDREN)]" "[]"
sleep 30 &
hung=$!
track "$hung"
t0=$(date +%s)
reap "$hung" 1 >/dev/null
label="reap kills a child that outlives its bound, within the bound"
ok eq "$(( $(date +%s) - t0 <= 3 ))[$(echo $CHILDREN)]" "1[]"
label="the killed child is gone"
ok not done_or_zombie_live "$hung"

echo "--- $fails case(s) failed"
[ "$fails" -eq 0 ]
