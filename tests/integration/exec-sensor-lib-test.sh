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

line process.exec 800 8000 400 9000 '' '"argv":["/bin/true","mark"]' >>"$f"
line process.exec 800 8100 400 4000 '' '"argv":["/bin/true","other"]' >>"$f"
label="reused pid: marker and parent start on different events"
ok not marked_exec "$f" 800 400 4000 mark
label="reused pid: marker and parent key on the same later event"
ok marked_exec "$f" 800 400 4000 other

label="exe verdicts: equal, absent, wrong"
ok eq "$(exe_verdict /usr/bin/sleep /usr/bin/sleep) $(exe_verdict '' /usr/bin/sleep) $(exe_verdict /usr/bin/dash /usr/bin/sleep)" "PASS GAP FAIL"

# Shell 100 launches helper 200, which joins thread 201, then runs 300.
# The guest checks the same trace before and after releasing the helper.
script=$(key_text 100 1000)
helper=$(key_text 200 2000)
child=$(key_text 300 3000)
trace() { lifecycle_trace "$f" mark "$script" "$helper" 201 "$child" 0 "$@"; }
final() { trace 37 400; }
# Fork and exit have only keys, no snapshots.
fork() { printf '{"body":{"kind":"process.fork","proc":{"key":%s},"payload":{"child":%s}}}\n' "$1" "$2"; }
death() { printf '{"body":{"kind":"process.exit","proc":{"key":%s},"payload":{"code":%s}}}\n' "$1" "$2"; }
{
	fork "$script" "$helper"
	line process.exec 200 2000 100 1000 '' '"argv":["./exec_lifecycle","mark","release"]'
	# Unrelated exec: worker tid only as a parent and child pid in argv.
	line process.exec 600 6000 201 2000 '' '"argv":["x","300"]'
	fork "$helper" "$child"
	line process.exec 300 3000 200 2000 '' '"argv":["/bin/true","mark"]'
	death "$child" 0
} >"$f"
label="ordered child trace with helper alive"
ok trace
label="missing helper exit and drain"
ok not final
death "$helper" 37 >>"$f"
label="early helper death"
ok not trace
line process.exec 400 4000 100 1000 '' '"argv":["/bin/true","mark-drain"]' >>"$f"
label="complete trace, one helper death then drain"
ok final
cp "$f" "$dir/good"
reject() {
	label=$1
	sed "$2" "$dir/good" >"$f"
	ok not final
}
reject 'reused creator pid in fork' '4s/2000/9000/'
reject 'reused child pid in fork' '4s/3000/9000/'
reject 'reused child pid in exit' '6s/3000/9000/'
reject 'wrong parent key in exec' '5s/2000/9000/'
reject 'child exec before fork' '4h;4d;5G'
reject 'child exit before exec' '5h;5d;6G'
reject 'wrong child marker' '5s/mark/other/'
reject 'wrong child code' '6s/"code":0/"code":9/'
reject 'wrong helper code' '7s/37/0/'
reject 'duplicate helper death' '7p'
reject 'drain before helper death' '7h;7d;8G'
reject 'wrong drain marker' '8s/drain/canary/'
worker=$(key_text 201 2000)
for event in "$(fork "$helper" "$worker")" "$(death "$worker" 0)"; do
	label="worker lifecycle event"
	printf '%s\n' "$event" >"$f"
	cat "$dir/good" >>"$f"
	ok not final
done

counts() {
	printf 'sensor.process.fork.records.accepted %s\nsensor.process.exit.records.accepted %s\n' "$1" "$2"
	printf 'sensor.process.fork.records.threads %s\nsensor.process.exit.records.threads %s\n' "$3" "$4"
}
counts 9 9 3 3 >"$dir/before"
counts 11 11 4 4 >"$dir/after"
label="accepted and thread deltas from nonzero baseline"
ok lifecycle_deltas "$dir/before" "$dir/after"
counts 11 11 4 3 >"$dir/after"
label="stale thread count"
ok not lifecycle_deltas "$dir/before" "$dir/after"
counts 10 11 4 4 >"$dir/after"
label="insufficient accepted forks"
ok not lifecycle_deltas "$dir/before" "$dir/after"

{
	echo 'process 9 0 9 0'
	for p in sensor.process sensor.process.fork sensor.process.exit; do
		echo "$p.attached 1"
		for name in records.malformed records.no_key lost.ring shutdown.detach_failed; do
			echo "$p.$name 0"
		done
	done
	for name in fork.attach_failed exit.attach_failed lost.assembly records.unknown_kind \
		exit.last_thread_unknown count_read_failed shutdown.backlog_unknown; do
		echo "sensor.process.$name 0"
	done
	for name in queue.refused queue.evicted control.events.lost control.subscribers.too_slow; do
		echo "$name 0"
	done
} >"$dir/status"
label="all hooks attached without losses"
ok process_status "$dir/status"
clean_status() { process_status "$f" >/dev/null; }
for change in '/fork.attached/d' '/exit.attached/s/1$/0/' '/exit.lost.ring/s/0$/1/' \
	'/count_read_failed/s/0$/1/' '/^process /s/0$/1/' '/control.events.lost/s/0$/1/'; do
	label="bad process status: $change"
	sed "$change" "$dir/status" >"$f"
	ok not clean_status
done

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
