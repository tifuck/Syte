# Helpers of the process sensor harnesses (P1.3.1, P1.3.2) and
# exec-sensor-lib-test.sh: text functions over the agent's event lines
# (`antimalware-ctl events tail --json`), without side effects, and the
# child bookkeeping of the harness (track, reap). POSIX sh.
#
# Wire form (crates/common, event.rs): an event line holds, in this order,
#   ..."kind":"<kind>","proc":{"key":{"pid":P,"start_ns":"S"},"snapshot":{..}},"payload":{..}}}
# so the subject's key directly follows the kind, and a parent key or any
# other number elsewhere in the line never matches a subject.

# subject KIND PID [START_NS]: the text that starts an event of KIND whose
# subject is PID (and, when given, that start time). Use with grep -F.
subject() {
	if [ $# -ge 3 ]; then
		printf '"kind":"%s","proc":{"key":{"pid":%s,"start_ns":"%s"}' "$1" "$2" "$3"
	else
		printf '"kind":"%s","proc":{"key":{"pid":%s,"start_ns":"' "$1" "$2"
	fi
}

# key_text PID START_NS: a process key as the wire writes it.
key_text() {
	printf '{"pid":%s,"start_ns":"%s"}' "$1" "$2"
}

# exec_events FILE PID [START_NS]: the process.exec lines of FILE whose
# subject is that process, in file order.
exec_events() {
	_es_file=$1
	shift
	grep -F "$(subject process.exec "$@")" "$_es_file"
}

# snapshot_of LINE: the subject's snapshot object body, without braces.
snapshot_of() {
	printf '%s\n' "$1" | sed -n 's/.*"snapshot":{\(.*\)},"payload":.*/\1/p'
}

# payload_of LINE: the payload object body, without braces.
payload_of() {
	printf '%s\n' "$1" | sed -n 's/.*,"payload":{\(.*\)}}}$/\1/p'
}

# text_field TEXT NAME: the string value of "NAME":"..." in TEXT, or
# nothing (absent, or not a plain string).
text_field() {
	printf '%s\n' "$1" | sed -n "s/^\\(.*,\\)\\{0,1\\}\"$2\":\"\\([^\"]*\\)\".*/\\2/p" | head -n 1
}

# has_parent LINE PPID PSTART: whether the subject's snapshot names that
# parent key.
has_parent() {
	case $(snapshot_of "$1") in
	*"\"parent\":$(key_text "$2" "$3")"*) return 0 ;;
	*) return 1 ;;
	esac
}

# argv_starts LINE ARG...: whether the payload's argv begins with these
# arguments (complete or cut list form).
argv_starts() {
	_es_line=$1
	shift
	_es_want=
	for _es_arg in "$@"; do
		_es_want="$_es_want\"$_es_arg\","
	done
	case $(payload_of "$_es_line") in
	"\"argv\":[$_es_want"* | "\"argv\":{\"items\":[$_es_want"*) return 0 ;;
	*) ;;
	esac
	# The whole list, when the last argument closes it.
	case $(payload_of "$_es_line") in
	"\"argv\":[${_es_want%,}]"* | "\"argv\":{\"items\":[${_es_want%,}]"*) return 0 ;;
	*) return 1 ;;
	esac
}

# marked_exec FILE PID PPID PSTART MARKER: the pid may be reused, so
# require the parent key and marked /bin/true argv on the same event.
marked_exec() {
	exec_events "$1" "$2" | (
		while IFS= read -r _es_event; do
			has_parent "$_es_event" "$3" "$4" && argv_starts "$_es_event" /bin/true "$5" && exit 0
		done
		exit 1
	)
}

# exe_verdict GOT EXPECTED: PASS when the event's exe path GOT equals the
# trusted EXPECTED, GAP when it is absent (enrichment left it out, a
# documented limit), FAIL for any other path (wrong attribution).
exe_verdict() {
	if [ -z "$1" ]; then
		echo GAP
	elif [ "$1" = "$2" ]; then
		echo PASS
	else
		echo FAIL
	fi
}

# lifecycle_trace FILE MARKER SHELL_KEY HELPER_KEY TID CHILD_KEY CHILD_CODE
#                 [HELPER_CODE DRAIN_PID]
# Keys come from key_text and /proc, not the stream. Select by pid (so a
# wrong start, duplicate or early death fails), then verify full keys and
# order. Before release the trace must stop at the short-lived child exit.
# Afterwards require the helper exit and the final marked exec, in order.
lifecycle_trace() {
	awk -v run="$2" -v shell="$3" -v helper="$4" -v tid="$5" -v child="$6" \
		-v code="$7" -v result="${8-}" -v drain="${9-}" '
	function pid_prefix(key) { sub(/"start_ns".*/, "", key); return key }
	function subject(kind, key) {
		return index($0, "\"kind\":\"process." kind "\",\"proc\":{\"key\":" key)
	}
	function forked(key) { return index($0, ",\"payload\":{\"child\":" key) }
	function image(key, parent, file, mark) {
		return subject("exec", key) && index($0, "\"parent\":" parent) && \
			index($0, ",\"payload\":{\"argv\":[\"" file "\",\"" mark "\"")
	}
	function death(key, status) {
		return subject("exit", key) && index($0, ",\"payload\":{\"code\":" status "}}}")
	}
	function step(n, valid) { if (++seen != n || !valid) bad = 1 }
	BEGIN {
		h = pid_prefix(helper); c = pid_prefix(child)
		worker = "{\"pid\":" tid ","; barrier = "{\"pid\":" drain ","
	}
	forked(worker) || subject("fork", worker) || subject("exec", worker) || subject("exit", worker) { bad = 1 }
	forked(h) { step(1, subject("fork", shell) && forked(helper)) }
	subject("exec", h) { step(2, image(helper, shell, "./exec_lifecycle", run)) }
	forked(c) || subject("fork", h) { step(3, subject("fork", helper) && forked(child)) }
	subject("exec", c) { step(4, image(child, helper, "/bin/true", run)) }
	subject("exit", c) { step(5, death(child, code)) }
	subject("exit", h) { step(6, death(helper, result)) }
	drain != "" && subject("exec", barrier) { step(7, image(barrier, shell, "/bin/true", run "-drain")) }
	END { exit (bad || seen != (drain == "" ? 5 : 7)) }
	' "$1"
}

# process_status FILE: full process coverage and no observed loss, including
# reader rejects, kernel counts, pipeline pressure and subscriber drops.
process_status() {
	awk '
	function check(name, want) {
		if (!(name in value) || value[name] != want) {
			print name, "expected", want, "got", (name in value ? value[name] : "missing")
			bad = 1
		}
	}
	{ value[$1] = $2 }
	$1 == "process" { value["process.dropped"] = $5 }
	END {
		prefix[0] = ""; prefix[1] = "fork."; prefix[2] = "exit."
		for (i = 0; i < 3; i++) {
			p = "sensor.process." prefix[i]
			check(p "attached", 1)
			if (i) check(p "attach_failed", 0)
			check(p "records.malformed", 0)
			check(p "records.no_key", 0)
			check(p "lost.ring", 0)
			check(p "shutdown.detach_failed", 0)
		}
		check("sensor.process.lost.assembly", 0)
		check("sensor.process.records.unknown_kind", 0)
		check("sensor.process.exit.last_thread_unknown", 0)
		check("sensor.process.count_read_failed", 0)
		check("sensor.process.shutdown.backlog_unknown", 0)
		check("process.dropped", 0)
		check("queue.refused", 0)
		check("queue.evicted", 0)
		check("control.events.lost", 0)
		check("control.subscribers.too_slow", 0)
		exit bad
	}' "$1"
}

# lifecycle_deltas BEFORE AFTER: at least two processes and one filtered
# thread in both directions. The counts include guest background activity.
lifecycle_deltas() {
	awk '
	FILENAME == ARGV[1] { before[$1] = $2; next }
	{ after[$1] = $2 }
	function grew(name, minimum) {
		return before[name] ~ /^[0-9]+$/ && after[name] ~ /^[0-9]+$/ && after[name] - before[name] >= minimum
	}
	END {
		exit !(grew("sensor.process.fork.records.accepted", 2) && grew("sensor.process.exit.records.accepted", 2) &&
			grew("sensor.process.fork.records.threads", 1) && grew("sensor.process.exit.records.threads", 1))
	}' "$1" "$2"
}

# Child bookkeeping. Only children of this shell that it has not reaped
# yet are in CHILDREN: an unreaped child keeps its pid (a zombie at
# worst), so a signal to a tracked pid can never reach another process.
# A pid leaves the list in the same step that reaps it.
CHILDREN=

# track PID: records a background child right after it started.
track() { CHILDREN="$CHILDREN $1"; }

# untrack PID: drops PID from CHILDREN.
untrack() {
	_es_rest=
	for _es_p in $CHILDREN; do
		[ "$_es_p" = "$1" ] || _es_rest="$_es_rest $_es_p"
	done
	CHILDREN=$_es_rest
}

# done_or_zombie PID: whether the child has ended (gone, or a zombie that
# waits for this shell), so that wait returns at once.
done_or_zombie() {
	[ ! -e "/proc/$1/stat" ] && return 0
	case $(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f1) in
	Z | X | '') return 0 ;;
	*) return 1 ;;
	esac
}

# reap PID SECONDS: waits at most SECONDS for a tracked child to end, then
# kills it (still unreaped, so still this child), reaps it and untracks
# it. No helper process races the reap.
reap() {
	_es_n=$(($2 * 4))
	while [ "$_es_n" -gt 0 ] && ! done_or_zombie "$1"; do
		sleep 0.25
		_es_n=$((_es_n - 1))
	done
	if ! done_or_zombie "$1"; then
		kill -KILL "$1" 2>/dev/null
		echo "pid $1 did not end in $2 s; killed"
	fi
	wait "$1" 2>/dev/null
	untrack "$1"
}

# stop_all SECONDS: asks every tracked child to stop (SIGTERM), then reaps
# each within SECONDS.
stop_all() {
	for _es_p in $CHILDREN; do
		kill -TERM "$_es_p" 2>/dev/null
	done
	for _es_p in $CHILDREN; do
		reap "$_es_p" "$1"
	done
}
