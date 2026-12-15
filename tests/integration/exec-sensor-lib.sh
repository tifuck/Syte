# Helpers of exec-sensor.sh (P1.3.1), sourced by the harness and by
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
