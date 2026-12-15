#!/bin/sh
# Tests the agent's release guard (crates/agent/build.rs, P1.3.1): with
# the `require-exec-sensor` feature a build needs the exec-sensor object and
# its matching SHA-256, and refuses `test-hooks`. Runs `cargo check` on the
# agent package only; never runs the agent.
#
#   sh scripts/tests/exec-sensor-guard-test.sh [<object> <its sha256>]
#
# Without arguments only the cases that need no object run. Prints one
# line per case with its exit status; exits 1 if any case went the wrong
# way. Uses CARGO_TARGET_DIR as set (AGENTS.md section 10).
set -u

OBJ=${1-}
SHA=${2-}
fails=0

# check EXPECT LABEL [VAR=VALUE...] -- [cargo feature args...]
check() {
	expect=$1 label=$2
	shift 2
	set -- env -u ANTIMALWARE_EXEC_SENSOR_OBJECT -u ANTIMALWARE_EXEC_SENSOR_SHA256 "$@"
	out=$("$@" 2>&1)
	rc=$?
	if { [ "$expect" = pass ] && [ "$rc" -eq 0 ]; } || { [ "$expect" = fail ] && [ "$rc" -ne 0 ]; }; then
		printf 'PASS %s (exit %s)\n' "$label" "$rc"
	else
		printf 'FAIL %s (exit %s, expected %s)\n' "$label" "$rc" "$expect"
		printf '%s\n' "$out" | grep -E '^ *Error: |^error' | head -n 3 | sed 's/^/    /'
		fails=$((fails + 1))
	fi
}

CHECK="cargo check --locked --offline -p antimalware-agent"
OBJ_VAR=ANTIMALWARE_EXEC_SENSOR_OBJECT
SHA_VAR=ANTIMALWARE_EXEC_SENSOR_SHA256
ZERO=0000000000000000000000000000000000000000000000000000000000000000

# shellcheck disable=SC2086 # CHECK is a command line split on purpose.
{
	check pass "development build, no object" $CHECK
	check fail "required, no object" $CHECK --features require-exec-sensor
	check fail "required, digest only" "$SHA_VAR=$ZERO" $CHECK --features require-exec-sensor
	# The package-qualified form once named the self dev-dependency and
	# enabled nothing (P1.3.1); it must reach the guard too.
	check fail "required (qualified), no object" $CHECK --features antimalware-agent/require-exec-sensor
	if [ -n "$OBJ" ] && [ -n "$SHA" ]; then
		check fail "required, object only" "$OBJ_VAR=$OBJ" $CHECK --features require-exec-sensor
		check fail "required, wrong digest" "$OBJ_VAR=$OBJ" "$SHA_VAR=$ZERO" \
			$CHECK --features require-exec-sensor
		check pass "required, verified object" "$OBJ_VAR=$OBJ" "$SHA_VAR=$SHA" \
			$CHECK --features require-exec-sensor
		check pass "required (qualified), verified object" "$OBJ_VAR=$OBJ" "$SHA_VAR=$SHA" \
			$CHECK --features antimalware-agent/require-exec-sensor
		check fail "required, absent again after a valid build" $CHECK --features require-exec-sensor
		check fail "required with test-hooks" "$OBJ_VAR=$OBJ" "$SHA_VAR=$SHA" \
			$CHECK --features require-exec-sensor,test-hooks
	else
		echo "skip: object cases (pass <object> <sha256> to run them)"
	fi
}
echo "--- $fails case(s) failed"
[ "$fails" -eq 0 ]
