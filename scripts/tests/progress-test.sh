#!/bin/sh
# Legacy progress workflow regression tests (ADR-0024).
#
# Usage: sh scripts/tests/progress-test.sh
#
# Builds throwaway repositories under mktemp -d with a minimal TRACKER.md and
# the legacy task template and hygiene check, then runs the original
# progress.sh in them, from the main checkout and from linked worktrees.
# Fake findings are generated at runtime from parts. Prints PASS or FAIL per
# case; exits 1 on any failure.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
script=$here/fixtures/progress.sh
hygiene=$here/../check-hygiene.sh
template=$here/fixtures/progress-template.md
# shellcheck disable=SC2015 # fail unless all three files exist
[ -f "$script" ] && [ -f "$hygiene" ] && [ -f "$template" ] || {
	echo "progress-test: scripts or task template not found from $here" >&2
	exit 2
}

# Isolate from the caller's git config and environment.
GIT_CONFIG_GLOBAL=/dev/null
GIT_CONFIG_NOSYSTEM=1
PROGRESS_AGENT=agent:test
PROGRESS_LOCK_TIMEOUT=60
export GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM PROGRESS_AGENT PROGRESS_LOCK_TIMEOUT
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 2' HUP INT TERM

# A fake dev-machine path; the marker zqx must never show up in the output.
home_path="/ho""me/zqxdoe/projects/x"
today=$(date -u +%Y-%m-%d)
tracker=docs/progress/TRACKER.md

fails=0
n=0

g() {
	git -C "$repo" "$@"
}

# Creates $repo: a fresh repository on main with one commit.
new_repo() {
	n=$((n + 1))
	repo=$tmp/r$n
	git init -q -b main "$repo"
	g config user.name test
	g config user.email test@example.com
	g config commit.gpgsign false
	mkdir -p "$repo/scripts" "$repo/docs/progress/tasks"
	cp "$hygiene" "$repo/scripts/check-hygiene.sh"
	cp "$template" "$repo/docs/progress/tasks/_TEMPLATE.md"
	echo "# test" >"$repo/README.md"
	echo "# Open questions" >"$repo/docs/progress/OPEN-QUESTIONS.md"
	{
		echo "# Tracker"
		echo
		echo "- [x] P1.1.1 Done task. → [task](tasks/P1.1.1.md) (done 2026-01-01)"
		echo "- [ ] P1.1.2 Open task. Needs: P1.1.1."
		echo "- [ ] P1.1.3 Waits for P1.1.2. Needs: P1.1.1, P1.1.2."
		echo "- [ ] P1.1.4 No needs."
		i=1
		while [ "$i" -le 9 ]; do
			echo "- [ ] P2.1.$i Parallel task $i."
			i=$((i + 1))
		done
	} >"$repo/$tracker"
	g add README.md scripts docs
	g commit -q -m init
}

# run_in DIR STDIN ARGS...: runs progress.sh in DIR; output in $tmp/out,
# exit status in $got.
run_in() {
	rdir=$1 rin=$2
	shift 2
	got=0
	(cd "$rdir" && sh "$script" "$@") <"$rin" >"$tmp/out" 2>&1 || got=$?
}

pv() {
	run_in "$repo" /dev/null "$@"
}

pv_in() {
	pin=$1
	shift
	run_in "$repo" "$pin" "$@"
}

# Setup steps must succeed; a failure counts as a failed case.
setup_ok() {
	[ "$got" -eq 0 ] && return 0
	echo "FAIL setup: $*"
	sed 's/^/    /' "$tmp/out"
	fails=$((fails + 1))
}

# Case assertions collect reasons in $bad; finish prints PASS or FAIL.
start() {
	case_name=$1
	bad=
}

want_exit() {
	[ "$got" -eq "$1" ] || bad="$bad; exit $got, want $1"
}

want_out() {
	grep -qF -e "$1" "$tmp/out" || bad="$bad; output lacks \"$1\""
}

want_line() {
	g show "HEAD:$1" 2>/dev/null | grep -qxF -e "$2" ||
		bad="$bad; HEAD:$1 lacks line \"$2\""
}

no_line() {
	! g show "HEAD:$1" 2>/dev/null | grep -qF -e "$2" ||
		bad="$bad; HEAD:$1 has \"$2\""
}

want_has() {
	g show "HEAD:$1" 2>/dev/null | grep -qF -e "$2" ||
		bad="$bad; HEAD:$1 lacks \"$2\""
}

want_subject() {
	[ "$(g log -1 --format=%s)" = "$1" ] ||
		bad="$bad; subject \"$(g log -1 --format=%s)\", want \"$1\""
}

want_files() {
	g diff-tree --no-commit-id --name-only -r HEAD | sort >"$tmp/got"
	printf '%s\n' "$@" | sort >"$tmp/want"
	cmp -s "$tmp/got" "$tmp/want" ||
		bad="$bad; commit changes: $(tr '\n' ' ' <"$tmp/got")"
}

want_head() {
	[ "$(g rev-parse HEAD)" = "$1" ] || bad="$bad; HEAD moved"
}

want_clean() {
	[ -z "$(g status --short)" ] ||
		bad="$bad; status: $(g status --short | tr '\n' ' ')"
}

finish() {
	if grep -q zqx "$tmp/out"; then
		bad="$bad; output shows a fake finding"
	fi
	if [ -z "$bad" ]; then
		echo "PASS $case_name"
	else
		echo "FAIL $case_name ($bad)"
		sed 's/^/    /' "$tmp/out"
		fails=$((fails + 1))
	fi
}

# claim ID: claims ID with two work steps on branch feat/ID-x.
claim() {
	printf 'Goal of %s.\n\nAcceptance: it works.\n' "$1" >"$tmp/goal"
	pv_in "$tmp/goal" claim "$1" --title "Task $1" --branch "feat/$1-x" \
		--step "First step" --step "Second step"
}

# worktree ID: linked worktree $repo-wt-ID on the task branch, from main.
worktree() {
	g worktree add -q "$repo-wt-$1" -b "feat/$1-x" main
}

# branch_commit ID FILE: commits FILE on the task branch; sets $c to its hash.
branch_commit() {
	bw=$repo-wt-$1
	echo "$2" >"$bw/$2"
	git -C "$bw" add "$2"
	git -C "$bw" commit -q -m "$1: add $2"
	c=$(git -C "$bw" rev-parse HEAD)
}

# ready ID: worktree, two branch commits and both work steps ticked.
ready() {
	worktree "$1"
	branch_commit "$1" "one-$1.txt"
	pv step "$1" 1 "$c"
	setup_ok "step $1 1"
	branch_commit "$1" "two-$1.txt"
	pv step "$1" 2 "$c"
	setup_ok "step $1 2"
}

# --- Repository 1: one task through its whole life.
new_repo
task=docs/progress/tasks/P1.1.2.md

printf 'Goal of P1.1.2.\n\nAcceptance: it works.\n' >"$tmp/goal"
pv_in "$tmp/goal" claim P1.1.2 --title "Task P1.1.2" --branch feat/P1.1.2-x \
	--step "First step" --step "Second step" \
	--owner "subagent:w1 (orchestrator:o1)"
start "claim: open task"
want_exit 0
want_subject "progress: P1.1.2 claim"
want_files "$tracker" "$task"
want_line "$tracker" \
	"- [~] P1.1.2 Open task. Needs: P1.1.1. → [task](tasks/P1.1.2.md)"
for l in "# P1.1.2 Task P1.1.2" "- State: active" \
	"- Owner: subagent:w1 (orchestrator:o1)" "- Branch: feat/P1.1.2-x" \
	"- Needs: P1.1.1" "Goal of P1.1.2." "Acceptance: it works." \
	"- [~] 1. First step" "- [ ] 2. Second step" \
	"- [ ] 3. Merged to main (merge commit <hash>)" \
	"Not applicable (active)."; do
	want_line "$task" "$l"
done
want_has "$task" \
	"agent:test: claimed for subagent:w1 (orchestrator:o1); step plan written."
g show "HEAD:$task" | grep -qxE -e '- Claimed: [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}Z' ||
	bad="$bad; no UTC Claimed timestamp"
no_line "$task" "<!--"
no_line "$task" "YYYY"
want_clean
finish

head=$(g rev-parse HEAD)
claim P1.1.2
start "claim: refused when already claimed"
want_exit 1
want_out "already claimed"
want_head "$head"
want_clean
finish

claim P1.1.3
start "claim: refused when a Needs task is not done"
want_exit 1
want_out "not done: P1.1.2"
want_head "$head"
want_clean
[ ! -e "$repo/docs/progress/tasks/P1.1.3.md" ] || bad="$bad; task file created"
finish

start "claim: bad arguments are usage errors"
pv_in "$tmp/goal" claim P1.1.4 --title t --branch feat/P1.1.4-x --step only
want_exit 2
pv_in "$tmp/goal" claim P1.1.4 --title t --step a --step b
want_exit 2
pv_in "$tmp/goal" claim P1.1.4 --title t --branch feat/P9.9.9-x --step a --step b
want_exit 2
pv claim P1.1.4 --title t --branch feat/P1.1.4-x --step a --step b
want_exit 2
pv --agent "" claim P1.1.4
want_exit 2
want_head "$head"
want_clean
finish

worktree P1.1.2
branch_commit P1.1.2 first.txt
c1=$c
s1=$(g rev-parse --short "$c1")
run_in "$repo-wt-P1.1.2" /dev/null step P1.1.2 1 "$c1"
start "step: from a linked worktree"
want_exit 0
want_subject "progress: P1.1.2 step 1 done"
want_files "$task"
want_line "$task" "- [x] 1. First step ($s1)"
want_line "$task" "- [~] 2. Second step"
want_has "$task" "agent:test: step 1 done ($s1)."
want_clean
[ -z "$(git -C "$repo-wt-P1.1.2" status --short)" ] ||
	bad="$bad; worktree not clean"
finish

head=$(g rev-parse HEAD)
step_refused() {
	pv step P1.1.2 "$1" "$2"
	start "step: refused, $3"
	want_exit 1
	want_out "$4"
	want_head "$head"
	want_clean
	finish
}
step_refused 2 0123456789abcdef0123456789abcdef01234567 "unknown commit" \
	"not found"
other=$(g commit-tree -p main -m other "main^{tree}")
step_refused 2 "$other" "commit not on the branch" "is not on branch"
step_refused 2 "$(g merge-base main feat/P1.1.2-x)" "commit already on main" \
	"already on main"
step_refused 1 "$c1" "step already ticked" "already ticked"
step_refused 3 "$c1" "last step" "last step"
step_refused 9 "$c1" "no such step" "no single step 9"

printf 'State: step 2 open.\n\nNext: finish step 2.\n' >"$tmp/handoff"
pv_in "$tmp/handoff" pause P1.1.2
start "pause"
want_exit 0
want_subject "progress: P1.1.2 paused"
want_files "$task"
want_line "$task" "- State: paused"
want_line "$task" "- Owner: none"
want_line "$task" "State: step 2 open."
want_line "$task" "Next: finish step 2."
no_line "$task" "Not applicable (active)."
want_has "$task" "agent:test: paused."
want_clean
finish

head=$(g rev-parse HEAD)
start "pause: refused without handoff, step refused while paused"
pv pause P1.1.2
want_exit 2
branch_commit P1.1.2 second.txt
c2=$c
pv step P1.1.2 2 "$c2"
want_exit 1
want_out "paused, not active"
want_head "$head"
want_clean
finish

start "claim: pick up a paused task"
pv claim P1.1.2 --title "New title"
want_exit 2
pv --agent agent:other claim P1.1.2
want_exit 0
want_subject "progress: P1.1.2 picked up"
want_files "$task"
want_line "$task" "- State: active"
want_line "$task" "- Owner: agent:other"
want_has "$task" "agent:other: picked up."
want_line "$task" "Next: finish step 2."
want_clean
finish

head=$(g rev-parse HEAD)
pv merge P1.1.2
start "merge: refused with unticked steps"
want_exit 1
want_out "unticked steps: 2"
want_head "$head"
want_clean
finish

pv step P1.1.2 2 "$c2"
setup_ok "step P1.1.2 2"
pv log P1.1.2 "ready for merge"
start "log"
want_exit 0
want_subject "progress: P1.1.2 ready for merge"
want_files "$task"
want_has "$task" "agent:test: ready for merge"
want_clean
finish

head=$(g rev-parse HEAD)
printf '\n- [ ] P1.1.5 Added task.\n' >>"$repo/$tracker"
pv_in "$tmp/goal" claim P1.1.4 --title t --branch feat/P1.1.4-x --step a --step b
start "claim: refused while the tracker has uncommitted edits"
want_exit 1
want_out "uncommitted changes"
want_head "$head"
finish

start "commit: refuses paths outside docs/progress/ and bad messages"
pv commit "progress: x" README.md
want_exit 2
pv commit "progress: x" docs/progress/../README.md
want_exit 2
pv commit "progress: x" /etc/hostname
want_exit 2
pv commit "add task" "$tracker"
want_exit 2
pv commit "progress: x" docs/progress/OPEN-QUESTIONS.md
want_exit 1
want_out "no changes"
want_head "$head"
finish

echo "- Q1: a question." >>"$repo/docs/progress/OPEN-QUESTIONS.md"
echo "notes" >"$repo/docs/progress/notes.md"
pv commit "progress: add P1.1.5 and Q1" "$tracker" \
	docs/progress/OPEN-QUESTIONS.md docs/progress/notes.md
start "commit: escape hatch commits the named files"
want_exit 0
want_subject "progress: add P1.1.5 and Q1"
want_files "$tracker" docs/progress/OPEN-QUESTIONS.md docs/progress/notes.md
want_line "$tracker" "- [ ] P1.1.5 Added task."
want_clean
finish

head=$(g rev-parse HEAD)
printf 'Goal with %s inside.\n' "$home_path" >"$tmp/badgoal"
pv_in "$tmp/badgoal" claim P1.1.4 --title t --branch feat/P1.1.4-x \
	--step a --step b
start "hygiene: finding in a new task file blocks the claim"
want_exit 1
want_out "docs/progress/tasks/P1.1.4.md:"
want_out "home-path"
want_head "$head"
want_clean
[ ! -e "$repo/docs/progress/tasks/P1.1.4.md" ] || bad="$bad; task file left"
finish

pv log P1.1.2 "see $home_path"
start "hygiene: finding in a log line blocks the commit"
want_exit 1
want_out "home-path"
want_head "$head"
want_clean
finish

pv merge P1.1.2
start "merge: merges and marks done"
want_exit 0
want_subject "progress: P1.1.2 done"
want_files "$tracker" "$task"
m=$(g rev-parse --short HEAD^)
[ "$(g rev-parse HEAD^^2)" = "$(g rev-parse feat/P1.1.2-x)" ] ||
	bad="$bad; HEAD^ does not merge the branch"
[ "$(g rev-parse HEAD^^1)" = "$head" ] || bad="$bad; merge parent is not main"
want_line "$tracker" "- [x] P1.1.2 Open task. → [task](tasks/P1.1.2.md) (done $today)"
want_line "$task" "- [x] 3. Merged to main (merge commit $m)"
want_line "$task" "- State: done"
want_has "$task" "agent:test: merged ($m); done."
want_line second.txt second.txt
want_clean
finish

# --- Repository 2: refused merges and done alone.
new_repo
printf 'x\n' >"$repo/docs/progress/tasks/P1.1.4.md"
g add docs/progress/tasks/P1.1.4.md
g commit -q -m "progress: P1.1.4 stray task file"
head=$(g rev-parse HEAD)
claim P1.1.4
start "claim: refused when the task file exists"
want_exit 1
want_out "already exists"
want_head "$head"
want_clean
finish

claim P1.1.2
setup_ok "claim P1.1.2"
worktree P1.1.2
mkdir -p "$repo-wt-P1.1.2/docs/progress"
branch_commit P1.1.2 docs/progress/x.md
pv step P1.1.2 1 "$c"
setup_ok "step P1.1.2 1"
branch_commit P1.1.2 y.txt
pv step P1.1.2 2 "$c"
setup_ok "step P1.1.2 2"
head=$(g rev-parse HEAD)
pv merge P1.1.2
start "merge: refused when the branch changes docs/progress/"
want_exit 1
want_out "changes docs/progress/"
want_head "$head"
want_clean
finish

claim P2.1.1
setup_ok "claim P2.1.1"
worktree P2.1.1
echo "branch side" >"$repo-wt-P2.1.1/README.md"
git -C "$repo-wt-P2.1.1" commit -q -am "P2.1.1: edit README"
pv step P2.1.1 1 "$(git -C "$repo-wt-P2.1.1" rev-parse HEAD)"
setup_ok "step P2.1.1 1"
branch_commit P2.1.1 z.txt
pv step P2.1.1 2 "$c"
setup_ok "step P2.1.1 2"
echo "main side" >"$repo/README.md"
g commit -q -am "P9.9.9: edit README on main"
head=$(g rev-parse HEAD)
pv merge P2.1.1
start "merge: conflict aborts and leaves main clean"
want_exit 1
want_out "git merge main"
want_head "$head"
want_clean
! g rev-parse --quiet --verify MERGE_HEAD >/dev/null || bad="$bad; MERGE_HEAD left"
want_line "$tracker" "- [~] P2.1.1 Parallel task 1. → [task](tasks/P2.1.1.md)"
finish

claim P2.1.2
setup_ok "claim P2.1.2"
ready P2.1.2
head=$(g rev-parse HEAD)
pv "done" P2.1.2
start "done: refused when HEAD does not merge the branch"
want_exit 1
want_out "name the merge commit"
want_head "$head"
want_clean
finish

g merge -q --no-ff --no-edit feat/P2.1.2-x
m=$(g rev-parse --short HEAD)
pv "done" P2.1.2
start "done: alone after a merge by hand"
want_exit 0
want_subject "progress: P2.1.2 done"
want_files "$tracker" docs/progress/tasks/P2.1.2.md
want_line "$tracker" "- [x] P2.1.2 Parallel task 2. → [task](tasks/P2.1.2.md) (done $today)"
want_line docs/progress/tasks/P2.1.2.md "- [x] 3. Merged to main (merge commit $m)"
want_clean
finish

claim P2.1.3
setup_ok "claim P2.1.3"
ready P2.1.3
g merge -q --no-ff --no-edit feat/P2.1.3-x
m=$(g rev-parse --short HEAD)
pv log P2.1.3 "merged by hand"
setup_ok "log P2.1.3"
pv "done" P2.1.3 "$m"
start "done: alone with a named merge commit"
want_exit 0
want_subject "progress: P2.1.3 done"
want_line docs/progress/tasks/P2.1.3.md "- [x] 3. Merged to main (merge commit $m)"
want_clean
finish

# --- Lock: a holder makes the script wait, or time out.
lockf=$repo/.git/progress.lock
[ -f "$lockf" ] || echo "FAIL lock file is not in the git directory"
rm -f "$tmp/held" "$tmp/released"
(
	flock 9
	: >"$tmp/held"
	sleep 3
	: >"$tmp/released"
) 9>>"$lockf" &
holder=$!
i=0
while [ ! -f "$tmp/held" ] && [ "$i" -lt 100 ]; do
	sleep 0.1
	i=$((i + 1))
done
head=$(g rev-parse HEAD)
PROGRESS_LOCK_TIMEOUT=1
pv log P2.1.1 "while locked"
PROGRESS_LOCK_TIMEOUT=60
start "lock: times out with a clear error"
want_exit 1
want_out "timed out after 1s waiting for the lock"
want_head "$head"
want_clean
finish

pv log P2.1.1 "after the lock"
start "lock: waits for the holder"
want_exit 0
[ -f "$tmp/released" ] || bad="$bad; did not wait for the holder"
want_has docs/progress/tasks/P2.1.1.md "agent:test: after the lock"
want_clean
finish
wait "$holder" || true

# --- Repository 3: 16 parallel step and log runs plus one merge.
new_repo
i=1
while [ "$i" -le 9 ]; do
	claim "P2.1.$i"
	setup_ok "claim P2.1.$i"
	worktree "P2.1.$i"
	branch_commit "P2.1.$i" "one.txt"
	echo "$c" >"$tmp/c$i"
	i=$((i + 1))
done
pv step P2.1.9 1 "$(cat "$tmp/c9")"
setup_ok "step P2.1.9 1"
branch_commit P2.1.9 two.txt
pv step P2.1.9 2 "$c"
setup_ok "step P2.1.9 2"
base=$(g rev-parse HEAD)
pids=
i=1
while [ "$i" -le 8 ]; do
	(cd "$repo" && sh "$script" step "P2.1.$i" 1 "$(cat "$tmp/c$i")") \
		>"$tmp/par-s$i" 2>&1 &
	pids="$pids $!"
	(cd "$repo-wt-P2.1.$i" && sh "$script" log "P2.1.$i" "parallel note $i") \
		>"$tmp/par-l$i" 2>&1 &
	pids="$pids $!"
	i=$((i + 1))
done
(cd "$repo" && sh "$script" merge P2.1.9) >"$tmp/par-m" 2>&1 &
pids="$pids $!"
pfail=0
for p in $pids; do
	wait "$p" || pfail=$((pfail + 1))
done
cat "$tmp"/par-* >"$tmp/out"
start "concurrency: 16 step and log runs and a merge in parallel"
[ "$pfail" -eq 0 ] || bad="$bad; $pfail runs failed"
i=1
while [ "$i" -le 8 ]; do
	f=docs/progress/tasks/P2.1.$i.md
	want_line "$f" "- [x] 1. First step ($(g rev-parse --short "$(cat "$tmp/c$i")"))"
	want_has "$f" "agent:test: parallel note $i"
	i=$((i + 1))
done
want_line "$tracker" "- [x] P2.1.9 Parallel task 9. → [task](tasks/P2.1.9.md) (done $today)"
want_line docs/progress/tasks/P2.1.9.md "- State: done"
[ "$(g rev-list --first-parent --count "$base..HEAD")" -eq 18 ] ||
	bad="$bad; $(g rev-list --first-parent --count "$base..HEAD") commits on main, want 18"
g fsck --no-progress >/dev/null 2>&1 || bad="$bad; git fsck failed"
want_clean
finish

start "help and unknown commands"
pv help
want_exit 0
want_out "Usage:"
pv bogus
want_exit 2
pv log P2.1.1 x --bogus
want_exit 2
finish

if [ "$fails" -ne 0 ]; then
	echo "$fails case(s) failed"
	exit 1
fi
echo "all cases passed"
