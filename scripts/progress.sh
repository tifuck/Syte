#!/bin/sh
# Progress helper (AGENTS.md sections 5 to 7, ADR-0018): performs every write
# in the main checkout, progress commits and merges, under one lock.
#
# Usage: sh scripts/progress.sh help
#
# Runs from the main checkout or any linked worktree. The main checkout is the
# first entry of `git worktree list`; all work happens there while holding an
# exclusive flock(1) lock on progress.lock in its git directory. Each command
# re-reads the files after taking the lock, makes exact-line edits, runs
# `scripts/check-hygiene.sh --progress`, commits with `git commit -- <paths>`
# and verifies the commit. When it fails before the commit it restores the
# files it changed from copies taken before editing. It never runs stash,
# reset, checkout or clean.
#
# Exit status: 0 done, 1 refused or failed, 2 usage error.
set -eu

LC_ALL=C
export LC_ALL

usage() {
	cat <<'EOF'
Usage: sh scripts/progress.sh <command> [options] [arguments]

Commands (run them from the main checkout or any worktree):
  claim <ID> --title <title> --branch <branch> --step <text>... <goal
      Claim an open task. The goal comes on stdin; give 2 to 7 --step
      options, "Merged to main" is added as the last step. --owner <label>
      sets the owner when it differs from the agent label.
  claim <ID> [--owner <label>]
      Pick up a paused task.
  step <ID> <n> <commit>
      Tick step n with the branch commit that finished it.
  pause <ID> <handoff
      Pause a task; the handoff text comes on stdin.
  merge <ID>
      Merge the task branch into main with --no-ff, then run done.
  done <ID> [<merge-commit>]
      Mark a merged task done. The default merge commit is HEAD of main
      when it merges the task branch.
  log <ID> <text>
      Append a line to the task file's log.
  commit <message> <path>...
      Commit edits already made under docs/progress/ in the main checkout.
      The message starts with "progress: ".
  help
      Show this text.

Every command except commit and help needs the agent label for log lines:
--agent <label> or the PROGRESS_AGENT environment variable.
PROGRESS_LOCK_TIMEOUT: seconds to wait for the lock (default 120).
Exit status: 0 done, 1 refused or failed, 2 usage error.
EOF
}

die() {
	printf 'progress.sh: %s\n' "$*" >&2
	if [ -n "${after_merge-}" ]; then
		printf 'progress.sh: %s\n' "$after_merge" >&2
	fi
	exit 1
}

usage_die() {
	printf 'progress.sh: %s (see: progress.sh help)\n' "$*" >&2
	exit 2
}

tab=$(printf '\t')
nl='
'
tracker=docs/progress/TRACKER.md
template=docs/progress/tasks/_TEMPLATE.md

tmp=$(mktemp -d) || die "mktemp failed"
: >"$tmp/edited"
: >"$tmp/added"
: >"$tmp/created"
: >"$tmp/expect"
: >"$tmp/steplist"
committed=0
edited_list=
nbak=0

# Undoes this run's edits when it ends before its commit: restores edited
# files from their copies, unstages files it staged, removes files it created.
restore() {
	while IFS="$tab" read -r bak p; do
		cat "$bak" >"$p" || echo "progress.sh: could not restore $p" >&2
	done <"$tmp/edited"
	while IFS= read -r p; do
		git rm -q --cached -- "$p" >/dev/null 2>&1 || true
	done <"$tmp/added"
	while IFS= read -r p; do
		rm -f -- "$p"
	done <"$tmp/created"
	if [ -s "$tmp/edited" ] || [ -s "$tmp/created" ]; then
		echo "progress.sh: edits undone, nothing committed" >&2
	fi
}

cleanup() {
	[ "$committed" = 1 ] || restore
	rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM

# Options may come anywhere; "--" ends them. The first argument left is the
# command.
agent=${PROGRESS_AGENT-}
owner=
title=
branch=
n=$#
while [ "$n" -gt 0 ]; do
	a=$1
	shift
	n=$((n - 1))
	case $a in
	--agent | --owner | --title | --branch | --step)
		[ "$n" -gt 0 ] || usage_die "$a needs a value"
		v=$1
		shift
		n=$((n - 1))
		case $a in
		--agent) agent=$v ;;
		--owner) owner=$v ;;
		--title) title=$v ;;
		--branch) branch=$v ;;
		--step)
			case $v in
			'' | *"$nl"*) usage_die "--step must be one non-empty line" ;;
			esac
			printf '%s\n' "$v" >>"$tmp/steplist"
			;;
		esac
		;;
	--)
		while [ "$n" -gt 0 ]; do
			set -- "$@" "$1"
			shift
			n=$((n - 1))
		done
		;;
	--*) usage_die "unknown option $a" ;;
	*) set -- "$@" "$a" ;;
	esac
done

[ $# -gt 0 ] || usage_die "no command"
cmd=$1
shift
case $cmd in
help)
	usage
	exit 0
	;;
esac

lock_timeout=${PROGRESS_LOCK_TIMEOUT:-120}
printf '%s\n' "$lock_timeout" | grep -qxE '[0-9]+(\.[0-9]+)?' ||
	usage_die "PROGRESS_LOCK_TIMEOUT must be a number of seconds"

# one_line NAME VALUE: VALUE must be one non-empty line.
one_line() {
	case $2 in
	'') usage_die "$1 is empty" ;;
	*"$nl"*) usage_die "$1 must be one line" ;;
	esac
}

check_id() {
	one_line "task ID" "$1"
	printf '%s\n' "$1" | grep -qxE 'P[0-9]+\.[0-9]+\.[0-9]+' ||
		usage_die "bad task ID: $1"
}

need_agent() {
	[ -n "$agent" ] ||
		usage_die "set the agent label with --agent <label> or PROGRESS_AGENT"
	one_line "agent label" "$agent"
}

# read_text FILE: stdin without leading and trailing blank lines into FILE;
# fails when stdin is a terminal or holds no text.
read_text() {
	[ ! -t 0 ] || return 1
	awk 'NF { for (; b > 0; b--) print ""; print; seen = 1; next }
	seen { b++ }
	END { exit !seen }' >"$1"
}

# Takes the lock in the main checkout and checks it is ready for writes.
enter_main() {
	main=$(git worktree list --porcelain 2>/dev/null | sed -n '1s/^worktree //p')
	[ -n "$main" ] || die "not inside a git repository"
	unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
	cd "$main" || die "cannot enter the main checkout"
	# shellcheck disable=SC2015 # die if either step fails
	gitdir=$(git rev-parse --git-common-dir) && gitdir=$(cd "$gitdir" && pwd) ||
		die "cannot find the git directory of the main checkout"
	command -v flock >/dev/null 2>&1 || die "flock(1) not found (util-linux)"
	lock=$gitdir/progress.lock
	exec 9>>"$lock"
	flock -w "$lock_timeout" 9 ||
		die "timed out after ${lock_timeout}s waiting for the lock $lock; another progress.sh run holds it, retry later"
	[ "$(git symbolic-ref --quiet --short HEAD)" = main ] ||
		die "the main checkout is not on main"
	! git rev-parse --quiet --verify MERGE_HEAD >/dev/null ||
		die "a merge is in progress in the main checkout; finish or abort it first"
	[ -f scripts/check-hygiene.sh ] ||
		die "scripts/check-hygiene.sh is missing in the main checkout"
	ts=$(date -u +%Y-%m-%dT%H:%MZ)
}

# need_clean FILE: FILE has no uncommitted changes, so a commit of it holds
# only this run's edit.
need_clean() {
	git diff --quiet HEAD -- "$1" ||
		die "$1 has uncommitted changes; commit them first (progress.sh commit)"
}

# load_task ID: sets id and task; the task file must be committed and clean.
load_task() {
	id=$1
	task=docs/progress/tasks/$id.md
	# shellcheck disable=SC2015 # die unless the file exists and is tracked
	[ -f "$task" ] && git ls-files --error-unmatch -- "$task" >/dev/null 2>&1 ||
		die "$task not found on main"
	need_clean "$task"
}

# Copies FILE once per run before its first edit.
backup() {
	case $nl$edited_list in
	*"$nl$1$nl"*) return 0 ;;
	esac
	nbak=$((nbak + 1))
	cp -- "$1" "$tmp/bak$nbak" || die "cannot copy $1"
	printf '%s\t%s\n' "$tmp/bak$nbak" "$1" >>"$tmp/edited"
	edited_list=$edited_list$1$nl
}

# expect FILE LINE: LINE must be in HEAD's FILE after the commit.
expect() {
	printf '%s\t%s\n' "$1" "$2" >>"$tmp/expect"
}

# replace_line FILE N OLD NEW: exact-line edit of line N.
replace_line() {
	backup "$1"
	PV_OLD=$3 PV_NEW=$4 awk -v n="$2" '
	NR == n { if ($0 != ENVIRON["PV_OLD"]) bad = 1; else $0 = ENVIRON["PV_NEW"] }
	{ print }
	END { exit (bad || NR < n) }' "$1" >"$tmp/new" ||
		die "$1: line $2 is not as expected; nothing committed"
	cat "$tmp/new" >"$1"
}

# insert_after FILE N LINE
insert_after() {
	backup "$1"
	PV_NEW=$3 awk -v n="$2" '
	{ print }
	NR == n { print ENVIRON["PV_NEW"]; done = 1 }
	END { exit !done }' "$1" >"$tmp/new" ||
		die "$1: no line $2; nothing committed"
	cat "$tmp/new" >"$1"
}

# field FILE NAME: sets fn, fl and fv to the line number, line and value of
# the header line "- NAME: value" (before the first "## " heading).
field() {
	PV_KEY="- $2: " awk '
	/^## / { exit }
	index($0, ENVIRON["PV_KEY"]) == 1 { print NR "\t" $0; c++ }
	END { exit (c != 1) }' "$1" >"$tmp/hit" ||
		die "$1: no single \"- $2:\" line"
	IFS="$tab" read -r fn fl <"$tmp/hit"
	fv=${fl#"- $2: "}
}

set_field() {
	field "$1" "$2"
	replace_line "$1" "$fn" "$fl" "- $2: $3"
	expect "$1" "- $2: $3"
}

# add_log FILE TEXT: appends "- <ts> <agent>: TEXT" to the ## Log section and
# sets Last update.
add_log() {
	set_field "$1" "Last update" "$ts"
	awk '
	/^## / { if (s) exit; if ($0 == "## Log") { s = 1; last = NR }; next }
	s && /^- / { last = NR }
	END { if (!last) exit 1; print last }' "$1" >"$tmp/hit" ||
		die "$1: no ## Log section; nothing committed"
	read -r ln <"$tmp/hit"
	insert_after "$1" "$ln" "- $ts $agent: $2"
	expect "$1" "- $ts $agent: $2"
}

# commit_progress SUBJECT PATH...: hygiene check, commit of exactly PATHs,
# verification.
commit_progress() {
	subject=$1
	shift
	for p; do
		git ls-files --error-unmatch -- "$p" >/dev/null 2>&1 && continue
		printf '%s\n' "$p" >>"$tmp/added"
		git add -- "$p" || die "git add $p failed"
	done
	sh scripts/check-hygiene.sh --progress >"$tmp/out" 2>&1 || {
		cat "$tmp/out" >&2
		die "hygiene check failed (AGENTS.md section 8)"
	}
	git commit -q -m "$subject" -- "$@" >"$tmp/out" 2>&1 9>&- || {
		cat "$tmp/out" >&2
		die "git commit failed"
	}
	committed=1
	verify "$subject" "$@"
	printf '%s %s\n' "$(git rev-parse --short HEAD)" "$subject"
}

verify() {
	vs=$1
	shift
	bad="commit made, but verification failed (inspect it with git show):"
	[ "$(git log -1 --format=%s)" = "$vs" ] ||
		die "$bad HEAD's subject is not \"$vs\""
	git -c core.quotePath=false diff-tree --no-commit-id --name-only -r HEAD |
		sort >"$tmp/got"
	printf '%s\n' "$@" | sort -u >"$tmp/want"
	cmp -s "$tmp/got" "$tmp/want" ||
		die "$bad HEAD does not change exactly: $*"
	git diff --quiet HEAD -- "$@" ||
		die "$bad the files differ from HEAD: $*"
	while IFS="$tab" read -r p line; do
		# shellcheck disable=SC2015 # die if git show fails or the line is missing
		git show "HEAD:$p" >"$tmp/show" && grep -qxF -e "$line" "$tmp/show" ||
			die "$bad HEAD:$p lacks the line: $line"
	done <"$tmp/expect"
}

# tracker_line ID: sets tn and tl to the line number and text of the task's
# tracker line.
tracker_line() {
	PV_ID=$1 awk '
	substr($0, 1, 3) == "- [" && substr($0, 5, 2) == "] " &&
	index(substr($0, 7), ENVIRON["PV_ID"] " ") == 1 { print NR "\t" $0; c++ }
	END { exit (c != 1) }' "$tracker" >"$tmp/hit" ||
		die "$tracker: no single line for $1"
	IFS="$tab" read -r tn tl <"$tmp/hit"
}

# list_steps FILE: writes "line<TAB>marker<TAB>number<TAB>text" per step of
# the ## Steps section to $tmp/steps; marker is o (open), ~ or x.
list_steps() {
	awk '
	/^## / { s = ($0 == "## Steps"); next }
	s && /^- \[[ ~x]\] [0-9]+\. / {
		m = substr($0, 4, 1); if (m == " ") m = "o"
		r = substr($0, 7); d = index(r, ". ")
		print NR "\t" m "\t" substr(r, 1, d - 1) "\t" substr(r, d + 2); c++
	}
	END { exit !c }' "$1" >"$tmp/steps" || die "$1: no steps under ## Steps"
	lastn=$(tail -n 1 "$tmp/steps" | cut -f3)
}

# get_step N: sets sl, sm, sn and st for step N from $tmp/steps.
get_step() {
	awk -F "$tab" -v n="$1" '$3 == n { print; c++ } END { exit (c != 1) }' \
		"$tmp/steps" >"$tmp/hit" || die "$task: no single step $1"
	IFS="$tab" read -r sl sm sn st <"$tmp/hit"
}

# Creates the task file from the template; the goal is in $tmp/goal, the
# step lines in $tmp/steplines.
render_task() {
	PV_ID=$id PV_TITLE=$title PV_OWNER=$owner PV_BRANCH=$branch \
	PV_NEEDS=$needs PV_TS=$ts PV_LOG=$1 awk -v goal="$tmp/goal" \
		-v steps="$tmp/steplines" '
	function out(s) {
		if (s == "") { blank = 1; return }
		if (blank && started) print ""
		blank = 0; started = 1; print s
	}
	function put(f,   l) { while ((getline l < f) > 0) out(l); close(f) }
	function set(k, s) { c[k]++; out(s) }
	/^<!--/ { skip = 1 }
	skip { if (index($0, "-->")) skip = 0; next }
	$0 == "# <ID> <title>" { set("title", "# " ENVIRON["PV_ID"] " " ENVIRON["PV_TITLE"]); next }
	/^- State: / { set("state", "- State: active"); next }
	/^- Owner: / { set("owner", "- Owner: " ENVIRON["PV_OWNER"]); next }
	/^- Branch: / { set("branch", "- Branch: " ENVIRON["PV_BRANCH"]); next }
	/^- Needs: / { set("needs", "- Needs: " ENVIRON["PV_NEEDS"]); next }
	/^- Claimed: / { set("claimed", "- Claimed: " ENVIRON["PV_TS"]); next }
	/^- Last update: / { set("update", "- Last update: " ENVIRON["PV_TS"]); next }
	$0 == "What done means for this task, with acceptance criteria." {
		c["goal"]++; put(goal); next
	}
	/^- \[[ ~x]\] [0-9]+\. / { if (!c["steps"]) { c["steps"] = 1; put(steps) }; next }
	/^- YYYY-MM-DDTHH:MMZ / { set("log", "- " ENVIRON["PV_TS"] " " ENVIRON["PV_LOG"]); next }
	$0 == "## Handoff" { set("handoff", $0); out(""); out("Not applicable (active)."); next }
	{ out($0) }
	END {
		split("title state owner branch needs claimed update goal steps log handoff", k)
		for (i in k) if (c[k[i]] != 1) exit 1
	}' "$template" >"$tmp/task" ||
		die "$template does not have the expected shape; nothing committed"
	printf '%s\n' "$task" >>"$tmp/created"
	cat "$tmp/task" >"$task"
}

cmd_claim() {
	[ $# -eq 1 ] || usage_die "usage: claim <ID> [options]"
	check_id "$1"
	need_agent
	owner=${owner:-$agent}
	one_line "owner" "$owner"
	enter_main
	id=$1
	task=docs/progress/tasks/$id.md
	tracker_line "$id"
	case $tl in
	"- [ ] "*) claim_open ;;
	"- [~] "*)
		load_task "$id"
		field "$task" State
		[ "$fv" = paused ] || die "$id is already claimed (state $fv)"
		pick_up
		;;
	*) die "$id is not open: its tracker marker is ${tl%% "$id" *}" ;;
	esac
}

claim_open() {
	# shellcheck disable=SC2015 # usage error unless both are set
	[ -n "$title" ] && [ -n "$branch" ] ||
		usage_die "claiming an open task needs --title and --branch"
	one_line "title" "$title"
	one_line "branch" "$branch"
	case $branch in
	feat/"$id"-?* | fix/"$id"-?* | docs/"$id"-?* | chore/"$id"-?* | \
	research/"$id"-?* | refactor/"$id"-?* | test/"$id"-?*) ;;
	*) usage_die "branch must be <type>/$id-<slug> (AGENTS.md section 6)" ;;
	esac
	git check-ref-format --branch "$branch" >/dev/null 2>&1 ||
		usage_die "not a valid branch name: $branch"
	nsteps=$(awk 'END { print NR }' "$tmp/steplist")
	# shellcheck disable=SC2015 # usage error unless both bounds hold
	[ "$nsteps" -ge 2 ] && [ "$nsteps" -le 7 ] ||
		usage_die "give 2 to 7 --step options; \"Merged to main\" is added as the last step"
	read_text "$tmp/goal" || usage_die "the goal text comes on stdin"
	[ ! -e "$task" ] || die "$task already exists"
	need_clean "$tracker"

	# Needs: the task IDs between " Needs: " and the end of the line.
	PV_TL=$tl awk 'BEGIN {
		s = ENVIRON["PV_TL"]; i = index(s, " Needs: "); if (!i) exit
		s = substr(s, i + 8)
		while (match(s, /P[0-9]+\.[0-9]+\.[0-9]+/)) {
			print substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
		}
	}' >"$tmp/needs"
	open=
	while IFS= read -r need; do
		tracker_line "$need"
		case $tl in
		"- [x] "*) ;;
		*) open="$open $need" ;;
		esac
	done <"$tmp/needs"
	[ -z "$open" ] || die "$id needs tasks that are not done:$open"
	needs=$(awk '{ printf "%s%s", (NR > 1 ? ", " : ""), $0 }' "$tmp/needs")
	needs=${needs:-none}

	awk -v last="$((nsteps + 1))" '
	{ print "- [" (NR == 1 ? "~" : " ") "] " NR ". " $0 }
	END { print "- [ ] " last ". Merged to main (merge commit <hash>)" }' \
		"$tmp/steplist" >"$tmp/steplines"
	if [ "$owner" = "$agent" ]; then
		logline="$agent: claimed; step plan written."
	else
		logline="$agent: claimed for $owner; step plan written."
	fi
	render_task "$logline"
	expect "$task" "# $id $title"
	expect "$task" "- Owner: $owner"
	expect "$task" "- Branch: $branch"
	expect "$task" "- $ts $logline"

	tracker_line "$id"
	new="- [~] ${tl#"- [ ] "} → [task](tasks/$id.md)"
	replace_line "$tracker" "$tn" "$tl" "$new"
	expect "$tracker" "$new"
	commit_progress "progress: $id claim" "$tracker" "$task"
}

pick_up() {
	# shellcheck disable=SC2015 # usage error unless both tests pass
	[ -z "$title$branch" ] && [ ! -s "$tmp/steplist" ] ||
		usage_die "a paused task keeps its title, branch and steps; claim it with only --owner"
	set_field "$task" State active
	set_field "$task" Owner "$owner"
	if [ "$owner" = "$agent" ]; then
		add_log "$task" "picked up."
	else
		add_log "$task" "picked up for $owner."
	fi
	commit_progress "progress: $id picked up" "$task"
}

cmd_step() {
	[ $# -eq 3 ] || usage_die "usage: step <ID> <n> <commit>"
	check_id "$1"
	printf '%s\n' "$2" | grep -qxE '[1-9][0-9]*' || usage_die "bad step number: $2"
	case $3 in
	'' | -* | *"$nl"*) usage_die "bad commit: $3" ;;
	esac
	need_agent
	enter_main
	load_task "$1"
	n=$2
	field "$task" State
	[ "$fv" = active ] || die "$id is $fv, not active"
	field "$task" Branch
	branch=$fv
	git rev-parse --quiet --verify "refs/heads/$branch" >/dev/null ||
		die "branch $branch not found"
	full=$(git rev-parse --quiet --verify "$3^{commit}") ||
		die "commit $3 not found"
	git merge-base --is-ancestor "$full" "refs/heads/$branch" ||
		die "commit $3 is not on branch $branch"
	! git merge-base --is-ancestor "$full" main ||
		die "commit $3 is already on main; name the branch commit that finished step $n"
	short=$(git rev-parse --short "$full")
	list_steps "$task"
	get_step "$n"
	[ "$n" != "$lastn" ] ||
		die "step $n is the last step (Merged to main); merge or done ticks it"
	[ "$sm" != x ] || die "step $n is already ticked"
	new="- [x] $n. $st ($short)"
	replace_line "$task" "$sl" "$(sed -n "${sl}p" "$task")" "$new"
	expect "$task" "$new"
	awk -F "$tab" -v n="$n" '$3 > n && $2 != "x" { print; exit }' \
		"$tmp/steps" >"$tmp/hit"
	if [ -s "$tmp/hit" ]; then
		IFS="$tab" read -r sl sm sn st <"$tmp/hit"
		if [ "$sm" = o ]; then
			replace_line "$task" "$sl" "- [ ] $sn. $st" "- [~] $sn. $st"
			expect "$task" "- [~] $sn. $st"
		fi
	fi
	add_log "$task" "step $n done ($short)."
	commit_progress "progress: $id step $n done" "$task"
}

cmd_pause() {
	[ $# -eq 1 ] || usage_die "usage: pause <ID> <handoff"
	check_id "$1"
	need_agent
	read_text "$tmp/handoff" || usage_die "the handoff text comes on stdin"
	enter_main
	load_task "$1"
	field "$task" State
	[ "$fv" = active ] || die "$id is $fv, not active"
	set_field "$task" State paused
	set_field "$task" Owner none
	# The Handoff section body becomes the handoff text.
	backup "$task"
	awk -v f="$tmp/handoff" '
	$0 == "## Handoff" {
		print; print ""; while ((getline l < f) > 0) print l
		skip = 1; c++; next
	}
	skip && /^## / { print ""; skip = 0 }
	!skip { print }
	END { exit (c != 1) }' "$task" >"$tmp/new" ||
		die "$task: no single ## Handoff section; nothing committed"
	cat "$tmp/new" >"$task"
	expect "$task" "$(sed -n 1p "$tmp/handoff")"
	add_log "$task" "paused."
	commit_progress "progress: $id paused" "$task"
}

# ready_to_merge: every step but the last is ticked and the last is not.
ready_to_merge() {
	list_steps "$task"
	awk -F "$tab" -v last="$lastn" '$3 != last && $2 != "x" { print $3 }' \
		"$tmp/steps" >"$tmp/hit"
	[ ! -s "$tmp/hit" ] ||
		die "$id has unticked steps: $(tr '\n' ' ' <"$tmp/hit")"
	get_step "$lastn"
	[ "$sm" != x ] || die "$id: the last step is already ticked"
}

# done_task MERGE: ticks the last step with MERGE (a short hash), state done,
# tracker line [x] in the done format.
done_task() {
	need_clean "$tracker"
	field "$task" State
	case $fv in
	done | dropped) die "$id is already $fv" ;;
	esac
	ready_to_merge
	case $st in
	*"<hash>"*) st="${st%%<hash>*}$1${st#*<hash>}" ;;
	*) st="$st (merge commit $1)" ;;
	esac
	replace_line "$task" "$sl" "$(sed -n "${sl}p" "$task")" "- [x] $sn. $st"
	expect "$task" "- [x] $sn. $st"
	set_field "$task" State "done"
	add_log "$task" "merged ($1); done."

	tracker_line "$id"
	link=" → [task](tasks/$id.md)"
	case $tl in
	"- [~] "*"$link") ;;
	*) die "$tracker: the line for $id is not \"- [~] ...$link\"" ;;
	esac
	body=${tl#"- [~] "}
	body=${body%"$link"}
	body=${body%% Needs: *}
	new="- [x] $body$link (done ${ts%%T*})"
	replace_line "$tracker" "$tn" "$tl" "$new"
	expect "$tracker" "$new"
	commit_progress "progress: $id done" "$task" "$tracker"
}

cmd_done() {
	[ $# -eq 1 ] || [ $# -eq 2 ] || usage_die "usage: done <ID> [<merge-commit>]"
	check_id "$1"
	case ${2-} in
	-* | *"$nl"*) usage_die "bad commit: $2" ;;
	esac
	need_agent
	enter_main
	load_task "$1"
	field "$task" Branch
	branch=$fv
	tip=$(git rev-parse --quiet --verify "refs/heads/$branch") || tip=
	if [ $# -eq 2 ]; then
		mc=$(git rev-parse --quiet --verify "$2^{commit}") ||
			die "commit $2 not found"
		git merge-base --is-ancestor "$mc" main || die "commit $2 is not on main"
		git rev-parse --quiet --verify "$mc^2" >/dev/null ||
			die "commit $2 is not a merge commit"
		[ -z "$tip" ] || git merge-base --is-ancestor "$tip" "$mc" ||
			die "commit $2 does not contain branch $branch"
	else
		mc=$(git rev-parse HEAD)
		# shellcheck disable=SC2015 # die unless the tip is known and HEAD merges it
		[ -n "$tip" ] &&
			[ "$(git rev-parse --quiet --verify HEAD^2)" = "$tip" ] ||
			die "HEAD does not merge branch $branch; name the merge commit: done $id <merge-commit>"
	fi
	done_task "$(git rev-parse --short "$mc")"
}

cmd_merge() {
	[ $# -eq 1 ] || usage_die "usage: merge <ID>"
	check_id "$1"
	need_agent
	enter_main
	load_task "$1"
	need_clean "$tracker"
	field "$task" State
	case $fv in
	done | dropped) die "$id is already $fv" ;;
	esac
	ready_to_merge
	field "$task" Branch
	branch=$fv
	tip=$(git rev-parse --quiet --verify "refs/heads/$branch") ||
		die "branch $branch not found"
	git diff --name-only "main...$branch" -- docs/progress >"$tmp/hit" ||
		die "git diff main...$branch failed"
	if [ -s "$tmp/hit" ]; then
		cat "$tmp/hit" >&2
		die "branch $branch changes docs/progress/; progress files change only on main (AGENTS.md 5.2)"
	fi
	git diff --cached --quiet ||
		die "the main checkout has staged changes; a merge would abort on them"
	head=$(git rev-parse HEAD)
	if ! git merge -q --no-ff --no-edit "$branch" >"$tmp/out" 2>&1 9>&-; then
		cat "$tmp/out" >&2
		if git rev-parse --quiet --verify MERGE_HEAD >/dev/null; then
			git merge --abort 9>&- ||
				die "git merge --abort failed; the main checkout needs a manual fix"
			die "merge of $branch conflicts and was aborted; main is unchanged. In your worktree run git merge main, fix, re-test, then retry (AGENTS.md 5.4)"
		fi
		die "git merge of $branch failed; main is unchanged"
	fi
	merged=$(git rev-parse --short HEAD)
	after_merge="$branch is merged as $merged but not marked done; fix the cause, then run: progress.sh done $id $merged"
	# shellcheck disable=SC2015 # die unless both parents are the expected ones
	[ "$(git rev-parse HEAD^1)" = "$head" ] &&
		[ "$(git rev-parse HEAD^2)" = "$tip" ] ||
		die "HEAD is not the expected merge commit"
	printf '%s Merge branch %s\n' "$merged" "$branch"
	done_task "$merged"
}

cmd_log() {
	[ $# -eq 2 ] || usage_die "usage: log <ID> <text>"
	check_id "$1"
	one_line "log text" "$2"
	need_agent
	enter_main
	load_task "$1"
	add_log "$task" "$2"
	commit_progress "progress: $id $2" "$task"
}

cmd_commit() {
	[ $# -ge 2 ] || usage_die "usage: commit <message> <path>..."
	msg=$1
	shift
	one_line "commit message" "$msg"
	case $msg in
	"progress: "?*) ;;
	*) usage_die "the commit message must start with \"progress: \"" ;;
	esac
	for p; do
		case $p in
		*//* | */./* | */../* | */. | */.. | */ | *"$nl"*)
			usage_die "$p: not a plain path under docs/progress/" ;;
		docs/progress/?*) ;;
		*) usage_die "$p: only paths under docs/progress/ are committed here" ;;
		esac
	done
	enter_main
	for p; do
		[ ! -d "$p" ] || usage_die "$p is a directory; name the files"
		[ -n "$(git status --porcelain -- "$p")" ] ||
			die "$p has no changes to commit"
	done
	commit_progress "$msg" "$@"
}

case $cmd in
claim) ;;
*)
	# shellcheck disable=SC2015 # usage error unless both tests pass
	[ -z "$owner$title$branch" ] && [ ! -s "$tmp/steplist" ] ||
		usage_die "--owner, --title, --branch and --step belong to claim"
	;;
esac

case $cmd in
claim) cmd_claim "$@" ;;
step) cmd_step "$@" ;;
pause) cmd_pause "$@" ;;
merge) cmd_merge "$@" ;;
done) cmd_done "$@" ;;
log) cmd_log "$@" ;;
commit) cmd_commit "$@" ;;
*) usage_die "unknown command: $cmd" ;;
esac
