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

[ $# -gt 0 ] || usage_die "no command"
cmd=$1
shift
case $cmd in
help | -h | --help)
	usage
	exit 0
	;;
esac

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

# Options may come anywhere after the command; "--" ends them.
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
		git show "HEAD:$p" >"$tmp/show" && grep -qxF -e "$line" "$tmp/show" ||
			die "$bad HEAD:$p lacks the line: $line"
	done <"$tmp/expect"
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
	[ -z "$owner$title$branch" ] && [ ! -s "$tmp/steplist" ] ||
		usage_die "--owner, --title, --branch and --step belong to claim"
	;;
esac

case $cmd in
log) cmd_log "$@" ;;
commit) cmd_commit "$@" ;;
*) usage_die "unknown command: $cmd" ;;
esac
