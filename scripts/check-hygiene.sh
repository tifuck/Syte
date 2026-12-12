#!/bin/sh
# Open-source hygiene gate (AGENTS.md section 8).
#
# Usage: sh scripts/check-hygiene.sh
#            [--progress | --range <rev-range> [--no-branch-rule]]
#
# Default: scans the added lines of the staged diff and the content of
# untracked, non-ignored files for secrets, chat webhook URLs and dev-machine
# paths. Binary files are skipped. Then applies the branch rule: a branch other
# than main must not change docs/progress/ (AGENTS.md section 5.2), except a
# merge of main whose resulting docs/progress/ matches main's.
#
# --progress: for progress commits, which commit with `--` paths instead of
# the index. Scans only the added lines of `git diff HEAD -- docs/progress`
# (staged and unstaged). The untracked scan and the branch rule are skipped.
#
# --range <rev-range>: for CI and reviews of commits. Scans the added lines of
# a commit range instead of the staged diff and untracked files. A...B scans
# the changes on B since its merge base with A, which is what a pull request
# from B into A adds. A..B scans the difference from A to B; A may also be a
# tree, so <empty-tree>..B scans every line of B, where <empty-tree> is the
# output of `git hash-object -t tree /dev/null`. A single revision and empty
# ends are refused. Branch rule: the range must not change docs/progress/
# (the diff that is scanned), unless B's docs/progress/ matches A's, as after
# a merge of A. --no-branch-rule skips it, for ranges on main.
#
# Prints file:line and the pattern class of each finding, never the match.
# Exit status: 0 clean, 1 findings, 2 usage or internal error.
#
# No file is allowlisted: no pattern below matches its own text, and the
# test script builds its fake artifacts from parts at runtime.
set -eu

LC_ALL=C
export LC_ALL

die() {
	printf 'check-hygiene: %s\n' "$*" >&2
	exit 2
}

usage="usage: check-hygiene.sh [--progress | --range <rev-range> [--no-branch-rule]]"
mode=default
rule=on
while [ $# -gt 0 ]; do
	case $1 in
	--progress) [ "$mode" = default ] || die "$usage"
		mode=progress ;;
	--range) [ "$mode" = default ] || die "$usage"
		[ $# -ge 2 ] || die "$usage"
		mode=range
		range=$2
		shift ;;
	--no-branch-rule) rule=off ;;
	*) die "$usage" ;;
	esac
	shift
done
[ "$rule" = on ] || [ "$mode" = range ] || die "$usage"

top=$(git rev-parse --show-toplevel 2>/dev/null) || die "not in a git work tree"
cd "$top" || die "cannot enter the work tree"

tmp=$(mktemp -d) || die "mktemp failed"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 2' HUP INT TERM

# Resolves the range before anything is scanned: $base and $head are the
# object names to diff, $side is the resolved left end.
if [ "$mode" = range ]; then
	case $range in
	*...*) sep=... ;;
	*..*) sep=.. ;;
	*) die "not a range: $range (want A...B or A..B)" ;;
	esac
	a=${range%%"$sep"*}
	b=${range#*"$sep"}
	for end in "$a" "$b"; do
		case $end in
		'' | -*) die "not a range: $range (want A...B or A..B)" ;;
		esac
	done
	head=$(git rev-parse --verify --quiet "$b^{commit}" 2>/dev/null) ||
		die "not a commit: $b"
	if [ "$sep" = ... ]; then
		side=$(git rev-parse --verify --quiet "$a^{commit}" 2>/dev/null) ||
			die "not a commit: $a"
		base=$(git merge-base "$side" "$head") ||
			die "no merge base: $range"
	else
		side=$(git rev-parse --verify --quiet "$a^{tree}" 2>/dev/null) ||
			die "not a commit or tree: $a"
		base=$side
	fi
fi

# Every scanned line goes to $text; the same line of $meta holds its file:line.
meta=$tmp/meta
text=$tmp/text
: >"$meta"
: >"$text"

# Appends the added lines of the unified diff (-U0) in file $1.
collect_diff() {
	awk -v meta="$meta" -v text="$text" '
	/^diff --git / { hdr = 1; next }
	hdr && /^\+\+\+ / {
		f = substr($0, 5); sub(/\t$/, "", f); sub(/^b\//, "", f); next
	}
	/^@@ / { hdr = 0; split($3, a, ","); n = substr(a[1], 2) + 0; next }
	hdr { next }
	/^\+/ { print f ":" n >>meta; print substr($0, 2) >>text; n++ }
	' "$1" || die "cannot parse the diff"
}

diff_added() {
	git -c core.quotePath=false diff --no-color --no-ext-diff --no-textconv \
		--no-renames --src-prefix=a/ --dst-prefix=b/ -U0 --diff-filter=d \
		"$@" >"$tmp/diff" || die "git diff failed"
	collect_diff "$tmp/diff"
}

if [ "$mode" = progress ]; then
	diff_added HEAD -- docs/progress
elif [ "$mode" = range ]; then
	diff_added "$base" "$head"
else
	diff_added --cached
	git -c core.quotePath=false ls-files --others --exclude-standard \
		>"$tmp/untracked" || die "git ls-files failed"
	while IFS= read -r f; do
		[ -f "$f" ] || continue
		[ ! -h "$f" ] || continue
		grep -Iq '' "$f" || continue
		F=$f awk -v meta="$meta" -v text="$text" '
		{ print ENVIRON["F"] ":" NR >>meta; print >>text }
		' "$f" || die "cannot read $f"
	done <"$tmp/untracked"
fi

# Pattern classes: AGENTS.md section 8, plus Discord and Slack webhook URLs.
: >"$tmp/hits"
while read -r class re; do
	grep -anE -e "$re" "$text" >"$tmp/match" || [ $? -eq 1 ] ||
		die "grep failed"
	cut -d: -f1 "$tmp/match" | sed "s/\$/ $class/" >>"$tmp/hits"
done <<'EOF'
home-path /home/[a-z_][a-z0-9_-]*/
macos-user-path /Users/[A-Za-z]
windows-user-path [A-Za-z]:\\Users\\[A-Za-z]
private-key BEGIN [A-Z ]*PRIVATE KEY
github-token ghp_[A-Za-z0-9]{20,}
github-pat github_pat_[A-Za-z0-9_]{20,}
aws-access-key AKIA[0-9A-Z]{16}
slack-token xox[baprs]-[A-Za-z0-9-]{10,}
discord-webhook discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]
slack-webhook hooks\.slack\.com/services/[A-Za-z0-9]
EOF

status=0
if [ -s "$tmp/hits" ]; then
	awk 'NR == FNR { m[NR] = $0; next } { print m[$1] ": " $2 }' \
		"$meta" "$tmp/hits"
	status=1
fi

# Branch rule. The resulting docs/progress/ is the index during a merge and
# HEAD otherwise; when it matches main's and nothing else is staged there, the
# branch changes nothing in it.
branch_rule() {
	branch=$(git symbolic-ref --quiet --short HEAD) || branch=
	[ "$branch" != main ] || return 0
	if ! git rev-parse --quiet --verify refs/heads/main >/dev/null; then
		echo "check-hygiene: no main branch, branch rule skipped" >&2
		return 0
	fi
	if git rev-parse --quiet --verify MERGE_HEAD >/dev/null; then
		git diff --cached --quiet main -- docs/progress && return 0
	else
		git diff --quiet main HEAD -- docs/progress &&
			git diff --cached --quiet -- docs/progress && return 0
	fi
	{
		git diff --cached --name-only -- docs/progress &&
		git diff --name-only main...HEAD -- docs/progress
	} >"$tmp/progress" || die "git diff of docs/progress failed"
	sort -u "$tmp/progress" | sed "s|\$|: progress file changed on branch ${branch:-HEAD}|"
	[ ! -s "$tmp/progress" ]
}

# Branch rule for a range: the scanned diff must not touch docs/progress/,
# unless head's docs/progress/ matches the left end's.
range_rule() {
	git diff --quiet "$side" "$head" -- docs/progress && return 0
	git diff --name-only "$base" "$head" -- docs/progress >"$tmp/progress" ||
		die "git diff of docs/progress failed"
	sed 's/$/: progress file changed in the range/' "$tmp/progress"
	[ ! -s "$tmp/progress" ]
}

if [ "$mode" = default ] && ! branch_rule; then
	status=1
fi
if [ "$mode" = range ] && [ "$rule" = on ] && ! range_rule; then
	status=1
fi

if [ "$status" -ne 0 ]; then
	echo "check-hygiene: FAILED (AGENTS.md section 8)" >&2
fi
exit "$status"
