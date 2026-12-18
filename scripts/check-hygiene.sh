#!/bin/sh
# Open-source hygiene gate (AGENTS.md, "Never commit").
#
# Usage: sh scripts/check-hygiene.sh
#            [--progress | --range <rev-range> [--no-branch-rule]]
#
# Default: scans the added lines of the staged diff and the content of
# untracked, non-ignored files for secrets, API tokens, chat webhook URLs,
# dev-machine and temp paths, and IPv4 addresses outside the documentation
# ranges. Binary files are skipped. Then applies the branch rule: a branch
# other than main cannot create or edit the retired docs/progress/ tree.
# Removing the whole tree or merging main's copy is allowed.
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
# ends are refused. The branch rule also applies to the range, using B's
# tree instead of the index. --no-branch-rule skips it for ranges on main.
#
# Commit emails: author and committer must be GitHub noreply addresses
# (<id>+<login>@users.noreply.github.com, or noreply@github.com for commits
# GitHub creates). Default mode checks the identity Git would commit with;
# --range checks every commit in the range (all of B's history when A is a
# tree). --progress skips this check.
#
# Prints file:line and the pattern class of each finding, never the match.
# Email findings name the identity or commit, never the address.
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

# Pattern classes. No pattern matches its own line.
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
temp-path /tmp/(fuse|[A-Za-z0-9._-]+-wt)/
github-token gh[pousr]_[A-Za-z0-9]{20,}
github-pat github_pat_[A-Za-z0-9_]{20,}
aws-access-key AKIA[0-9A-Z]{16}
slack-token xox[baprs]-[A-Za-z0-9-]{10,}
discord-webhook discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]
slack-webhook hooks\.slack\.com/services/[A-Za-z0-9]
anthropic-key sk-ant-[A-Za-z0-9_-]{20,}
openai-key (^|[^A-Za-z0-9_-])sk-(proj-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,})
google-api-key AIza[0-9A-Za-z_-]{35}
gitlab-token glpat-[A-Za-z0-9_-]{20,}
npm-token npm_[A-Za-z0-9]{20,}
pypi-token pypi-[A-Za-z0-9_-]{32,}
bearer-token [Bb]earer [A-Za-z0-9._~+/-]{20,}
assigned-secret [A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY)[A-Z0-9_]*=['"]?[^$<{'"[:space:]][^'"[:space:]]{11,}
EOF

# IPv4 addresses. Allowed: 0/8, loopback, multicast and reserved (224/3),
# the documentation ranges, network addresses (last octet 0, or a CIDR with
# no host bits), and well-known resolver and example literals. Version
# numbers with a letter or dot before them, or a fifth part, are skipped;
# a bare four-part version is not told apart from an address.
awk '
BEGIN {
	split("1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 1.2.3.4", w, " ")
	for (i in w) known[w[i]] = 1
}
{
	s = $0
	while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
		pre = RSTART > 1 ? substr(s, RSTART - 1, 1) : ""
		ip = substr(s, RSTART, RLENGTH)
		s = substr(s, RSTART + RLENGTH)
		if (pre ~ /[A-Za-z0-9_.]/ || s ~ /^\.[0-9]/) continue
		split(ip, o, ".")
		bad = 0
		for (i = 1; i <= 4; i++)
			if (length(o[i]) > 3 || o[i] + 0 > 255) bad = 1
		if (bad) continue
		a = o[1] + 0; b = o[2] + 0; c = o[3] + 0; d = o[4] + 0
		if (a == 0 || a == 127 || a >= 224 || d == 0 || ip in known) continue
		if (a == 192 && b == 0 && c == 2) continue
		if (a == 198 && b == 51 && c == 100) continue
		if (a == 203 && b == 0 && c == 113) continue
		if (s ~ /^\/[0-9]/) {
			p = substr(s, 2) + 0
			n = ((a * 256 + b) * 256 + c) * 256 + d
			if (p <= 32 && n % 2 ^ (32 - p) == 0) continue
		}
		if (a == 10 || (a == 172 && b >= 16 && b < 32) ||
			(a == 192 && b == 168) || (a == 169 && b == 254) ||
			(a == 100 && b >= 64 && b < 128))
			print NR, "private-ipv4"
		else
			print NR, "public-ipv4"
	}
}
' "$text" >>"$tmp/hits" || die "awk failed"

status=0
if [ -s "$tmp/hits" ]; then
	awk 'NR == FNR { m[NR] = $0; next } { print m[$1] ": " $2 }' \
		"$meta" "$tmp/hits"
	status=1
fi

noreply() {
	case $1 in
	?*@users.noreply.github.com | noreply@github.com) return 0 ;;
	esac
	return 1
}

# Prints "<prefix><name>: <field>-email" for each line "<name> <address>"
# of file $1 whose address is not a GitHub noreply address.
check_emails() {
	while read -r name email; do
		noreply "$email" || echo "$3$name: $2-email"
	done <"$1"
}

: >"$tmp/email-hits"
if [ "$mode" = default ]; then
	for field in author committer; do
		var=GIT_AUTHOR_IDENT
		[ "$field" = author ] || var=GIT_COMMITTER_IDENT
		ident=$(git var "$var") || die "cannot read $var"
		email=${ident##*<}
		printf 'identity %s\n' "${email%%>*}" >"$tmp/emails"
		check_emails "$tmp/emails" "$field" "" >>"$tmp/email-hits"
	done
elif [ "$mode" = range ]; then
	revs=$head
	if [ "$sep" = ... ]; then
		revs=$base..$head
	elif git rev-parse --verify --quiet "$a^{commit}" >/dev/null 2>&1; then
		revs=$a..$head
	fi
	for field in author committer; do
		fmt=%ae
		[ "$field" = author ] || fmt=%ce
		git log --format="%h $fmt" "$revs" >"$tmp/emails" || die "git log failed"
		check_emails "$tmp/emails" "$field" "commit " >>"$tmp/email-hits"
	done
fi
if [ -s "$tmp/email-hits" ]; then
	cat "$tmp/email-hits"
	status=1
fi

# Keep legacy progress files out of the working tree. Status docs are
# ordinary PR content, covered by the same scans as any other document.
branch_rule() {
	git ls-files -- docs/progress >"$tmp/legacy" || die "git ls-files failed"
	[ -s "$tmp/legacy" ] || return 0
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

range_rule() {
	git ls-tree "$head" -- docs/progress >"$tmp/legacy" || die "git ls-tree failed"
	[ -s "$tmp/legacy" ] || return 0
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
	echo "check-hygiene: FAILED (AGENTS.md, \"Never commit\")" >&2
fi
exit "$status"
