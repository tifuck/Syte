#!/bin/sh
# Tests for scripts/check-hygiene.sh and scripts/hooks/pre-commit.
#
# Usage: sh scripts/tests/check-hygiene-test.sh
#
# Builds throwaway git repositories under mktemp -d and generates every fake
# artifact at runtime. The fakes are split into parts so this file never
# matches a hygiene pattern itself. Prints PASS or FAIL per case; exits 1 on
# any failure.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
script=$here/../check-hygiene.sh
hook=$here/../hooks/pre-commit
# shellcheck disable=SC2015 # fail unless both files exist
[ -f "$script" ] && [ -f "$hook" ] || {
	echo "check-hygiene-test: scripts not found next to $here" >&2
	exit 2
}

# Isolate from the caller's git config and from a running hook.
GIT_CONFIG_GLOBAL=/dev/null
GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 2' HUP INT TERM

# Fake artifacts. Every secret part contains the marker zqx, which must never
# show up in the script's output.
key_header="-----BEGIN RSA PRIV""ATE KEY-----zqx"
home_path="/ho""me/zqxdoe/projects/x"
discord_url="https://discord.com/api/web""hooks/123456789012345678/zqxTOKEN_a-1"
discordapp_url="https://discordapp.com/api/web""hooks/123456789012345678/zqxTOK"
slack_url="https://hooks.sl""ack.com/services/TZQX0000/BZQX0000/zqxzqxzqx"
gh_token="gh""p_zqxFAKEfakeFAKEfake0123456789"
gh_pat="github""_pat_zqxFAKEfakeFAKEfake_0123456789"
aws_key="AK""IAZQXFAKEFAKEFAKE0"
slack_token="xo""xb-0000-zqx-fake-token"
mac_path="/Us""ers/zqxdoe/x"
win_path='C:\Us''ers\zqxdoe\x'
fuse_path="/tm""p/fuse/c-zqx/s-1/x"
wt_path="/tm""p/syte-wt/zqx-branch/x"
gho_token="gh""o_zqxFAKEfakeFAKEfake0123456789"
ghs_token="gh""s_zqxFAKEfakeFAKEfake0123456789"
ant_key="sk-""ant-zqxFAKEfakeFAKEfake0123456789"
proj_key="sk-""proj-zqxFAKEfakeFAKEfake0123456789"
openai_key="sk-""zqxFAKEfakeFAKEfake0123456789"
google_key="AI""zazqxFAKEfakeFAKEfake0123456789abcdef"
gitlab_token="glp""at-zqxFAKEfakeFAKEfake0123"
npm_token="np""m_zqxFAKEfakeFAKEfake0123456789"
pypi_token="py""pi-zqxFAKEfakeFAKEfake0123456789abcdef"
bearer="Authorization: Bear""er zqxFAKEfakeFAKEfake0123456789"
assigned="HCLOUD_TO""KEN=zqxFAKEfakeFAKE01"
public_ip="93.18""4.216.34"
private_ip="host 192.16""8.1.20:22"

fails=0
n=0

# Creates $repo: a fresh repository on main with one commit.
new_repo() {
	n=$((n + 1))
	repo=$tmp/r$n
	git init -q -b main "$repo"
	git -C "$repo" config user.name test
	git -C "$repo" config user.email 1+test@users.noreply.github.com
	git -C "$repo" config commit.gpgsign false
	mkdir -p "$repo/docs/progress"
	echo "# test" >"$repo/README.md"
	echo "- [ ] T1" >"$repo/docs/progress/TRACKER.md"
	g add README.md docs/progress/TRACKER.md
	g commit -q -m init
}

g() {
	git -C "$repo" "$@"
}

# check NAME WANT_EXIT NEEDLE [ARGS...]: runs the script in $repo with ARGS;
# passes when the exit status is WANT_EXIT, the output contains NEEDLE (if not
# empty) and the output never contains a fake secret.
check() {
	name=$1 want=$2 needle=$3
	shift 3
	got=0
	(cd "$repo" && sh "$script" "$@") >"$tmp/out" 2>&1 || got=$?
	if [ "$got" -eq "$want" ] &&
		{ [ -z "$needle" ] || grep -qF -e "$needle" "$tmp/out"; } &&
		! grep -q zqx "$tmp/out"; then
		echo "PASS $name"
	else
		echo "FAIL $name (exit $got, want $want${needle:+, want \"$needle\"})"
		sed 's/^/    /' "$tmp/out"
		fails=$((fails + 1))
	fi
}

# 1. Clean tree.
new_repo
check "clean tree passes" 0 ""
echo "fine" >"$repo/a.txt"
g add a.txt
check "clean staged file passes" 0 ""

# 2. Private key header.
new_repo
printf 'ok\n%s\n' "$key_header" >"$repo/key.txt"
g add key.txt
check "staged private key header fails" 1 "key.txt:2: private-key"

# 3. Home path with a real-looking name.
new_repo
printf '%s\n' "$home_path" >"$repo/path with space.txt"
g add "path with space.txt"
check "staged home path fails" 1 "path with space.txt:1: home-path"

# 4. Chat webhook URLs.
new_repo
printf '%s\n' "$discord_url" "$discordapp_url" "$slack_url" >"$repo/hooks.txt"
g add hooks.txt
check "staged discord.com webhook fails" 1 "hooks.txt:1: discord-webhook"
check "staged discordapp.com webhook fails" 1 "hooks.txt:2: discord-webhook"
check "staged slack webhook fails" 1 "hooks.txt:3: slack-webhook"

# Other section 8 token and path shapes.
new_repo
printf '%s\n' "$gh_token" "$gh_pat" "$aws_key" "$slack_token" "$mac_path" \
	"$win_path" "$fuse_path" "$wt_path" "$gho_token" "$ghs_token" \
	"$ant_key" "$proj_key" "$openai_key" "$google_key" "$gitlab_token" \
	"$npm_token" "$pypi_token" "$bearer" "$assigned" "$public_ip" \
	"$private_ip" >"$repo/shapes.txt"
g add shapes.txt
i=0
for class in github-token github-pat aws-access-key slack-token \
	macos-user-path windows-user-path temp-path temp-path github-token \
	github-token anthropic-key openai-key openai-key google-api-key \
	gitlab-token npm-token pypi-token bearer-token assigned-secret \
	public-ipv4 private-ipv4; do
	i=$((i + 1))
	check "staged $class fails" 1 "shapes.txt:$i: $class"
done

# 5. Untracked files.
new_repo
printf 'x\n%s\n' "$home_path" >"$repo/notes.txt"
check "untracked file with a finding fails" 1 "notes.txt:2: home-path"
echo "notes.txt" >"$repo/.gitignore"
check "ignored file is skipped" 0 ""

# Binary files are skipped.
new_repo
printf 'x\000%s\n' "$key_header" >"$repo/blob.bin"
check "untracked binary file is skipped" 0 ""
g add blob.bin
check "staged binary file is skipped" 0 ""

# 6. Progress edit on a branch.
new_repo
g checkout -q -b chore/T1-x
echo "- [~] T1" >"$repo/docs/progress/TRACKER.md"
g add docs/progress/TRACKER.md
check "staged progress edit on a branch fails" 1 \
	"docs/progress/TRACKER.md: progress file changed on branch chore/T1-x"
g commit -q -m "T1: edit progress"
check "committed progress edit on a branch fails" 1 \
	"docs/progress/TRACKER.md: progress file changed on branch chore/T1-x"

# A complete retirement is allowed; reviving the old tracker is not.
new_repo
g checkout -q -b docs/status
g rm -qr docs/progress
mkdir -p "$repo/docs/status"
echo "# Implemented" >"$repo/docs/status/README.md"
g add docs/status
check "replace the progress tree with status docs" 0 ""
g commit -q -m "consolidate status"
check "retire the whole tree in a range" 0 "" --range main...HEAD
printf '%s\n' "$home_path" >"$repo/docs/status/REMAINING.md"
g add docs/status
check "status docs are scanned" 1 "docs/status/REMAINING.md:1: home-path"
g rm -qf docs/status/REMAINING.md
mkdir -p "$repo/docs/progress"
echo "legacy" >"$repo/docs/progress/T1.md"
g add docs/progress
check "do not revive progress" 1 "docs/progress/T1.md: progress file changed"
g commit -q -m "restore a legacy log"
check "do not revive progress in a range" 1 "docs/progress/T1.md: progress file changed" --range HEAD~1..HEAD

# 7. Merge of main into a branch after main received progress commits.
new_repo
g checkout -q -b feat/T1-x
echo "code" >"$repo/code.txt"
g add code.txt
g commit -q -m "T1: add code"
g checkout -q main
echo "- [~] T1" >"$repo/docs/progress/TRACKER.md"
echo "task" >"$repo/docs/progress/T1.md"
g add docs/progress
g commit -q -m "progress: T1 claim"
g checkout -q feat/T1-x
check "branch behind main's progress passes" 0 ""
g merge -q --no-ff --no-commit main >/dev/null 2>&1
check "merge of main in progress passes" 0 ""
echo "- [x] T1" >"$repo/docs/progress/TRACKER.md"
g add docs/progress/TRACKER.md
check "merge of main with a changed progress file fails" 1 \
	"docs/progress/TRACKER.md: progress file changed"
g checkout main -- docs/progress/TRACKER.md
g commit -q --no-edit
check "merge of main committed passes" 0 ""

# 8. Placeholders.
new_repo
# shellcheck disable=SC2088 # a literal ~ placeholder is the test data
printf '%s\n' '/home/<user>' '/home/<user>/x' '/home/<name>/...' \
	'/home/<real-name>/' '~/x' '/Users/<name>/...' 'C:\Users\<name>\...' \
	'https://example.com/x' >"$repo/placeholders.txt"
g add placeholders.txt
check "placeholders pass" 0 ""

# Addresses and look-alikes that are not leaks.
new_repo
# shellcheck disable=SC2016 # a literal $VAR is the test data
printf '%s\n' 'listen 192.0.2.1:80' '198.51.100.7' 'to 203.0.113.9.' \
	'127.0.0.1' '0.0.0.0/0' '255.255.255.255' '224.0.0.251' \
	'10.0.0.0/8 172.16.0.0/12' '::ffff:11.0.0.0/104' '10.0.0.1/32' \
	'192.0.2.256' '999.0.0.1' 'version 1.2.3' 'v2.10.4.1' \
	'1.2.3.4.5' '1.0.0.0' 'resolver 1.1.1.1' 'Bearer <token>' \
	'HCLOUD_TOKEN=$HCLOUD_TOKEN' 'API_KEY=<key>' '/tmp/x' 'TOKEN_LEN=32' \
	'sk->sk_family' >"$repo/allowed.txt"
g add allowed.txt
check "documentation IPs, versions and placeholders pass" 0 ""

# 9. Progress edit on main.
new_repo
echo "- [~] T1" >"$repo/docs/progress/TRACKER.md"
g add docs/progress/TRACKER.md
check "staged progress edit on main passes" 0 ""
g commit -q -m "progress: T1 claim"
check "committed progress edit on main passes" 0 ""

# No main branch: the branch rule is skipped with a note.
new_repo
g branch -q -m trunk
echo "- [~] T1" >"$repo/docs/progress/TRACKER.md"
g add docs/progress/TRACKER.md
check "no main branch skips the branch rule" 0 "no main branch"

# --progress scans staged and unstaged edits under docs/progress only.
new_repo
echo "- [~] T1" >>"$repo/docs/progress/TRACKER.md"
echo "task" >"$repo/docs/progress/T1.md"
g add docs/progress/T1.md
check "--progress passes clean progress edits" 0 "" --progress
printf '%s\n' "$home_path" >>"$repo/docs/progress/TRACKER.md"
check "--progress flags an unstaged progress edit" 1 \
	"docs/progress/TRACKER.md:3: home-path" --progress
printf '%s\n' "$home_path" >"$repo/docs/progress/T1.md"
g add docs/progress/T1.md
check "--progress flags a staged new progress file" 1 \
	"docs/progress/T1.md:1: home-path" --progress

check "unknown option is a usage error" 2 "usage" --bogus

# usage_error NAME ARGS...: exit 2 and a single line of output.
usage_error() {
	name=$1
	shift
	check "$name" 2 "check-hygiene: " "$@"
	if [ "$(wc -l <"$tmp/out")" -ne 1 ]; then
		echo "FAIL $name prints one line"
		fails=$((fails + 1))
	fi
}

# --range scans the added lines of a commit range.
new_repo
printf 'base\n' >"$repo/old.txt"
g add old.txt
g commit -q -m "add old"
g checkout -q -b feat/T1-x
printf 'fine\n%s\n' "$home_path" >"$repo/new.txt"
g add new.txt
g commit -q -m "T1: add new"
check "--range flags an added line" 1 "new.txt:2: home-path" \
	--range main...feat/T1-x
check "--range two-dot flags an added line" 1 "new.txt:2: home-path" \
	--range main..feat/T1-x
printf '%s\n' "$key_header" >"$repo/staged.txt"
printf '%s\n' "$key_header" >"$repo/untracked.txt"
g add staged.txt
check "--range ignores staged and untracked files" 0 "" \
	--range feat/T1-x...feat/T1-x
g rm -q --cached staged.txt
rm "$repo/staged.txt" "$repo/untracked.txt"

# A finding the range removes, or that sits outside the range, passes.
new_repo
printf '%s\n' "$home_path" >"$repo/old.txt"
g add old.txt
g commit -q -m "add old"
g checkout -q -b feat/T1-x
echo "fine" >"$repo/old.txt"
g add old.txt
g commit -q -m "T1: remove the finding"
check "--range passes a removed finding" 0 "" --range main...feat/T1-x
echo "more" >"$repo/more.txt"
g add more.txt
g commit -q -m "T1: add more"
check "--range passes a finding in a commit outside it" 0 "" \
	--range feat/T1-x~1..feat/T1-x
check "--range on the finding's own commit fails" 1 "old.txt:1: home-path" \
	--range main~1..main

# Known limit: a line added and removed again inside the range is not in the
# net diff, so it passes. The secret scan in CI covers every commit.
new_repo
g checkout -q -b feat/T1-x
printf '%s\n' "$home_path" >"$repo/tmp.txt"
g add tmp.txt
g commit -q -m "T1: add a finding"
g rm -q tmp.txt
g commit -q -m "T1: remove it again"
check "--range does not see a line added and removed inside it" 0 "" \
	--range main...feat/T1-x

# Three dots scan the branch since the merge base; two dots the difference
# between the ends, which here restores a line that main removed.
new_repo
printf '%s\n' "$home_path" >"$repo/old.txt"
g add old.txt
g commit -q -m "add old"
g checkout -q -b feat/T1-x
echo "fine" >"$repo/new.txt"
g add new.txt
g commit -q -m "T1: add new"
g checkout -q main
g rm -q old.txt
g commit -q -m "remove old"
check "--range A...B scans only B's changes" 0 "" --range main...feat/T1-x
check "--range A..B scans the difference between the ends" 1 \
	"old.txt:1: home-path" --range main..feat/T1-x

# Branch rule for a range.
new_repo
g checkout -q -b chore/T1-x
echo "- [~] T1" >"$repo/docs/progress/TRACKER.md"
g add docs/progress/TRACKER.md
g commit -q -m "T1: edit progress"
check "--range with a progress change fails" 1 \
	"docs/progress/TRACKER.md: progress file changed in the range" \
	--range main...chore/T1-x

# A branch behind main's progress, and one that merged main, pass.
new_repo
g checkout -q -b feat/T1-x
echo "code" >"$repo/code.txt"
g add code.txt
g commit -q -m "T1: add code"
g checkout -q main
echo "- [~] T1" >"$repo/docs/progress/TRACKER.md"
echo "task" >"$repo/docs/progress/T1.md"
g add docs/progress
g commit -q -m "progress: T1 claim"
check "--range of a branch behind main's progress passes" 0 "" \
	--range main...feat/T1-x
check "--range two-dot of a branch behind main's progress fails" 1 \
	"docs/progress/T1.md: progress file changed in the range" \
	--range main..feat/T1-x
g checkout -q feat/T1-x
g merge -q --no-ff --no-edit main >/dev/null
g checkout -q main
echo "- [x] T1" >"$repo/docs/progress/TRACKER.md"
g add docs/progress/TRACKER.md
g commit -q -m "progress: T1 done"
check "--range of a branch that merged main passes" 0 "" \
	--range main...feat/T1-x
check "--range of a branch that merged main's tip passes" 0 "" \
	--range main~1...feat/T1-x

# A range on main: --no-branch-rule allows progress commits, not findings.
check "--range on main with progress commits fails the branch rule" 1 \
	"progress file changed in the range" --range main~2..main
check "--no-branch-rule passes progress commits" 0 "" \
	--range main~2..main --no-branch-rule
printf '%s\n' "$slack_url" >"$repo/hook.txt"
g add hook.txt
g commit -q -m "add hook"
check "--no-branch-rule still flags a finding" 1 "hook.txt:1: slack-webhook" \
	--range main~3..main --no-branch-rule

# The whole tree of a first commit: the range from the empty tree.
new_repo
printf 'x\n%s\n' "$aws_key" >"$repo/first.txt"
g add first.txt
g commit -q --amend -m init
empty=$(g hash-object -t tree /dev/null)
check "--range from the empty tree scans a first commit" 1 \
	"first.txt:2: aws-access-key" --range "$empty..main" --no-branch-rule
usage_error "--range of a first commit's parent is an error" \
	--range main~1..main

# Usage errors: exit 2, one line, nothing scanned.
usage_error "--range without an argument" --range
usage_error "--range with an unknown revision" --range main...nosuch
usage_error "--range with a single revision" --range main
usage_error "--range with an empty end" --range main..
usage_error "--range starting with -" --range -x..main
usage_error "--range with a tree in a three-dot range" --range "$empty...main"
usage_error "--range with --progress" --range main..main --progress
usage_error "--progress with --range" --progress --range main..main
usage_error "--no-branch-rule without --range" --no-branch-rule

# Commit emails must be GitHub noreply addresses; findings never show them.
new_repo
check "noreply identity passes" 0 ""
g config user.email zqx@example.com
check "private author email fails" 1 "identity: author-email"
g config user.email 1+test@users.noreply.github.com
GIT_COMMITTER_EMAIL=zqx@example.com
export GIT_COMMITTER_EMAIL
check "private committer email fails" 1 "identity: committer-email"
unset GIT_COMMITTER_EMAIL
check "--progress skips the identity" 0 "" --progress

new_repo
g checkout -q -b feat/T1-x
echo "a" >"$repo/a.txt"
g add a.txt
GIT_COMMITTER_EMAIL=noreply@github.com g commit -q -m "GitHub-made"
check "--range passes noreply@github.com as committer" 0 "" \
	--range main...feat/T1-x
echo "b" >"$repo/b.txt"
g add b.txt
g -c user.email=zqx@example.com commit -q -m "private author"
bad=$(g rev-parse --short HEAD)
check "--range flags a private author email" 1 "commit $bad: author-email" \
	--range main...feat/T1-x
echo "c" >"$repo/c.txt"
g add c.txt
g commit -q -m "after the private author"
check "--range A..B skips commits before A" 0 "" \
	--range feat/T1-x~1..feat/T1-x
check "--range A...B skips commits before the merge base" 0 "" \
	--range feat/T1-x~1...feat/T1-x
g checkout -q main
g -c user.email=zqx@example.com merge -q --no-ff --no-edit feat/T1-x
check "--range flags a private merge committer" 1 \
	"commit $(g rev-parse --short HEAD): committer-email" \
	--range main~1..main --no-branch-rule
empty=$(g hash-object -t tree /dev/null)
check "--range from the empty tree checks all history" 1 \
	"commit $bad: author-email" --range "$empty..main" --no-branch-rule

# The scripts pass their own check, and the hook blocks a bad commit.
new_repo
mkdir -p "$repo/scripts/hooks" "$repo/scripts/tests"
cp "$script" "$repo/scripts/check-hygiene.sh"
cp "$hook" "$repo/scripts/hooks/pre-commit"
cp "$here/check-hygiene-test.sh" "$repo/scripts/tests/check-hygiene-test.sh"
g add scripts
check "hygiene scripts pass their own check" 0 ""
g commit -q -m "add scripts"
printf '%s\n' "$home_path" >"$repo/bad.txt"
g add bad.txt
if g -c core.hooksPath=scripts/hooks commit -q -m bad >"$tmp/out" 2>&1; then
	echo "FAIL pre-commit hook blocks a finding"
	fails=$((fails + 1))
else
	echo "PASS pre-commit hook blocks a finding"
fi
echo "fine" >"$repo/bad.txt"
g add bad.txt
if g -c core.hooksPath=scripts/hooks commit -q -m good >"$tmp/out" 2>&1; then
	echo "PASS pre-commit hook allows a clean commit"
else
	echo "FAIL pre-commit hook allows a clean commit"
	sed 's/^/    /' "$tmp/out"
	fails=$((fails + 1))
fi

if [ "$fails" -ne 0 ]; then
	echo "$fails case(s) failed"
	exit 1
fi
echo "all cases passed"
