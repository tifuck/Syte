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

fails=0
n=0

# Creates $repo: a fresh repository on main with one commit.
new_repo() {
	n=$((n + 1))
	repo=$tmp/r$n
	git init -q -b main "$repo"
	git -C "$repo" config user.name test
	git -C "$repo" config user.email test@example.com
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
	"$win_path" >"$repo/shapes.txt"
g add shapes.txt
i=0
for class in github-token github-pat aws-access-key slack-token \
	macos-user-path windows-user-path; do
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
printf '%s\n' '/home/<user>' '/home/<user>/x' '/home/<name>/...' \
	'/home/<real-name>/' '~/x' '/Users/<name>/...' 'C:\Users\<name>\...' \
	'https://example.com/x' >"$repo/placeholders.txt"
g add placeholders.txt
check "placeholders pass" 0 ""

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
