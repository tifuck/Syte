#!/bin/sh
# Prepare a Syte release. Signing and publication stay on the maintainer's machine.
set -efu
unset CDPATH
export LC_ALL=C GH_PROMPT_DISABLED=1

die() { printf 'release: %s\n' "$*" >&2; exit 1; }
usage() {
	cat <<'EOF'
Usage: sh scripts/release.sh [--dry-run] [--bump-only] [X.Y.Z]

From clean, current main. Without a version, confirm the suggested patch or
untagged workspace version. An explicit version authorizes the displayed steps.
  --dry-run     Show the local plan only; no changes or GitHub calls.
  --bump-only   Merge just the version PR. Do not tag or build a release.
By default the script stops at a GitHub draft, before verification and signing.
EOF
}
version() {
	awk '/^\[/ { pkg=($0=="[workspace.package]") }
		pkg && $1=="version" { gsub(/"/,"",$3); print $3 }' Cargo.toml
}
valid() {
	case $1 in *[!0-9.]*) return 1 ;; esac
	printf '%s\n' "$1" | grep -Eqx '(0|[1-9][0-9]{0,18})(\.(0|[1-9][0-9]{0,18})){2}'
}
clean_main() {
	[ "$(git branch --show-current)" = main ] || die 'run from the main checkout'
	changes=$(git status --porcelain) || die 'cannot check the worktree'
	[ -z "$changes" ] || die 'main has uncommitted changes'
}

# Commits, the merge and tags are all made locally with Git's identity.
noreply_email() {
	identity=$(git var "$1") || die 'cannot read the Git identity'
	address=${identity##*<}
	address=${address%%>*}
	case $address in
		?*@users.noreply.github.com) printf '%s\n' "$address" ;;
		*) die "use the GitHub account's noreply email for $1 before releasing" ;;
	esac
}

# GitHub can take a moment to register a run. Never watch a previous commit.
watch_run() {
	echo "Waiting for $1 on $3 ($4)"
	tries=0
	while :; do
		run=$(gh run list --workflow "$1" --event "$2" --branch "$3" --commit "$4" \
			--limit 1 --json databaseId --jq '.[0].databaseId // empty')
		[ -z "$run" ] || break
		tries=$((tries + 1))
		[ "$tries" -lt 6 ] || die "no $1 run for $4; check GitHub Actions"
		sleep 30
	done
	gh run watch "$run" --interval 30 --exit-status || die "check Actions run $run before continuing"
}

dry=no bump_only=no requested=
while [ "$#" -gt 0 ]; do
	case $1 in
		--dry-run) dry=yes ;;
		--bump-only) bump_only=yes ;;
		-h|--help) usage; exit 0 ;;
		-*) usage >&2; exit 2 ;;
		*)
			[ -z "$requested" ] || die 'expected only one version'
			valid "$1" || die 'expected X.Y.Z without leading zeros'
			requested=$1 ;;
	esac
	shift
done
cd "$(dirname "$0")/.."
current=$(version)
valid "$current" || die 'invalid workspace version'
target=$requested
if [ -z "$target" ]; then
	if [ "$bump_only" = yes ] || git show-ref --verify --quiet "refs/tags/v$current"; then
		target=${current%.*}.$((${current##*.} + 1))
	else
		target=$current
	fi
fi
valid "$target" || die 'specify a valid next version'
tag=v$target
branch=chore/release-$tag
[ "$(printf '%s\n' "$current" "$target" | sort -V | tail -n 1)" = "$target" ] || die 'refusing a downgrade'
if git show-ref --verify --quiet "refs/tags/$tag"; then die "$tag already exists"; fi
if [ "$current" != "$target" ]; then
	echo "Version: $current -> $target. Open and merge $branch after CI, then remove it."
else
	[ "$bump_only" = no ] || die 'choose a newer version for a bump'
	echo "Version: $current already in Cargo.toml. No bump PR needed."
fi
if [ "$bump_only" = no ]; then
	echo "After main CI, push $tag and wait for the CLI and desktop draft. No signing or publishing."
else
	echo 'Bump only. No tag or release.'
fi
# A pack changed since the last release may use what older agents lack, so it
# must refuse them. Only after the bump: an agent refuses a newer min_agent.
last=$(git describe --tags --match 'v*' --abbrev=0 2>/dev/null) || last=
if [ -n "$last" ] && ! git diff --quiet "$last" HEAD -- rules/pack.manifest &&
	! grep -qx "#min_agent: $target" rules/pack.manifest; then
	stale="rules/pack.manifest changed since $last but its #min_agent is not $target"
	[ "$bump_only" = yes ] || die "$stale; bump with --bump-only, then fix it in a PR (rules/README.md)"
	echo "Before the release: $stale. Fix it in a PR right after this bump (rules/README.md)."
fi
[ "$dry" = no ] || exit 0
clean_main
if [ -z "$requested" ]; then
	[ -t 0 ] || die 'confirmation needs a terminal; pass an explicit version to proceed'
	printf 'Proceed with %s? [y/N] ' "$tag"
	read -r answer || exit 1
	case $answer in y|Y|yes|YES) ;; *) echo 'Cancelled.'; exit 0 ;; esac
fi

noreply_email GIT_AUTHOR_IDENT >/dev/null
noreply_email GIT_COMMITTER_IDENT >/dev/null
base=$(git rev-parse HEAD)
[ "$(gh repo view --json nameWithOwner --jq .nameWithOwner)" = tifuck/Syte ] || die 'expected the tifuck/Syte repository'
git fetch origin --tags
[ "$(git rev-parse origin/main)" = "$base" ] || die 'update main with git merge --ff-only origin/main and retry'
if git show-ref --verify --quiet "refs/tags/$tag"; then die "$tag already exists on origin"; fi
release=$base
if [ "$target" != "$current" ]; then
	command -v cargo >/dev/null || die 'cargo is required to bump the workspace version'
	remote=$(git ls-remote --heads origin "refs/heads/$branch")
	[ -z "$remote" ] || die "$branch already exists; check for an unfinished PR"
	parent=${TMPDIR:-/tmp}/syte-wt
	mkdir -p "$parent"
	wt=$(mktemp -d "$parent/release.XXXXXXXX")
	git worktree add --no-track -b "$branch" "$wt" "$base" || { rmdir "$wt"; exit 1; }
	echo "Version worktree: $wt (kept if the handoff fails)"
	(
		cd "$wt"
		sed -i "/^\\[workspace\\.package\\]$/,/^\\[/s/^version = \"[0-9.]*\"$/version = \"$target\"/" Cargo.toml
		[ "$(version)" = "$target" ] || die 'cannot update workspace version'
		cargo update --workspace
		if git diff --quiet -- Cargo.lock; then die 'Cargo.lock did not change'; fi
		git add -- Cargo.toml Cargo.lock
		git diff --cached --check
		changes=$(git diff --cached -U0 -- Cargo.toml Cargo.lock)
		printf '%s\n' "$changes" | awk -v old="$current" -v new="$target" '
			/^[+-]/ && !/^(---|\+\+\+) / && $0 != "-version = \"" old "\"" && $0 != "+version = \"" new "\"" {exit 1}
		' || die 'unexpected manifest or lockfile changes'
		sh scripts/check-hygiene.sh
		git commit -m "chore: version $target"
		sh scripts/check-hygiene.sh --range "$base...HEAD"
	)
	head=$(git -C "$wt" rev-parse HEAD)
	git push --no-follow-tags -u origin "refs/heads/$branch"
	pr=$(gh pr create --base main --head "$branch" --title "chore: version $target" --body "Bump the Syte workspace and lockfile from $current to $target.")
	echo "$pr"
	watch_run ci.yml pull_request "$branch" "$head"
	gh pr checks "$pr" --watch --interval 30 --fail-fast
	# GitHub would sign its own merge commit with the account's email, so
	# merge locally and push; GitHub then marks the PR merged.
	git fetch origin
	[ "$(git rev-parse origin/main)" = "$base" ] || die "main changed; check $pr before merging"
	[ "$(git rev-parse "origin/$branch")" = "$head" ] || die 'remote branch changed; keeping it'
	clean_main
	git merge --no-ff -m "Merge pull request #${pr##*/} from tifuck/$branch" "$head"
	release=$(git rev-parse HEAD)
	sh scripts/check-hygiene.sh --range "$base..$release" --no-branch-rule
	if ! git push --no-follow-tags origin "$release:refs/heads/main"; then
		git reset -q --keep "$base"
		die "push to main rejected; check $pr before merging"
	fi
	tries=0
	until [ "$(gh pr view "$pr" --json state --jq .state)" = MERGED ]; do
		tries=$((tries + 1))
		[ "$tries" -lt 6 ] || die "merge pushed but $pr is not MERGED; check it"
		sleep 5
	done
	[ "$(git rev-parse "refs/heads/$branch")" = "$head" ] || die 'local branch changed; keeping it'
	remote=$(git ls-remote --heads origin "refs/heads/$branch")
	if [ -n "$remote" ]; then
		[ "${remote%%[[:space:]]*}" = "$head" ] || die 'remote branch changed; keeping it'
		git push --no-follow-tags origin --delete "$branch"
	fi
	git worktree remove "$wt"
	git branch -d "$branch"
	remote=$(git ls-remote --heads origin "refs/heads/$branch")
	[ -z "$remote" ] || die "remote branch $branch still exists"
fi
[ "$bump_only" = no ] || exit 0
watch_run ci.yml push main "$release"
git fetch origin
clean_main
if [ "$(git rev-parse HEAD)" != "$release" ] || [ "$(git rev-parse origin/main)" != "$release" ]; then
	die 'main changed; review before tagging'
fi
[ "$(version)" = "$target" ] || die 'workspace version changed; review before tagging'
git tag -a "$tag" "$release" -m "Syte $tag"
git push --no-follow-tags origin "refs/tags/$tag"
watch_run release.yml push "$tag" "$release"
draft=$(gh release view "$tag" --json isDraft,url --jq 'select(.isDraft) | .url')
[ -n "$draft" ] || die "expected a draft for $tag"
printf 'Draft: %s\nOn the signing machine run: sh packaging/sign-release.sh --publish %s\n' "$draft" "$tag"
