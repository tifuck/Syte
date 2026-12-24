#!/bin/sh
# Real Git and Cargo in disposable local repositories. No GitHub or signing key.
set -efu
unset CDPATH
root=$(cd "$(dirname "$0")/../.." && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/release-handoff.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
export GIT_AUTHOR_NAME=Test GIT_COMMITTER_NAME=Test
export GIT_AUTHOR_EMAIL=1+test@users.noreply.github.com GIT_COMMITTER_EMAIL=1+test@users.noreply.github.com
export GIT_ALLOW_PROTOCOL=file CARGO_NET_OFFLINE=true
export TMPDIR="$work" PATH="$work/bin:$PATH"
mkdir "$work/bin"
cat > "$work/bin/gh" <<'EOF'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$fixture/calls"
case "$1 $2" in
	'repo view') echo tifuck/Syte ;;
	'pr create')
		[ "$3 $4 $5" = '--base main --head' ]
		echo "$6" > "$fixture/branch"
		echo https://example.com/pull/1 ;;
	'run list')
		[ "$3 $5 $7 $9" = '--workflow --event --branch --commit' ]
		case "$4 $6" in
			'ci.yml pull_request') ref=refs/heads/$8; run=1 ;;
			'ci.yml push') ref=refs/heads/main; run=2 ;;
			'release.yml push') ref=refs/tags/$8; run=3 ;;
			*) exit 2 ;;
		esac
		[ "$(git --git-dir="$fixture/origin" rev-parse "$ref^{commit}")" = "${10}" ]
		echo "$run" ;;
	'run watch')
		[ "$6" = --exit-status ]
		[ "$scenario" != "fail-$3" ]
		if [ "$scenario:$3" = advanced:2 ]; then
			[ -d "$fixture/merger" ] || git clone -q "$fixture/origin" "$fixture/merger"
			git -C "$fixture/merger" commit -qm 'another change' --allow-empty
			git -C "$fixture/merger" push -q origin main
		fi ;;
	'pr checks')
		[ "$scenario" != checks-failed ]
		case $scenario in
			moved)
				git clone -q "$fixture/origin" "$fixture/merger"
				git -C "$fixture/merger" commit -qm 'another change' --allow-empty
				git -C "$fixture/merger" push -q origin main ;;
			rejected)
				printf '%s\n' '#!/bin/sh' 'while read -r old new ref; do [ "$ref" != refs/heads/main ] || exit 1; done' \
					> "$fixture/origin/hooks/pre-receive"
				chmod +x "$fixture/origin/hooks/pre-receive" ;;
		esac ;;
	'pr view')
		[ "$4 $5 $6 $7" = '--json state --jq .state' ]
		branch=$(cat "$fixture/branch")
		main=$(git --git-dir="$fixture/origin" rev-parse main)
		head=$(git --git-dir="$fixture/origin" rev-parse "refs/heads/$branch")
		git --git-dir="$fixture/origin" merge-base --is-ancestor "$head" "$main"
		[ "$(git --git-dir="$fixture/origin" log -1 --format=%ae "$main")" = 1+test@users.noreply.github.com ]
		if [ "$scenario" = auto-delete ]; then git --git-dir="$fixture/origin" update-ref -d "refs/heads/$branch"; fi
		echo MERGED ;;
	'release view')
		[ "$3" = v1.2.4 ]
		if [ "$scenario" != published ]; then echo https://example.com/draft; fi ;;
	*) exit 2 ;;
esac
EOF
chmod +x "$work/bin/gh"

setup() {
	scenario=$1
	fixture=$work/$scenario
	export fixture scenario
	mkdir "$fixture"
	git init -q --bare -b main "$fixture/origin"
	git clone -q "$fixture/origin" "$fixture/main" 2> "$fixture/clone.log"
	cd "$fixture/main"
	mkdir scripts app app/src
	cp "$root/scripts/release.sh" "$root/scripts/check-hygiene.sh" scripts/
	printf '%s\n' '[workspace]' 'resolver = "2"' 'members = ["app"]' '[workspace.package]' 'version = "1.2.3"' > Cargo.toml
	printf '%s\n' '[package]' 'name = "syte-test"' 'version.workspace = true' > app/Cargo.toml
	echo 'fn main() {}' > app/src/main.rs
	cargo generate-lockfile --offline
	git add -- Cargo.toml Cargo.lock app scripts
	git commit -qm initial
	git tag v1.2.3
	git push -q origin main refs/tags/v1.2.3
	: > "$fixture/calls"
}
run() { sh scripts/release.sh "$@" </dev/null > "$fixture/result" 2>&1; }
refuse() {
	if run "$@"; then echo "unexpected success: $scenario $*" >&2; exit 1; fi
}
no_tag() {
	if git --git-dir="$fixture/origin" show-ref --verify --quiet refs/tags/v1.2.4; then exit 1; fi
}
clean() {
	[ -z "$(git status --porcelain)" ]
	[ "$(git rev-parse HEAD)" = "$(git --git-dir="$fixture/origin" rev-parse main)" ]
	[ "$(git worktree list --porcelain | grep -c '^worktree ')" = 1 ]
	[ -z "$(git branch --list 'chore/release-*')" ]
	[ -z "$(git ls-remote --heads origin 'refs/heads/chore/release-*')" ]
}

setup guards
run --dry-run
grep -q '1.2.3 -> 1.2.4' "$fixture/result"
refuse
refuse 1.2.3
refuse 1.1.9
refuse 1.2.04
refuse '1.2.4;false'
refuse --publish
GIT_AUTHOR_EMAIL=private@example.com refuse 1.2.4
grep -q 'noreply email for GIT_AUTHOR_IDENT' "$fixture/result"
GIT_COMMITTER_EMAIL=private@example.com refuse 1.2.4
grep -q 'noreply email for GIT_COMMITTER_IDENT' "$fixture/result"
if grep -q 'private@example.com' "$fixture/result"; then exit 1; fi
echo 'PASS refuse non-noreply identities before any GitHub operation'
touch untracked
refuse 1.2.4
[ ! -s "$fixture/calls" ]
no_tag
echo 'PASS dry run, confirmation, version validation and dirty checkout'

setup auto-delete
run 1.2.4 || { cat "$fixture/result"; exit 1; }
clean
grep -qx 'version = "1.2.4"' Cargo.toml
grep -qx 'version = "1.2.4"' Cargo.lock
[ "$(git rev-parse 'v1.2.4^{commit}')" = "$(git rev-parse HEAD)" ]
[ "$(git --git-dir="$fixture/origin" cat-file -t refs/tags/v1.2.4)" = tag ]
grep -q 'sign-release.sh --publish v1.2.4' "$fixture/result"
refuse 1.2.4
echo 'PASS version PR, merge, cleanup, annotated tag and unsigned draft'

setup separate
run --bump-only 1.2.4 || { cat "$fixture/result"; exit 1; }
clean
no_tag
run 1.2.4 || { cat "$fixture/result"; exit 1; }
[ "$(grep -c '^pr create' "$fixture/calls")" = 1 ]
grep -q '^release view v1.2.4' "$fixture/calls"
echo 'PASS bump only, then draft the same version without a second PR'

setup pack
mkdir rules
echo '#min_agent: 1.2.3' > rules/pack.manifest
git add -- rules
git commit -qm 'new pack'
git push -q origin main
refuse --dry-run 1.2.4
refuse 1.2.4
grep -q '#min_agent is not 1.2.4' "$fixture/result"
[ ! -s "$fixture/calls" ]
run --bump-only 1.2.4 || { cat "$fixture/result"; exit 1; }
grep -q '#min_agent is not 1.2.4' "$fixture/result"
refuse 1.2.4
no_tag
echo '#min_agent: 1.2.4' > rules/pack.manifest
git commit -qam 'raise min_agent'
git push -q origin main
run 1.2.4 || { cat "$fixture/result"; exit 1; }
git --git-dir="$fixture/origin" show-ref --verify --quiet refs/tags/v1.2.4
echo 'PASS no draft while a changed pack accepts older agents'

for stage in fail-1 checks-failed moved rejected fail-2 advanced fail-3 published; do
	setup "$stage"
	refuse 1.2.4
	case $stage in
		fail-1|checks-failed|moved|rejected)
			no_tag
			[ -n "$(git ls-remote --heads origin 'refs/heads/chore/release-*')" ]
			[ "$(git rev-parse HEAD)" = "$(git rev-parse v1.2.3)" ]
			case $stage in
				moved) grep -q 'main changed; check' "$fixture/result" ;;
				rejected) grep -q 'push to main rejected' "$fixture/result"; [ -z "$(git status --porcelain)" ] ;;
			esac ;;
		fail-2) clean; no_tag ;;
		advanced) no_tag; grep -q 'main changed' "$fixture/result" ;;
		fail-3|published) clean; git --git-dir="$fixture/origin" show-ref --verify --quiet refs/tags/v1.2.4 ;;
	esac
	if grep -q 'sign-release.sh --publish' "$fixture/result"; then exit 1; fi
	echo "PASS stopped safely: $stage"
done
