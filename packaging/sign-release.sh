#!/bin/sh
# Sign a draft GitHub release offline (ADR-0012). The maintainer runs this on
# the machine that holds the minisign secret key, never in CI. It downloads
# the draft's assets, checks both archives against release-manifest.txt and
# SHA256SUMS, signs the manifest (minisign asks for the key's passphrase on
# the terminal), verifies the new signature with the public key and uploads
# release-manifest.txt.minisig. --publish then takes the release out of draft.
#
#   sh packaging/sign-release.sh [--repo OWNER/REPO] [--key SECRET_KEY]
#       [--pubkey-file PUBLIC_KEY] [--publish] TAG
#
# Defaults: --repo tifuck/Syte, --key ~/.minisign/minisign.key and the
# public key next to it with the suffix .pub.
set -efu
unset CDPATH
LC_ALL=C
export LC_ALL
umask 077

die() { printf 'sign-release: %s\n' "$*" >&2; exit 1; }
usage() {
	die 'usage: sh packaging/sign-release.sh [--repo OWNER/REPO] [--key SECRET_KEY] [--pubkey-file PUBLIC_KEY] [--publish] TAG'
}
matches() {
	case $2 in *"
"*) return 1 ;; esac
	printf '%s\n' "$2" | grep -Eqx -- "$1"
}
hash() { result=$(sha256sum < "$1") || exit 1; printf '%s\n' "${result%% *}"; }

repo=tifuck/Syte
key=${HOME:?}/.minisign/minisign.key
pub='' publish='' tag=''
while [ $# -gt 0 ]; do
	case $1 in
		--publish) publish=yes; shift ;;
		--repo|--key|--pubkey-file)
			[ $# -ge 2 ] || usage
			case $1 in
				--repo) repo=$2 ;;
				--key) key=$2 ;;
				*) pub=$2 ;;
			esac
			shift 2 ;;
		-*) usage ;;
		*) [ -z "$tag" ] || usage; tag=$1; shift ;;
	esac
done
matches 'v[0-9]+\.[0-9]+\.[0-9]+' "$tag" || usage
matches '[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' "$repo" || die 'invalid --repo, expected OWNER/REPO'
pub=${pub:-${key%.key}.pub}
for tool in gh minisign sha256sum stat awk grep mktemp; do
	command -v "$tool" >/dev/null || die "missing $tool"
done
[ -f "$key" ] || die "missing secret key: $key"
[ -f "$pub" ] || die "missing public key: $pub"

work=$(mktemp -d "${TMPDIR:-/tmp}/sign-release.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

draft=$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft) || die "no release $tag in $repo"
[ "$draft" = true ] || die "$tag is not a draft; refusing to sign a published release"
# get NAME: download one asset of the draft into $work.
get() {
	gh release download "$tag" --repo "$repo" --dir "$work" --pattern "$1" || die "cannot download $1"
	{ [ -f "$work/$1" ] && [ ! -L "$work/$1" ]; } || die "missing asset: $1"
}
manifest=release-manifest.txt
get "$manifest"
get SHA256SUMS
[ "$(stat -c %s "$work/$manifest")" -le 4096 ] || die 'manifest too large'

# The same strict format get-syte.sh accepts.
fields='version tag channel arch min_agent cli_archive cli_sha256 cli_size desktop_archive desktop_sha256 desktop_size exec_sensor_sha256'
parsed=$(awk -v fields="$fields" '
	BEGIN { n = split(fields, f, " "); for (i = 1; i <= n; i++) known[f[i]] = 1 }
	NR == 1 { if ($0 != "#syte-release-manifest 1") bad = 1; next }
	!/^[a-z0-9_]+: [A-Za-z0-9._+-]+$/ { bad = 1; exit }
	{
		k = $0; sub(/:.*/, "", k)
		v = $0; sub(/^[^ ]* /, "", v)
		if (!(k in known) || (k in val)) { bad = 1; exit }
		val[k] = v
	}
	END {
		if (bad || NR == 0) exit 1
		for (i = 1; i <= n; i++) { if (!(f[i] in val)) exit 1; print val[f[i]] }
	}' "$work/$manifest") || die 'malformed release manifest'
{
	read -r version; read -r release_tag; read -r channel; read -r arch; read -r min_agent
	read -r cli_archive; read -r cli_sha256; read -r cli_size
	read -r desktop_archive; read -r desktop_sha256; read -r desktop_size
	read -r exec_sensor_sha256
} <<EOF
$parsed
EOF
semver='[0-9]+\.[0-9]+\.[0-9]+'
{ [ "$release_tag" = "$tag" ] && [ "v$version" = "$tag" ] && matches "$semver" "$min_agent"; } ||
	die "manifest is not for $tag"
{ [ "$channel" = stable ] && matches '[a-z0-9_]+' "$arch"; } || die 'invalid channel or architecture'

# check NAME SHA256 SIZE MODE: download an archive and compare it with the
# manifest and SHA256SUMS before anything is signed.
check() {
	matches "[A-Za-z0-9][A-Za-z0-9._+-]*-linux-$arch-$4\\.tar\\.gz" "$1" || die "unsafe archive name: $1"
	{ matches '[0-9a-f]{64}' "$2" && matches '[1-9][0-9]{0,9}' "$3"; } || die "invalid digest or size for $1"
	get "$1"
	[ "$(stat -c %s "$work/$1")" = "$3" ] || die "$1: size differs from the manifest"
	[ "$(hash "$work/$1")" = "$2" ] || die "$1: SHA-256 differs from the manifest"
	grep -Fxq "$2  $1" "$work/SHA256SUMS" || die "$1: not in SHA256SUMS"
}
check "$cli_archive" "$cli_sha256" "$cli_size" cli
check "$desktop_archive" "$desktop_sha256" "$desktop_size" desktop
grep -Fxq "$(hash "$work/$manifest")  $manifest" "$work/SHA256SUMS" || die "$manifest: not in SHA256SUMS"
get get-syte.sh
get exec-sensor.sha256
(cd "$work" && sha256sum --strict --quiet -c SHA256SUMS) || die 'SHA256SUMS does not match the assets'
read -r sensor_sha sensor_name < "$work/exec-sensor.sha256"
[ "$sensor_sha:$sensor_name" = "$exec_sensor_sha256:exec-sensor" ] || die 'exec-sensor.sha256 differs from the manifest'

printf 'Signing %s %s:\n  %s %s\n  %s %s\n' "$repo" "$tag" "$cli_sha256" "$cli_archive" "$desktop_sha256" "$desktop_archive"
minisign -S -s "$key" -m "$work/$manifest" -x "$work/$manifest.minisig" -t "$repo $tag $manifest" ||
	die 'signing failed'
minisign -V -q -p "$pub" -m "$work/$manifest" -x "$work/$manifest.minisig" ||
	die "the new signature does not verify with $pub"
gh release upload "$tag" "$work/$manifest.minisig" --repo "$repo" --clobber || die 'upload failed'
if [ -n "$publish" ]; then
	gh release edit "$tag" --repo "$repo" --draft=false || die 'publishing failed'
	echo "Signed and published $tag."
else
	echo "Signed $tag; still a draft. Publish with --publish or on GitHub."
fi
