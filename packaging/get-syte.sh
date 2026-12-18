#!/bin/sh
# Download, authenticate and install a signed release (packaging/README.md,
# "GitHub Releases and offline signing"). Order of trust: the minisign
# signature of release-manifest.txt is checked before the manifest is read,
# the archive's size and SHA-256 from that manifest before it is unpacked,
# and the bundle's install.sh receives the digest of its release.manifest
# from the authenticated archive. install.sh itself requires root.
#
#   sh get-syte.sh (--cli | --desktop --user LOGIN) [--version TAG]
#       [--pubkey KEY] [--repo OWNER/REPO] [--base-url URL] [--dry-run]
#       [--insecure-sha256 MANIFEST_SHA256]
#
# --base-url takes https://, http://, file:/// or an absolute directory
# holding the release assets (mirrors and offline tests). Without
# --version the latest published release is used.
set -efu
unset CDPATH
LC_ALL=C
export LC_ALL
umask 077

# The release public key (minisign Ed25519, key id 5BA7CA55BA4FDB96), the
# same as RELEASE_PUBLIC_KEY in crates/common/src/update.rs. --pubkey or
# SYTE_PUBKEY replaces it (mirrors, tests, a key rotation). The signature
# check is never skipped, only replaced by --insecure-sha256 for private tests.
PUBKEY=RWSW20+6VcqnW7CGuMiszYpKlpTtf1zNFXHzc7OozJr2eNJzb4krSDeY

die() { printf 'get-syte: %s\n' "$*" >&2; exit 1; }
usage() {
	die 'usage: get-syte.sh (--cli | --desktop --user LOGIN) [--version TAG] [--pubkey KEY] [--repo OWNER/REPO] [--base-url URL] [--insecure-sha256 MANIFEST_SHA256] [--dry-run]'
}
# matches ERE VALUE: the whole single-line value matches.
matches() {
	case $2 in *"
"*) return 1 ;; esac
	printf '%s\n' "$2" | grep -Eqx -- "$1"
}
hash() { result=$(sha256sum < "$1") || exit 1; printf '%s\n' "${result%% *}"; }

mode='' user='' tag='' base='' dry='' insecure=''
repo=tifuck/Syte
pubkey=${SYTE_PUBKEY:-$PUBKEY}
while [ $# -gt 0 ]; do
	case $1 in
		--cli) [ -z "$mode" ] || usage; mode=cli; shift ;;
		--desktop) [ -z "$mode" ] || usage; mode=desktop; shift ;;
		--dry-run) dry=yes; shift ;;
		--user|--version|--pubkey|--repo|--base-url|--insecure-sha256)
			[ $# -ge 2 ] || usage
			case $1 in
				--user) user=$2 ;;
				--version) tag=$2 ;;
				--pubkey) pubkey=$2 ;;
				--repo) repo=$2 ;;
				--base-url) base=$2 ;;
				*) insecure=$2 ;;
			esac
			shift 2 ;;
		*) usage ;;
	esac
done
case $mode in
	desktop) matches '[A-Za-z_][A-Za-z0-9._-]{0,31}' "$user" || die 'desktop requires --user LOCAL_LOGIN' ;;
	cli) [ -z "$user" ] || usage ;;
	*) usage ;;
esac
[ -z "$tag" ] || matches 'v[0-9]+\.[0-9]+\.[0-9]+' "$tag" || die 'invalid --version, expected vMAJOR.MINOR.PATCH'
matches '[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' "$repo" || die 'invalid --repo, expected OWNER/REPO'
if [ -z "$base" ]; then
	if [ -n "$tag" ]; then
		base=https://github.com/$repo/releases/download/$tag
	else
		base=https://github.com/$repo/releases/latest/download
	fi
fi
base=${base%/}
case $base in
	https://*) proto='=https' ;;
	http://*) proto='=http,https' ;;
	file:///*|/*) proto= ;;
	*) die 'base URL must be https://, http://, file:/// or an absolute directory' ;;
esac

for tool in sha256sum stat tar gzip awk grep mktemp uname cp; do
	command -v "$tool" >/dev/null || die "missing $tool"
done
if [ -n "$proto" ]; then command -v curl >/dev/null || die 'missing curl'; fi
if [ -n "$insecure" ]; then
	matches '[0-9a-f]{64}' "$insecure" || die '--insecure-sha256 needs a lowercase 64-digit SHA-256'
else
	[ -n "$pubkey" ] || die 'no release public key: pass --pubkey KEY or set SYTE_PUBKEY'
	matches '[A-Za-z0-9+/]{56}' "$pubkey" || die 'invalid minisign public key'
	command -v minisign >/dev/null || die 'minisign not found on PATH; install it to verify the release signature'
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/get-syte.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

# fetch NAME MAX_BYTES: copy or download one release asset into $work.
fetch() {
	case $base in
		http*)
			curl -fsSL --proto "$proto" --proto-redir "$proto" --max-filesize "$2" \
				-o "$work/$1" "$base/$1" || die "download failed: $1" ;;
		*)
			src=${base#file://}/$1
			{ [ -f "$src" ] && [ ! -L "$src" ]; } || die "missing release asset: $1"
			cp -- "$src" "$work/$1" ;;
	esac
	[ "$(stat -c %s "$work/$1")" -le "$2" ] || die "release asset too large: $1"
}

manifest=release-manifest.txt
fetch "$manifest" 4096
if [ -n "$insecure" ]; then
	[ "$(hash "$work/$manifest")" = "$insecure" ] || die 'manifest does not match --insecure-sha256'
	echo 'get-syte: WARNING: signature not checked (--insecure-sha256), private testing only' >&2
else
	fetch "$manifest.minisig" 4096
	minisign -V -q -P "$pubkey" -m "$work/$manifest" -x "$work/$manifest.minisig" >/dev/null ||
		die 'invalid release signature'
fi

# Strict format: the header, then each known key exactly once as
# "key: value", values from a small character set. Read as data only.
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
{ matches "$semver" "$version" && [ "$release_tag" = "v$version" ] && matches "$semver" "$min_agent"; } ||
	die 'invalid release version'
[ -z "$tag" ] || [ "$release_tag" = "$tag" ] || die "manifest is for $release_tag, not $tag"
[ "$channel" = stable ] || die "unsupported channel: $channel"
[ "$arch" = "$(uname -m)" ] || die "release is for $arch, not $(uname -m)"
matches '[0-9a-f]{64}' "$exec_sensor_sha256" || die 'invalid exec sensor digest'
case $mode in
	cli) archive=$cli_archive sha=$cli_sha256 size=$cli_size ;;
	*) archive=$desktop_archive sha=$desktop_sha256 size=$desktop_size ;;
esac
# A plain file name: no directory, no leading dot or dash.
matches "[A-Za-z0-9][A-Za-z0-9._+-]*-linux-$arch-$mode\\.tar\\.gz" "$archive" ||
	die "unsafe or unexpected archive name: $archive"
{ matches '[0-9a-f]{64}' "$sha" && matches '[1-9][0-9]{0,9}' "$size" && [ "$size" -le 1073741824 ]; } ||
	die 'invalid archive digest or size'

fetch "$archive" "$size"
{ [ "$(stat -c %s "$work/$archive")" = "$size" ] && [ "$(hash "$work/$archive")" = "$sha" ]; } ||
	die "archive does not match the signed manifest: $archive"
name=${archive%.tar.gz}
# Every member must sit inside the one bundle directory.
tar -tzf "$work/$archive" | awk -v n="$name" '
	($0 != n && $0 != (n "/") && index($0, n "/") != 1) || /(^|\/)\.\.(\/|$)/ { bad = 1 }
	END { exit bad || NR == 0 }' || die 'unexpected archive layout'
mkdir "$work/bundle"
tar -xzf "$work/$archive" -C "$work/bundle" --no-same-owner
dir=$work/bundle/$name
{ [ -f "$dir/install.sh" ] && [ -f "$dir/release.manifest" ]; } || die 'bundle lacks install.sh or release.manifest'
bundle_sha=$(hash "$dir/release.manifest")
if [ "$mode" = desktop ]; then
	set -- --desktop --user "$user" --sha256 "$bundle_sha"
else
	set -- --cli --sha256 "$bundle_sha"
fi
printf 'Verified %s %s (SHA-256 %s)\n' "$release_tag" "$archive" "$sha"
if [ -n "$dry" ]; then
	printf 'Dry run: would run sh ./install.sh %s\n' "$*"
	exit 0
fi
cd "$dir"
sh ./install.sh "$@"
