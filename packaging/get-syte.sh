#!/bin/sh
# Download, authenticate and install a signed release (packaging/README.md,
# "GitHub Releases and offline signing"). Order of trust: the minisign
# signature of release-manifest.txt is checked (with minisign when it is on
# PATH, otherwise with the openssl command, OpenSSL 3.0 or later) before the
# manifest is read, the archive's size and SHA-256 from that manifest before
# it is unpacked, and the bundle's install.sh receives the digest of its
# release.manifest from the authenticated archive. install.sh itself
# requires root.
#
#   sh get-syte.sh (--cli | --desktop --user LOGIN) [--network-profile recommended] [--version TAG]
#       [--pubkey KEY] [--repo OWNER/REPO] [--base-url URL] [--dry-run]
#       [--insecure-sha256 MANIFEST_SHA256]
#
# --network-profile recommended is for a fresh install only. It opts into
# endpoint and packet metadata, raw socket events, DNS names, accounting,
# audit detection and up to 24 hours of local socket history and baselines.
# Alerts persist separately.
# No payload storage or authentication correlation.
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
	die 'usage: get-syte.sh (--cli | --desktop --user LOGIN) [--network-profile recommended] [--version TAG] [--pubkey KEY] [--repo OWNER/REPO] [--base-url URL] [--insecure-sha256 MANIFEST_SHA256] [--dry-run]'
}
# matches ERE VALUE: the whole single-line value matches.
matches() {
	case $2 in *"
"*) return 1 ;; esac
	printf '%s\n' "$2" | grep -Eqx -- "$1"
}
hash() { result=$(sha256sum < "$1") || exit 1; printf '%s\n' "${result%% *}"; }

mode='' user='' tag='' base='' dry='' insecure='' verifier='' network_profile=''
repo=tifuck/Syte
pubkey=${SYTE_PUBKEY:-$PUBKEY}
while [ $# -gt 0 ]; do
	case $1 in
		--cli) [ -z "$mode" ] || usage; mode=cli; shift ;;
		--desktop) [ -z "$mode" ] || usage; mode=desktop; shift ;;
		--dry-run) dry=yes; shift ;;
		--network-profile)
			if [ -n "$network_profile" ] || [ "${2-}" != recommended ]; then usage; fi
			network_profile=$2; shift 2 ;;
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
	if command -v minisign >/dev/null; then
		verifier=minisign
	elif command -v openssl >/dev/null && openssl version 2>/dev/null | awk '
		NR == 1 { split($2, v, "."); ok = ($1 == "OpenSSL" && v[1] ~ /^[0-9]+$/ && v[1] + 0 >= 3) }
		END { exit !ok }'; then
		verifier=$(openssl version | awk 'NR == 1 { print "openssl " $2 }')
		for tool in base64 od tr head tail sed cat; do
			command -v "$tool" >/dev/null || die "missing $tool"
		done
	else
		die 'no signature verifier: install minisign or the openssl command (OpenSSL 3.0 or later)'
	fi
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/get-syte.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

# The openssl verifier repeats every check of minisign -V for a pre-hashed
# Ed25519 signature: the four-line layout, algorithm ED (never legacy Ed),
# the key id, Ed25519 over BLAKE2b-512(file) and the global signature over
# signature || trusted comment. Binary fields are sliced with coreutils only.
hex() { od -An -tx1 -v | tr -d ' \n'; }
size() { stat -c %s "$1"; }
ed25519() {
	out=$(openssl pkeyutl -verify -pubin -inkey "$work/pubkey.der" -keyform DER -rawin \
		-in "$1" -sigfile "$2" 2>/dev/null) && [ "$out" = 'Signature Verified Successfully' ]
}
if [ -z "$insecure" ] && [ "$verifier" != minisign ]; then
	# Base64 of "Ed", the 8-byte key id and the 32-byte Ed25519 key.
	{ printf '%s' "$pubkey" | base64 -d > "$work/pubkey" && [ "$(size "$work/pubkey")" = 42 ] &&
		[ "$(head -c 2 "$work/pubkey" | hex)" = 4564 ]; } 2>/dev/null || die 'invalid minisign public key'
	# An Ed25519 SubjectPublicKeyInfo: a fixed 12-byte DER prefix, then the key.
	{ printf '\060\052\060\005\006\003\053\145\160\003\041\000'; tail -c 32 "$work/pubkey"; } > "$work/pubkey.der"
	{ openssl dgst -blake2b512 -binary /dev/null > "$work/probe" && [ "$(size "$work/probe")" = 64 ] &&
		openssl pkey -pubin -inform DER -in "$work/pubkey.der" -noout; } 2>/dev/null ||
		die "$verifier cannot verify Ed25519 with BLAKE2b-512; install minisign"
fi
verify_openssl() {
	sig=$work/$1.minisig
	# Printable ASCII, tabs and exactly four lines (no NUL or CR anywhere).
	{ [ -z "$(tr -d '\n[:print:][:blank:]' < "$sig" | hex)" ] &&
		[ "$(awk 'END { print NR }' "$sig")" = 4 ]; } || die 'malformed release signature'
	untrusted=$(sed -n 1p "$sig") signature=$(sed -n 2p "$sig")
	trusted=$(sed -n 3p "$sig") global=$(sed -n 4p "$sig")
	{ matches 'untrusted comment: .*' "$untrusted" && matches '[A-Za-z0-9+/]{99}=' "$signature" &&
		matches 'trusted comment: .*' "$trusted" && matches '[A-Za-z0-9+/]{86}==' "$global"; } ||
		die 'malformed release signature'
	{ printf '%s' "$signature" | base64 -d > "$work/sig" && printf '%s' "$global" | base64 -d > "$work/global" &&
		[ "$(size "$work/sig")" = 74 ] && [ "$(size "$work/global")" = 64 ]; } 2>/dev/null ||
		die 'malformed release signature'
	[ "$(head -c 2 "$work/sig" | hex)" = 4544 ] || die 'unsupported signature algorithm, expected pre-hashed ED'
	[ "$(head -c 10 "$work/sig" | tail -c 8 | hex)" = "$(head -c 10 "$work/pubkey" | tail -c 8 | hex)" ] ||
		die 'signature key id does not match the public key'
	tail -c 64 "$work/sig" > "$work/sig.ed25519"
	{ openssl dgst -blake2b512 -binary "$work/$1" > "$work/digest" && [ "$(size "$work/digest")" = 64 ]; } ||
		die 'cannot hash the release manifest'
	ed25519 "$work/digest" "$work/sig.ed25519" || die 'invalid release signature'
	{ cat "$work/sig.ed25519" && printf '%s' "${trusted#trusted comment: }"; } > "$work/global.msg"
	ed25519 "$work/global.msg" "$work/global" || die 'invalid global signature (trusted comment)'
}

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
	if [ "$verifier" = minisign ]; then
		minisign -V -q -P "$pubkey" -m "$work/$manifest" -x "$work/$manifest.minisig" >/dev/null ||
			die 'invalid release signature'
	else
		verify_openssl "$manifest"
	fi
	printf 'Release signature verified with %s\n' "$verifier"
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
	set -- --desktop --user "$user"
else
	set -- --cli
fi
if [ -n "$network_profile" ]; then set -- "$@" --network-profile "$network_profile"; fi
set -- "$@" --sha256 "$bundle_sha"
printf 'Verified %s %s (SHA-256 %s)\n' "$release_tag" "$archive" "$sha"
if [ -n "$dry" ]; then
	if [ -n "$network_profile" ]; then
		echo 'Fresh install only: TCP/UDP endpoints, packet metadata, raw socket events, DNS names, accounting and audit detection.'
		echo 'Up to 24 hours of local socket history and baselines; alerts retained separately. No payload storage or authentication correlation.'
	fi
	printf 'Dry run: would run sh ./install.sh %s\n' "$*"
	exit 0
fi
cd "$dir"
sh ./install.sh "$@"
