#!/bin/sh
# Offline tests of packaging/get-syte.sh and packaging/sign-release.sh.
# Fake gh and minisign, file:// release fixtures and a recording install.sh,
# all in a private temporary directory. Never contacts GitHub, never runs a
# real installer. The openssl verifier of get-syte.sh is tested with real
# Ed25519 keys generated here by openssl (3.0 or later), on a PATH without
# minisign. SYTE_TEST_MINISIGN, the path of a real minisign binary, adds a
# cross-check with it; otherwise that case prints SKIP.
#
#   sh scripts/tests/release-scripts-test.sh
#
# Prints one line per case; exits 1 if any case went the wrong way.
set -u

root=$(cd "$(dirname "$0")/../.." && pwd -P) || exit 1
get_syte=$root/packaging/get-syte.sh
sign_release=$root/packaging/sign-release.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/release-scripts-test.XXXXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
fails=0
arch=$(uname -m)
version=1.2.3
tag=v$version
KEY=$(printf 'release-scripts-test key' | sha256sum | cut -c1-56)
OTHER_KEY=$(printf 'release-scripts-test other key' | sha256sum | cut -c1-56)
BUILTIN_KEY=$(sed -n 's/^PUBKEY=//p' "$get_syte")
log=$work/install.log
calls=$work/minisign.calls

mkdir -p "$work/bin" "$work/key"
printf '%s\n' "$KEY" > "$work/key/minisign.key"
printf '%s\n' "$KEY" > "$work/key/minisign.pub"

# A fake signature is "mock SHA256(message) KEY"; -s, -p and -P name the key.
cat > "$work/bin/minisign" <<'EOF'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$MINISIGN_CALLS"
mode= m= x= k=
while [ $# -gt 0 ]; do
	case $1 in
		-S) mode=sign ;;
		-V) mode=verify ;;
		-q) ;;
		-m) m=$2; shift ;;
		-x) x=$2; shift ;;
		-t) shift ;;
		-s|-p) k=$(cat "$2"); shift ;;
		-P) k=$2; shift ;;
		*) exit 2 ;;
	esac
	shift
done
sum=$(sha256sum < "$m")
case $mode in
	sign) printf 'mock %s %s\n' "${sum%% *}" "$k" > "${x:-$m.minisig}" ;;
	verify) [ "$(cat "${x:-$m.minisig}")" = "mock ${sum%% *} $k" ] || { echo 'Signature verification failed' >&2; exit 1; } ;;
	*) exit 2 ;;
esac
EOF
# Serves release assets from $FAKE_GH/assets; $FAKE_GH/draft holds isDraft.
cat > "$work/bin/gh" <<'EOF'
#!/bin/sh
set -eu
[ "$1" = release ] || exit 2
cmd=$2
shift 3
case $cmd in
	view) cat "$FAKE_GH/draft" ;;
	download)
		dir= pats=
		while [ $# -gt 0 ]; do
			case $1 in
				--dir) dir=$2; shift ;;
				--pattern) pats="$pats $2"; shift ;;
				--repo) shift ;;
			esac
			shift
		done
		for p in $pats; do cp "$FAKE_GH/assets/$p" "$dir/" || exit 1; done ;;
	upload)
		while [ $# -gt 0 ]; do
			case $1 in --repo) shift ;; --*) ;; *) cp "$1" "$FAKE_GH/assets/" ;; esac
			shift
		done ;;
	edit) echo false > "$FAKE_GH/draft" ;;
	*) exit 2 ;;
esac
EOF
chmod 0755 "$work/bin/minisign" "$work/bin/gh"
PATH=$work/bin:$PATH
MINISIGN_CALLS=$calls
export PATH MINISIGN_CALLS
unset SYTE_PUBKEY

sum() { s=$(sha256sum < "$1"); printf '%s\n' "${s%% *}"; }

# bundle DIR MODE: a fake portable archive whose install.sh records its call.
bundle() {
	name=syte-$version-linux-$arch-$2
	mkdir -p "$work/src/$name"
	printf '#!/bin/sh\nprintf "%%s\\n" "$*" > "%s"\n' "$log" > "$work/src/$name/install.sh"
	printf 'portable-v1 %s %s %s\n' "$version" "$arch" "$2" > "$work/src/$name/release.manifest"
	tar -C "$work/src" -czf "$1/$name.tar.gz" "$name"
	rm -rf "${work:?}/src"
}
# manifest DIR [CLI_ARCHIVE]: write release-manifest.txt, SHA256SUMS and the signature.
manifest() {
	cli=${2:-syte-$version-linux-$arch-cli.tar.gz}
	desktop=syte-$version-linux-$arch-desktop.tar.gz
	{
		echo '#syte-release-manifest 1'
		echo "version: $version"
		echo "tag: $tag"
		echo 'channel: stable'
		echo "arch: $arch"
		echo 'min_agent: 0.0.0'
		echo "cli_archive: $cli"
		echo "cli_sha256: ${CLI_SHA:-$(sum "$1/syte-$version-linux-$arch-cli.tar.gz")}"
		echo "cli_size: $(stat -c %s "$1/syte-$version-linux-$arch-cli.tar.gz")"
		echo "desktop_archive: $desktop"
		echo "desktop_sha256: $(sum "$1/$desktop")"
		echo "desktop_size: $(stat -c %s "$1/$desktop")"
		echo "exec_sensor_sha256: $sensor_sha"
	} > "$1/release-manifest.txt"
	(cd "$1" && sha256sum "syte-$version-linux-$arch-cli.tar.gz" "$desktop" release-manifest.txt get-syte.sh > SHA256SUMS)
	minisign -S -s "$work/key/minisign.key" -m "$1/release-manifest.txt" -x "$1/release-manifest.txt.minisig"
}

good=$work/good
mkdir -p "$good"
bundle "$good" cli
bundle "$good" desktop
cp "$get_syte" "$good/get-syte.sh"
sensor_sha=$(printf x | sha256sum | cut -d' ' -f1)
printf '%s  exec-sensor\n' "$sensor_sha" > "$good/exec-sensor.sha256"
manifest "$good"

# variant NAME: a copy of the good release to tamper with.
variant() { cp -R "$good" "$work/$1"; printf '%s\n' "$work/$1"; }

# check EXPECT LABEL [WANT_LOG] -- COMMAND...: EXPECT pass or fail. A
# failing case must not reach install.sh; WANT_LOG is the expected call.
check() {
	expect=$1 label=$2 want=$3
	shift 4
	rm -f "$log"
	out=$("$@" 2>&1)
	rc=$?
	ok=no
	if [ "$expect" = pass ] && [ "$rc" -eq 0 ]; then
		if [ -z "$want" ] && [ ! -e "$log" ]; then ok=yes; fi
		if [ -n "$want" ] && [ "$(cat "$log" 2>/dev/null)" = "$want" ]; then ok=yes; fi
	fi
	if [ "$expect" = fail ] && [ "$rc" -ne 0 ] && [ ! -e "$log" ]; then ok=yes; fi
	if [ "$ok" = yes ]; then
		printf 'PASS %s (exit %s)%s\n' "$label" "$rc" "$(if [ "$rc" -ne 0 ]; then printf ': %s' "$(printf '%s\n' "$out" | tail -n 1)"; fi)"
	else
		printf 'FAIL %s (exit %s, expected %s)\n' "$label" "$rc" "$expect"
		printf '%s\n' "$out" | tail -n 3 | sed 's/^/    /'
		fails=$((fails + 1))
	fi
}

gs() { base=$1; shift; sh "$get_syte" --base-url "file://$base" "$@"; }
cli_manifest_sha=$(printf 'portable-v1 %s %s cli\n' "$version" "$arch" | sha256sum | cut -d' ' -f1)
desktop_manifest_sha=$(printf 'portable-v1 %s %s desktop\n' "$version" "$arch" | sha256sum | cut -d' ' -f1)

echo '# get-syte.sh'
check pass 'cli dry run' '' -- gs "$good" --cli --pubkey "$KEY" --dry-run
check pass 'desktop dry run, key from SYTE_PUBKEY' '' -- \
	env SYTE_PUBKEY="$KEY" sh "$get_syte" --base-url "$good" --desktop --user alice --dry-run
check pass 'cli install' "--cli --sha256 $cli_manifest_sha" -- \
	gs "$good" --cli --pubkey "$KEY" --version "$tag"
check pass 'desktop install' "--desktop --user alice --sha256 $desktop_manifest_sha" -- \
	gs "$good" --desktop --user alice --pubkey "$KEY"
check pass 'get-syte.sh embeds a public key' '' -- test "${#BUILTIN_KEY}" -eq 56
check fail 'built-in key, release signed by another key' '' -- gs "$good" --cli --dry-run
check fail 'malformed public key' '' -- gs "$good" --cli --pubkey not-a-key
check fail 'signature by another key' '' -- gs "$good" --cli --pubkey "$OTHER_KEY"
check fail 'desktop without --user' '' -- gs "$good" --desktop --pubkey "$KEY"
check fail 'other tag requested' '' -- gs "$good" --cli --pubkey "$KEY" --version v9.9.9
check fail 'relative base URL' '' -- sh "$get_syte" --base-url "${good#/}" --cli --pubkey "$KEY"

dir=$(variant builtin-key)
printf '%s\n' "$BUILTIN_KEY" > "$work/key/builtin.key"
minisign -S -s "$work/key/builtin.key" -m "$dir/release-manifest.txt" -x "$dir/release-manifest.txt.minisig"
check pass 'built-in key without --pubkey' '' -- gs "$dir" --cli --dry-run
check fail 'a configured key replaces the built-in key' '' -- gs "$dir" --cli --pubkey "$KEY" --dry-run

dir=$(variant nosig)
rm "$dir/release-manifest.txt.minisig"
check fail 'missing signature' '' -- gs "$dir" --cli --pubkey "$KEY"

dir=$(variant tampered-manifest)
sed -i 's/^min_agent: .*/min_agent: 0.0.1/' "$dir/release-manifest.txt"
check fail 'manifest changed after signing' '' -- gs "$dir" --cli --pubkey "$KEY"

dir=$(variant tampered-archive)
f=$dir/syte-$version-linux-$arch-cli.tar.gz
printf 'x' | dd of="$f" bs=1 seek=$(($(stat -c %s "$f") - 1)) conv=notrunc status=none
check fail 'archive changed after signing' '' -- gs "$dir" --cli --pubkey "$KEY"
check pass 'other archive still installs' "--desktop --user alice --sha256 $desktop_manifest_sha" -- \
	gs "$dir" --desktop --user alice --pubkey "$KEY"

dir=$(variant bad-sha)
CLI_SHA=$(printf y | sha256sum | cut -d' ' -f1)
manifest "$dir"
unset CLI_SHA
check fail 'signed manifest with wrong SHA-256' '' -- gs "$dir" --cli --pubkey "$KEY"

dir=$(variant traversal)
cp "$dir/syte-$version-linux-$arch-cli.tar.gz" "$work/x-linux-$arch-cli.tar.gz"
manifest "$dir" "../x-linux-$arch-cli.tar.gz"
check fail 'signed path traversal file name' '' -- gs "$dir" --cli --pubkey "$KEY"
manifest "$dir" "-x-linux-$arch-cli.tar.gz"
check fail 'signed option-like file name' '' -- gs "$dir" --cli --pubkey "$KEY"

dir=$(variant duplicate-key)
echo 'channel: stable' >> "$dir/release-manifest.txt"
minisign -S -s "$work/key/minisign.key" -m "$dir/release-manifest.txt" -x "$dir/release-manifest.txt.minisig"
check fail 'signed manifest with a duplicate key' '' -- gs "$dir" --cli --pubkey "$KEY"

dir=$(variant escape)
name=syte-$version-linux-$arch-cli
mkdir -p "$work/src/$name"
printf 'x\n' > "$work/src/$name/install.sh"
printf 'x\n' > "$work/src/$name/release.manifest"
printf 'x\n' > "$work/src/outside"
tar -C "$work/src" -czf "$dir/$name.tar.gz" "$name" outside
rm -rf "${work:?}/src"
manifest "$dir"
check fail 'signed archive with a member outside the bundle' '' -- gs "$dir" --cli --pubkey "$KEY"

good_sha=$(sum "$good/release-manifest.txt")
check pass 'unsigned with matching --insecure-sha256' '' -- \
	gs "$good" --cli --insecure-sha256 "$good_sha" --dry-run
check fail 'unsigned with other --insecure-sha256' '' -- \
	gs "$good" --cli --insecure-sha256 "$(printf z | sha256sum | cut -d' ' -f1)" --dry-run

# says PATTERN COMMAND...: the output of COMMAND, whatever its exit, matches PATTERN.
says() { want=$1; shift; "$@" 2>&1 | grep -q -- "$want"; }
check pass 'minisign on PATH is used first' '' -- \
	says '^Release signature verified with minisign$' gs "$good" --cli --pubkey "$KEY" --dry-run

echo '# get-syte.sh, openssl verifier'
# Explicit PATHs of the system tools get-syte.sh uses: sys has openssl and no
# minisign, nossl has neither, oldssl has an OpenSSL 1.1 openssl.
mkdir "$work/sys" "$work/nossl" "$work/oldssl"
for t in sh awk base64 cat cp dd grep gzip head mkdir mktemp od rm sed sha256sum stat tail tar tr uname; do
	p=$(command -v "$t") || { echo "missing $t" >&2; exit 1; }
	ln -s "$p" "$work/sys/$t"
	ln -s "$p" "$work/nossl/$t"
	ln -s "$p" "$work/oldssl/$t"
done
ln -s "$(command -v openssl)" "$work/sys/openssl"
printf '#!/bin/sh\necho "OpenSSL 1.1.1w  11 Sep 2023"\n' > "$work/oldssl/openssl"
chmod 0755 "$work/oldssl/openssl"
osgs() { base=$1; shift; env PATH="$work/sys" sh "$get_syte" --base-url "file://$base" "$@"; }

# keypair NAME: a runtime Ed25519 key, its raw public key and a random key id.
keypair() {
	openssl genpkey -algorithm ed25519 -out "$work/key/$1-TEST-ONLY.pem" 2>/dev/null &&
		openssl pkey -in "$work/key/$1-TEST-ONLY.pem" -pubout -outform DER | tail -c 32 > "$work/key/$1.raw" &&
		openssl rand 8 > "$work/key/$1.id" || exit 1
}
# pubkey NAME [ID_OF]: the minisign public key line of NAME, with the key id of ID_OF.
pubkey() { { printf Ed; cat "$work/key/${2:-$1}.id" "$work/key/$1.raw"; } | base64 -w0; }
# ossign NAME FILE [ALG]: FILE.minisig in minisign format, signed with openssl
# as sign-release.sh signs with minisign: ED over BLAKE2b-512, or legacy Ed.
ossign() {
	pem=$work/key/$1-TEST-ONLY.pem
	comment="tifuck/Syte $tag release-manifest.txt"
	if [ "${3:-ED}" = ED ]; then
		openssl dgst -blake2b512 -binary "$2" > "$work/signed"
	else
		cp "$2" "$work/signed"
	fi
	openssl pkeyutl -sign -rawin -inkey "$pem" -in "$work/signed" > "$work/sig.raw"
	{ cat "$work/sig.raw"; printf '%s' "$comment"; } > "$work/global.msg"
	{
		echo 'untrusted comment: signature from a TEST-ONLY key'
		{ printf '%s' "${3:-ED}"; cat "$work/key/$1.id" "$work/sig.raw"; } | base64 -w0
		printf '\ntrusted comment: %s\n' "$comment"
		openssl pkeyutl -sign -rawin -inkey "$pem" -in "$work/global.msg" | base64 -w0
		echo
	} > "$2.minisig"
}
keypair main
keypair other
OS_KEY=$(pubkey main)
osgood=$(variant os-good)
ossign main "$osgood/release-manifest.txt"
# osvariant NAME: a copy of the openssl-signed release to tamper with.
osvariant() { cp -R "$osgood" "$work/$1"; printf '%s\n' "$work/$1"; }

check fail 'no minisign on the openssl PATH' '' -- env PATH="$work/sys" sh -c 'command -v minisign'
check pass 'openssl: cli dry run' '' -- osgs "$osgood" --cli --pubkey "$OS_KEY" --dry-run
check pass 'openssl: verifier named' '' -- \
	says '^Release signature verified with openssl [3-9]' osgs "$osgood" --cli --pubkey "$OS_KEY" --dry-run
check pass 'openssl: desktop install' "--desktop --user alice --sha256 $desktop_manifest_sha" -- \
	osgs "$osgood" --desktop --user alice --pubkey "$OS_KEY"
check fail 'openssl: built-in key, release signed by another key' '' -- osgs "$osgood" --cli --dry-run
check fail 'openssl: key from another pair, same key id' '' -- \
	osgs "$osgood" --cli --pubkey "$(pubkey other main)"
check fail 'openssl: wrong key id' '' -- osgs "$osgood" --cli --pubkey "$(pubkey main other)"
check fail 'openssl: public key without the Ed prefix' '' -- osgs "$osgood" --cli --pubkey "$KEY"

dir=$(osvariant os-tampered-manifest)
sed -i 's/^min_agent: .*/min_agent: 0.0.1/' "$dir/release-manifest.txt"
check fail 'openssl: manifest changed after signing' '' -- osgs "$dir" --cli --pubkey "$OS_KEY"

dir=$(osvariant os-tampered-comment)
sed -i '3s/$/ x/' "$dir/release-manifest.txt.minisig"
check fail 'openssl: trusted comment changed after signing' '' -- osgs "$dir" --cli --pubkey "$OS_KEY"

dir=$(osvariant os-legacy)
ossign main "$dir/release-manifest.txt" Ed
check fail 'openssl: legacy Ed signature' '' -- osgs "$dir" --cli --pubkey "$OS_KEY"

dir=$(osvariant os-truncated)
head -c 120 "$osgood/release-manifest.txt.minisig" > "$dir/release-manifest.txt.minisig"
check fail 'openssl: truncated signature file' '' -- osgs "$dir" --cli --pubkey "$OS_KEY"

dir=$(osvariant os-garbled)
sed -i '2s/^\(.\{20\}\)./\1!/' "$dir/release-manifest.txt.minisig"
check fail 'openssl: garbled signature line' '' -- osgs "$dir" --cli --pubkey "$OS_KEY"

dir=$(osvariant os-flipped)
sed -i '2s/^\(.\{40\}\)A/\1B/; t; 2s/^\(.\{40\}\)./\1A/' "$dir/release-manifest.txt.minisig"
check fail 'openssl: one signature character changed' '' -- osgs "$dir" --cli --pubkey "$OS_KEY"

dir=$(osvariant os-extra-line)
echo 'trusted comment: extra' >> "$dir/release-manifest.txt.minisig"
check fail 'openssl: fifth signature line' '' -- osgs "$dir" --cli --pubkey "$OS_KEY"

no_verifier() { env PATH="$work/$1" sh "$get_syte" --base-url "file://$osgood" --cli --pubkey "$OS_KEY" --dry-run; }
check fail 'neither minisign nor openssl' '' -- no_verifier nossl
check pass 'the refusal names both verifiers' '' -- says 'install minisign or the openssl command' no_verifier nossl
check fail 'OpenSSL 1.1 is refused' '' -- no_verifier oldssl

if [ -n "${SYTE_TEST_MINISIGN:-}" ] && [ -x "$SYTE_TEST_MINISIGN" ]; then
	# As sign-release.sh, with a throwaway Ed25519 key without a password.
	dir=$(variant real-minisign)
	"$SYTE_TEST_MINISIGN" -G -E -W -p "$work/key/real.pub" -s "$work/key/real-TEST-ONLY.key" > /dev/null < /dev/null
	"$SYTE_TEST_MINISIGN" -S -s "$work/key/real-TEST-ONLY.key" -m "$dir/release-manifest.txt" \
		-x "$dir/release-manifest.txt.minisig" -t "tifuck/Syte $tag release-manifest.txt" > /dev/null < /dev/null
	real_key=$(sed -n 2p "$work/key/real.pub")
	check pass 'real minisign: its signature passes the openssl verifier' '' -- \
		osgs "$dir" --cli --pubkey "$real_key" --dry-run
	sed -i 's/^min_agent: .*/min_agent: 0.0.1/' "$dir/release-manifest.txt"
	check fail 'real minisign: openssl verifier refuses a changed manifest' '' -- \
		osgs "$dir" --cli --pubkey "$real_key" --dry-run
	check pass 'real minisign: accepts the openssl-made test signature' '' -- \
		"$SYTE_TEST_MINISIGN" -V -q -P "$OS_KEY" -m "$osgood/release-manifest.txt" -x "$osgood/release-manifest.txt.minisig"
else
	echo 'SKIP real minisign cross-check (set SYTE_TEST_MINISIGN to a minisign binary)'
fi

echo '# sign-release.sh'
# draft DIR: serve the assets of release DIR, without its signature, as a draft.
draft() {
	FAKE_GH=$work/gh-$1
	export FAKE_GH
	mkdir -p "$FAKE_GH"
	cp -R "$2" "$FAKE_GH/assets"
	rm -f "$FAKE_GH/assets/release-manifest.txt.minisig"
	echo true > "$FAKE_GH/draft"
}
nothing_signed() {
	[ -e "$FAKE_GH/assets/release-manifest.txt.minisig" ] || grep -q -- -S "$calls"
}
signed() {
	[ "$(cat "$FAKE_GH/draft")" = "$1" ] &&
		minisign -V -p "$work/key/minisign.pub" -m "$FAKE_GH/assets/release-manifest.txt" \
			-x "$FAKE_GH/assets/release-manifest.txt.minisig"
}
sr() { sh "$sign_release" --key "$work/key/minisign.key" "$@"; }

draft ok "$good"
check pass 'sign a valid draft' '' -- sr "$tag"
check pass 'signature uploaded, still a draft' '' -- signed true

draft publish "$good"
check pass 'sign and publish' '' -- sr --publish "$tag"
check pass 'signature uploaded, published' '' -- signed false

draft tampered "$good"
printf 'x' >> "$FAKE_GH/assets/syte-$version-linux-$arch-desktop.tar.gz"
: > "$calls"
check fail 'tampered archive' '' -- sr --publish "$tag"
check fail 'nothing signed or uploaded' '' -- nothing_signed

draft sums "$good"
sed -i 's/^[0-9a-f]\{64\}  get-syte.sh$/0000000000000000000000000000000000000000000000000000000000000000  get-syte.sh/' \
	"$FAKE_GH/assets/SHA256SUMS"
check fail 'SHA256SUMS mismatch' '' -- sr "$tag"

draft published "$good"
echo false > "$FAKE_GH/draft"
check fail 'release already published' '' -- sr "$tag"

draft wrong-tag "$good"
check fail 'manifest for another tag' '' -- sr v9.9.9

draft wrong-key "$good"
printf '%s\n' "$OTHER_KEY" > "$work/key/other.pub"
check fail 'signature does not verify with the public key' '' -- \
	sr --pubkey-file "$work/key/other.pub" "$tag"

if [ "$fails" -ne 0 ]; then
	printf '%s case(s) failed\n' "$fails"
	exit 1
fi
echo 'all cases passed'
