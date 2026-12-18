#!/bin/sh
# Offline Linux build from the repository root. See packaging/README.md.
# Never import a prebuilt agent: its bytes alone cannot prove the Cargo feature.
set -efu
unset CDPATH TAR_OPTIONS GZIP RUSTFLAGS
export LC_ALL=C CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
umask 022

die() { printf 'bundle: %s\n' "$*" >&2; exit 1; }
hash() { result=$(sha256sum < "$1") || exit 1; printf '%s\n' "${result%% *}"; }
copy() {
	[ -f "$2" ] && [ ! -L "$2" ] && [ -s "$2" ] || die "missing or unsafe input: $2"
	install -Dm "$1" "$2" "$dir/$3"
}

case $#:${1-} in
	1:--cli) mode=cli ;;
	1:--desktop) mode=desktop ;;
	*) die 'usage: sh packaging/bundle.sh --cli | --desktop' ;;
esac
[ "$(id -u)" != 0 ] && [ "$(uname -s)" = Linux ] || die 'build unprivileged on Linux'
arch=$(uname -m)
case $arch in x86_64) machine=62 ;; aarch64) machine=183 ;; *) die 'unsupported architecture' ;; esac
root=$(pwd -P)
[ "$root" = "$(git rev-parse --show-toplevel)" ] || die 'run from the repository root'
status=$(git status --porcelain)
[ -z "$status" ] || die 'use a clean, trusted checkout'
version=$(awk '/^\[/ { pkg=($0=="[workspace.package]") } pkg && $1=="version" { gsub(/"/,"",$3); print $3 }' Cargo.toml)
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die 'invalid workspace version'

: "${OBJ:?production exec-sensor object}" "${SHA:?recorded SHA-256}" "${CARGO_TARGET_DIR:?fresh host target}"
case $OBJ in /*) ;; *) die 'OBJ must be absolute' ;; esac
case $CARGO_TARGET_DIR in /*) ;; *) die 'CARGO_TARGET_DIR must be absolute' ;; esac
target=$(realpath -m -- "$CARGO_TARGET_DIR")
case $target/ in "$root"/*) die 'build outside the repository' ;; esac
mkdir -pm 0700 "$target"
[ "$(stat -c %u:%a "$target")" = "$(id -u):700" ] || die 'use a private host target (0700)'
contents=$(find "$target" -mindepth 1 -printf x -quit)
[ -z "$contents" ] || die 'use an empty host target, separate from the BPF build'
[ -f "$OBJ" ] && [ "$(hash "$OBJ")" = "$SHA" ] || die 'object digest mismatch'
size=$(stat -Lc %s "$OBJ")
[ "$size" -ge 64 ] && [ "$size" -le 67108864 ] || die 'unexpected object size'
readelf -Ws "$OBJ" > "$target/object.symbols"
for program in sched_process_exec sched_process_fork sched_process_exit; do
	awk -v name="$program" '$4=="FUNC" && $7!="UND" && $8==name { found=1 } END { exit !found }' "$target/object.symbols" || die "missing $program"
done

name=antimalware-$version-linux-$arch-$mode
dir=$target/$name
pack=usr/share/antimalware/rules
copy 0755 packaging/install.sh install.sh
copy 0600 packaging/agent.toml etc/antimalware/agent.toml
copy 0644 packaging/antimalware-agent.service usr/lib/systemd/system/antimalware-agent.service
copy 0644 packaging/antimalware-update.service usr/lib/systemd/system/antimalware-update.service
copy 0644 packaging/antimalware-update.timer usr/lib/systemd/system/antimalware-update.timer
copy 0644 rules/pack.manifest "$pack/pack.manifest"
# The installer pins these exact bytes too. Only then use the inventory paths.
[ "$(hash "$dir/$pack/pack.manifest")" = c545050fb6b30aada245b31024834acea8953f917a5b9ab7b4984bb9e61a8647 ] || die 'expected default v3 inventory'
while read -r want bytes path; do
	case $want in ''|'#'*) continue ;; esac
	copy 0644 "rules/$path" "$pack/$path"
	[ "$(stat -c %s "$dir/$pack/$path")" = "$bytes" ] && [ "$(hash "$dir/$pack/$path")" = "$want" ] || die "invalid pack member: $path"
done < "$dir/$pack/pack.manifest"
bins='antimalware-agent antimalware-ctl'
set -- -p antimalware-agent -p antimalware-ctl
if [ "$mode" = desktop ]; then
	copy 0644 packaging/desktop/antimalware.desktop usr/share/applications/antimalware.desktop
	copy 0644 packaging/desktop/antimalware.svg usr/share/icons/hicolor/scalable/apps/antimalware.svg
	copy 0644 packaging/session/antimalware-session.desktop etc/xdg/autostart/antimalware-session.desktop
	copy 0644 packaging/desktop-access.sh usr/lib/antimalware/desktop-access.sh
	copy 0644 packaging/desktop-access.conf usr/lib/systemd/system/antimalware-agent.service.d/50-portable-desktop.conf
	bins="$bins antimalware-desktop antimalware-session"
	set -- "$@" -p antimalware-desktop
fi
for bin in $bins; do set -- "$@" --bin "$bin"; done

# Remap the panic locations of dependencies as well as our own source.
# The bundled SQLite build also compiles C. Use paths safe for CFLAGS.
cargo_home=$(realpath -e -- "${CARGO_HOME:-$HOME/.cargo}")
sysroot=$(rustc --print sysroot)
case $root$target$cargo_home$sysroot in *[[:space:]=]*) die 'use build paths without whitespace or =';; esac
sep=$(printf '\037')
CARGO_ENCODED_RUSTFLAGS='-Cprefer-dynamic=no'
CFLAGS=
for map in "$root=/src" "$target=/target" "$sysroot=/rustc" "$cargo_home=/cargo" "$cargo_home/registry/src=/crates"; do
	CARGO_ENCODED_RUSTFLAGS=$CARGO_ENCODED_RUSTFLAGS$sep--remap-path-prefix=$map
	CFLAGS="$CFLAGS -ffile-prefix-map=$map"
done
export CARGO_TARGET_DIR="$target" CARGO_HOME="$cargo_home" CARGO_ENCODED_RUSTFLAGS CFLAGS
export SOURCE_DATE_EPOCH=0
triple=$arch-unknown-linux-gnu
ANTIMALWARE_EXEC_SENSOR_OBJECT="$OBJ" ANTIMALWARE_EXEC_SENSOR_SHA256="$SHA" \
	cargo build --release --locked --offline --target "$triple" \
	"$@" --features require-exec-sensor
for bin in $bins; do
	copy 0755 "$target/$triple/release/$bin" "usr/bin/$bin"
done

# Inspect files, never run the agent, a desktop input or ldd on the builder.
inspect() {
	[ "$(od -An -tx1 -N6 "$1" | tr -d ' \n')" = 7f454c460201 ] &&
	[ "$(od -An -tu2 -j18 -N2 "$1" | tr -d ' \n')" = "$machine" ] || die "wrong architecture: $1"
	printf '%s:\n' "$1"
	readelf -Whl --dynamic --dyn-syms --version-info "$1" > "$target/${1##*/}.elf"
	awk '
		$1=="Type:" && ($2=="EXEC" || $2=="DYN") { executable=1 }
		$1=="Entry" && $NF!="0x0" { entry=1 }
		$1=="LOAD" { load=1 }
		/\(NEEDED\)/ { print "  " $NF; if ($NF ~ /^\[libstd-/) bad=1 }
		/\((RPATH|RUNPATH)\)/ { bad=1 }
		# Weak references count too: glibc older than their version warns on
		# every start (Command::spawn in std once pulled in GLIBC_2.39).
		$7=="UND" && $8 ~ /@GLIBC_/ {
			split($8,a,"@GLIBC_"); split(a[2],v,"[.]")
			if (v[1]!=2 || v[2]+0>34) bad=1
			if ($5=="WEAK") { print "  weak: " $8; next }
			if (v[2]+0>max) max=v[2]+0
		}
		/Name: GLIBC_/ {
			split($0,b,"Name: GLIBC_"); split(b[2],n,"[. ]")
			if (n[1]!=2 || n[2]+0>34) bad=1
		}
		END {
			print "  strong GLIBC: " (max ? "2." max : "none")
			exit (bad || !executable || !entry || !load)
		}
	' "$target/${1##*/}.elf" || die "invalid executable, dynamic Rust, runtime search path or glibc reference above 2.34 (strong or weak): $1"
}
cd "$dir"
find install.sh usr etc -type f -print > "$target/files"
sort -o "$target/files" "$target/files"
set --
while read -r path; do
	set -- "$@" "$path"
	case $path in usr/bin/*) inspect "$path" ;; esac
done < "$target/files"
# grep status 1 alone means a clean scan; an I/O error must stop assembly.
reject() {
	rc=0
	grep -a -l "$@" || rc=$?
	[ "$rc" = 1 ] || die 'test hooks, local path or failed scan'
}
reject -F -e "$root" -e "$HOME" -e "$target" -e "$cargo_home" -e "$sysroot" -e "$OBJ" -- "$@"
reject -E 'ANTIMALWARE_TEST_|/(home|Users)/[^/[:space:]]+/|/\.(cargo|rustup)/|/(tmp|var/tmp|root)/[^[:cntrl:] ]+/[^[:cntrl:] ]+\.(rs|c|h)\b' -- "$@"

agent=usr/bin/antimalware-agent
grep -aFq "$SHA" "$agent" || die 'missing sensor digest in agent'
# Locate by ELF magic, then compare the full object, not just its header or digest string.
grep -aboF "$(printf '\177ELF\002\001')" "$agent" > "$target/offsets"
offset=
while IFS=: read -r candidate _; do
	[ "$candidate" != 0 ] || continue
	dd if="$agent" of="$target/embedded.o" iflag=skip_bytes,count_bytes skip="$candidate" count="$size" status=none
	if cmp -s "$OBJ" "$target/embedded.o" && [ "$(hash "$target/embedded.o")" = "$SHA" ]; then
		offset=$candidate
		break
	fi
done < "$target/offsets"
[ -n "$offset" ] || die 'missing exact embedded sensor'
{
	printf 'portable-v1 %s %s %s %s %s\n' "$version" "$arch" "$offset" "$size" "$SHA"
	sha256sum "$@"
} > release.manifest
cd "$target"
tar --sort=name --format=ustar --mtime=@0 --owner=0 --group=0 --numeric-owner \
	-cf "$name.tar" "$name"
gzip -n "$name.tar"
printf 'Unsigned local test artifact. Authenticate both digests separately before use.\n'
sha256sum "$name.tar.gz" "$name/release.manifest"
