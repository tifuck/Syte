#!/bin/sh
# Offline release entry point. The installed copy is the remover, so removal
# needs neither a bundle nor code sourced from the current directory.
# Authenticate the archive before invoking this script. Supply the trusted
# SHA-256 of release.manifest independently. First line (space-separated):
# portable-v1 MAJOR.MINOR.PATCH ARCH SENSOR_OFFSET SENSOR_BYTES SENSOR_SHA256
# Remaining lines: sha256sum output for install.sh and each payload file,
# with bundle-relative paths matching their final destinations.
set -efu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
unset CDPATH
umask 022

die() { echo "antimalware: $*" >&2; exit 1; }
need() { for tool do command -v "$tool" >/dev/null || die "missing $tool"; done; }
need id stat awk grep sha256sum find flock install mv rm ln sort od dd tr uname cat mkdir
uid=$(id -u)
root=
if [ "${1-}" = --stage ]; then
	[ "$uid" != 0 ] || die 'staging is unprivileged only'
	root=${2-}
	case $root in /tmp/?*) ;; *) die 'stage in a private directory under /tmp' ;; esac
	case $root/ in *//*|*/../*|*/./*|*[!a-zA-Z0-9._/-]*) die 'unsafe stage path' ;; esac
	shift 2
else
	[ "$uid" = 0 ] || die 'live operation requires root; tests require --stage ROOT'
fi

# Check parents first, including dangling symlinks. No other user may
# replace a component between inspection and use. Only /tmp may be sticky.
trusted() {
	case $(stat -c '%u:%a' "$1") in
		"$uid":[0-7][0145][0145]) ;;
		*) die "unsafe owner or permissions: $1" ;;
	esac
}
parents() {
	[ -n "$1" ] || return 0
	parents "${1%/*}"
	[ ! -L "$1" ] || die "linked directory: $1"
	if [ -e "$1" ]; then
		[ -d "$1" ] || die "not a directory: $1"
		if [ "$1" = /tmp ]; then
			[ "$(stat -c '%u:%a' /tmp)" = 0:1777 ] || die 'unsafe /tmp'
		else
			trusted "$1"
		fi
	fi
}
regular() {
	[ ! -L "$1" ] && [ -f "$1" ] && [ "$(stat -c %h "$1")" = 1 ] || die "missing or unsafe file: $1"
	trusted "$1"
}
absent() { [ ! -L "$1" ] && [ ! -e "$1" ]; }
hash() { result=$(sha256sum < "$1") || exit 1; printf '%s\n' "${result%% *}"; }

parents "$root"
if [ -n "$root" ]; then
	[ "$(stat -c %a "$root")" = 700 ] || die 'expected private stage (0700)'
fi
exec 9<"$root/"
flock -n 9 || die 'another operation is in progress'

agent=usr/bin/antimalware-agent
unit=antimalware-agent.service
config=etc/antimalware/agent.toml
pack=usr/share/antimalware/rules
receipt=usr/lib/antimalware/portable.sha256
remover=usr/lib/antimalware/remove.sh
core="$agent usr/bin/antimalware-ctl usr/lib/systemd/system/$unit
$pack/pack.manifest $pack/behavior/execution/LNX-EXEC-0004.yaml
$pack/fim/sensitive.yaml $pack/fim/system.yaml $remover"
desktop='usr/bin/antimalware-desktop usr/bin/antimalware-session
usr/share/applications/antimalware.desktop etc/xdg/autostart/antimalware-session.desktop
usr/share/icons/hicolor/scalable/apps/antimalware.svg'

# Only fixed paths can be installed or removed. A receipt is a
# checksum of that exact set, never a list of instructions or pathnames.
inventory() (
	cd "$root/" || exit 1
	printf '%s %s\n' "$1" "$2"
	shift 2
	sha256sum "$@"
)
parents "$root/${receipt%/*}"
old=
owned=
if ! absent "$root/$receipt"; then
	regular "$root/$receipt"
	read -r previous old < "$root/$receipt"
	case $old in
		cli) owned=$core ;;
		desktop) owned="$core $desktop" ;;
		*) die 'invalid portable receipt' ;;
	esac
	for f in $owned; do parents "$root/${f%/*}"; regular "$root/$f"; done
	actual=$(inventory "$previous" "$old" $owned)
	[ "$actual" = "$(cat "$root/$receipt")" ] || die 'modified installation; refusing to replace or delete'
fi

system() { env -i PATH="$PATH" LC_ALL=C systemctl --system --no-pager "$@"; }
if [ -z "$root" ]; then
	need env systemctl
	[ -d /run/systemd/system ] && [ "$(cat /proc/1/comm)" = systemd ] || die 'systemd required'
	fragment=$(system show --property=FragmentPath --value "$unit")
	case $old:$fragment in
		:|cli:/usr/lib/systemd/system/"$unit"|desktop:/usr/lib/systemd/system/"$unit") ;;
		*) die "foreign or shadowed unit: $fragment" ;;
	esac
fi

# Stage on the destination filesystem and retain old inodes through the
# receipt update. Reject unfinished transactions rather than guessing.
rollback() {
	set +e
	for f in $changed; do
		dst=$root/$f
		if [ -f "$dst.portable-old" ]; then
			if [ "$dst.portable-old" -ef "$dst" ]; then rm "$dst.portable-old"
			else mv -fT "$dst.portable-old" "$dst"; fi
		else
			rm -f "$dst"
		fi
	done
	for f in $pending; do rm -f "$root/$f.portable-new"; done
}
begin() {
	pending="$1 $receipt"
	changed=
	for f in $pending; do
		absent "$root/$f.portable-new" && absent "$root/$f.portable-old" || die "unfinished transaction: /$f"
	done
	trap rollback EXIT
	trap 'exit 1' HUP INT TERM
}
replace() {
	dst=$root/$1
	if [ -f "$dst" ]; then ln "$dst" "$dst.portable-old"; fi
	changed="$1 $changed"
	if [ "${2-}" = remove ]; then rm "$dst"
	else mv -fT "$dst.portable-new" "$dst"; fi
}
finish() {
	trap - EXIT HUP INT TERM
	for f in $changed; do rm -f "$root/$f.portable-old"; done
}

case ${0##*/} in
	remove.sh)
		[ -n "$old" ] || die 'no portable installation'
		case $#:${1-} in
			0:|1:--desktop) [ "$old" = desktop ] || die 'use remove.sh --all to remove the service'
				if [ -z "$root" ] && [ -t 0 ]; then
					printf 'Also remove the agent service? [y/N] '
					read -r answer || answer=n
					case $answer in y|Y|yes) set -- --all ;; esac
				fi ;;
			1:--all) ;;
			*) die 'usage: remove.sh [--stage ROOT] [--desktop|--all]' ;;
		esac
		if [ "${1-}" = --all ]; then
			begin "$owned"
			if [ -z "$root" ]; then system disable --now "$unit"; fi
			for f in $pending; do replace "$f" remove; done
			finish
			if [ -z "$root" ]; then system daemon-reload; fi
			echo 'Removed portable files. Configuration, group and state retained.'
		else
			begin "$desktop"
			inventory "$previous" cli $core > "$root/$receipt.portable-new"
			for f in $desktop; do replace "$f" remove; done
			replace "$receipt"
			finish
			echo "Service retained. To remove it run /$remover --all."
		fi
		exit 0 ;;
	install.sh) ;;
	*) die 'run sh ./install.sh from the verified bundle directory' ;;
esac

mode=cli
files=$core
case ${1-} in
	--desktop) mode=desktop; files="$core $desktop"; shift ;;
	--cli) shift ;;
esac
[ "$#" = 2 ] && [ "$1" = --sha256 ] || die 'usage: ./install.sh [--stage ROOT] [--cli|--desktop] --sha256 TRUSTED_MANIFEST_DIGEST'
[ "$mode:$old" != cli:desktop ] || die 'upgrade with --desktop or remove the desktop first'

# Read distribution metadata as data, never as shell code.
parents "$root/usr/lib"
os=$root/usr/lib/os-release
regular "$os"
awk -F= '
	{ gsub(/^"|"$/, "", $2) }
	$1 == "ID" { id=$2 }
	$1 == "VERSION_ID" { v=$2 }
	$1 == "NAME" { name=$2 }
	END {
		if (id == "arch" || id == "opensuse-tumbleweed") exit 0
		if (v !~ /^[0-9]+([.][0-9]+)?$/) exit 1
		exit !((id == "ubuntu" && v+0 >= 22.04) || (id == "debian" && v+0 >= 12) ||
			(id == "fedora" && v+0 >= 43) || (id == "opensuse-leap" && v+0 >= 16) ||
			((id ~ /^(rhel|rocky|almalinux)$/ || (id == "centos" && name == "CentOS Stream")) && v+0 >= 9))
	}' "$os" || die 'unsupported distribution or version'

if [ -z "$root" ]; then
	need getconf getent groupadd
	[ "$(uname -s)" = Linux ] && [ -r /sys/kernel/btf/vmlinux ] && [ -s /sys/kernel/btf/vmlinux ] || die 'Linux with kernel BTF required'
	uname -r | awk -F. 'NR==1 { ok=($1+0>5 || ($1==5 && $2+0>=14)) } END {exit !ok}' || die 'kernel 5.14+ required'
	getconf GNU_LIBC_VERSION | awk -F'[ .]' 'END {exit !($1=="glibc" && $2==2 && $3+0>=34)}' || die 'glibc 2.34+ required'
	if [ -e /sys/fs/selinux/enforce ]; then need restorecon; fi
	parents /var/lib/antimalware
	parents /run/antimalware
	if getent group antimalware >/dev/null; then
		grep -q '^antimalware:' /etc/group || die 'antimalware must be a local group'
	fi
fi

bundle=$(pwd -P)
[ "$bundle" -ef . ] && [ "$bundle" != / ] && [ "$bundle" != /tmp ] || die 'use a dedicated bundle directory'
parents "$bundle"
regular release.manifest
[ "${#2}" = 64 ] && [ "$(hash release.manifest)" = "$2" ] || die 'untrusted release manifest'
read -r format version arch offset size sensor extra < release.manifest
[ "$format" = portable-v1 ] && [ -z "$extra" ] && [ "$arch" = "$(uname -m)" ] || die 'wrong release format or architecture'
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die 'invalid release version'
if [ -n "$old" ]; then
	printf '%s\n' "$previous" "$version" | sort -V -c || die 'refusing downgrade'
fi
case $arch in x86_64) machine=62 ;; aarch64) machine=183 ;; *) die 'unsupported architecture' ;; esac
case $offset:$size in *[!0-9:]*|0*|*:0*|:*|*:) die 'invalid embedded object range' ;; esac
[ "$offset" -gt 0 ] && [ "$size" -ge 64 ] && [ "$size" -le 67108864 ] || die 'invalid object size'

source_for() { if [ "$1" = "$remover" ]; then echo install.sh; else echo "$1"; fi; }
for f in $files "$config"; do
	src=$(source_for "$f")
	if [ "$src" != install.sh ]; then parents "$bundle/${src%/*}"; fi
	regular "$src"
	[ -s "$src" ] || die "empty input: $src"
	digest=$(hash "$src")
	grep -Fxq "$digest  $src" release.manifest || die "missing or incorrect checksum: $src"
	parents "$root/${f%/*}"
	if [ "$f" = "$config" ]; then
		if ! absent "$root/$config"; then regular "$root/$config"; fi
	elif ! printf '%s\n' $owned | grep -Fxq "$f"; then
		absent "$root/$f" || die "unowned destination: /$f"
	fi
done

# Pin the default v3 inventory before reading its paths.
[ "$(hash "$pack/pack.manifest")" = c545050fb6b30aada245b31024834acea8953f917a5b9ab7b4984bb9e61a8647 ] || die 'expected the default v3 pack'
while read -r want bytes path; do
	case $want in ''|'#'*) continue ;; esac
	[ "$(stat -c %s "$pack/$path")" = "$bytes" ] && [ "$(hash "$pack/$path")" = "$want" ] || die "bad pack member: $path"
done < "$pack/pack.manifest"
if [ -d "$root/$pack" ]; then
	entries=$(find "$root/$pack" ! -type d -printf .)
	case $old:$entries in :|cli:....|desktop:....) ;; *) die 'foreign packaged content' ;; esac
fi

# Parse only fixed ELF header fields, without running the binaries or ldd.
elf() {
	[ "$(od -An -tx1 -j "$2" -N6 "$1" | tr -d ' \n')" = 7f454c460201 ] &&
	[ "$(od -An -tu2 -j "$((18 + $2))" -N2 "$1" | tr -d ' \n')" = "$3" ] || die "unexpected ELF: $1 at $2"
}
for f in $files; do case $f in usr/bin/*) elf "$f" 0 "$machine" ;; esac; done
elf "$agent" "$offset" 247
[ "$size" -le "$(($(stat -c %s "$agent") - offset))" ] || die 'truncated object'
embedded=$(dd if="$agent" iflag=skip_bytes,count_bytes skip="$offset" count="$size" status=none | sha256sum)
[ "${embedded%% *}" = "$sensor" ] && grep -aFq "$sensor" "$agent" || die 'embedded sensor mismatch'

managed=$files
if absent "$root/$config"; then files="$files $config"; fi
begin "$files"
if [ -z "$root" ] && ! grep -q '^antimalware:' /etc/group; then
	groupadd --system antimalware
	grep -q '^antimalware:' /etc/group || die 'missing local read-only group'
fi
for f in $files; do
	dst=$root/$f
	mkdir -p "${dst%/*}"
	case $f in usr/bin/*|"$remover") perms=0755 ;; "$config") perms=0600 ;; *) perms=0644 ;; esac
	install -m "$perms" "$(source_for "$f")" "$dst.portable-new"
done
for f in $files; do replace "$f"; done
inventory "$version" "$mode" $managed > "$root/$receipt.portable-new"
replace "$receipt"
finish
if [ -n "$root" ]; then
	echo "Staged $version ($mode); no service or account changes."
	exit 0
fi
if [ -e /sys/fs/selinux/enforce ]; then
	for f in $files "$receipt"; do restorecon "/$f"; done
fi
system daemon-reload
system enable "$unit"
system restart "$unit"
system is-active --quiet "$unit"
echo "Installed $version ($mode); $unit active."
