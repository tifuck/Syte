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
need id stat awk grep sha256sum find flock install mv rm ln sort od dd tr uname cat mkdir readlink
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
unitfile=usr/lib/systemd/system/$unit
config=etc/antimalware/agent.toml
pack=usr/share/antimalware/rules
receipt=usr/lib/antimalware/portable.sha256
remover=usr/lib/antimalware/remove.sh
core="$agent usr/bin/antimalware-ctl $unitfile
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

# The four required regular files were checked individually (or the tree
# must be empty). Count everything except the exact permitted directories.
check_tree() {
	[ -d "$1" ] || return 0
	entries=$(find "$1" -mindepth 1 ! \( -type d \( -path "$1/behavior" -o \
		-path "$1/behavior/execution" -o -path "$1/fim" \) \) -prune -printf .)
	[ "$entries" = "$2" ] || die "foreign packaged content: $1"
}
parents "$root/$pack"
check_tree "$root/$pack" "${old:+....}"

# Debian may report /lib even when the installed path is under /usr.
# Never follow a staged absolute symlink into the host filesystem.
parents "$root/${unitfile%/*}"
if [ -L "$root/lib" ]; then
	case $(readlink "$root/lib") in usr/lib|/usr/lib) ;; *) die 'unexpected /lib alias' ;; esac
	if [ -z "$root" ]; then [ /lib -ef /usr/lib ] || die 'unresolved /lib alias'; fi
else
	parents "$root/lib/systemd/system"
	absent "$root/lib/systemd/system/$unit" || die 'foreign /lib unit'
fi
system() { env -i PATH="$PATH" LC_ALL=C systemctl --system --no-pager "$@"; }
property() { system show --property="$1" --value "$unit"; }
check_unit() {
	fragment=$(property FragmentPath)
	case $fragment in
		"/$unitfile"|"/lib/systemd/system/$unit")
			[ "$fragment" -ef "/$unitfile" ] && [ "$(property LoadState)" = loaded ] && return 0 ;;
	esac
	die "missing or shadowed unit: $fragment"
}
if [ -z "$root" ]; then
	need env systemctl sleep
	[ -d /run/systemd/system ] && [ "$(cat /proc/1/comm)" = systemd ] || die 'systemd required'
	wanted=/etc/systemd/system/multi-user.target.wants/$unit
	was_enabled=disabled
	was_active=$(property ActiveState)
	case $was_active in active|inactive|failed) ;; *) die 'unit changing state' ;; esac
	if [ -n "$old" ]; then
		check_unit
		was_enabled=$(property UnitFileState)
	else
		[ "$(property LoadState)" = not-found ] && [ "$was_active" = inactive ] || die 'foreign unit'
	fi
	case $was_enabled in
		enabled) [ -L "$wanted" ] && [ "$wanted" -ef "/$unitfile" ] || die 'unexpected enablement link' ;;
		disabled) absent "$wanted" || die 'foreign enablement link' ;;
		*) die "unsupported enablement: $was_enabled" ;;
	esac
fi

# Stage on the destination filesystem. The verified tree cannot contain
# even temporary files. Its four fixed members have distinct basenames.
locations() {
	dst=$root/$1
	case $1 in
		"$pack"/*) side=$root/$pack.${1##*/} ;;
		*) side=$dst ;;
	esac
	backup=$side.portable-old
	staged=$side.portable-new
}
rollback() {
	trap '' HUP INT TERM
	set +e
	failed=
	# Undo a partial start and any new boot link while the new unit still
	# exists. A failed initial start must not leave a failed unit loaded.
	if [ -n "$starting" ]; then
		system stop "$unit" || failed=yes
		if system is-failed --quiet "$unit"; then system reset-failed "$unit" || failed=yes; fi
	fi
	if [ "$link_change" = enable ]; then
		system disable "$unit" || failed=yes
		if [ -L "$wanted" ] && [ "$wanted" -ef "/$unitfile" ]; then rm "$wanted" || failed=yes; fi
	fi
	for f in $pending; do
		locations "$f"
		if [ -f "$backup" ]; then
			if [ "$backup" -ef "$dst" ]; then rm "$backup" || failed=yes
			else mv -fT "$backup" "$dst" || failed=yes; fi
		else
			case " $added " in *" $f "*) rm -f "$dst" || failed=yes ;; esac
		fi
		rm -f "$staged" || failed=yes
	done
	if [ -n "$reload" ]; then
		system daemon-reload || failed=yes
		if [ "$link_change" = disable ]; then system enable "$unit" || failed=yes; fi
		if [ "$was_active" = active ]; then
			system start "$unit" && system is-active --quiet "$unit" || failed=yes
		else
			case $(property ActiveState) in inactive|failed) ;; *) failed=yes ;; esac
		fi
		if [ -n "$old" ]; then
			[ "$(property UnitFileState)" = "$was_enabled" ] || failed=yes
		else
			absent "$wanted" && [ "$(property LoadState)" = not-found ] || failed=yes
		fi
	fi
	if [ -n "$failed" ]; then echo 'antimalware: rollback incomplete; inspect files and service' >&2; fi
}
begin() {
	pending="$1 $receipt"
	added= reload= starting= link_change=
	for f in $pending; do
		locations "$f"
		absent "$staged" && absent "$backup" || die "unfinished transaction: /$f"
	done
	trap rollback EXIT
	trap 'exit 1' HUP INT TERM
}
replace() {
	locations "$1"
	# Watch all pending backups, including a signal between ln and mv.
	if absent "$dst"; then added="$1 $added"; else ln -T "$dst" "$backup"; fi
	if [ -z "$root" ] && [ "$1" = "$unitfile" ]; then reload=yes; fi
	if [ "${2-}" = remove ]; then rm "$dst"
	else mv -fT "$staged" "$dst"; fi
}
finish() {
	trap '' HUP INT TERM
	trap - EXIT
	for f in $pending; do locations "$f"; rm -f "$backup"; done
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
			if [ -z "$root" ]; then
				reload=yes
				system stop "$unit"
				if [ "$was_enabled" = enabled ]; then
					link_change=disable
					system disable "$unit"
					absent "$wanted" || die 'unit still enabled'
				fi
			fi
			for f in $pending; do replace "$f" remove; done
			if [ -z "$root" ]; then
				system daemon-reload
				[ "$(property LoadState)" = not-found ] || die 'unit still loaded'
			fi
			finish
			echo 'Removed portable files. Configuration, group and state retained.'
		else
			begin "$desktop"
			inventory "$previous" cli $core > "$root/$receipt.portable-new"
			for f in $desktop; do replace "$f" remove; done
			replace "$receipt"
			if [ -z "$root" ] && [ -e /sys/fs/selinux/enforce ]; then restorecon "/$receipt"; fi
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
check_tree "$pack" ....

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
	locations "$f"
	mkdir -p "${dst%/*}"
	case $f in usr/bin/*|"$remover") perms=0755 ;; "$config") perms=0600 ;; *) perms=0644 ;; esac
	install -m "$perms" "$(source_for "$f")" "$staged"
done
for f in $files; do replace "$f"; done
inventory "$version" "$mode" $managed > "$root/$receipt.portable-new"
replace "$receipt"
check_tree "$root/$pack" ....
if [ -n "$root" ]; then
	finish
	echo "Staged $version ($mode); no service or account changes."
	exit 0
fi
if [ -e /sys/fs/selinux/enforce ]; then
	for f in $files "$receipt"; do restorecon "/$f"; done
fi
system daemon-reload
check_unit
if [ "$was_enabled" = disabled ]; then
	link_change=enable
	system enable "$unit"
fi
[ "$(property UnitFileState)" = enabled ] && [ "$wanted" -ef "/$unitfile" ] || die 'unit not enabled'
starting=yes
if [ "$was_active" = active ]; then system restart "$unit"; else system start "$unit"; fi

# READY=1 precedes hook attachment. Never infer coverage from systemd, a
# successful CLI exit alone, or counters collected across multiple samples.
healthy() {
	awk -v version="$version" '
		function expect(key, value) {
			if (seen[key] != 1 || c[key] != value) bad=1
		}
		$1 == "agent" && $2 == "version" && NF == 3 { agent=$3; versions++ }
		/^counters$/ { counters=1; next }
		/^$/ { counters=0 }
		counters && NF == 2 { seen[$1]++; c[$1]=$2 }
		END {
			expect("rules.pack.default.version", "3")
			expect("rules.last_pack_refused", "0")
			expect("sensor.process.built_in", "1")
			expect("sensor.process.attached", "1")
			expect("sensor.process.fork.attached", "1")
			expect("sensor.process.exit.attached", "1")
			expect("alerts.store_available", "1")
			exit (bad || versions != 1 || agent != version || seen["rules.loaded"] != 1 ||
				c["rules.loaded"] !~ /^[1-9][0-9]*$/)
		}'
}
pid=$(property MainPID)
[ "$pid" -gt 0 ] && [ "/proc/$pid/exe" -ef "/$agent" ] || die 'unexpected running agent'
attempt=0
while :; do
	status=$(env -i PATH="$PATH" LC_ALL=C /usr/bin/antimalware-ctl status) || die 'installed ctl status failed'
	if printf '%s\n' "$status" | healthy; then break; fi
	attempt=$((attempt + 1))
	[ "$attempt" -lt 10 ] || die 'agent version, rule pack, process hooks or store not healthy'
	sleep 1
done
system is-active --quiet "$unit"
[ "$(property MainPID)" = "$pid" ] || die 'agent restarted during verification'
finish
echo "Installed $version ($mode); $unit active."
