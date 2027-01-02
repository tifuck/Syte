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

die() { echo "syte: $*" >&2; exit 1; }
need() { for tool do command -v "$tool" >/dev/null || die "missing $tool"; done; }
need id stat awk grep sha256sum find flock install mv rm ln sort od dd tr uname cat mkdir readlink cp cmp rmdir
uid=$(id -u)
service_gid=0
root=
if [ "${1-}" = --stage ]; then
	[ "$uid" != 0 ] || die 'staging is unprivileged only'
	service_gid=$(id -g)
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

# An interrupted switch can leave a stale marker and a mismatched receipt.
state=$root/var/lib/syte
parents "$state"
store_backup=$state.portable-old
absent "$store_backup" || die "unfinished store backup: recover /${store_backup#"$root"/} manually"
transition=$state/.portable-transition
if ! absent "$state"; then
	marker=$(find "$state" -maxdepth 1 -name .portable-transition -print -quit) || die 'cannot inspect store transition'
	[ -z "$marker" ] || die 'unfinished store transition; manual recovery required'
fi

agent=usr/bin/syte-agent
unit=syte-agent.service
unitfile=usr/lib/systemd/system/$unit
bootpath=etc/systemd/system/multi-user.target.wants/$unit
wanted=$root/$bootpath
boot_target=../../../../$unitfile
config=etc/syte/agent.toml
# rules.local_dir of the default agent.toml, where ctl rules set writes.
rulesd=etc/syte/rules.d
socket=/run/syte/ctl.sock
pack=usr/share/syte/rules
receipt=usr/lib/syte/portable.sha256
remover=usr/lib/syte/remove.sh
base_core="$agent usr/bin/syte-ctl $unitfile
$pack/pack.manifest $pack/behavior/execution/LNX-EXEC-0004.yaml
$pack/fim/sensitive.yaml $pack/fim/system.yaml $remover"
# syte-ctl update apply --auto, daily. The agent unit wants the
# timer and the timer is PartOf the agent: no enablement link of its own.
# Receipts from before these units own base_core only.
update_units="usr/lib/systemd/system/syte-update.service usr/lib/systemd/system/syte-update.timer"
# The pack's starter IOC and YARA files. Receipts from before them own
# base_core and update_units only.
scan_content="$pack/ioc/eset-linux.ioc.txt $pack/yara/eset-linux.yar
$pack/yara/reversinglabs-linux.yar $pack/yara/syte-test.yar"
# The behavior rules after LNX-EXEC-0004. Receipts from before them own the
# three lists above only.
more_rules="$pack/behavior/execution/LNX-EXEC-0001.yaml $pack/behavior/execution/LNX-EXEC-0008.yaml
$pack/behavior/execution/LNX-EXEC-0009.yaml $pack/behavior/command-and-control/LNX-C2-0001.yaml
$pack/behavior/persistence/LNX-PERSIST-0001.yaml $pack/behavior/persistence/LNX-PERSIST-0002.yaml"
# Pack v7 receipts have the earlier behavior rules but not the preload rule.
preload_rule=$pack/behavior/persistence/LNX-PERSIST-0003.yaml
# Pack v8 receipts own the preload rule but neither temporary-exec sequence.
temp_exec_rules="$pack/behavior/command-and-control/LNX-C2-0002.yaml $pack/behavior/persistence/LNX-PERSIST-0005.yaml"
# Pack v10 receipts end the core list with the temporary-exec sequences.
v10_core="$base_core $update_units $scan_content $more_rules $preload_rule $temp_exec_rules"
v11_rules="$pack/behavior/command-and-control/LNX-C2-0003.yaml $pack/behavior/persistence/LNX-PERSIST-0006.yaml
$pack/behavior/persistence/LNX-PERSIST-0007.yaml"
core="$v10_core $v11_rules"
prior_core=$core
access=usr/lib/syte/desktop-access.sh
enrollment=usr/lib/syte/desktop-user
hook=$unitfile.d/50-portable-desktop.conf
desktop_files="usr/bin/syte-desktop usr/bin/syte-session
usr/share/applications/syte.desktop etc/xdg/autostart/syte-session.desktop
usr/share/icons/hicolor/scalable/apps/syte.svg $access $hook"
desktop="$desktop_files $enrollment"
# Ubuntu's bwrap profile (package apparmor-profiles), see userns_sandbox.
userns_source=usr/share/apparmor/extra-profiles/bwrap-userns-restrict
userns_profile=etc/apparmor.d/bwrap-userns-restrict

# Only fixed paths can be installed or removed. A receipt is a
# checksum of that exact set, never a list of instructions or pathnames.
inventory() (
	cd "$root/" || exit 1
	printf '%s %s %s\n' "$1" "$2" "$boot"
	shift 2
	sha256sum "$@"
)
parents "$root/${receipt%/*}"
old=
owned=
boot=
userns_owned=
if ! absent "$root/$receipt"; then
	regular "$root/$receipt"
	read -r previous old boot < "$root/$receipt"
	case $boot in [0-9]*:*) ;; *) die 'unknown boot link ownership; unsupported receipt' ;; esac
	if ! grep -Fq "  ${update_units%% *}" "$root/$receipt"; then
		prior_core=$base_core
	elif ! grep -Fq "  ${scan_content%% *}" "$root/$receipt"; then
		prior_core="$base_core $update_units"
	elif ! grep -Fq "  ${more_rules%% *}" "$root/$receipt"; then
		prior_core="$base_core $update_units $scan_content"
	elif ! grep -Fq "  $preload_rule" "$root/$receipt"; then
		prior_core="$base_core $update_units $scan_content $more_rules"
	elif ! grep -Fq "  ${temp_exec_rules%% *}" "$root/$receipt"; then
		prior_core="$base_core $update_units $scan_content $more_rules $preload_rule"
	elif ! grep -Fq "  ${v11_rules%% *}" "$root/$receipt"; then
		prior_core=$v10_core
	fi
	case $old in
		cli) owned=$prior_core ;;
		desktop) owned="$prior_core $desktop" ;;
		desktop-userns) old=desktop userns_owned=yes desktop="$desktop $userns_profile"; owned="$prior_core $desktop" ;;
		*) die 'invalid portable receipt' ;;
	esac
	for f in $owned; do
		parents "$root/${f%/*}"
		regular "$root/$f"
		case $f in usr/bin/*|"$remover") [ -x "$root/$f" ] || die "not executable: /$f" ;; esac
	done
	actual=$(inventory "$previous" "$old${userns_owned:+-userns}" $owned)
	[ "$actual" = "$(cat "$root/$receipt")" ] || die 'modified installation; refusing to replace or delete'
fi

# The required regular files were checked individually (or the tree
# must be empty). Count everything except the exact permitted directories.
check_tree() {
	[ -d "$1" ] || return 0
	entries=$(find "$1" -mindepth 1 ! \( -type d \( -path "$1/behavior" -o \
		-path "$1/behavior/command-and-control" -o -path "$1/behavior/execution" -o \
		-path "$1/behavior/persistence" -o -path "$1/fim" -o -path "$1/ioc" -o \
		-path "$1/yara" \) \) -prune -printf .)
	[ "$entries" = "$2" ] || die "foreign packaged content: $1"
}
# One dot per pack member in the file list $1.
pack_members() {
	for f in $1; do case $f in "$pack"/*) printf . ;; esac; done
}
parents "$root/$pack"
check_tree "$root/$pack" "${old:+$(pack_members "$prior_core")}"

# Debian may report /lib even when the installed path is under /usr.
# Never follow a staged absolute symlink into the host filesystem.
parents "$root/${unitfile%/*}"
if [ -L "$root/lib" ]; then
	case $(readlink "$root/lib") in usr/lib|/usr/lib) ;; *) die 'unexpected /lib alias' ;; esac
	if [ -z "$root" ]; then [ /lib -ef /usr/lib ] || die 'unresolved /lib alias'; fi
else
	parents "$root/lib/systemd/system"
	for u in "$unit" $update_units; do
		absent "$root/lib/systemd/system/${u##*/}" || die 'foreign /lib unit'
	done
fi
# Only the exact link we created belongs to this transaction. Never use
# systemctl disable: it can remove unrelated administrator-created links.
boot_id() {
	identity=$(TZ=UTC0 stat -c '%i:%w' "$1") || return 1
	# An inode can be reused immediately after an administrator unlinks it.
	case $identity in *:-|*:) return 1 ;; esac
	printf '%s\n' "$identity"
}
owned_link() {
	[ -n "$boot" ] && [ -L "$wanted" ] && [ "$(stat -c '%u:%h' "$wanted")" = "$uid:1" ] &&
	[ "$(readlink "$wanted")" = "$boot_target" ] && [ "$(boot_id "$wanted")" = "$boot" ]
}
parents "${wanted%/*}"
was_enabled=disabled
if ! absent "$wanted"; then
	[ -n "$old" ] && owned_link || die 'unowned or replaced enablement link'
	was_enabled=enabled
fi
for dir in etc/systemd/system run/systemd/system usr/local/lib/systemd/system usr/lib/systemd/system; do
	parents "$root/$dir"
	if [ "$dir/$unit" != "$unitfile" ]; then
		absent "$root/$dir/$unit" || die "foreign unit: /$dir/$unit"
	fi
	if [ "$dir/$unit" = "$unitfile" ] && ! absent "$root/$unitfile.d"; then
		parents "$root/$unitfile.d"
		extra=$(find "$root/$unitfile.d" -mindepth 1 ! -path "$root/$hook" -print -quit)
		[ -z "$extra" ] && { [ "$old" = desktop ] || absent "$root/$hook"; } || die 'unsupported unit overrides'
	else
		absent "$root/$dir/$unit.d" || die "unsupported unit overrides: /$dir/$unit.d"
	fi
	if [ "$dir" != usr/lib/systemd/system ]; then
		for u in $update_units; do
			if ! absent "$root/$dir/${u##*/}" || ! absent "$root/$dir/${u##*/}.d"; then die "foreign unit: /$dir/${u##*/}"; fi
		done
	fi
done
system() { env -i PATH="$PATH" LC_ALL=C systemctl --system --no-pager "$@"; }
property() { system show --property="$1" --value "$unit"; }
running_agent() { [ "$1" -gt 0 ] && [ "/proc/$1/exe" -ef "/$agent" ]; }
check_topology() {
	dropins=$(property DropInPaths)
	triggers=$(property TriggeredBy)
	if [ "${1-}" = desktop ]; then
		case $dropins in
			"/$hook"|"/${hook#usr/}") [ "$dropins" -ef "/$hook" ] || die 'shadowed desktop hook' ;;
			*) die 'unexpected desktop hook list' ;;
		esac
	else
		[ -z "$dropins" ] || die 'unexpected unit override'
	fi
	[ -z "$triggers" ] && [ "$(property Names)" = "$unit" ] &&
		[ "$(property NeedDaemonReload)" = no ] || die 'unsupported unit overrides, activation, aliases or pending reload'
}
check_unit() {
	check_topology "$1"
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
	was_active=$(property ActiveState)
	case $was_active in active|inactive|failed) ;; *) die 'unit changing state' ;; esac
	if [ -n "$old" ]; then
		check_unit "$old"
		[ "$(property UnitFileState)" = "$was_enabled" ] || die 'unsupported unit enablement'
		if [ "$was_active" = active ]; then running_agent "$(property MainPID)" || die 'unexpected running agent'; fi
	else
		[ "$(property LoadState)" = not-found ] && [ "$was_active" = inactive ] || die 'foreign unit'
		check_topology
	fi
fi

# systemd removes RuntimeDirectory recursively on stop. Do not let a start,
# update or removal take ownership of an unrelated directory or its contents.
runtime=$root/run/syte
parents "$runtime"
if ! absent "$runtime"; then
	foreign=$(find "$runtime" -mindepth 1 ! \( -path "$root$socket" -type s -uid "$uid" -links 1 \) -print -quit)
	[ -z "$foreign" ] && [ -n "$old" ] && [ "${was_active-}" = active ] &&
		[ "$(stat -c '%g:%a' "$runtime")" = "$service_gid:711" ] || die 'unmanaged runtime directory or contents'
fi

# Never infer a login from an environment variable, tty or home directory.
# The root caller names one account. Updates cannot transfer enrollment.
resolve_reader() {
	parents "$root/etc"
	account=$(desktop_account "$reader") || die 'expected a unique local desktop user and local groups'
	read -r reader_uid primary reader_gid member <<EOF
$account
EOF
	desktop_nss "$reader" "$reader_uid" "$primary" "$reader_gid" "$member" || die 'local desktop account and NSS disagree'
	if [ "$old" = desktop ]; then
		read -r saved saved_uid saved_primary saved_gid ownership < "$root/$enrollment"
		[ "$saved $saved_uid $saved_primary $saved_gid" = "$reader $reader_uid $primary $reader_gid" ] || die 'desktop identity changed'
		case $ownership in added|existing) ;; *) die 'unknown membership ownership' ;; esac
	else
		ownership=existing
	fi
}
create_group() {
	[ -z "$root" ] || return 1
	groupadd --system syte
}
change_member() {
	[ -z "$root" ] || return 1
	case $1 in yes) opt=-a ;; no) opt=-d ;; *) return 1 ;; esac
	gpasswd "$opt" "$reader" syte
}
# Called during rollback too: do not rely on errexit or act on a reused ID.
ensure_member() {
	current=$(desktop_account "$reader") || return 1
	desktop_nss "$reader" "$reader_uid" "$primary" "$reader_gid" || return 1
	case $current in
		"$reader_uid $primary $reader_gid $1") ;;
		"$reader_uid $primary $reader_gid "*) change_member "$1" || return 1 ;;
		*) return 1 ;;
	esac
	[ "$(desktop_account "$reader")" = "$reader_uid $primary $reader_gid $1" ] &&
		desktop_nss "$reader" "$reader_uid" "$primary" "$reader_gid" "$1"
}
withdraw_reader() {
	if [ "$ownership:$member" = added:yes ]; then
		undo_member=yes
		ensure_member no || die 'could not remove owned membership'
	fi
}

# Stage on the destination filesystem. The verified tree cannot contain
# even temporary files. Its fixed members have distinct basenames.
locations() {
	dst=$root/$1
	case $1 in
		"$pack"/*) side=$root/$pack.${1##*/} ;;
		*) side=$dst ;;
	esac
	backup=$side.portable-old
	staged=$side.portable-new
}
# Arm recovery before the synchronous stop. Restart=always must never see
# a partially replaced installation, even if the old process crashes.
quiesce() {
	[ -z "$root" ] || return 0
	reload=yes
	if [ -n "$old" ]; then
		system stop "$unit"
		[ "$(property ActiveState)" = inactive ] || die 'unit did not stop'
	fi
}
start_replacement() {
	# ExecStartPost can grant before systemctl returns, even to an existing member.
	if [ "$mode" = desktop ]; then provisional_acl=yes; fi
	starting=yes
	system start "$unit"
}
withdraw_provisional_acl() (
	# Serialize with the hook and put its input back in staging so a pending
	# automatic restart cannot immediately grant again. Retain it for recovery.
	exec 8<"$root/usr/lib/syte" || exit 1
	flock -w 5 8 || exit 1
	mv -nT "$root/$enrollment" "$root/$enrollment.portable-new" && absent "$root/$enrollment" ||
		echo 'syte: disable the desktop hook manually' >&2
	absent "$root$socket" || desktop_acl bare || desktop_acl revoke
)
rollback() {
	trap '' HUP INT TERM
	set +e
	failed=
	# An unsuccessful start can still have a pending automatic restart.
	# Keep backups rather than switching files under a running replacement.
	if [ -n "$starting" ]; then
		if ! system stop "$unit" || [ "$(property ActiveState)" != inactive ]; then
			if [ "$undo_member" = no ]; then
				ensure_member no || echo 'syte: remove provisional membership manually' >&2
			fi
			if [ -n "$provisional_acl" ]; then
				withdraw_provisional_acl || echo 'syte: inspect provisional ACL and desktop hook manually' >&2
			fi
			echo 'syte: rollback blocked; stop replacement and recover portable backups manually' >&2
			return 1
		fi
		system reset-failed "$unit" || echo 'syte: could not clear service start limits' >&2
		if [ -z "$old" ]; then
			save_retry || { failed=yes; echo 'syte: cannot record retained store; manual recovery required' >&2; }
		fi
	fi
	access_failed=
	if [ -n "$undo_member" ]; then ensure_member "$undo_member" || access_failed=yes; fi
	if [ -n "$undo_acl" ]; then desktop_acl check || desktop_acl grant || access_failed=yes; fi
	# The old executable may not honor the interlock. Even a reboot must
	# not find it at the service path alongside a replacement database.
	if [ -n "$store_saved" ] && ! restore_store; then
		echo 'syte: rollback incomplete; recover the store and portable backups manually' >&2
		return 1
	fi
	if [ -n "$userns_loaded" ]; then apparmor -R "/$userns_profile" || failed=yes; fi
	for f in $pending; do
		locations "$f"
		if [ "$f" = "$bootpath" ] && [ "$was_enabled" = disabled ]; then
			if owned_link; then rm "$wanted" || failed=yes; fi
		elif [ -f "$backup" ] || [ -L "$backup" ]; then
			if [ "$backup" -ef "$dst" ]; then rm "$backup" || failed=yes
			else mv -fT "$backup" "$dst" || failed=yes; fi
		elif [ "$f" != "$config" ] || absent "$staged"; then
			# A staged config left by mv -nT means the destination is not ours.
			case " $added " in *" $f "*) rm -f "$dst" || failed=yes ;; esac
		fi
		rm -f "$staged" || failed=yes
	done
	if [ -n "$userns_restore" ]; then apparmor -r "/$userns_profile" || failed=yes; fi
	if [ -n "$store_saved" ] && [ -z "$failed" ]; then
		# A restart must not let the replacement migrate the restored originals.
		[ "$(hash "$root/$agent")" = "$prior_agent_hash" ] && sync "$root/$agent" "$root/${agent%/*}" &&
			end_transition && release_store_backup || failed=yes
	fi
	if [ "$reload" = desktop ]; then
		system daemon-reload || failed=yes
	elif [ -n "$reload" ]; then
		system daemon-reload || failed=yes
		if [ "$was_active" = active ]; then
			[ -z "$failed" ] && system start "$unit" && system is-active --quiet "$unit" &&
				running_agent "$(property MainPID)" || failed=yes
		else
			case $(property ActiveState) in inactive|failed) ;; *) failed=yes ;; esac
		fi
		if [ -n "$old" ]; then
			[ "$(property UnitFileState)" = "$was_enabled" ] || failed=yes
			if [ "$was_enabled" = enabled ]; then owned_link || failed=yes; fi
		else
			absent "$wanted" && [ "$(property LoadState)" = not-found ] || failed=yes
		fi
	fi
	if [ -n "$failed$access_failed" ]; then echo 'syte: rollback incomplete; inspect files, service and enrollment' >&2; fi
}
begin() {
	pending="$1 $receipt ${2-}"
	added= reload= starting= undo_member= undo_acl= provisional_acl= userns_loaded= userns_restore=
	store_saved=''
	for f in $pending; do
		locations "$f"
		absent "$staged" && absent "$backup" || die "unfinished transaction: /$f"
	done
	trap rollback EXIT
	trap 'exit 1' HUP INT TERM
}
replace() {
	locations "$1"
	if [ "$1" = "$config" ]; then
		added="$1 $added"
		mv -nT "$staged" "$dst"
		absent "$staged" || die 'configuration appeared during install'
		return 0
	fi
	if [ "$1" = "$bootpath" ]; then
		if [ "${2-}" != remove ]; then
			mv -nT "$staged" "$dst"
			absent "$staged" || die 'enablement link appeared during install'
			return 0
		fi
		owned_link || die 'enablement link changed during removal'
	fi
	# Watch all pending backups, including a signal between ln and mv.
	if absent "$dst"; then added="$1 $added"; else ln -PT "$dst" "$backup"; fi
	if [ "${2-}" = remove ]; then rm "$dst"
	else mv -fT "$staged" "$dst"; fi
}
finish() {
	trap '' HUP INT TERM
	trap - EXIT
	for f in $pending; do locations "$f"; rm -f "$backup"; done
	if [ -n "$store_saved" ]; then
		for db in $store_files; do rm -f "$store_backup/$db"; done
		release_store_backup || die 'could not finish store backup cleanup'
	fi
	if [ -n "$retrying" ]; then rm "$retry"; fi
}
# After --all: the update status ctl wrote, systemd's stamp of the
# persistent timer and the package's directories once empty. Configuration,
# group and store stay. Not fatal: the managed files are already gone.
leftovers() {
	for f in var/lib/syte-update/status.json var/lib/systemd/timers/stamp-syte-update.timer; do
		if [ ! -L "$root/${f%/*}" ] && [ ! -L "$root/$f" ] && [ -f "$root/$f" ]; then
			rm "$root/$f" || echo "syte: could not remove /$f" >&2
		fi
	done
	for d in var/lib/syte-update $pack/behavior/command-and-control $pack/behavior/execution $pack/behavior/persistence $pack/behavior $pack/fim $pack/ioc $pack/yara $pack usr/share/syte usr/lib/syte; do
		if [ ! -L "$root/$d" ] && [ -d "$root/$d" ]; then
			rmdir --ignore-fail-on-non-empty "$root/$d" || echo "syte: could not remove /$d" >&2
		fi
	done
}
# Configuration like agent.toml: created after a successful install only,
# never replaced, and kept by both removals.
local_rules() {
	if absent "$root/$rulesd"; then install -d -m 0755 "$root/$rulesd" || die "could not create /$rulesd"; fi
}
# Repair a restrictive legacy umask only for an empty status. Even
# opening its directory could publish old diagnostics or unrelated files.
update_status() {
	[ -n "$old" ] || return 0
	status_dir=$root/var/lib/syte-update
	status_file=$status_dir/status.json
	[ ! -L "$status_dir" ] && [ -d "$status_dir" ] || return 0
	case $(stat -c '%u:%a' "$status_dir") in "$uid":7[0145][0145]) ;; *) return 0 ;; esac
	[ ! -L "$status_file" ] && [ -f "$status_file" ] || return 0
	case $(stat -c '%u:%h:%s:%a' "$status_file") in "$uid":1:0:6[04][04]) ;; *) return 0 ;; esac
	extra=$(find "$status_dir" -mindepth 1 ! -path "$status_file" -print -quit) || return 0
	[ -z "$extra" ] || return 0
	chmod 0644 "$status_file" && chmod 0755 "$status_dir" || echo 'syte: could not repair empty update status permissions' >&2
}

# Ubuntu 23.10+ (kernel.apparmor_restrict_unprivileged_userns=1) lets an
# unprivileged process create a user namespace only under an AppArmor
# profile that allows it. WebKitGTK sandboxes its web process with
# /usr/bin/bwrap, which stock Ubuntu 24.04 leaves without a profile, so the
# window cannot start. Never relax the sysctl. Install and load only
# Ubuntu's own bwrap-userns-restrict profile: bwrap may create the
# namespace, everything it starts runs stacked under unpriv_bwrap without
# capabilities. Owned through the receipt, unloaded and deleted on removal.
apparmor() { [ -z "$root" ] || return 0; apparmor_parser "$@"; }
bwrap_confined() {
	grep -Eq '^(bwrap|/usr/bin/bwrap) \(' "$root/sys/kernel/security/apparmor/profiles" 2>/dev/null
}
userns_sandbox() {
	if [ -z "$userns_owned" ]; then
		restricted=$(cat "$root/proc/sys/kernel/apparmor_restrict_unprivileged_userns" 2>/dev/null) || restricted=0
		enabled=$(cat "$root/sys/module/apparmor/parameters/enabled" 2>/dev/null) || enabled=N
		[ "$restricted:$enabled" = 1:Y ] && [ -e "$root/usr/bin/bwrap" ] || return 0
		# Another profile already confines bwrap: not ours to replace.
		if bwrap_confined; then return 0; fi
		parents "$root/${userns_profile%/*}"
		absent "$root/$userns_profile" || die "unloaded /$userns_profile exists; load it (apparmor_parser -r) or remove it, then retry"
	fi
	if [ -z "$root" ]; then need apparmor_parser; fi
	parents "$root/${userns_source%/*}"
	if absent "$root/$userns_source"; then
		die 'AppArmor restricts unprivileged user namespaces and /usr/bin/bwrap has no profile, so the WebKit sandbox cannot start: install apparmor-profiles (bwrap-userns-restrict) and retry'
	fi
	regular "$root/$userns_source"
	userns_owned=yes
	files="$files $userns_profile"
}
userns_remove() {
	[ -n "$userns_owned" ] && bwrap_confined || return 0
	if [ -z "$root" ]; then need apparmor_parser; fi
	userns_restore=yes
	apparmor -R "/$userns_profile" || die 'could not unload the bwrap AppArmor profile'
}
# Let GNOME find the new icon and launcher; failure is not fatal.
refresh_desktop() {
	[ -z "$root" ] || return 0
	if command -v gtk-update-icon-cache >/dev/null; then
		gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor || echo 'syte: could not refresh the icon cache' >&2
	fi
	if command -v update-desktop-database >/dev/null; then
		update-desktop-database -q /usr/share/applications || echo 'syte: could not refresh the desktop database' >&2
	fi
}

retrying=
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
		if [ "$old" = desktop ]; then
			. "$root/$access"
			read -r reader _ < "$root/$enrollment"
			if [ -z "$root" ]; then need gpasswd getent getfacl setfacl; fi
			resolve_reader
		fi
		if [ "${1-}" = --all ]; then
			unlink_boot=
			if [ "$was_enabled" = enabled ]; then unlink_boot=$bootpath; fi
			begin "$owned" "$unlink_boot"
			quiesce
			# Stopped with the agent (PartOf); also when started by hand.
			if [ -z "$root" ] && [ "$prior_core" != "$base_core" ]; then system stop syte-update.timer; fi
			if [ "$old" = desktop ]; then withdraw_reader; userns_remove; fi
			for f in $pending; do replace "$f" remove; done
			if [ -z "$root" ]; then
				system daemon-reload
				[ "$(property LoadState)" = not-found ] || die 'unit still loaded'
			fi
			finish
			leftovers
			if [ "$old" = desktop ]; then refresh_desktop; fi
			echo 'Removed portable files. Configuration, group and state retained.'
		else
			begin "$desktop"
			if [ -z "$root" ]; then
				# Serialize with ExecStartPost without stopping the protected service.
				exec 8</usr/lib/syte
				flock -w 5 8
				if [ "$was_active" = active ] && ! desktop_acl bare; then
					desktop_acl check || die 'unexpected socket or ACL'
					undo_acl=yes
					desktop_acl revoke || die 'could not revoke desktop ACL'
				fi
				reload=desktop
			fi
			withdraw_reader
			userns_remove
			inventory "$previous" cli $prior_core > "$root/$receipt.portable-new"
			for f in $desktop; do replace "$f" remove; done
			replace "$receipt"
			if [ -z "$root" ]; then
				if [ -e /sys/fs/selinux/enforce ]; then restorecon "/$receipt"; fi
				system daemon-reload
				check_unit cli
				[ "$(property ActiveState)" = "$was_active" ] || die 'service state changed during desktop removal'
			fi
			finish
			refresh_desktop
			echo "Service retained. To remove it run /$remover --all."
		fi
		exit 0 ;;
	install.sh) ;;
	*) die 'run sh ./install.sh from the verified bundle directory' ;;
esac

mode=cli
files=$core
case ${1-} in
	--desktop)
		[ "${2-}" = --user ] && [ -n "${3-}" ] || die 'desktop requires --user LOCAL_LOGIN'
		reader=$3
		mode=desktop; files="$core $desktop_files"; shift 3 ;;
	--cli) shift ;;
esac
network_profile=
if [ "${1-}" = --network-profile ]; then
	[ "${2-}" = recommended ] || die 'expected --network-profile recommended'
	network_profile=$2; shift 2
fi
[ "$#" = 2 ] && [ "$1" = --sha256 ] || die 'usage: ./install.sh [--stage ROOT] [--cli|--desktop --user LOCAL_LOGIN] [--network-profile recommended] --sha256 TRUSTED_MANIFEST_DIGEST'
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
	need getconf getent groupadd sync
	[ "$(uname -s)" = Linux ] && [ -r /sys/kernel/btf/vmlinux ] && [ -s /sys/kernel/btf/vmlinux ] || die 'Linux with kernel BTF required'
	uname -r | awk -F. 'NR==1 { ok=($1+0>5 || ($1==5 && $2+0>=14)) } END {exit !ok}' || die 'kernel 5.14+ required'
	getconf GNU_LIBC_VERSION | awk -F'[ .]' 'END {exit !($1=="glibc" && $2==2 && $3+0>=34)}' || die 'glibc 2.34+ required'
	if [ -e /sys/fs/selinux/enforce ]; then need restorecon; fi
	if getent group syte >/dev/null; then
		grep -q '^syte:' /etc/group || die 'syte must be a local group'
	fi
fi

bundle=$(pwd -P)
[ "$bundle" -ef . ] && [ "$bundle" != / ] && [ "$bundle" != /tmp ] || die 'use a dedicated bundle directory'
parents "$bundle"
regular release.manifest
[ "${#2}" = 64 ] && [ "$(hash release.manifest)" = "$2" ] || die 'untrusted release manifest'
if [ "$mode" = cli ] && grep -Fq '  usr/bin/syte-desktop' release.manifest; then
	die 'desktop bundle requires --desktop --user LOCAL_LOGIN'
fi
read -r format version arch offset size sensor extra < release.manifest
[ "$format" = portable-v1 ] && [ -z "$extra" ] && [ "$arch" = "$(uname -m)" ] || die 'wrong release format or architecture'
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die 'invalid release version'
if [ -n "$old" ]; then
	printf '%s\n' "$previous" "$version" | sort -V -c || die 'refusing downgrade'
fi
case $arch in x86_64) machine=62 ;; aarch64) machine=183 ;; *) die 'unsupported architecture' ;; esac
case $offset:$size in *[!0-9:]*|0*|*:0*|:*|*:) die 'invalid embedded object range' ;; esac
[ "$offset" -gt 0 ] && [ "$size" -ge 64 ] && [ "$size" -le 67108864 ] || die 'invalid object size'

source_for() {
	case $1 in
		"$remover") echo install.sh ;;
		"$userns_profile") echo "$root/$userns_source" ;;
		*) echo "$1" ;;
	esac
}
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

# portable-v1 has no authenticated store compatibility field. Even equal
# versions can be different development builds. A first install never
# adopts a retained database it did not record, and nothing here undoes a
# SQLite migration: an upgrade keeps the old store's files (backup_store).
parents "$state"
parents "$root/$rulesd"
state_locked=
transition_owned=
if ! absent "$state"; then
	[ "$(stat -c '%g:%a' "$state")" = "$service_gid:700" ] || die 'systemd would change state directory permissions'
	if [ -n "$old" ]; then
		# FD 9 serializes installers. Manual actions share this private
		# directory lock instead; keep it through finish or rollback.
		exec 7<"$state/"
		flock -x -n 7 || die 'cannot lock the state directory for upgrade'
		state_locked=yes
	fi
fi
# After a failed first start, a successful stop leaves the database at rest.
# Bind a retry to that exact SQLite file set and agent, never to a pathname
# alone. This is not a general import path for stores left after removal.
retry=$root/usr/lib/syte/portable-retry.sha256
store_files='store.db store.db-wal store.db-shm store.db-journal'
agent_hash=$(hash "$agent")
store_snapshot() (
	parents "$state"
	for db in $store_files; do
		absent "$state/$db" && continue
		regular "$state/$db"
		digest=$(hash "$state/$db") || exit 1
		printf '%s  %s\n' "$digest" "$db" || exit 1
	done
)
save_retry() (
	snapshot=$(store_snapshot) || exit 1
	[ -n "$snapshot" ] || exit 0
	install -m 0600 /dev/null "$retry.portable-new" || exit 1
	printf '%s\n%s\n' "$agent_hash" "$snapshot" > "$retry.portable-new" &&
		mv -fT "$retry.portable-new" "$retry" && sync "$retry" "${retry%/*}" || exit 1
	echo 'syte: retained store recorded; retry with the same agent' >&2
)
absent "$retry.portable-new" || die 'unfinished store recovery'
# Another agent may migrate the store and the old one cannot read it
# back. The stopped store's files move to the backup directory (same
# inodes, never opened by the new agent) and verified copies take their
# place; a failed activation moves the originals back before the old
# agent starts again, a successful one deletes them.
migrate=
store_present=
store_originals=
if [ -n "$old" ]; then
	absent "$retry" || die 'conflicting installation and recovery receipts'
	prior_agent_hash=$(hash "$root/$agent")
	if [ "$agent_hash" != "$prior_agent_hash" ]; then migrate=yes; fi
elif ! absent "$retry"; then
	regular "$retry"
	[ "$(stat -c %a "$retry")" = 600 ] && [ "$(stat -c %s "$retry")" -le 512 ] || die 'unsafe store recovery receipt'
	snapshot=$(store_snapshot)
	[ -n "$snapshot" ] && [ "$(cat "$retry")" = "$agent_hash
$snapshot" ] || die 'agent or retained store changed since failed activation'
	retrying=yes
else
	for db in $store_files; do
		absent "$state/$db" || die 'unmanaged store; migration unsupported'
	done
fi
# Unlike the response interlock, this marker excludes all SQLite opens.
# Pin our empty directory so rollback never adopts a leftover or replacement.
owned_transition() {
	[ -n "$transition_owned" ] && [ ! -L "$transition" ] && [ "$transition" -ef /proc/self/fd/6 ] &&
		[ "$(stat -c '%u:%a' "$transition")" = "$uid:700" ]
}
begin_transition() {
	[ ! -L "$state" ] && [ "$state" -ef /proc/self/fd/7 ] || return 1
	if [ -z "$transition_owned" ]; then
		mkdir -m 0700 "$transition" || return 1
		exec 6<"$transition/"
		transition_owned=yes
	fi
	owned_transition && sync "$transition" "$state"
}
end_transition() {
	owned_transition && rmdir "$transition" || return 1
	transition_owned=
	exec 6<&-
	sync "$state"
}
# Linking changes the link count and ctime, not the original's identity,
# type, permissions, ownership, size or mtime. Check the count separately.
store_identity() { TZ=UTC0 stat -c '%h:%d:%i:%w:%f:%u:%g:%s:%y' "$1"; }
original_file() {
	[ ! -L "$1" ] && [ -f "$1" ] || return 1
	observed=$(store_identity "$1") || return 1
	[ "${observed%%:*}" = "$2" ] || return 1
	case $store_originals in *"|$db:${observed#*:}|"*) return 0 ;; *) return 1 ;; esac
}
backup_store() {
	[ -n "$migrate" ] || return 0
	if [ -z "$state_locked" ] && absent "$state"; then return 0; fi
	[ -n "$state_locked" ] && [ ! -L "$state" ] && [ "$state" -ef /proc/self/fd/7 ] || die 'state directory changed during upgrade'
	for db in $store_files; do
		absent "$state/$db.portable-new" || die 'unfinished store copy'
		absent "$state/$db" && continue
		regular "$state/$db"
		original=$(store_identity "$state/$db")
		store_originals="$store_originals|$db:${original#*:}|"
		store_present="$store_present $db"
	done
	[ -n "$store_present" ] || return 0
	mkdir -m 0700 "$store_backup"
	store_saved=linking
	# The directory blocks manual actions even after the installer lock dies.
	sync "$store_backup" "${store_backup%/*}"
	begin_transition || die 'cannot reserve the store transition'
}
copy_store() {
	[ -n "$store_saved" ] || return 0
	# Only the replacement knows to refuse a partially switched store.
	sync "$root/$agent" "$root/${agent%/*}"
	owned_transition || die 'store transition marker changed'
	for db in $store_present; do
		ln -T "$state/$db" "$store_backup/$db"
		sync "$store_backup/$db"
	done
	sync "$store_backup"
	store_saved=copying
	for db in $store_present; do
		cp -p "$store_backup/$db" "$state/$db.portable-new"
		cmp -s "$store_backup/$db" "$state/$db.portable-new" || die "store copy differs: $db"
		sync "$state/$db.portable-new"
		mv -fT "$state/$db.portable-new" "$state/$db"
	done
	sync "$state"
	end_transition || die 'cannot finish the store transition'
}
# An interrupted link pass can leave an original without a second name.
# Once copying begins, every original must be present in the backup.
restore_source() {
	if [ "$store_saved" = linking ] && absent "$store_backup/$db"; then
		restore_op=keep
		original_file "$state/$db" 1
	elif [ "$store_backup/$db" -ef "$state/$db" ]; then
		restore_op=unlink
		[ ! -L "$state/$db" ] && original_file "$store_backup/$db" 2
	else
		restore_op=move
		[ "$store_saved" = copying ] && original_file "$store_backup/$db" 1
	fi
}
# Check the whole set before changing it, then each source again at use.
# Called during rollback: do not rely on errexit.
restore_store() {
	begin_transition || return 1
	for db in $store_present; do restore_source || return 1; done
	for db in $store_files; do
		rm -f "$state/$db.portable-new" || return 1
		case " $store_present " in
			*" $db "*)
				restore_source || return 1
				case $restore_op in
					keep) ;;
					unlink) rm "$store_backup/$db" || return 1 ;;
					move) mv -fT "$store_backup/$db" "$state/$db" || return 1 ;;
				esac
				original_file "$state/$db" 1 || return 1 ;;
			*) absent "$store_backup/$db" && rm -f "$state/$db" || return 1 ;;
		esac
	done
	sync "$state" "$store_backup"
}
release_store_backup() {
	sync "$root/${agent%/*}" "$store_backup" && rmdir "$store_backup" && sync "${store_backup%/*}"
}

# Allow only defaults, ASCII comments, bare packaged headers, [updates],
# literal [agent] monitor booleans, [store] network_history_ms and the
# single [response] mode written by ctl. ctl config check does not expose
# effective paths; never try to parse arbitrary TOML here. Require unindented
# known headers even in [updates]. After a possible multi-line string opener
# there, a later header could be string content; do not trust it to authorize
# settings.
default_config=7ad50eebe0f98c9729bb7b71ca064804b406fca2fc667ca8d05cea848acfb678
[ "$(hash "$config")" = "$default_config" ] || die 'unknown default configuration'
if [ -n "$network_profile" ]; then
	[ -z "$old$retrying" ] && absent "$root/$config" || die 'network profile requires a fresh install without /etc/syte/agent.toml; edit existing settings manually'
	echo 'Recommended network profile: TCP/UDP endpoints, packet metadata, raw socket events, DNS names, accounting and audit detection.'
	echo 'Up to 24 hours of local socket history and baselines; alerts retained separately. No payload storage or authentication correlation.'
elif ! absent "$root/$config"; then
	[ "$(stat -c %s "$root/$config")" -le 65536 ] || die 'configuration too large'
	if [ "$(hash "$root/$config")" != "$default_config" ]; then
		rc=0
		awk '
			# Match NetworkHistoryMs without relying on awk to parse integer
			# prefixes or round a large value. Return -1 for invalid literals.
			function history_ms(s,    base, i, digit, n) {
				if (s ~ /^0[xob]/) {
					base = (s ~ /^0x/ ? 16 : (s ~ /^0o/ ? 8 : 2))
					s = substr(s, 3)
				} else {
					if (s !~ /^([+]?([1-9][0-9_]*|0)|-0)$/) return -1
					sub(/^[+-]/, "", s)
					base = 10
				}
				if (s !~ /^[[:xdigit:]](_?[[:xdigit:]])*$/) return -1
				gsub(/_/, "", s)
				s = tolower(s)
				n = 0
				for (i = 1; i <= length(s); i++) {
					digit = index("0123456789abcdef", substr(s, i, 1)) - 1
					if (digit < 0 || digit >= base) return -1
					n = n * base + digit
					if (n > 604800000) return -1
				}
				return n
			}
			/^[[:blank:]]*(#[[:print:][:blank:]]*)?$/ { next }
			/^\[(agent|store|pipeline|control|response|rules|updates)\][[:blank:]]*(#[[:print:][:blank:]]*)?$/ {
				updates = ($0 ~ /^\[updates\]/)
				response = ($0 ~ /^\[response\]/)
				agent = ($0 ~ /^\[agent\]/)
				store = ($0 ~ /^\[store\]/)
				if (response && seen_response++) { bad = 1; exit }
				if (agent && seen_agent++) { bad = 1; exit }
				if (store && seen_store++) { bad = 1; exit }
				next
			}
			agent && !ambiguous &&
			    /^[[:blank:]]*(udp_monitor|dns_queries|network_(monitor|accounting|detection|auth|packets|baselines)|scan_downloads|watch_user_persistence)[[:blank:]]*=[[:blank:]]*(true|false)[[:blank:]]*(#[[:print:][:blank:]]*)?$/ {
				key = $0
				sub(/^[[:blank:]]*/, "", key)
				sub(/[[:blank:]=].*$/, "", key)
				if (key in enabled) { bad = 1; exit }
				enabled[key] = ($0 ~ /^[^=]*=[[:blank:]]*true/)
				next
			}
			store && !ambiguous && !seen_history &&
			    /^[[:blank:]]*network_history_ms[[:blank:]]*=[[:blank:]]*[-+[:alnum:]_]+[[:blank:]]*(#[[:print:][:blank:]]*)?$/ {
				value = $0
				sub(/^[^=]*=[[:blank:]]*/, "", value)
				sub(/[[:blank:]#].*$/, "", value)
				history = history_ms(value)
				if (history < 0) { bad = 1; exit }
				seen_history = 1; next
			}
			response && !ambiguous && !seen_mode &&
			    /^[[:blank:]]*mode[[:blank:]]*=[[:blank:]]*"(off|audit|protect)"[[:blank:]]*(#[[:print:][:blank:]]*)?$/ {
				seen_mode = 1; next
			}
			updates && !/^[[:blank:]]*\[/ && /^[[:print:][:blank:]]*$/ {
				if (/^[^=#]*(mode|udp_monitor|dns_queries|network_(monitor|accounting|detection|auth|packets|baselines|history_ms)|scan_downloads|watch_user_persistence)["\047]?[[:blank:]]*=/) { bad = 1; exit }
				if (/"""|\047\047\047/) ambiguous = 1
				next
			}
			{ bad = 1; exit }
			END {
				needs_monitor = enabled["network_accounting"] || enabled["network_detection"] || enabled["network_packets"] || history > 0
				needs_detection = enabled["network_auth"] || enabled["network_baselines"]
				exit (bad || (enabled["dns_queries"] && !enabled["udp_monitor"]) ||
				      (needs_detection && !enabled["network_detection"]) ||
				      (enabled["network_baselines"] && !history) ||
				      (needs_monitor && !enabled["network_monitor"]))
			}' "$root/$config" || rc=$?
		case $rc in
			0) ;;
			1) die 'custom configuration: cannot safely resolve control.socket_path and agent.state_dir before install' ;;
			*) die 'cannot read configuration' ;;
		esac
	fi
fi

# Pin the default v12 inventory before reading its paths.
[ "$(hash "$pack/pack.manifest")" = 43ca9b412da26271ac9a5c2ba7538858d7d2eff016243e973008e1dc2ef56e83 ] || die 'expected the default v12 pack'
while read -r want bytes path; do
	case $want in ''|'#'*) continue ;; esac
	[ "$(stat -c %s "$pack/$path")" = "$bytes" ] && [ "$(hash "$pack/$path")" = "$want" ] || die "bad pack member: $path"
done < "$pack/pack.manifest"
check_tree "$pack" "$(pack_members "$core")"
pack_version=$(sed -n 's/^#version: //p' "$pack/pack.manifest")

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

# No new login, supplementary groups, inherited root capabilities or
# installer locks. Exercise the same default socket used by both clients.
as_reader() (
	cd / || exit 1
	exec env -i PATH="$PATH" LC_ALL=C timeout -k 1s 10s setpriv --no-new-privs \
		--bounding-set=-all --clear-groups --reuid "$reader_uid" --regid "$primary" \
		"$@" 6<&- 7<&- 9<&- </dev/null
)
webkit_floor() {
	awk -F. 'NR==1 { sub(/^[0-9]+:/,"",$1); ok=($1==2 && $2 ~ /^[0-9]+$/ && $2+0>=40) }
		END { exit !(ok && NR==1) }'
}
desktop_runtime() {
	need setpriv timeout getfacl setfacl gpasswd pkaction readelf
	[ -x /usr/bin/timeout ] && [ -x /usr/bin/notify-send ] || die 'need /usr/bin/timeout and /usr/bin/notify-send'
	[ "$(as_reader /usr/bin/id -u)" = "$reader_uid" ] || die 'cannot drop installer privileges'
	as_reader /usr/bin/notify-send --version >/dev/null || die 'notify-send not usable'
	as_reader /usr/bin/pkaction >/dev/null || die 'polkit authority unavailable'
	case $arch in x86_64) loader=/lib64/ld-linux-x86-64.so.2 ;; aarch64) loader=/lib/ld-linux-aarch64.so.1 ;; esac
	# Ask the system loader for the authenticated executable's actual
	# dependency tree. This never starts a window or runs the executable.
	libs=$(env -i LC_ALL=C "$loader" --list "$bundle/usr/bin/syte-desktop") || die 'need GTK3, WebKitGTK 4.1 and JavaScriptCoreGTK 4.1 runtimes'
	for soname in libgtk-3.so.0 libjavascriptcoregtk-4.1.so.0 libwebkit2gtk-4.1.so.0; do
		lib=$(printf '%s\n' "$libs" | awk -v so="$soname" '$1==so && $2=="=>" && $3 ~ /^\// { print $3; n++ } END { exit n!=1 }') || die "missing $soname"
		if [ "$soname" = libwebkit2gtk-4.1.so.0 ]; then webkit=$(readlink -e "$lib"); fi
	done
	case $(awk -F= '$1=="ID" { gsub(/"/,"",$2); print $2 }' "$os") in
		ubuntu|debian)
			need dpkg-query
			case $arch in x86_64) deb=amd64 ;; aarch64) deb=arm64 ;; esac
			dpkg-query -L "libwebkit2gtk-4.1-0:$deb" | grep -Fxq "$webkit" || die 'unrecognized WebKitGTK runtime'
			wk=$(dpkg-query -W -f='${Version}' "libwebkit2gtk-4.1-0:$deb") ;;
		arch)
			need pacman
			pkg=$(pacman -Qqo "$webkit")
			wk=$(pacman -Q "$pkg"); wk=${wk#* } ;;
		*) need rpm; wk=$(rpm -qf --qf '%{VERSION}\n' "$webkit") ;;
	esac
	printf '%s\n' "$wk" | webkit_floor || die 'WebKitGTK 4.1 >= 2.40 required'
	readelf -W --dyn-syms "$webkit" | awk '$7!="UND" && $8=="webkit_web_view_call_async_javascript_function" { found=1 }
		END { exit !found }' || die 'WebKitGTK 4.1 lacks the 2.40 async JavaScript API'
}
if [ "$mode" = desktop ]; then
	. "./$access"
	if [ "$old" != desktop ]; then absent "$root/$enrollment" || die 'unowned desktop enrollment'; fi
	resolve_reader
	[ "$old:$member" != desktop:no ] || die 'desktop membership revoked; refusing to re-enroll on update'
	if [ -z "$root" ]; then desktop_runtime; fi
	files="$files $enrollment"
	userns_sandbox
fi
managed=$files
if [ -n "$network_profile" ] || absent "$root/$config"; then files="$files $config"; fi
add_boot=
if [ "$was_enabled" = disabled ]; then add_boot=$bootpath; fi
begin "$files" "$add_boot"
if [ -n "$add_boot" ]; then
	mkdir -p "${wanted%/*}"
	ln -sT "$boot_target" "$wanted.portable-new"
	boot=$(boot_id "$wanted.portable-new") || die 'enablement link birth time unavailable'
fi
if { [ -z "$root" ] && ! grep -q '^syte:' /etc/group; } || { [ "$mode" = desktop ] && [ "$reader_gid" = missing ]; }; then
	create_group || die 'cannot create local read-only group'
	grep -q '^syte:' "$root/etc/group" || die 'missing local read-only group'
fi
if [ "$mode" = desktop ]; then
	if [ "$reader_gid" = missing ]; then
		before="$reader_uid $primary"
		resolve_reader
		[ "$before" = "$reader_uid $primary" ] && [ "$reader_gid" != missing ] && [ "$member" = no ] || die 'unexpected account after group creation'
	fi
	if [ "$member" = no ]; then
		undo_member=no
		ensure_member yes || die 'could not enroll desktop user'
		ownership=added
	fi
fi
for f in $files; do
	locations "$f"
	mkdir -p "${dst%/*}"
	if [ "$f" = "$enrollment" ]; then
		install -m 0600 /dev/null "$staged"
		printf '%s %s %s %s %s\n' "$reader" "$reader_uid" "$primary" "$reader_gid" "$ownership" > "$staged"
		continue
	fi
	if [ "$f" = "$config" ] && [ -n "$network_profile" ]; then
		# Only the pinned template, never an administrator's file.
		install -m 0600 /dev/null "$staged"
		awk '
			/^#(udp_monitor|dns_queries|network_(monitor|accounting|detection|packets|baselines)) = false$/ {
				sub(/^#/, ""); sub(/false$/, "true"); keys++
			}
			/^#network_history_ms = 0$/ { $0 = "network_history_ms = 86_400_000"; keys++ }
			{ print }
			END { if (keys != 8) exit 1 }
		' "$config" > "$staged" || die 'cannot prepare network profile'
		continue
	fi
	case $f in usr/bin/*|"$remover") perms=0755 ;; "$config") perms=0600 ;; *) perms=0644 ;; esac
	install -m "$perms" "$(source_for "$f")" "$staged"
done
quiesce
backup_store
for f in $files $add_boot; do replace "$f"; done
copy_store
owned_link || die 'invalid enablement link'
case " $files " in *" $userns_profile "*)
	if printf '%s\n' $owned | grep -Fxq "$userns_profile"; then userns_restore=yes; else userns_loaded=yes; fi
	apparmor -r "/$userns_profile" || die 'could not load the bwrap AppArmor profile'
	[ -n "$root" ] || bwrap_confined || die 'bwrap AppArmor profile not active'
esac
inventory "$version" "$mode${userns_owned:+-userns}" $managed > "$root/$receipt.portable-new"
replace "$receipt"
check_tree "$root/$pack" "$(pack_members "$core")"
if [ -n "$root" ]; then
	finish
	local_rules
	update_status
	if [ "$mode" = desktop ]; then refresh_desktop; fi
	echo "Staged $version ($mode); no service or account changes."
	exit 0
fi
if [ -e /sys/fs/selinux/enforce ]; then
	for f in $files $add_boot "$receipt"; do restorecon "/$f"; done
fi
system daemon-reload
check_unit "$mode"
[ "$(property UnitFileState)" = enabled ] && owned_link && [ "$wanted" -ef "/$unitfile" ] || die 'unit not enabled'
start_replacement

# READY=1 precedes hook attachment. Never infer coverage from systemd, a
# successful CLI exit alone, or counters collected across multiple samples.
healthy() {
	awk -v version="$version" -v pack="$pack_version" '
		function expect(key, value) {
			if (seen[key] != 1 || c[key] != value) bad=1
		}
		$1 == "agent" && $2 == "version" && NF == 3 { agent=$3; versions++ }
		/^counters$/ { counters=1; next }
		/^$/ { counters=0 }
		counters && NF == 2 { seen[$1]++; c[$1]=$2 }
		END {
			expect("rules.pack.default.version", pack)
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
running_agent "$pid" || die 'unexpected running agent'
attempt=0
while :; do
	status=$(env -i PATH="$PATH" LC_ALL=C /usr/bin/syte-ctl --socket "$socket" status) || die 'installed ctl status failed'
	if printf '%s\n' "$status" | healthy; then break; fi
	attempt=$((attempt + 1))
	[ "$attempt" -lt 10 ] || die 'agent version, rule pack, process hooks or store not healthy'
	sleep 1
done
if [ "$mode" = desktop ]; then
	desktop_acl check || die 'desktop socket ACL missing or changed'
	as_reader /usr/bin/syte-ctl status --json >/dev/null || die 'unelevated status unavailable'
	as_reader /usr/bin/syte-ctl alerts list --limit 1 --json >/dev/null || die 'unelevated alerts unavailable'
fi
system is-active --quiet "$unit"
[ "$(property MainPID)" = "$pid" ] || die 'agent restarted during verification'
finish
local_rules
update_status
if [ "$mode" = desktop ]; then refresh_desktop; fi
echo "Installed $version ($mode); $unit active."
