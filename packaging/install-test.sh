#!/bin/sh
# Run as an ordinary user from the repository root. Fixtures have ELF
# headers only. Neither they nor the staged service are ever executed.
set -eu
[ "$(id -u)" != 0 ] || { echo 'run unprivileged' >&2; exit 1; }
umask 077
repo=$(pwd -P)
case $#:${1-} in
	0:) suite=full ;;
	1:--desktop-removal) suite=removal ;;
	1:--desktop-userns) suite=userns ;;
	1:--network-profile) suite=network ;;
	*) echo 'usage: sh packaging/install-test.sh [--desktop-removal|--desktop-userns|--network-profile]' >&2; exit 2 ;;
esac
case ${TMPDIR:-/tmp} in
	/tmp|/tmp/*) ;;
	*) echo 'TMPDIR must be under /tmp' >&2; exit 2 ;;
esac
work=$(mktemp -d "${TMPDIR:-/tmp}/am.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
stage=$work/root
os=$stage/usr/lib/os-release
mkdir -p "$stage/usr/lib" "$work/bundle"
cd "$work/bundle"
agent=usr/bin/syte-agent
ctl=usr/bin/syte-ctl
config=etc/syte/agent.toml
unit=usr/lib/systemd/system/syte-agent.service
wanted=$stage/etc/systemd/system/multi-user.target.wants/${unit##*/}
pack=usr/share/syte/rules
remove=$stage/usr/lib/syte/remove.sh
receipt=$stage/usr/lib/syte/portable.sha256
install -m 0755 "$repo/packaging/install.sh" install.sh
install -Dm 0600 "$repo/packaging/agent.toml" "$config"
install -Dm 0644 "$repo/packaging/syte-agent.service" "$unit"
update_service=usr/lib/systemd/system/syte-update.service
update_timer=usr/lib/systemd/system/syte-update.timer
install -m 0644 "$repo/packaging/syte-update.service" "$update_service"
install -m 0644 "$repo/packaging/syte-update.timer" "$update_timer"
state=$stage/var/lib/syte
for f in pack.manifest $(awk '!/^#/ && NF == 3 { print $3 }' "$repo/rules/pack.manifest"); do
	install -Dm 0644 "$repo/rules/$f" "$pack/$f"
done

header() {
	printf '\177ELF\002\001'
	dd if=/dev/zero bs=1 count=12 status=none
	printf '%b\000' "$1"
	dd if=/dev/zero bs=1 count=44 status=none
}
case $(uname -m) in x86_64) machine='\0076' ;; aarch64) machine='\0267' ;; *) exit 1 ;; esac
mkdir usr/bin
header "$machine" > "$ctl"
header '\0367' > "$work/sensor"
hash() { result=$(sha256sum < "$1"); echo "${result%% *}"; }
cat "$ctl" "$work/sensor" > "$agent"
hash "$work/sensor" >> "$agent"
manifest() {
	{
		echo "portable-v1 $1 $(uname -m) 64 64 $(hash "$work/sensor")"
		sha256sum install.sh
		find usr etc -type f -exec sha256sum '{}' +
	} > release.manifest
	pin=$(hash release.manifest)
}
apply() { sh ./install.sh --stage "$stage" "$@" --sha256 "$pin"; }
refuse() {
	if "$@" > "$work/out" 2>&1; then echo "unexpected success: $*" >&2; exit 1; fi
}
ubuntu() { printf 'ID=ubuntu\nVERSION_ID="22.04"\n' > "$os"; }

# Inject a signal into a private copy at the last reversible point. No
# runtime hooks in the installer, no systemctl or staged binary execution.
interrupt_copy() {
	awk '
		{ print }
		/^finish\(\) \{$/ {
			print "[ -n \"$root\" ] || exit 1"
			print "if [ -n \"$old\" ]; then"
			print "  [ -f \"$root/$receipt.portable-old\" ]"
			print "  [ -f \"$root/$unitfile.portable-old\" ]"
			print "  [ -f \"$root/$pack.pack.manifest.portable-old\" ]"
			print "fi"
			print "echo interrupting-transaction"
			print "kill -TERM $$"
		}
	' "$1" > "$2"
}
snapshot() (
	cd "$stage"
	find . \( -type f -o -type l \) -printf '%i %m %n %p %l\n' | sort
	find . -type f -exec sha256sum '{}' + | sort
)
unchanged() {
	reason=$1
	shift
	snapshot > "$work/before"
	refuse "$@"
	grep -Fq "$reason" "$work/out"
	snapshot > "$work/after"
	cmp "$work/before" "$work/after"
}
interrupted() {
	unchanged interrupting-transaction "$@"
	grep -Fxq interrupting-transaction "$work/out"
}

# Only the private copy runs the service transaction against a recorder.
# Fail the start after the receipt switches; ensure rollback stops the
# replacement before restoring files and starts only a previously active unit.
failed_start() {
	cat > "$work/recorder" <<'RECORDER'
was_active=$prior
property() {
	case $1 in
		ActiveState) echo inactive ;;
		UnitFileState) echo enabled ;;
		MainPID) echo 1 ;;
		*) return 1 ;;
	esac
}
running_agent() { [ -x "$root/$agent" ]; }
system() {
	generation=old
	if [ -e "$root/$agent.portable-old" ]; then generation=new; fi
	echo "$1 $generation" >> "$record"
	if [ "$1:$generation" = start:new ]; then
		[ -f "$root/$receipt.portable-old" ] && echo interrupting-transaction
		return 1
	fi
}
RECORDER
	sed '
		/^system() /d
		/^property() /d
		/^running_agent() /r ../recorder
		/^quiesce() {$/,/^}$/s/\[ -z "\$root" \] || return 0/[ -n "$root" ] || exit 1/
		/^finish() {$/a\
		start_replacement
	' "$repo/packaging/install.sh" > install.sh
	manifest 0.0.2
	prior=$1
	record=$work/calls
	export prior record
	: > "$record"
	interrupted apply
	if grep -Fq 'rollback incomplete' "$work/out"; then exit 1; fi
	printf '%s\n' 'stop old' 'start new' 'stop new' 'reset-failed new' 'daemon-reload old' > "$work/expected"
	if [ "$prior" = active ]; then printf '%s\n' 'start old' 'is-active old' >> "$work/expected"; fi
	cmp "$work/expected" "$record"
}

# A changed agent fails to start after migrating the store. Rollback must
# stop it, put the old binaries and the original store files (same inodes)
# back and drop the files it created, before the old agent starts again.
failed_upgrade() {
	cat > "$work/upgrade-recorder" <<'RECORDER'
was_active=active
state_exclusive() {
	[ -n "$root" ] && [ "$state" -ef /proc/self/fd/7 ] || exit 1
	busy=0
	flock -s -n -E 42 "$state/." true || busy=$?
	[ "$busy" = 42 ] || exit 1
}
interlocked() {
	state_exclusive
	[ -n "$root" ] && [ "$(stat -c %a "$store_backup")" = 700 ] || exit 1
	busy=0
	flock -s -n -E 42 "$root/" true || busy=$?
	[ "$busy" = 42 ] || exit 1
}
transition_live() {
	interlocked
	[ "$barrier" = on ] && [ "$transition" -ef /proc/self/fd/6 ] && [ "$(stat -c %a "$transition")" = 700 ] || exit 1
}
sync() {
	command sync "$@" || return 1
	case "$*" in
		"$store_backup ${store_backup%/*}")
			interlocked
			absent "$store_backup/store.db" || exit 1
			marker_synced=yes ;;
		"$transition $state")
			[ "$marker_synced" = yes ] || exit 1
			barrier=on data_synced=
			transition_live ;;
		"$root/$agent $root/${agent%/*}")
			transition_live
			if [ "${restored-}" = yes ]; then
				absent "$root/$agent.portable-old" && [ "$(hash "$root/$agent")" = "$prior_agent_hash" ] || exit 1
				data_synced=yes
			else
				[ -f "$root/$agent.portable-old" ] && cmp "$agent" "$root/$agent" || exit 1
				guard_synced=yes
			fi ;;
		"$store_backup")
			transition_live
			for item in $store_present; do [ "$state/$item" -ef "$store_backup/$item" ] || exit 1; done
			links_synced=yes ;;
		"$state")
			if absent "$transition"; then
				[ "$barrier" = removing ] || exit 1
				barrier=off
			else
				transition_live
				data_synced=yes
				if [ "$fault" = swapped ]; then
					command mv "$transition" "$state/held-transition"
					mkdir -m 0700 "$transition"
					stat -c %i "$transition" > "$record.foreign"
				fi
			fi ;;
		"$state $store_backup")
			transition_live
			cmp "$agent" "$root/$agent" && [ "$(cat "$state/store.db")" = store ] && absent "$state/store.db-shm" || exit 1
			restored=yes ;;
	esac
}
ln() {
	case ${3-} in
		"$root/$agent.portable-old") transition_live ;;
		"$store_backup"/*) transition_live; [ "$guard_synced" = yes ] || exit 1 ;;
	esac
	command ln "$@"
}
# Change an expected source between the full precheck and its use.
rm() {
	if [ "${2-}" = "$state/store.db.portable-new" ]; then
		case $fault in
			restore_missing|restore_replaced|restore_linked)
				transition_live
				command mv "$store_backup/store.db" "$state/withheld" || exit 1
				case $fault in
					restore_replaced) cp -p "$state/withheld" "$store_backup/store.db" || exit 1 ;;
					restore_linked) command ln -s "$state/withheld" "$store_backup/store.db" || exit 1 ;;
				esac
				echo changed-after-precheck ;;
		esac
	fi
	command rm "$@"
}
mv() {
	case $2 in
		"$state/store.db.portable-new")
			transition_live
			[ "$guard_synced:$links_synced" = yes:yes ] && [ "$state/store.db" -ef "$store_backup/store.db" ] || exit 1
			command mv "$@" || return 1
			case $fault in
				signal) echo interrupting-transaction; kill -TERM $$ ;;
				death) echo copied-before-death; kill -KILL $$ ;;
			esac
			return 0 ;;
		"$store_backup/store.db")
			transition_live
			[ "$fault" != restore ] || return 1
			if [ "$fault" = restore_death ]; then
				command mv "$@" || return 1
				echo restored-before-death
				kill -KILL $$
			fi ;;
		"$root/$agent.portable-old") transition_live; [ "$restored" = yes ] || exit 1 ;;
	esac
	command mv "$@"
}
rmdir() {
	if [ "$1" = "$transition" ]; then
		transition_live
		[ "$data_synced" = yes ] || exit 1
		command rmdir "$@" || return 1
		barrier=removing
		return 0
	fi
	interlocked
	[ "$barrier" = off ] && absent "$transition" && absent "$root/$agent.portable-old" || exit 1
	case $fault in
		commit) kill -TERM $$ ;;
		cleanup) return 1 ;;
	esac
	command rmdir "$@" || return 1
	state_exclusive
}
property() {
	case $1 in
		ActiveState) echo inactive ;;
		UnitFileState) echo enabled ;;
		MainPID) echo 1 ;;
		*) return 1 ;;
	esac
}
running_agent() { [ -x "$root/$agent" ]; }
system() {
	generation=old
	if [ -e "$root/$agent.portable-old" ]; then generation=new; fi
	echo "$1 $generation" >> "$record"
	case $1:$generation in
		stop:old) state_exclusive ;;
		start:new)
			interlocked
			[ "$barrier" = off ] && absent "$transition" || exit 1
			[ -d "$store_backup" ] && [ "$(cat "$state/store.db")" = store ] || exit 1
			for item in $store_present; do
				cmp "$state/$item" "$store_backup/$item" && [ ! "$state/$item" -ef "$store_backup/$item" ] || exit 1
			done
			echo migrated > "$state/store.db"
			if [ -f "$state/store.db-wal" ]; then echo changed > "$state/store.db-wal"; fi
			echo shm > "$state/store.db-shm"
			case $fault in commit|cleanup) return 0 ;; esac
			echo interrupting-transaction
			return 1 ;;
		stop:new) interlocked; [ "$fault" != blocked ] ;;
		start:old)
			state_exclusive
			[ "$barrier" = off ] && absent "$transition" || exit 1
			[ "$(cat "$state/store.db")" = store ] && absent "$state/store.db-shm" && absent "$store_backup" ;;
	esac
}
RECORDER
	sed '
		/^system() /d
		/^property() /d
		/^running_agent() /r ../upgrade-recorder
		/^quiesce() {$/,/^}$/s/\[ -z "\$root" \] || return 0/[ -n "$root" ] || exit 1/
		/^finish() {$/a\
		start_replacement
	' "$repo/packaging/install.sh" > install.sh
	manifest 0.0.2
	record=$work/calls
	fault=activation
	export record fault
	: > "$record"
	# A shared lock on the same inode must prevent even the initial stop.
	(
		exec 6<"$state/."
		flock -s -n 6
		unchanged 'cannot lock the state directory for upgrade' apply
		[ ! -s "$record" ] && [ ! -e "$state.portable-old" ] || exit 1
	)
	interrupted apply
	if grep -Fq 'rollback incomplete' "$work/out"; then exit 1; fi
	printf '%s\n' 'stop old' 'start new' 'stop new' 'reset-failed new' 'daemon-reload old' 'start old' 'is-active old' > "$work/expected"
	cmp "$work/expected" "$record"

	# TERM after only the first copy must restore both original inodes.
	fault=signal
	: > "$record"
	interrupted apply
	printf '%s\n' 'stop old' 'daemon-reload old' 'start old' 'is-active old' > "$work/expected"
	cmp "$work/expected" "$record"

	# Each incomplete transaction gets its own stage. Never recover by
	# deleting a marker or trusting a receipt from a partial switch.
	cp install.sh "$work/upgrade-script"
	cp "$agent" "$work/upgrade-agent"
	for fault in death blocked restore restore_death restore_missing restore_replaced restore_linked swapped cleanup commit; do (
		stage=$work/upgrade-$fault
		state=$stage/var/lib/syte
		transition=$state/.portable-transition
		mkdir -p "$stage/usr/lib" "$state"
		cp "$os" "$stage/usr/lib/os-release"
		cp "$repo/packaging/install.sh" install.sh
		cp "$work/agent" "$agent"
		manifest 0.0.1
		apply
		echo store > "$state/store.db"
		echo wal > "$state/store.db-wal"
		echo original > "$state/store.db-shm"
		original=$(stat -c %i "$state/store.db")
		cp "$work/upgrade-script" install.sh
		cp "$work/upgrade-agent" "$agent"
		manifest 0.0.2
		: > "$record"
		if [ "$fault" = commit ]; then apply; else refuse apply; fi
		cmp "$agent" "$stage/$agent"
		flock -s -n "$stage/" true
		flock -s -n "$state/" true
		printf '%s\n' 'stop old' > "$work/expected"
		case $fault in death|swapped) ;; *) echo 'start new' >> "$work/expected" ;; esac
		case $fault in
			death)
				grep -Fxq copied-before-death "$work/out"
				# The new DB is live at the path but both sidecars still alias originals.
				for side in store.db-wal store.db-shm; do
					[ "$state/$side" -ef "$state.portable-old/$side" ] || exit 1
				done ;;
			swapped)
				grep -Fq 'rollback incomplete' "$work/out"
				[ "$(stat -c %i "$transition")" = "$(cat "$record.foreign")" ] ;;
			blocked) grep -Fq 'rollback blocked' "$work/out"; echo 'stop new' >> "$work/expected" ;;
			restore|restore_*)
				if [ "$fault" != restore_death ]; then
					grep -Fq 'rollback incomplete' "$work/out"
					if [ "$fault" != restore ]; then
						grep -Fxq changed-after-precheck "$work/out"
						[ "$(stat -c %i "$state/withheld")" = "$original" ]
						[ "$(cat "$state/store.db-wal")" = changed ] && [ "$(cat "$state/store.db-shm")" = shm ] || exit 1
					fi
				else
					grep -Fxq restored-before-death "$work/out"
					[ "$(stat -c %i "$state/store.db")" = "$original" ]
					[ "$(cat "$state/store.db")" = store ]
					[ "$(cat "$state/store.db-wal")" = changed ] && [ "$(cat "$state/store.db-shm")" = shm ] || exit 1
				fi
				printf '%s\n' 'stop new' 'reset-failed new' >> "$work/expected" ;;
			cleanup) grep -Fq 'could not finish store backup cleanup' "$work/out" ;;
			commit) [ ! -e "$state.portable-old" ] ;;
		esac
		cmp "$work/expected" "$record"
		case $fault in
			death|restore|restore_*|swapped)
				[ -d "$transition" ] && [ "$(stat -c %a "$transition")" = 700 ] || exit 1
				[ -z "$(find "$transition" -mindepth 1 -print -quit)" ] ;;
			*) [ ! -e "$transition" ] && [ ! -L "$transition" ] || exit 1 ;;
		esac
		case $fault in
			death|blocked|restore|restore_*|swapped)
				cmp "$work/agent" "$stage/$agent.portable-old"
				[ "$(cat "$state.portable-old/store.db-wal")" = wal ]
				[ "$(cat "$state.portable-old/store.db-shm")" = original ]
				case $fault in
					restore_death|restore_missing) [ ! -e "$state.portable-old/store.db" ] ;;
					restore_linked) [ -L "$state.portable-old/store.db" ] ;;
					*)
						[ "$(cat "$state.portable-old/store.db")" = store ]
						[ ! "$state/store.db" -ef "$state.portable-old/store.db" ] ;;
				esac ;;
			*) [ ! -e "$stage/$agent.portable-old" ] ;;
		esac
		case $fault in death|restore_death|swapped) ;; *) [ "$(cat "$state/store.db")" = migrated ] ;; esac
		if [ "$fault" != commit ]; then
			[ -d "$state.portable-old" ]
			unchanged 'unfinished store backup' apply
		fi
	); done
}

admin_link() {
	admin=$stage/etc/systemd/system/local.target.wants/${unit##*/}
	mkdir -p "${admin%/*}"
	ln -s "$(readlink "$wanted")" "$admin"
	admin_inode=$(stat -c %i "$admin")
}

desktop_fixture() {
	printf 'ID=centos\nNAME="CentOS Stream"\nVERSION_ID="9"\n' > "$os"
	cp "$ctl" usr/bin/syte-desktop
	cp "$ctl" usr/bin/syte-session
	for f in usr/share/applications/syte.desktop etc/xdg/autostart/syte-session.desktop usr/share/icons/hicolor/scalable/apps/syte.svg; do
		mkdir -p "${f%/*}"
		echo fixture > "$f"
	done
	hook=$unit.d/50-portable-desktop.conf
	helper=usr/lib/syte/desktop-access.sh
	enrollment=$stage/usr/lib/syte/desktop-user
	install -Dm 0644 "$repo/packaging/desktop-access.sh" "$helper"
	install -Dm 0644 "$repo/packaging/desktop-access.conf" "$hook"
	manifest 0.0.2
	passwd=$stage/etc/passwd
	group=$stage/etc/group
	printf '%s\n' 'root:x:0:0::/:/bin/sh' 'reader:x:1001:1001::/:/bin/sh' 'other:x:1002:1001::/:/bin/sh' > "$passwd"
	printf '%s\n' 'root:x:0:' 'users:x:1001:' 'syte:x:901:reader' > "$group"
	cp "$passwd" "$work/passwd"
	cp "$group" "$work/group"
}

desktop() { apply --desktop --user reader; }

check_removal() {
	service_inodes=$(stat -c %i "$stage/$unit" "$stage/$agent" "$stage/$ctl")
	sh "$remove" --stage "$stage" </dev/null
	[ "$(stat -c %i "$stage/$unit" "$stage/$agent" "$stage/$ctl")" = "$service_inodes" ]
	[ ! -e "$stage/usr/bin/syte-desktop" ]
	[ ! -e "$stage/etc/xdg/autostart/syte-session.desktop" ]
	[ ! -e "$enrollment" ] && [ ! -e "$stage/$hook" ] && [ ! -e "$stage/$helper" ] || exit 1
	cmp "$work/group" "$group"

	# A private installer copy substitutes only the account writers. Reads,
	# ownership decisions, receipt checks and rollback use the real functions.
	cat > "$work/account-recorder" <<'RECORDER'
create_group() {
	[ -n "$root" ] && [ "$reader_gid" = missing ] || exit 1
	echo 'syte:x:901:' >> "$root/etc/group"
}
change_member() {
	[ -n "$root" ] && [ "$reader" = reader ] || exit 1
	names=$(awk -F: '$1=="syte" { print $4 }' "$root/etc/group")
	case $1:$names in yes:) names=reader ;; yes:other) names=other,reader ;;
		no:reader) names= ;; no:other,reader) names=other ;; *) return 1 ;; esac
	printf '%s\n' 'root:x:0:' 'users:x:1001:' "syte:x:901:$names" > "$root/etc/group"
}
RECORDER
	sed '/^create_group() {$/r ../account-recorder
		/^create_group() {$/,/^}$/d
		/^change_member() {$/,/^}$/d' "$repo/packaging/install.sh" > "$work/with-accounts"

	# Failed stop: the replacement may still be alive. Its hook must lose
	# access even when the login already belonged to the dedicated group.
	cat > "$work/blocked-recorder" <<'RECORDER'
desktop_acl() {
	[ -n "$root" ] || exit 1
	case $1 in
		bare) [ "$(cat "$root$socket")" = bare ] ;;
		revoke) [ "$(cat "$root$socket")" = "$reader_uid" ] && echo bare > "$root$socket" ;;
		*) return 1 ;;
	esac
}
system() {
	[ -n "$root" ] || exit 1
	if [ "$1" = start ]; then
		mkdir -p "$root/run/syte"
		echo "$reader_uid" > "$root$socket"
	fi
	return 1
}
start_replacement
RECORDER
	sed '/^finish() {$/r ../blocked-recorder' "$work/with-accounts" > install.sh
	manifest 0.0.2
	for membership in existing added; do (
		stage=$work/blocked-$membership
		mkdir -p "$stage/usr/lib" "$stage/etc"
		cp "$os" "$stage/usr/lib/os-release"
		cp "$passwd" "$stage/etc/passwd"
		cp "$group" "$stage/etc/group"
		if [ "$membership" = added ]; then sed 's/:reader$/:other/' "$group" > "$stage/etc/group"; fi
		cp "$stage/etc/group" "$work/before-group"
		refuse desktop
		grep -Fq 'rollback blocked' "$work/out"
		cmp "$work/before-group" "$stage/etc/group"
		[ "$(cat "$stage/run/syte/ctl.sock")" = bare ]
		[ ! -e "$stage/usr/lib/syte/desktop-user" ]
		grep -Fxq "reader 1001 1001 901 $membership" "$stage/usr/lib/syte/desktop-user.portable-new"
	); done
	sed 's/:reader$/:other/' "$work/group" > "$group"
	cp "$group" "$work/original-group"
	interrupt_copy "$work/with-accounts" install.sh
	manifest 0.0.2
	interrupted desktop
	cmp "$group" "$work/original-group"
	cp "$work/with-accounts" install.sh
	manifest 0.0.2
	desktop
	desktop
	[ "$(cat "$enrollment")" = 'reader 1001 1001 901 added' ]
	grep -Fxq 'syte:x:901:other,reader' "$group"
	cp "$work/original-group" "$group"
	unchanged 'desktop membership revoked' desktop
	sh "$remove" --stage "$stage" --desktop </dev/null
	cmp "$group" "$work/original-group"
	desktop
	interrupt_copy "$remove" "$work/remove.sh"
	interrupted sh "$work/remove.sh" --stage "$stage" --all
	sed '/^finish() {$/a\
		echo interrupting-transaction; kill -TERM $$' "$remove" > "$work/remove.sh"
	interrupted sh "$work/remove.sh" --stage "$stage" --desktop
	grep -Fxq 'syte:x:901:other,reader' "$group"
	sh "$remove" --stage "$stage" --desktop </dev/null
	cmp "$group" "$work/original-group"

	# A failed enrollment rolls back only membership, not group creation.
	sed '/^syte:/d' "$work/group" > "$group"
	interrupt_copy "$work/with-accounts" install.sh
	manifest 0.0.2
	refuse desktop
	grep -Fxq interrupting-transaction "$work/out"
	grep -Fxq 'syte:x:901:' "$group"
	[ ! -e "$enrollment" ]
	sed '/^syte:/d' "$work/group" > "$group"
	cp "$work/with-accounts" install.sh
	manifest 0.0.2
	desktop
	grep -Fxq 'syte:x:901:reader' "$group"
	grep -Fxq 'reader 1001 1001 901 added' "$enrollment"
	sh "$remove" --stage "$stage" --desktop </dev/null
	grep -Fxq 'syte:x:901:' "$group"
	[ -L "$wanted" ] && [ "$wanted" -ef "$stage/$unit" ] || exit 1
	cmp "$agent" "$stage/$agent"
	cmp "$unit" "$stage/$unit"
	refuse sh "$remove" --stage "$stage"
	mkdir -p "$stage/var/lib/syte-update" "$stage/var/lib/systemd/timers"
	echo '{}' > "$stage/var/lib/syte-update/status.json"
	: > "$stage/var/lib/systemd/timers/stamp-syte-update.timer"
	sh "$remove" --stage "$stage" --all
	for f in "$remove" "$receipt" "$stage/$agent" "$stage/$ctl" "$stage/$unit" "$stage/$pack/pack.manifest" "$stage/$update_timer" "$stage/$update_service" \
		"$stage/var/lib/syte-update" "$stage/var/lib/systemd/timers/stamp-syte-update.timer" "$stage/usr/lib/syte" "$stage/usr/share/syte"; do
		[ ! -e "$f" ] || exit 1
	done
	[ -d "$stage/var/lib/systemd/timers" ]
	[ ! -L "$wanted" ]
	[ -L "$admin" ] && [ "$(stat -c %i "$admin")" = "$admin_inode" ] || exit 1
	echo retained > "$stage/var/lib/syte/store.db"
	unchanged 'unmanaged store' desktop
	[ "$(cat "$stage/$config")" = '# local' ]
	[ -d "$stage/etc/syte/rules.d" ] && [ "$(stat -c %a "$stage/etc/syte/rules.d")" = 755 ] || exit 1
	[ "$(cat "$stage/var/lib/syte/state")" = retained ]
}

# AppArmor userns restriction (Ubuntu 24.04) and desktop cache refresh.
# Fixture sysctl, LSM state and kernel profile list under the stage; a
# recorder stands in for apparmor_parser and the cache tools.
userns_suite() (
	grep -Fxq StartupWMClass=syte "$repo/packaging/desktop/syte.desktop"
	record=$work/apparmor-calls
	export record
	cat > "$work/apparmor-recorder" <<'RECORDER'
apparmor() {
	[ -n "$root" ] || exit 1
	echo "$*" >> "$record"
	case $1 in
		-r) printf '%s\n' 'bwrap (enforce)' 'unpriv_bwrap (enforce)' > "$root/sys/kernel/security/apparmor/profiles" ;;
		-R) : > "$root/sys/kernel/security/apparmor/profiles" ;;
		*) return 1 ;;
	esac
}
refresh_desktop() { echo refresh >> "$record"; }
RECORDER
	sed '/^apparmor() /r ../apparmor-recorder
		/^apparmor() /d
		/^refresh_desktop() {$/,/^}$/d' "$repo/packaging/install.sh" > install.sh
	manifest 0.0.2
	stage=$work/userns
	remove=$stage/usr/lib/syte/remove.sh
	receipt=$stage/usr/lib/syte/portable.sha256
	profile=$stage/etc/apparmor.d/bwrap-userns-restrict
	source=$stage/usr/share/apparmor/extra-profiles/bwrap-userns-restrict
	loaded=$stage/sys/kernel/security/apparmor/profiles
	fresh() {
		rm -rf "$stage"
		mkdir -p "$stage/usr/lib" "$stage/etc"
		cp "$os" "$stage/usr/lib/os-release"
		cp "$work/passwd" "$stage/etc/passwd"
		cp "$work/group" "$stage/etc/group"
		: > "$record"
		if [ "${1-}" = restricted ]; then
			mkdir -p "$stage/proc/sys/kernel" "$stage/sys/module/apparmor/parameters" "${loaded%/*}" "$stage/usr/bin" "${source%/*}"
			echo 1 > "$stage/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
			echo Y > "$stage/sys/module/apparmor/parameters/enabled"
			: > "$loaded"
			echo bwrap > "$stage/usr/bin/bwrap"
			echo 'profile bwrap /usr/bin/bwrap {}' > "$source"
		fi
	}
	mode() { read -r _ m _ < "$receipt"; [ "$m" = "$1" ]; }
	calls() { printf '%s\n' "$@" | cmp - "$record"; : > "$record"; }

	# No restriction, or AppArmor off, or bwrap already confined: no profile.
	fresh
	desktop
	mode desktop && [ ! -e "$profile" ] || exit 1
	calls refresh
	sh "$remove" --stage "$stage" --desktop </dev/null
	calls refresh
	fresh restricted
	echo N > "$stage/sys/module/apparmor/parameters/enabled"
	desktop
	mode desktop && [ ! -e "$profile" ] || exit 1
	fresh restricted
	echo 'bwrap (enforce)' > "$loaded"
	desktop
	mode desktop && [ ! -e "$profile" ] || exit 1
	calls refresh

	# Restricted: refuse without Ubuntu's profile or over a foreign file.
	fresh restricted
	rm "$source"
	unchanged 'install apparmor-profiles' desktop
	[ ! -s "$record" ]
	fresh restricted
	mkdir -p "${profile%/*}"
	echo foreign > "$profile"
	unchanged "unloaded /etc/apparmor.d/bwrap-userns-restrict exists" desktop

	# An interrupted install unloads the profile it loaded and deletes it.
	fresh restricted
	cp install.sh "$work/userns-install.sh"
	interrupt_copy "$work/userns-install.sh" install.sh
	manifest 0.0.2
	interrupted desktop
	calls '-r /etc/apparmor.d/bwrap-userns-restrict' '-R /etc/apparmor.d/bwrap-userns-restrict'
	[ ! -e "$profile" ] && [ ! -e "$receipt" ] && [ ! -s "$loaded" ] || exit 1
	cp "$work/userns-install.sh" install.sh
	manifest 0.0.2

	# Install, update, desktop removal and full removal own exactly that file.
	desktop
	mode desktop-userns && cmp "$source" "$profile" || exit 1
	grep -Fxq 'bwrap (enforce)' "$loaded"
	calls '-r /etc/apparmor.d/bwrap-userns-restrict' refresh
	echo '# updated' >> "$source"
	desktop
	mode desktop-userns && cmp "$source" "$profile" || exit 1
	calls '-r /etc/apparmor.d/bwrap-userns-restrict' refresh
	echo foreign >> "$profile"
	unchanged 'modified installation' sh "$remove" --stage "$stage" --desktop
	cp "$source" "$profile"
	sh "$remove" --stage "$stage" --desktop </dev/null
	calls '-R /etc/apparmor.d/bwrap-userns-restrict' refresh
	mode cli && [ ! -e "$profile" ] && [ ! -s "$loaded" ] && [ -f "$source" ] || exit 1
	desktop
	calls '-r /etc/apparmor.d/bwrap-userns-restrict' refresh
	interrupt_copy "$remove" "$work/remove.sh"
	interrupted sh "$work/remove.sh" --stage "$stage" --all
	calls '-R /etc/apparmor.d/bwrap-userns-restrict' '-r /etc/apparmor.d/bwrap-userns-restrict'
	mode desktop-userns && [ -f "$profile" ] && [ -s "$loaded" ] || exit 1
	sh "$remove" --stage "$stage" --all
	calls '-R /etc/apparmor.d/bwrap-userns-restrict' refresh
	[ ! -e "$profile" ] && [ ! -e "$receipt" ] && [ ! -s "$loaded" ] && [ -f "$source" ] || exit 1
)

bad_config() {
	printf '%s\n' "$@" > "$stage/$config"
	unchanged 'cannot safely resolve control.socket_path' apply
}

network_profile_suite() (
	stage=$work/network
	os=$stage/usr/lib/os-release
	remove=$stage/usr/lib/syte/remove.sh
	receipt=$stage/usr/lib/syte/portable.sha256
	mkdir -p "$stage/usr/lib"
	ubuntu
	cp -R "$work/bundle" "$work/profile-bundle"
	cd "$work/profile-bundle"
	manifest 0.0.1
	unchanged 'expected --network-profile recommended' apply --network-profile other
	unchanged 'usage:' apply --network-profile recommended --network-profile recommended
	network_profile=recommended apply --cli
	cmp "$config" "$stage/$config"
	rm "$stage/$config"
	unchanged 'requires a fresh install' apply --network-profile recommended
	bad_config '[agent]' 'network_packets = true'
	bad_config '[agent]' 'network_monitor = true' 'network_baselines = true' '[store]' 'network_history_ms = 1'
	for age in '' 'network_history_ms = 0'; do
		bad_config '[store]' "$age" '[agent]' 'network_monitor = true' 'network_detection = true' 'network_baselines = true'
	done
	for key in network_packets network_baselines; do
		bad_config '[updates]' "$key = true"
		bad_config '[agent]' "$key = false" "$key = false"
		bad_config '[agent]' "$key = \"false\""
	done
	printf '%s\n' '[agent]' 'network_packets = false' 'network_baselines = false' > "$stage/$config"
	apply
	sh "$remove" --stage "$stage" --all
	unchanged 'requires a fresh install' apply --network-profile recommended
	rm "$stage/$config"

	# The operator's file wins even if it arrives during staging.
	sed '/^quiesce$/i [ -n "$root" ] || exit 1; echo local > "$root/$config"' "$repo/packaging/install.sh" > install.sh
	manifest 0.0.1
	refuse apply --network-profile recommended
	grep -Fq 'configuration appeared' "$work/out"
	grep -Fxq local "$stage/$config"
	rm "$stage/$config"
	interrupt_copy "$repo/packaging/install.sh" install.sh
	manifest 0.0.1
	interrupted apply --network-profile recommended
	cp "$repo/packaging/install.sh" install.sh
	manifest 0.0.1
	apply --cli --network-profile recommended
	[ "$(stat -c %a "$stage/$config")" = 600 ]
	if grep -Fq "$config" "$receipt"; then exit 1; fi
	cmp "$repo/packaging/agent.toml" "$config"
	awk '/^[a-z]/' "$stage/$config" > "$work/settings"
	cmp "$work/settings" - <<'SETTINGS'
udp_monitor = true
dns_queries = true
network_monitor = true
network_accounting = true
network_detection = true
network_packets = true
network_baselines = true
network_history_ms = 86_400_000
SETTINGS
	cp "$stage/$config" "$work/recommended"
	manifest 0.0.2
	apply
	cmp "$stage/$config" "$work/recommended"
	sh "$remove" --stage "$stage" --all
	cmp "$stage/$config" "$work/recommended"
	rm "$stage/$config"
	desktop_fixture
	apply --desktop --user reader --network-profile recommended
	cmp "$stage/$config" "$work/recommended"

	# Check forwarding through the release entry point offline, without
	# running the extracted installer or using a network URL.
	arch=$(uname -m)
	name=syte-0.0.2-linux-$arch-desktop
	mkdir "$name"
	cp install.sh release.manifest "$name/"
	tar -czf "$name.tar.gz" "$name"
	cat > release-manifest.txt <<EOF
#syte-release-manifest 1
version: 0.0.2
tag: v0.0.2
channel: stable
arch: $arch
min_agent: 0.0.1
cli_archive: syte-0.0.2-linux-$arch-cli.tar.gz
cli_sha256: $pin
cli_size: 1
desktop_archive: $name.tar.gz
desktop_sha256: $(hash "$name.tar.gz")
desktop_size: $(stat -c %s "$name.tar.gz")
exec_sensor_sha256: $(hash "$work/sensor")
EOF
	preview() {
		sh "$repo/packaging/get-syte.sh" --base-url "$PWD" --insecure-sha256 "$(hash release-manifest.txt)" \
			--desktop --user reader --dry-run "$@"
	}
	preview > "$work/preview"
	grep -Fxq "Dry run: would run sh ./install.sh --desktop --user reader --sha256 $pin" "$work/preview"
	preview --network-profile recommended > "$work/preview"
	grep -Fxq "Dry run: would run sh ./install.sh --desktop --user reader --network-profile recommended --sha256 $pin" "$work/preview"
	refuse preview --network-profile other
	refuse preview --network-profile recommended --network-profile recommended
)

if [ "$suite" = network ] || [ "$suite" = full ]; then
	network_profile_suite
	echo 'PASS portable staged-root network profile'
	if [ "$suite" = network ]; then exit 0; fi
fi

# Rebuild the managed CLI, administrator link and local data needed by
# the removal checks. Let the staged installer create its own receipts.
if [ "$suite" = userns ]; then
	mkdir -p "$stage/etc"
	desktop_fixture
	userns_suite
	echo 'PASS portable staged-root desktop userns sandbox'
	exit 0
fi
if [ "$suite" = removal ]; then
	ln -s usr/lib "$stage/lib"
	printf 'ID=arch\n' > "$os"
	printf 'upgrade' >> "$ctl"
	manifest 0.0.2
	apply --cli
	admin_link
	mkdir -p "$stage/var/lib/syte"
	echo retained > "$stage/var/lib/syte/state"
	echo '# local' > "$stage/$config"
	desktop_fixture
	desktop
	check_removal
	echo 'PASS portable staged-root desktop removal'
	exit 0
fi

# Parser fixtures only. They cannot attest to a running agent or service.
sed -n '/^healthy() {$/,/^}$/p; /^webkit_floor() {$/,/^}$/p' install.sh > "$work/healthy.sh"
. "$work/healthy.sh"
# The gate must ask for the version of the pack it ships, as install.sh reads it.
eval "$(sed -n '/^pack_version=/p' install.sh)"
for version in 2.40.0 2.48.3-1 1:2.42.3-1; do echo "$version" | webkit_floor; done
for version in 2.39.9 2.4 1.40.0 2.bad ''; do echo "$version" | refuse webkit_floor; done
version=0.0.1
cat > "$work/status" <<STATUS
agent version   0.0.1

counters
  rules.pack.default.version  $(awk '$1 == "#version:" { print $2 }' "$repo/rules/pack.manifest")
  rules.loaded  13
  rules.last_pack_refused  0
  sensor.process.built_in  1
  sensor.process.attached  1
  sensor.process.fork.attached  1
  sensor.process.exit.attached  1
  alerts.store_available  1
STATUS
healthy < "$work/status"
# The gate accepts a positive count but rejects the previous pack version.
awk '$1 == "rules.loaded" { $2 = 1 } { print }' "$work/status" | healthy
awk '$1 == "rules.pack.default.version" { $2-- } { print }' "$work/status" | refuse healthy
for key in rules.pack.default.version rules.loaded sensor.process.built_in sensor.process.attached \
	sensor.process.fork.attached sensor.process.exit.attached alerts.store_available; do
	awk -v key="$key" '$1 != key' "$work/status" > "$work/bad"
	refuse healthy < "$work/bad"
	echo "$key  0" >> "$work/bad"
	refuse healthy < "$work/bad"
done
printf '  alerts.store_available  1\n' >> "$work/status"
refuse healthy < "$work/status"

manifest 0.0.1
printf 'ID=ubuntu\nVERSION_ID="20.04"\n' > "$os"
refuse apply
ubuntu
refuse sh ./install.sh --stage / --sha256 "$pin"
ln -s "$stage" "$work/linked"
refuse sh ./install.sh --stage "$work/linked" --sha256 "$pin"
refuse sh ./install.sh --stage "$stage/../root" --sha256 "$pin"
refuse sh ./install.sh --stage "$stage" --sha256 "$(hash install.sh)"
refuse apply --desktop
ln -s "$work" "$stage/etc"
refuse apply
rm "$stage/etc"
chmod 0777 "$stage/usr"
refuse apply
chmod 0755 "$stage/usr"
mv "$ctl" "$work/ctl"
ln -s "$work/ctl" "$ctl"
refuse apply
rm "$ctl"
mv "$work/ctl" "$ctl"
printf 'corrupt' >> "$unit"
refuse apply
cp "$repo/packaging/syte-agent.service" "$unit"
cp "$agent" "$work/agent"
cp "$ctl" "$agent"
manifest 0.0.1
refuse apply
cp "$work/agent" "$agent"
printf 'corrupt' >> "$pack/fim/system.yaml"
manifest 0.0.1
refuse apply
cp "$repo/rules/fim/system.yaml" "$pack/fim/system.yaml"
manifest 0.0.1
[ ! -e "$stage/usr/bin" ] && [ ! -e "$stage/etc" ] && [ ! -e "$receipt" ] || exit 1
mkdir "$stage/usr/bin"
echo foreign > "$stage/$ctl"
refuse apply
[ "$(cat "$stage/$ctl")" = foreign ] && [ ! -e "$stage/$agent" ] || exit 1
rm "$stage/$ctl"
ln "$agent" "$work/linked-agent"
refuse apply
rm "$work/linked-agent"
mkdir "$pack/unexpected"
refuse apply
rmdir "$pack/unexpected"

printf 'ID=debian\nVERSION_ID="11"\n' > "$os"
refuse apply
printf 'ID=debian\nVERSION_ID="12"\n' > "$os"
mkdir -p "$stage/lib/systemd/system"
ln -s missing "$stage/${unit#usr/}"
refuse apply
rm "$stage/${unit#usr/}"
rmdir "$stage/lib/systemd/system" "$stage/lib/systemd" "$stage/lib"
ln -s "$work" "$stage/lib"
refuse apply
rm "$stage/lib"
ln -s usr/lib "$stage/lib"
# Never claim ownership with an inode alone, even on the first install.
sed 's/%i:%w/%i:-/' "$repo/packaging/install.sh" > install.sh
manifest 0.0.1
unchanged 'birth time unavailable' apply
[ ! -L "$wanted" ]
interrupt_copy "$repo/packaging/install.sh" install.sh
manifest 0.0.1
interrupted apply
[ ! -e "$stage/$config" ] && [ ! -e "$stage/$unit" ] && [ ! -e "$receipt" ] || exit 1
install -m 0755 "$repo/packaging/install.sh" install.sh
manifest 0.0.1
apply
[ "$stage/${unit#usr/}" -ef "$stage/$unit" ]
rulesd=$stage/etc/syte/rules.d
[ -d "$rulesd" ] && [ ! -L "$rulesd" ] && [ "$(stat -c %a "$rulesd")" = 755 ] || exit 1
chmod 0777 "$rulesd"
refuse apply
grep -Fq "unsafe owner or permissions: $rulesd" "$work/out"
chmod 0755 "$rulesd"
[ -L "$wanted" ] && [ "$wanted" -ef "$stage/$unit" ] || exit 1
sed 's/%i:%w/%i:-/' "$remove" > "$work/remove.sh"
unchanged 'unowned or replaced enablement link' sh "$work/remove.sh" --stage "$stage" --all
runtime=$stage/run/syte
mkdir -p -m 0711 "$runtime"
for entry in ctl.sock foreign; do
	echo retained > "$runtime/$entry"
	unchanged 'unmanaged runtime directory' apply
	unchanged 'unmanaged runtime directory' sh "$remove" --stage "$stage" --all
	rm "$runtime/$entry"
done
ln -s missing "$runtime/ctl.sock"
unchanged 'unmanaged runtime directory' apply
rm "$runtime/ctl.sock"
rmdir "$runtime"
admin_link
mv "$wanted" "$work/boot"
ln -s "$(readlink "$work/boot")" "$wanted"
unchanged 'unowned or replaced enablement link' apply
unchanged 'unowned or replaced enablement link' sh "$remove" --stage "$stage" --all
rm "$wanted"
interrupt_copy "$repo/packaging/install.sh" install.sh
manifest 0.0.1
interrupted apply
[ ! -L "$wanted" ]
mv "$work/boot" "$wanted"
install -m 0755 "$repo/packaging/install.sh" install.sh
manifest 0.0.1
override=$stage/etc/systemd/system/${unit##*/}
ln -s missing "$override"
unchanged 'foreign unit' apply
rm "$override"
mkdir "$override.d"
unchanged 'unsupported unit overrides' apply
rmdir "$override.d"
cmp "$config" "$stage/$config"
cmp "$agent" "$stage/$agent"
cmp "$unit" "$stage/$unit"
[ "$(stat -c %a "$stage/$config")" = 600 ]
[ "$(stat -c %a "$stage/$ctl")" = 755 ]
[ ! -e "$stage/usr/bin/syte-desktop" ]
[ ! -e "$state" ] && [ ! -L "$state" ] || exit 1
mkdir -p "$stage/var/lib/syte"
echo retained > "$stage/var/lib/syte/state"
chmod 0750 "$stage/var/lib/syte"
unchanged 'would change state directory permissions' apply
[ "$(stat -c %a "$stage/var/lib/syte")" = 750 ]
chmod 0700 "$stage/var/lib/syte"
printf '%s\n' '[control]' 'socket_path="/run/example/$(touch unexpected)ctl.sock"' > "$stage/$config"
unchanged 'cannot safely resolve control.socket_path' apply
[ ! -e unexpected ]
printf '%s\n' 'agent.state_dir = "/var/lib/example"' > "$stage/$config"
unchanged 'cannot safely resolve control.socket_path' apply
# [updates] keys may be set; no other table may begin among them.
sed 's/^#enabled = false$/enabled = true # daily/
	s/^#public_keys = \[\]$/public_keys = [\n  "RWRURVNUT05MWQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB",\n]/' \
	"$repo/packaging/agent.toml" > "$stage/$config"
grep -Fxq 'enabled = true # daily' "$stage/$config"
apply
# Upgrade the file ctl writes, including the commented default and the
# multi-line update key list. Each release must leave every byte intact.
cp "$stage/$config" "$work/with-updates"
(
	stage=$work/modes
	mkdir -p "$stage/usr/lib"
	cp "$os" "$stage/usr/lib/os-release"
	apply
	patch=1
	for response in off audit protect; do
		sed "/^\[response\]$/a mode = \"$response\"" "$work/with-updates" > "$stage/$config"
		grep -Fxq "mode = \"$response\"" "$stage/$config"
		cp "$stage/$config" "$work/expected-config"
		patch=$((patch + 1))
		manifest "0.0.$patch"
		apply
		read -r installed _ < "$stage/usr/lib/syte/portable.sha256"
		[ "$installed" = "0.0.$patch" ]
		cmp "$work/expected-config" "$stage/$config"
	done
	# Retention may precede the monitor. Preserve explicit opt-outs, comments,
	# mode and literal integer spellings across version changes.
	for age in 0 -0 +1 604_800_000 0x240C_8400 0o4403102000 0b1_010; do
		case $age in 0|-0) monitor=false ;; *) monitor=true ;; esac
		printf '%s\n' '[store] # local' "  network_history_ms = $age # keep" \
			'[agent]' "network_accounting=$monitor" "network_detection = $monitor" \
			"network_monitor = $monitor" 'udp_monitor = true' 'dns_queries = true' \
			'[response]' 'mode = "protect"' '[updates]' 'enabled = false' > "$stage/$config"
		cp "$stage/$config" "$work/expected-config"
		patch=$((patch + 1))
		manifest "0.0.$patch"
		apply
		read -r installed _ < "$stage/usr/lib/syte/portable.sha256"
		[ "$installed" = "0.0.$patch" ]
		cmp "$work/expected-config" "$stage/$config"
	done
	for auth in true false; do
		printf '%s\n' '[agent]' "network_auth = $auth" 'network_detection = true' \
			'network_monitor = true' > "$stage/$config"
		cp "$stage/$config" "$work/expected-config"
		patch=$((patch + 1))
		manifest "0.0.$patch"
		apply
		cmp "$work/expected-config" "$stage/$config"
	done
)
manifest 0.0.1
printf '[updates]\npublic_keys = [\n]\n[response] # local\n\tmode=\t"audit"  # keep\n' > "$stage/$config"
cp "$stage/$config" "$work/expected-config"
apply
cmp "$work/expected-config" "$stage/$config"
# The previous commented defaults and explicit monitor settings survive upgrades.
sed '/^# These monitors /,/^#watch_user_persistence = false$/d' "$config" > "$stage/$config"
cp "$stage/$config" "$work/expected-config"
apply
cmp "$work/expected-config" "$stage/$config"
printf '%s\n' '[agent] # local' '  dns_queries=true' 'scan_downloads = false' \
	'udp_monitor = true # needed for DNS' 'watch_user_persistence=true' \
	'[response]' 'mode = "audit"' '[updates]' 'enabled = true' > "$stage/$config"
cp "$stage/$config" "$work/expected-config"
apply
cmp "$work/expected-config" "$stage/$config"
bad_config 'agent.udp_monitor = true'
bad_config '[agent]' 'dns_queries = true'
bad_config '[agent]' 'udp_monitor = false # = true' 'dns_queries = true'
bad_config '[agent]' 'udp_monitor = false' ' udp_monitor=true'
bad_config '[agent]' 'scan_downloads = true' '[agent]' 'udp_monitor = true'
bad_config '[agent]' 'scan_downloads = true' 'state_dir = "/var/lib/example"'
bad_config '[agent]' 'udp_monitor = true' '[control]' 'socket_path = "/run/example.sock"'
bad_config '[updates]' 'udp_monitor = true'
bad_config '[updates]' 'base_url = """' '[agent]' 'udp_monitor = true # """'
for invalid in 'scan_downloads = "true"' 'scan_downloads = 1' '"udp_monitor" = true' \
	'watch_user_persistence = true extra' 'udp_monitor = true; dns_queries = true' 'udp_watch = true'; do
	bad_config '[agent]' "$invalid"
done
bad_config '[agent]' 'network_accounting = true'
bad_config '[agent]' 'network_detection = true' 'network_monitor = false # true'
bad_config '[agent]' 'network_monitor = true' 'network_auth = true'
bad_config '[agent]' 'network_monitor = true' 'network_detection = false # true' 'network_auth = true'
bad_config '[agent]' 'network_monitor = true' 'network_detection = true' 'network_auth = "true"'
bad_config '[agent]' 'network_auth = false' 'network_auth = false'
bad_config '[updates]' 'network_auth = true'
bad_config '[store]' 'network_history_ms = 1'
bad_config '[agent]' 'network_monitor = false' '[store]' 'network_history_ms = 0b1'
bad_config '[agent]' 'network_monitor = true' 'network_monitor = false'
bad_config '[agent]' 'network_monitor = true' 'network_detection = "true"'
bad_config '[agent]' 'network_monitor = true' 'network_accounting = 1'
bad_config '[agent]' 'network_monitor = true' 'state_dir = "/var/lib/example"'
bad_config '[store]' 'network_history_ms = 0' 'network_history_ms = 0'
bad_config '[store]' '[store]' 'network_history_ms = 0'
bad_config '[store]' 'network_history_ms = 0' 'max_bytes = 268435456'
bad_config '[agent]' 'network_history_ms = 0'
bad_config '[updates]' 'network_monitor = true'
bad_config '[updates]' 'store.network_history_ms = 0'
bad_config '[updates]' 'base_url = """' '[store]' 'network_history_ms = 0 # """'
for invalid in -1 604800001 604_800_001 0x240c8401 9999999999999999999999 01 1__0 1_ 0x_1 0b2 0o8 true '"1"' 1.0 '1 extra'; do
	bad_config '[agent]' 'network_monitor = true' '[store]' "network_history_ms = $invalid"
done
bad_config 'response.mode = "off"'
bad_config '[control]' 'mode = "audit"'
bad_config '[updates]' 'mode = "protect"'
bad_config '[updates]' '"mode" = "invalid"'
bad_config '[response]' '[response]' 'mode = "audit"'
bad_config '[response]' "$(printf 'mode = "off" # \303\251')"
bad_config '[response]' 'mode = "off"' '[updates]' 'response.mode = "audit"'
bad_config '[response]' 'mode = "off"' '[response]' 'mode = "audit"'
bad_config '[response]' 'mode = "audit"' '  mode="audit" # duplicate'
bad_config '[response]' 'mode = "protect"' '[control]' 'socket_path = "/run/example.sock"'
bad_config '[response]' 'mode = "audit"' '[agent]' 'state_dir = "/var/lib/example"'
bad_config '[response]' 'mode = "protect"' 'pre_exec_timeout_ms = 1'
bad_config '[updates]' 'base_url = """' '[response]' 'mode = "off" # """'
bad_config '[updates]' "base_url = '''" '[response]' "mode = \"off\" # '''"
for invalid in 'mode = "invalid"' 'mode = off' "mode = 'audit'" '"mode" = "off"' \
	'mode = """audit"""' 'mode = "off" extra' 'mode = "off"; mode = "protect"'; do
	bad_config '[response]' "$invalid"
done
for injected in '  [agent]' '[agent.x]' '[[rules]]' '[ agent ]' 'x = """' 'agent.state_dir = "/x"'; do
	printf '%s\n' '[updates]' 'enabled = true' "$injected" '[agent]' 'state_dir = "/var/lib/example"' '"""' > "$stage/$config"
	unchanged 'cannot safely resolve control.socket_path' apply
done
printf '%s\n' 'updates.enabled = true' > "$stage/$config"
unchanged 'cannot safely resolve control.socket_path' apply
echo '# local' > "$stage/$config"
# Same version, same sensor, another agent build: it may migrate the store.
# The stopped store's files move aside; verified copies take their place.
printf 'store\n' > "$state/store.db"
printf 'wal\n' > "$state/store.db-wal"
store_inode=$(stat -c %i "$state/store.db")
printf 'new build' >> "$agent"
manifest 0.0.1
transition=$state/.portable-transition
mkdir -m 0700 "$transition"
marker_inode=$(stat -c %i "$transition")
unchanged 'unfinished store transition' apply
unchanged 'unfinished store transition' sh "$remove" --stage "$stage" --all
[ "$(stat -c %i "$transition")" = "$marker_inode" ]
rmdir "$transition"
: > "$transition"
unchanged 'unfinished store transition' apply
rm "$transition"
ln -s missing "$transition"
unchanged 'unfinished store transition' apply
rm "$transition"
ln -s "$work/foreign" "$state/store.db.portable-new"
unchanged 'unfinished store copy' apply
[ ! -e "$work/foreign" ]
rm "$state/store.db.portable-new"
apply
cmp "$agent" "$stage/$agent"
[ "$(cat "$state/store.db")" = store ] && [ "$(cat "$state/store.db-wal")" = wal ] || exit 1
[ "$(stat -c '%a %h' "$state/store.db")" = '600 1' ] && [ "$(stat -c %i "$state/store.db")" != "$store_inode" ] || exit 1
[ ! -e "$state.portable-old" ]
mkdir "$state.portable-old"
unchanged 'unfinished store backup' apply
rmdir "$state.portable-old"
: > "$state.portable-old"
unchanged 'unfinished store backup' apply
rm "$state.portable-old"
ln -s missing "$state.portable-old"
unchanged 'unfinished store backup' apply
unchanged 'unfinished store backup' sh "$remove" --stage "$stage" --all
rm "$state.portable-old"
(
	exec 8<"$stage/"
	flock -s -n 8
	unchanged 'another operation is in progress' apply
)
cp "$work/agent" "$agent"
manifest 0.0.1
apply
cmp "$agent" "$stage/$agent"
chmod 0644 "$stage/$agent"
unchanged 'not executable' apply
chmod 0755 "$stage/$agent"
for target in "$stage/$config" "$stage/$unit" "$stage/$ctl" "$receipt" "$stage/$pack/pack.manifest"; do
	ln "$target" "$work/linked-file"
	refuse apply
	if [ "$target" != "$stage/$config" ]; then refuse sh "$remove" --stage "$stage" --all; fi
	rm "$work/linked-file"
done
mkdir "$stage/$pack/fim/extra"
refuse apply
refuse sh "$remove" --stage "$stage" --all
rmdir "$stage/$pack/fim/extra"
ubuntu
apply --cli
ln -s "$work/missing" "$stage/$ctl.portable-new"
refuse apply
[ ! -e "$work/missing" ]
rm "$stage/$ctl.portable-new"
printf 'ID=arch\n' > "$os"
printf 'upgrade' >> "$ctl"
failed_start active
failed_start inactive
printf 'upgrade' >> "$agent"
failed_upgrade
[ "$(cat "$state/store.db")" = store ] && [ ! -e "$state/store.db-shm" ] && [ ! -e "$state.portable-old" ] || exit 1
cp "$work/agent" "$agent"

# The pack's starter scan content, absent from receipts up to 0.1.3.
scan="$pack/ioc/eset-linux.ioc.txt $pack/yara/eset-linux.yar $pack/yara/reversinglabs-linux.yar $pack/yara/syte-test.yar"
preload_rule=$pack/behavior/persistence/LNX-PERSIST-0003.yaml
temp_exec_rules="$pack/behavior/command-and-control/LNX-C2-0002.yaml $pack/behavior/persistence/LNX-PERSIST-0005.yaml"
v11_rules="$pack/behavior/command-and-control/LNX-C2-0003.yaml $pack/behavior/persistence/LNX-PERSIST-0006.yaml
$pack/behavior/persistence/LNX-PERSIST-0007.yaml"
# The behavior rules after the first, absent from receipts of pack v4 and older.
rules="$pack/behavior/execution/LNX-EXEC-0001.yaml $pack/behavior/execution/LNX-EXEC-0008.yaml
$pack/behavior/execution/LNX-EXEC-0009.yaml $pack/behavior/command-and-control/LNX-C2-0001.yaml
$pack/behavior/persistence/LNX-PERSIST-0001.yaml $pack/behavior/persistence/LNX-PERSIST-0002.yaml $preload_rule $temp_exec_rules $v11_rules"
# Turns the installation in $stage into one an older installer left: the
# files named in $@ and the pack directories they leave empty are gone,
# and the receipt owns the rest, in the installer's order.
legacy() (
	cd "$stage"
	receipt=usr/lib/syte/portable.sha256
	head -n 1 "$receipt" > "$work/receipt"
	for f in $(awk 'NR > 1 { print $2 }' "$receipt"); do
		if printf '%s\n' "$@" | grep -Fxq "$f"; then rm "$f"; else sha256sum "$f"; fi
	done >> "$work/receipt"
	for d in "$pack/ioc" "$pack/yara" "$pack/behavior/persistence" "$pack/behavior/command-and-control"; do
		if [ -z "$(ls -A "$d")" ]; then rmdir "$d"; fi
	done
	cat "$work/receipt" > "$receipt"
)
owns_pack() {
	for f in $scan $rules; do
		grep -Fq "  $f" "$stage/usr/lib/syte/portable.sha256" && cmp "$f" "$stage/$f" || exit 1
	done
}

# A receipt from before the update units: an upgrade adds and owns them,
# a removal takes them away again.
(
	stage=$work/legacy
	mkdir -p "$stage/usr/lib"
	cp "$os" "$stage/usr/lib/os-release"
	install -m 0755 "$repo/packaging/install.sh" install.sh
	# A linked status directory is left alone.
	mkdir -p "$stage/var/lib" "$work/linked-status"
	ln -s "$work/linked-status" "$stage/var/lib/syte-update"
	manifest 0.0.1
	apply
	[ "$(stat -c %a "$work/linked-status")" = 700 ] || exit 1
	rm "$stage/var/lib/syte-update"
	legacy "$update_service" "$update_timer" $scan $rules
	if grep -Fq syte-update "$stage/usr/lib/syte/portable.sha256"; then exit 1; fi
	[ ! -e "$stage/$update_timer" ] && [ ! -e "$stage/$update_service" ] || exit 1
	# ctl 0.1.0 under a strict root umask left the status unreadable;
	# the upgrade opens it to the desktop again.
	mkdir -m 0700 "$stage/var/lib/syte-update"
	install -m 0600 /dev/null "$stage/var/lib/syte-update/status.json"
	manifest 0.0.2
	apply
	[ "$(stat -c %a "$stage/var/lib/syte-update")" = 755 ] || exit 1
	[ "$(stat -c %a "$stage/var/lib/syte-update/status.json")" = 644 ] || exit 1
	# Neither a file nor its parent may expose legacy diagnostics. Leave
	# linked files and additional directory entries alone as well.
	dir=$stage/var/lib/syte-update
	status=$dir/status.json
	chmod 0700 "$dir"
	echo 'private legacy diagnostics' > "$status"
	for perms in 600 644; do
		chmod "$perms" "$status"
		apply
		[ "$(stat -c %a "$dir")" = 700 ] && [ "$(stat -c %a "$status")" = "$perms" ] || exit 1
		grep -Fxq 'private legacy diagnostics' "$status"
	done
	: > "$status"
	chmod 0600 "$status"
	ln "$status" "$work/linked-empty"
	apply
	[ "$(stat -c %a "$dir")" = 700 ] && [ "$(stat -c %a "$work/linked-empty")" = 600 ] || exit 1
	rm "$work/linked-empty"
	echo private > "$dir/foreign"
	apply
	[ "$(stat -c %a "$dir")" = 700 ] && [ "$(stat -c %a "$status")" = 600 ] || exit 1
	grep -Fxq private "$dir/foreign"
	rm "$dir/foreign"
	grep -Fq "  $update_timer" "$stage/usr/lib/syte/portable.sha256"
	cmp "$update_timer" "$stage/$update_timer"
	cmp "$update_service" "$stage/$update_service"
	[ "$(stat -c %a "$stage/$update_timer")" = 644 ]
	owns_pack
	# A file ctl did not finish keeps the status directory; nothing foreign is removed.
	mkdir -p "$stage/var/lib/syte-update"
	echo '{}' > "$stage/var/lib/syte-update/status.json"
	echo partial > "$stage/var/lib/syte-update/.status-1.tmp"
	sh "$stage/usr/lib/syte/remove.sh" --stage "$stage" --all
	[ ! -e "$stage/$update_timer" ] && [ ! -e "$stage/$update_service" ] || exit 1
	[ ! -e "$stage/var/lib/syte-update/status.json" ] && [ -f "$stage/var/lib/syte-update/.status-1.tmp" ] || exit 1
	[ ! -e "$stage/usr/lib/syte" ] && [ ! -e "$stage/usr/share/syte" ] || exit 1
)
# A receipt with the update units but without the starter scan content:
# an upgrade adds and owns it, a removal takes it away again.
(
	stage=$work/legacy-scan
	mkdir -p "$stage/usr/lib"
	cp "$os" "$stage/usr/lib/os-release"
	install -m 0755 "$repo/packaging/install.sh" install.sh
	manifest 0.0.1
	apply
	legacy $scan $rules
	[ ! -e "$stage/$pack/ioc" ] && [ ! -e "$stage/$pack/yara" ] || exit 1
	manifest 0.0.2
	apply
	owns_pack
	sh "$stage/usr/lib/syte/remove.sh" --stage "$stage" --all
	[ ! -e "$stage/usr/lib/syte" ] && [ ! -e "$stage/usr/share/syte" ] || exit 1
)
# A pack v4 receipt, with the scan content but one behavior rule: an upgrade
# that fails leaves it as it was, one that succeeds owns every rule.
(
	stage=$work/legacy-rules
	mkdir -p "$stage/usr/lib"
	cp "$os" "$stage/usr/lib/os-release"
	install -m 0755 "$repo/packaging/install.sh" install.sh
	manifest 0.0.1
	apply
	legacy $rules
	[ ! -e "$stage/$pack/behavior/persistence" ] && [ ! -e "$stage/$pack/behavior/command-and-control" ] &&
		[ -e "$stage/$pack/ioc" ] || exit 1
	mkdir "$stage/$pack/behavior/persistence"
	echo foreign > "$stage/$pack/behavior/persistence/LNX-PERSIST-0001.yaml"
	manifest 0.0.2
	unchanged 'foreign packaged content' apply
	rm "$stage/$pack/behavior/persistence/LNX-PERSIST-0001.yaml"
	interrupt_copy "$repo/packaging/install.sh" install.sh
	manifest 0.0.2
	interrupted apply
	install -m 0755 "$repo/packaging/install.sh" install.sh
	manifest 0.0.2
	apply
	owns_pack
	sh "$stage/usr/lib/syte/remove.sh" --stage "$stage" --all
	[ ! -e "$stage/usr/lib/syte" ] && [ ! -e "$stage/usr/share/syte" ] || exit 1
)
# A pack v7 receipt does not authorize replacing or removing a foreign
# preload rule. A clean upgrade adds it to the receipt.
(
	stage=$work/legacy-preload
	mkdir -p "$stage/usr/lib"
	cp "$os" "$stage/usr/lib/os-release"
	manifest 0.0.1
	apply
	legacy "$preload_rule" $temp_exec_rules $v11_rules
	echo foreign > "$stage/$preload_rule"
	manifest 0.0.2
	unchanged 'foreign packaged content' apply
	unchanged 'foreign packaged content' sh "$stage/usr/lib/syte/remove.sh" --stage "$stage" --all
	rm "$stage/$preload_rule"
	apply
	owns_pack
	legacy "$preload_rule" $temp_exec_rules $v11_rules
	sh "$stage/usr/lib/syte/remove.sh" --stage "$stage" --all
	[ ! -e "$stage/usr/lib/syte" ] && [ ! -e "$stage/usr/share/syte" ] || exit 1
)
# Older receipts do not authorize replacing or removing later rules.
# Check foreign files, interrupted and successful upgrades and removal.
legacy_upgrade() (
	stage=$work/legacy-$1
	shift
	mkdir -p "$stage/usr/lib"
	cp "$os" "$stage/usr/lib/os-release"
	manifest 0.0.1
	apply
	legacy "$@"
	manifest 0.0.2
	for rule in "$@"; do
		echo foreign > "$stage/$rule"
		unchanged 'foreign packaged content' apply
		unchanged 'foreign packaged content' sh "$stage/usr/lib/syte/remove.sh" --stage "$stage" --all
		rm "$stage/$rule"
	done
	interrupt_copy "$repo/packaging/install.sh" install.sh
	manifest 0.0.2
	interrupted apply
	install -m 0755 "$repo/packaging/install.sh" install.sh
	manifest 0.0.2
	apply
	owns_pack
	sh "$stage/usr/lib/syte/remove.sh" --stage "$stage" --all
	[ ! -e "$stage/usr/lib/syte" ] && [ ! -e "$stage/usr/share/syte" ] || exit 1
	apply
	legacy "$@"
	sh "$stage/usr/lib/syte/remove.sh" --stage "$stage" --all
	[ ! -e "$stage/usr/lib/syte" ] && [ ! -e "$stage/usr/share/syte" ] || exit 1
)
legacy_upgrade v8 $temp_exec_rules $v11_rules
legacy_upgrade v10 $v11_rules
# Fail after linking the old unit, when both binaries have been replaced
# but the old unit and its backup still refer to the same inode.
awk '
	{ print }
	/ln -PT "\$dst" "\$backup"/ {
		print "if [ -n \"$root\" ] && [ \"$1\" = \"$unitfile\" ]; then echo interrupting-transaction; exit 1; fi"
	}
' "$repo/packaging/install.sh" > install.sh
manifest 0.0.2
interrupted apply
interrupt_copy "$repo/packaging/install.sh" install.sh
manifest 0.0.2
interrupted apply
install -m 0755 "$repo/packaging/install.sh" install.sh
manifest 0.0.2
apply
cmp "$ctl" "$stage/$ctl"
manifest 0.0.1
refuse apply
manifest 0.0.2
echo foreign >> "$stage/$ctl"
refuse apply
refuse sh "$remove" --stage "$stage" --all
cp "$ctl" "$stage/$ctl"
ln -s "$work" "$stage/$pack/foreign"
refuse apply
rm "$stage/$pack/foreign"

# First start can write SQLite state before readiness fails. Keep it, pin
# the stopped snapshot, and authorize only an identical agent to retry.
(
	stage=$work/first
	state=$stage/var/lib/syte
	retry=$stage/usr/lib/syte/portable-retry.sha256
	mkdir -p "$stage/usr/lib" "$stage/etc/syte"
	cp "$os" "$stage/usr/lib/os-release"
	echo '# local' > "$stage/$config"
	cat > "$work/first-recorder" <<'RECORDER'
property() { [ "$1" = ActiveState ] && echo inactive; }
system() {
	[ -n "$root" ] || exit 1
	if [ "$1" = start ]; then
		mkdir -p -m 0700 "$state"
		printf 'retained\n' > "$state/store.db"
		printf 'journal\n' > "$state/store.db-wal"
		return 1
	fi
}
RECORDER
	sed '/^system() /d
		/^property() /d
		/^running_agent() /r ../first-recorder
		/^finish() {$/a\
		start_replacement' "$repo/packaging/install.sh" > install.sh
	manifest 0.0.2
	refuse apply
	grep -Fq 'retained store recorded' "$work/out"
	[ ! -e "$stage/usr/lib/syte/portable.sha256" ] && [ ! -e "$stage/$agent" ] || exit 1
	[ "$(stat -c %a "$retry")" = 600 ]
	install -m 0755 "$repo/packaging/install.sh" install.sh
	printf 'new build' >> "$agent"
	manifest 0.0.2
	unchanged 'changed since failed activation' apply
	cp "$work/agent" "$agent"
	manifest 0.0.2
	echo changed > "$state/store.db-wal"
	unchanged 'changed since failed activation' apply
	echo journal > "$state/store.db-wal"
	ln "$retry" "$work/retry-copy"
	unchanged 'missing or unsafe file' apply
	rm "$work/retry-copy"
	saved=$(stat -c '%i:%a' "$state/store.db" "$state/store.db-wal" "$stage/$config")
	apply
	[ ! -e "$retry" ] && [ -f "$stage/usr/lib/syte/portable.sha256" ] || exit 1
	[ "$(stat -c '%i:%a' "$state/store.db" "$state/store.db-wal" "$stage/$config")" = "$saved" ]
	[ "$(cat "$state/store.db")" = retained ] && [ "$(cat "$state/store.db-wal")" = journal ] || exit 1
	sh "$stage/usr/lib/syte/remove.sh" --stage "$stage" --all
	unchanged 'unmanaged store' apply
)

desktop_fixture

# Exercise the ACL policy with fixture-only I/O. No real socket, user or
# setfacl invocation. Re-read membership and identity on every grant.
(
	. "$repo/packaging/desktop-access.sh"
	root=$stage uid=$(id -u) socket=$work/acl
	reader=reader reader_uid=1001 primary=1001 reader_gid=901
	refuse desktop_socket
	desktop_socket() { [ "$socket" = "$work/acl" ]; }
	printf '%s\n' user::rw- group::rw- other::--- > "$work/base"
	printf '%s\n' user::rw- user:1001:rw- group::rw- mask::rw- other::--- > "$work/grant"
	getfacl() { [ "$*" = "-cpn $work/acl" ] && cat "$work/acl"; }
	setfacl() {
		case $* in
			"-n -m u:1001:rw-,m::rw- $work/acl") cp "$work/grant" "$socket" ;;
			"-n -x u:1001,m: $work/acl") cp "$work/base" "$socket" ;;
			*) return 1 ;;
		esac
	}
	cp "$work/base" "$socket"
	desktop_acl grant
	desktop_acl check
	desktop_acl revoke
	cmp "$socket" "$work/base"
	sed 's/:reader$/:other/' "$work/group" > "$group"
	refuse desktop_acl grant
	cp "$work/group" "$group"
	reader_uid=1002
	refuse desktop_acl grant
	cmp "$socket" "$work/base"
	reader_uid=1001
	sed 's/user:1001:/user:1002:/' "$work/grant" > "$socket"
	refuse desktop_acl grant
	refuse desktop_acl revoke
	grep -Fxq user:1002:rw- "$socket"
)
# Exercise both directions of NSS resolution without host lookups.
(
	root=$stage
	sed -n '/^desktop_nss() ($/,/^)/ { /\[ -z "\$root" \] || exit 0/d; p; }' "$helper" > "$work/nss.sh"
	. "$work/nss.sh"
	getent() {
		case $1:$2 in
			passwd:reader|passwd:1001) echo 'reader:x:1001:1001::/:/bin/sh' ;;
			group:users) echo "users:x:$named_gid:" ;;
			group:1001) echo "$numeric_name:x:1001:" ;;
			group:syte|group:901) echo "syte:x:901:$listed" ;;
			*) return 2 ;;
		esac
	}
	id() { [ "$*" = '-G -- reader' ] && echo "$ids"; }
	named_gid=1001 numeric_name=users listed=reader ids='1001 901'
	check_nss() { desktop_nss reader 1001 1001 901 yes; }
	check_nss
	named_gid=1002; refuse check_nss
	named_gid=1001 numeric_name=other; refuse check_nss
	numeric_name=users listed=other; refuse check_nss
	listed=reader ids=1001; refuse check_nss
)
userns_suite
install -m 0755 "$repo/packaging/install.sh" install.sh
manifest 0.0.2
unchanged 'desktop bundle requires' apply
unchanged 'desktop bundle requires' apply --cli
unchanged 'requires --user' apply --desktop
for invalid in root missing -a 'reader,other' 1001; do
	unchanged 'unique local desktop user' apply --desktop --user "$invalid"
done
for duplicate in 'othername:x:01001:1001::/:/bin/sh' 'reader:x:1003:1001::/:/bin/sh'; do
	echo "$duplicate" >> "$passwd"
	unchanged 'unique local desktop user' desktop
	cp "$work/passwd" "$passwd"
done
for duplicate in 'wheel:x:0901:' 'admin:x:1001:' 'syte:x:902:'; do
	echo "$duplicate" >> "$group"
	unchanged 'unique local desktop user' desktop
	cp "$work/group" "$group"
done
sed 's/users:x:1001:/users:x:01001:/' "$work/group" > "$group"
unchanged 'unique local desktop user' desktop
cp "$work/group" "$group"
ln -s missing "$enrollment"
unchanged 'unowned desktop enrollment' desktop
rm "$enrollment"
desktop
[ "$(cat "$enrollment")" = 'reader 1001 1001 901 existing' ]
[ "$(stat -c %a "$enrollment")" = 600 ]
cmp "$stage/$hook" "$hook"
cmp "$stage/$helper" "$helper"
unchanged 'desktop identity changed' apply --desktop --user other
sed 's/:reader$/:other/' "$work/group" > "$group"
unchanged 'desktop membership revoked' desktop
sed 's/901/902/' "$work/group" > "$group"
unchanged 'desktop identity changed' sh "$remove" --stage "$stage" --all
cp "$work/group" "$group"
echo foreign > "$stage/$unit.d/60-local.conf"
unchanged 'unsupported unit overrides' desktop
rm "$stage/$unit.d/60-local.conf"
refuse apply --cli
[ -x "$stage/usr/bin/syte-desktop" ]
[ -f "$stage/etc/xdg/autostart/syte-session.desktop" ]
interrupt_copy "$remove" "$work/remove.sh"
interrupted sh "$work/remove.sh" --stage "$stage" --all
check_removal
echo 'PASS portable staged-root lifecycle'
