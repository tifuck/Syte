#!/bin/sh
# Run as an ordinary user from the repository root. Fixtures have ELF
# headers only. Neither they nor the staged service are ever executed.
set -eu
[ "$(id -u)" != 0 ] || { echo 'run unprivileged' >&2; exit 1; }
umask 077
repo=$(pwd -P)
work=$(mktemp -d /tmp/antimalware-portable.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
stage=$work/root
os=$stage/usr/lib/os-release
mkdir -p "$stage/usr/lib" "$work/bundle"
cd "$work/bundle"
agent=usr/bin/antimalware-agent
ctl=usr/bin/antimalware-ctl
config=etc/antimalware/agent.toml
unit=usr/lib/systemd/system/antimalware-agent.service
wanted=$stage/etc/systemd/system/multi-user.target.wants/${unit##*/}
pack=usr/share/antimalware/rules
remove=$stage/usr/lib/antimalware/remove.sh
receipt=$stage/usr/lib/antimalware/portable.sha256
install -m 0755 "$repo/packaging/install.sh" install.sh
install -Dm 0600 "$repo/packaging/agent.toml" "$config"
install -Dm 0644 "$repo/packaging/antimalware-agent.service" "$unit"
for f in pack.manifest behavior/execution/LNX-EXEC-0004.yaml fim/sensitive.yaml fim/system.yaml; do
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

# Parser fixtures only. They cannot attest to a running agent or service.
sed -n '/^healthy() {$/,/^}$/p' install.sh > "$work/healthy.sh"
. "$work/healthy.sh"
version=0.0.1
cat > "$work/status" <<'STATUS'
agent version   0.0.1

counters
  rules.pack.default.version  3
  rules.loaded  1
  rules.last_pack_refused  0
  sensor.process.built_in  1
  sensor.process.attached  1
  sensor.process.fork.attached  1
  sensor.process.exit.attached  1
  alerts.store_available  1
STATUS
healthy < "$work/status"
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
cp "$repo/packaging/antimalware-agent.service" "$unit"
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
interrupt_copy "$repo/packaging/install.sh" install.sh
manifest 0.0.1
interrupted apply
[ ! -e "$stage/$config" ] && [ ! -e "$stage/$unit" ] && [ ! -e "$receipt" ] || exit 1
install -m 0755 "$repo/packaging/install.sh" install.sh
manifest 0.0.1
apply
[ "$stage/${unit#usr/}" -ef "$stage/$unit" ]
[ -L "$wanted" ] && [ "$wanted" -ef "$stage/$unit" ] || exit 1
admin=$stage/etc/systemd/system/local.target.wants/${unit##*/}
mkdir -p "${admin%/*}"
ln -s "$(readlink "$wanted")" "$admin"
admin_inode=$(stat -c %i "$admin")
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
[ ! -e "$stage/usr/bin/antimalware-desktop" ]
mkdir -p "$stage/var/lib/antimalware"
echo retained > "$stage/var/lib/antimalware/state"
printf '%s\n' '[control]' 'socket_path="/run/example/$(touch unexpected)ctl.sock"' > "$stage/$config"
unchanged 'cannot safely resolve control.socket_path' apply
[ ! -e unexpected ]
printf '%s\n' 'agent.state_dir = "/var/lib/example"' > "$stage/$config"
unchanged 'cannot safely resolve control.socket_path' apply
echo '# local' > "$stage/$config"
# Same version, same sensor, different agent: no store compatibility proof.
printf 'new build' >> "$agent"
manifest 0.0.1
unchanged 'migration unsupported' apply
cp "$work/agent" "$agent"
manifest 0.0.1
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

printf 'ID=centos\nNAME="CentOS Stream"\nVERSION_ID="9"\n' > "$os"
cp "$ctl" usr/bin/antimalware-desktop
cp "$ctl" usr/bin/antimalware-session
for f in usr/share/applications/antimalware.desktop etc/xdg/autostart/antimalware-session.desktop usr/share/icons/hicolor/scalable/apps/antimalware.svg; do
	mkdir -p "${f%/*}"
	echo fixture > "$f"
done
manifest 0.0.2
apply --desktop
refuse apply --cli
[ -x "$stage/usr/bin/antimalware-desktop" ]
[ -f "$stage/etc/xdg/autostart/antimalware-session.desktop" ]
interrupt_copy "$remove" "$work/remove.sh"
interrupted sh "$work/remove.sh" --stage "$stage" --all
service_inodes=$(stat -c %i "$stage/$unit" "$stage/$agent" "$stage/$ctl")
sh "$remove" --stage "$stage" </dev/null
[ "$(stat -c %i "$stage/$unit" "$stage/$agent" "$stage/$ctl")" = "$service_inodes" ]
[ ! -e "$stage/usr/bin/antimalware-desktop" ]
[ ! -e "$stage/etc/xdg/autostart/antimalware-session.desktop" ]
cmp "$agent" "$stage/$agent"
cmp "$unit" "$stage/$unit"
refuse sh "$remove" --stage "$stage"
sh "$remove" --stage "$stage" --all
for f in "$remove" "$receipt" "$stage/$agent" "$stage/$ctl" "$stage/$unit" "$stage/$pack/pack.manifest"; do
	[ ! -e "$f" ] || exit 1
done
[ ! -L "$wanted" ]
[ -L "$admin" ] && [ "$(stat -c %i "$admin")" = "$admin_inode" ] || exit 1
echo retained > "$stage/var/lib/antimalware/store.db"
unchanged 'unmanaged store' apply
[ "$(cat "$stage/$config")" = '# local' ]
[ "$(cat "$stage/var/lib/antimalware/state")" = retained ]
echo 'PASS portable staged-root lifecycle'
