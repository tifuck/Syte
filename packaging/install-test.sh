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

apply
cmp "$config" "$stage/$config"
cmp "$agent" "$stage/$agent"
cmp "$unit" "$stage/$unit"
[ "$(stat -c %a "$stage/$config")" = 600 ]
[ "$(stat -c %a "$stage/$ctl")" = 755 ]
[ ! -e "$stage/usr/bin/antimalware-desktop" ]
echo '# local' > "$stage/$config"
mkdir -p "$stage/var/lib/antimalware"
echo retained > "$stage/var/lib/antimalware/state"
apply --cli
ln -s "$work/missing" "$stage/$ctl.portable-new"
refuse apply
[ ! -e "$work/missing" ]
rm "$stage/$ctl.portable-new"
printf 'ID=arch\n' > "$os"
printf 'upgrade' >> "$ctl"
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
sh "$remove" --stage "$stage" </dev/null
[ ! -e "$stage/usr/bin/antimalware-desktop" ]
[ ! -e "$stage/etc/xdg/autostart/antimalware-session.desktop" ]
cmp "$agent" "$stage/$agent"
cmp "$unit" "$stage/$unit"
refuse sh "$remove" --stage "$stage"
sh "$remove" --stage "$stage" --all
for f in "$remove" "$receipt" "$stage/$agent" "$stage/$ctl" "$stage/$unit" "$stage/$pack/pack.manifest"; do
	[ ! -e "$f" ] || exit 1
done
[ "$(cat "$stage/$config")" = '# local' ]
[ "$(cat "$stage/var/lib/antimalware/state")" = retained ]
echo 'PASS portable staged-root lifecycle'
