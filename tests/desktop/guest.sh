#!/bin/sh
# Installed Ubuntu graphical desktop acceptance. Runs ONLY as root inside a
# disposable KVM guest created by tests/desktop/installation.sh. See README.md.
#
# operations (called by installation.sh, in this order):
#   sh guest.sh provision
#   sh guest.sh install STAGE_SHA ARCHIVE_SHA MANIFEST_SHA SENSOR_SHA LOGIN
#   sh guest.sh severity LOGIN          rules set: LNX-EXEC-0004 at high
#   sh guest.sh trigger STAGE_SHA LOGIN alert while LOGIN is logged out
#   sh guest.sh session LOGIN x11|wayland
#   sh guest.sh cli LOGIN
#   sh guest.sh confirm LOGIN x11|wayland
#   sh guest.sh close LOGIN x11|wayland
#   sh guest.sh live LOGIN              notification with the app closed
#   sh guest.sh relogin LOGIN           log out, switch GDM to Wayland
#   sh guest.sh reconnect LOGIN         agent restart, denial, rules reset
#   sh guest.sh remove LOGIN            remove.sh --desktop
#   sh guest.sh collect LOGIN
#   sh guest.sh up LOGIN x11|wayland    quiet probe for the runner
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
unset CDPATH TAR_OPTIONS GZIP
umask 077
fail() { echo "FAIL $*" >&2; exit 1; }
say() { echo "== $*"; }
op=$1
shift
[ "$(id -u)" = 0 ] || fail 'guest root required'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
[ "$(cat /proc/1/comm)" = systemd ] && grep -Eq '^run\.[[:alnum:]]{6}$' /var/lib/cloud/data/instance-id ||
	fail 'expected a fresh NoCloud guest'
# Root-only state shared by the operations of one guest run. The overlay is
# disposable; the runner removes this directory from the host after copying
# selected logs out.
root=/root/desktop-acceptance
mkdir -m 0700 -p "$root" "$root/cli"
[ "$(stat -c '%u:%g:%a' "$root")" = 0:0:700 ] || fail 'guest workdir not private'
# /root itself is root-only, so the one scenario script the nobody fixture
# runner executes lives in its own root-owned, nobody-traversable directory
# on the disposable /run tmpfs.
fixdir=/run/desktop-acceptance-fixture
unit=antimalware-agent.service
rule=LNX-EXEC-0004
userns_sysctl=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
userns_profile=/etc/apparmor.d/bwrap-userns-restrict
userns_source=/usr/share/apparmor/extra-profiles/bwrap-userns-restrict
trap 'exit 1' HUP INT TERM
# The disposable test account cloud-init created for this run.
# SSH and sudo use the separate "driver" account, so that the desktop
# account has no session other than its graphical one and logout ends its
# systemd user manager as on a real desktop.
tester_home=$(getent passwd tester | cut -d: -f6)
driver_home=$(getent passwd driver | cut -d: -f6)
[ -n "$tester_home" ] && [ -n "$driver_home" ] || fail 'missing test accounts'
work=$driver_home/stage

# Unprivileged execution as the desktop account with no supplementary groups,
# no new privileges and no inherited capabilities.
as_user() (
	login=$1
	shift
	uid=$(id -u "$login")
	gid=$(id -g "$login")
	[ "$uid" -ge 1000 ] && [ "$gid" -ge 1000 ] || exit 1
	cd /
	exec timeout -k 1 15 setpriv --no-new-privs --bounding-set=-all --clear-groups \
		--reuid "$uid" --regid "$gid" env -i PATH=/usr/bin:/bin LC_ALL=C HOME="/home/$login" "$@"
)
ctl() { timeout -k 1 15 env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/antimalware-ctl "$@"; }

# The graphical session of the desktop account: the active one of TYPE
# (x11 or wayland).
graphical_session() {
	for id in $(loginctl list-sessions --no-legend | awk -v u="$1" '$3 == u { print $1 }'); do
		if [ "$(loginctl show-session "$id" -p Type --value)" = "$2" ] &&
			[ "$(loginctl show-session "$id" -p State --value)" = active ]; then
			printf '%s\n' "$id"
			return 0
		fi
	done
	return 1
}
any_graphical_session() {
	graphical_session "$1" wayland || graphical_session "$1" x11
}

require_digests() {
	for hash do
		case $hash in '' | *[!0-9a-f]*) fail 'invalid digest' ;; esac
		[ "${#hash}" = 64 ] || fail 'invalid digest length'
	done
}

require_type() {
	case $1 in x11 | wayland) ;; *) fail "unknown session type $1" ;; esac
}

stage_dir() {
	[ -d "$work" ] || fail 'missing stage directory'
	cd "$work"
}

bwrap_confined() {
	grep -Eq '^(bwrap|/usr/bin/bwrap) \(' /sys/kernel/security/apparmor/profiles
}

# GDM autologin of the ephemeral account into the stock Ubuntu session of
# TYPE: "ubuntu-xorg" (GNOME on Xorg) or "ubuntu" (native Wayland).
gdm_session() {
	install -d -m 0755 /etc/gdm3 /var/lib/AccountsService/users
	if [ "$1" = x11 ]; then wayland=false session=ubuntu-xorg; else wayland=true session=ubuntu; fi
	cat >/etc/gdm3/custom.conf <<EOF
[daemon]
WaylandEnable=$wayland
AutomaticLoginEnable=true
AutomaticLogin=tester
EOF
	cat >/var/lib/AccountsService/users/tester <<EOF
[User]
Session=$session
XSession=$session
SystemAccount=false
EOF
	chmod 0600 /var/lib/AccountsService/users/tester
}

op_provision() {
	say 'install minimal Ubuntu desktop and runtime prerequisites from signed archive'
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -q >"$root/apt-update.log" 2>&1 || { tail -n 40 "$root/apt-update.log" >&2; fail 'apt update failed'; }
	t0=$(date +%s)
	# apparmor-profiles ships Ubuntu's bwrap-userns-restrict, which
	# install.sh --desktop itself installs and loads on 24.04. libnotify-bin
	# (notify-send), the AppIndicator and dock extensions and dbus-bin
	# (dbus-monitor, dbus-run-session) are the login helper's runtime.
	apt-get install -y --no-install-recommends ubuntu-desktop-minimal libgtk-3-0t64 libwebkit2gtk-4.1-0 \
		libjavascriptcoregtk-4.1-0 bubblewrap acl policykit-1 pkexec polkitd xdotool x11-utils xserver-xorg binutils \
		apparmor apparmor-profiles libnotify-bin gnome-shell-extension-appindicator gnome-shell-extension-ubuntu-dock \
		dbus-bin \
		>"$root/apt-install.log" 2>&1 || { tail -n 60 "$root/apt-install.log" >&2; fail 'apt install failed'; }
	say "apt install completed in $(( $(date +%s) - t0 ))s"
	# Every installed package was authenticated by dpkg against the signed
	# Ubuntu archive metadata. Record versions and archive origins.
	dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' \
		ubuntu-desktop-minimal gnome-shell gnome-session-bin ubuntu-session gdm3 mutter xwayland xserver-xorg binutils \
		libgtk-3-0t64 libwebkit2gtk-4.1-0 libjavascriptcoregtk-4.1-0 bubblewrap acl policykit-1 polkitd pkexec xdotool \
		x11-utils apparmor apparmor-profiles libnotify-bin gnome-shell-extension-appindicator \
		gnome-shell-extension-ubuntu-dock dbus-bin \
		> "$root/packages"
	cat "$root/packages"
	pk=$(readlink -e /usr/bin/pkaction)
	[ -x "$pk" ] || fail 'pkaction missing'
	printf 'pkaction=%s from %s\n' "$pk" "$(dpkg-query -S "$pk")"
	apt-cache policy ubuntu-desktop-minimal libwebkit2gtk-4.1-0 gdm3 |
		awk '/^[a-z0-9]/ { name=$1 } /^ +[0-9]/ { print name, $0 } /^ +Release:/ { print name, $0 }' >"$root/origins"
	cat "$root/origins"
	grep -q 'http://archive.ubuntu.com/ubuntu noble' "$root/origins" ||
		grep -q 'http://security.ubuntu.com/ubuntu noble' "$root/origins" ||
		fail 'unexpected package origin'
	# First login: GNOME on Xorg. relogin switches to native Wayland.
	gdm_session x11
	# No update notifier, release-upgrade prompt, initial-setup or tour on
	# login of the ephemeral account: an OS dialog would take the keyboard
	# focus from the window under test. A user autostart entry with the same
	# name and Hidden=true overrides the system one.
	if [ -f /etc/update-manager/release-upgrades ]; then
		sed -i 's/^Prompt=.*/Prompt=never/' /etc/update-manager/release-upgrades
		grep -qx 'Prompt=never' /etc/update-manager/release-upgrades || fail 'release-upgrade prompt still on'
	fi
	install -d -m 0700 -o tester -g tester "$tester_home/.config" "$tester_home/.config/autostart"
	for f in gnome-initial-setup-first-login gnome-tour update-notifier; do
		cat >"$tester_home/.config/autostart/$f.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Acceptance disabled $f
Hidden=true
EOF
		chown tester:tester "$tester_home/.config/autostart/$f.desktop"
	done
	: >"$tester_home/.config/gnome-initial-setup-done"
	chown tester:tester "$tester_home/.config/gnome-initial-setup-done"
	# Keep the ephemeral screen awake and the privacy/default session quiet.
	install -d -m 0755 /etc/dconf/db/local.d /etc/dconf/profile
	cat >/etc/dconf/db/local.d/00-acceptance <<'EOF'
[org/gnome/desktop/session]
idle-delay=uint32 0
[org/gnome/settings-daemon/plugins/power]
sleep-inactive-ac-type='nothing'
[org/gnome/desktop/notifications]
show-banners=true
[org/gnome/desktop/interface]
clock-show-weekday=false
EOF
	cat >/etc/dconf/profile/user <<'EOF'
user-db:user
system-db:local
EOF
	chmod 0644 /etc/dconf/db/local.d/00-acceptance /etc/dconf/profile/user
	dconf update || fail 'dconf update failed'
	systemctl set-default graphical.target
	# Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor.
	# The harness changes nothing here: install.sh --desktop must detect the
	# restriction and install Ubuntu's bwrap profile itself.
	restricted=$(cat "$userns_sysctl")
	say "apparmor_restrict_unprivileged_userns=$restricted"
	[ "$restricted" = 1 ] || fail 'expected the stock Ubuntu userns restriction'
	[ -x /usr/bin/bwrap ] && [ -r "$userns_source" ] || fail 'missing bwrap or Ubuntu bwrap-userns-restrict source'
	[ ! -e "$userns_profile" ] || fail 'unexpected pre-existing bwrap AppArmor profile'
	! bwrap_confined || fail 'bwrap already confined before install'
	echo 'PASS stock AppArmor state: restriction on, bwrap unconfined, no profile installed'
	sha256sum "$root/packages" | cut -d' ' -f1
	echo "PROVISIONED $(. /etc/os-release; echo "$PRETTY_NAME") kernel $(uname -r) systemd $(systemctl --version | head -n 1 | awk '{print $2}')"
}

install_bundle() {
	stage_sha=$1 archive=$2 manifest=$3 sensor=$4 login=$5
	require_digests "$stage_sha" "$archive" "$manifest" "$sensor"
	stage_dir
	# Authenticate private copies, not files still writable by the transfer.
	mkdir -m 0700 "$root/private"
	set -- guest.sh qmp.sh LNX-EXEC-0004.sh pack.manifest bundle.tar.gz
	install -m 0600 "$@" "$root/private/"
	cd "$root/private"
	sha256sum "$@" >stage.sha256
	printf '%s  stage.sha256\n%s  bundle.tar.gz\n' "$stage_sha" "$archive" | sha256sum --strict -c -
	cat stage.sha256
	[ -r /sys/kernel/btf/vmlinux ] && [ "$(getconf CLK_TCK)" = 100 ] || fail 'need BTF and 100 Hz process ticks'
	for tool in setpriv timeout tar gzip ldd journalctl systemctl getfacl; do
		command -v "$tool" >/dev/null || fail "missing $tool"
	done
	install -d -m 0710 -o 0 -g 65534 "$fixdir"
	install -m 0440 -o 0 -g 65534 LNX-EXEC-0004.sh "$fixdir/fixture.sh"
	tar -xzf bundle.tar.gz
	set -- antimalware-*-linux-*-desktop
	[ "$#" = 1 ] && [ -d "$1" ] || fail 'expected one desktop bundle'
	bundle=$root/private/$1
	(
		cd "$bundle"
		printf '%s  release.manifest\n' "$manifest" | sha256sum --strict -c -
		tail -n +2 release.manifest >"$root/private/payload"
		sha256sum --strict -c "$root/private/payload"
	)
	read -r format version arch offset bytes object <"$bundle/release.manifest"
	[ "$format" = portable-v1 ] && [ "$arch" = x86_64 ] && [ "$object" = "$sensor" ] || fail 'wrong sensor or format'
	pack_sha=$(sha256sum <pack.manifest)
	pack_sha=${pack_sha%% *}
	grep -qx '#version: 3' pack.manifest || fail 'expected v3 pack'
	printf '%s  %s/usr/share/antimalware/rules/pack.manifest\n' "$pack_sha" "$bundle" | sha256sum --strict -c -
	grep -qx 'response: \[\]' "$bundle/usr/share/antimalware/rules/behavior/execution/LNX-EXEC-0004.yaml" || fail 'expected no actions in rule'
	printf '%s %s\n' "$version" "$pack_sha" >"$root/bundle.facts"
}

ground_state() {
	for item in /etc/antimalware /var/lib/antimalware /run/antimalware /usr/lib/antimalware \
		/usr/bin/antimalware-agent /usr/bin/antimalware-ctl /usr/bin/antimalware-desktop \
		/usr/bin/antimalware-session /usr/share/applications/antimalware.desktop \
		/etc/xdg/autostart/antimalware-session.desktop /usr/lib/systemd/system/$unit \
		/etc/systemd/system/multi-user.target.wants/$unit /usr/lib/antimalware/portable.sha256; do
		[ ! -e "$item" ] && [ ! -L "$item" ] || fail "unexpected pre-existing $item"
	done
	rc=0
	timeout -k 1 5 getent group antimalware >/dev/null || rc=$?
	[ "$rc" = 2 ] || fail 'pre-existing antimalware group or lookup error'
	systemd-detect-virt --quiet --vm || fail 'not a VM'
}

op_install() {
	stage_sha=$1 archive=$2 manifest=$3 sensor=$4 login=$5
	install_bundle "$stage_sha" "$archive" "$manifest" "$sensor" "$login"
	ground_state
	version=$(cut -d' ' -f1 "$root/bundle.facts")
	pack_sha=$(cut -d' ' -f2 "$root/bundle.facts")
	bootlink=/etc/systemd/system/multi-user.target.wants/$unit
	[ "$(cat "$userns_sysctl")" = 1 ] && ! bwrap_confined && [ ! -e "$userns_profile" ] ||
		fail 'AppArmor state changed before install'
	say 'install the guarded desktop bundle as root inside the guest (no graphical login yet)'
	loginctl list-sessions --no-legend
	t0=$(date +%s)
	( cd "$bundle" && timeout -k 5 120 sh ./install.sh --desktop --user "$login" --sha256 "$manifest" ) \
		>"$root/install.log" 2>&1 || { tail -n 40 "$root/install.log" >&2; fail 'install.sh failed'; }
	sed 's/^/    /' "$root/install.log"
	say "install completed in $(( $(date +%s) - t0 ))s"
	for f in /usr/bin/antimalware-agent /usr/bin/antimalware-ctl /usr/bin/antimalware-desktop \
		/usr/bin/antimalware-session /usr/lib/antimalware/remove.sh /usr/share/antimalware/rules/pack.manifest \
		/usr/share/applications/antimalware.desktop /etc/xdg/autostart/antimalware-session.desktop \
		/usr/share/icons/hicolor/scalable/apps/antimalware.svg; do
		[ -r "$f" ] || fail "missing $f"
	done
	[ -x /usr/bin/antimalware-agent ] && [ -x /usr/bin/antimalware-ctl ] &&
		[ -x /usr/bin/antimalware-desktop ] && [ -x /usr/bin/antimalware-session ] || fail 'installed binary not executable'
	[ "$(systemctl show --value -p ActiveState $unit)" = active ] || fail 'service not active'
	[ "$(systemctl show --value -p UnitFileState $unit)" = enabled ] || fail 'service not enabled'
	[ -L "$bootlink" ] && [ -S /run/antimalware/ctl.sock ] || fail 'unit link or socket missing'
	pid=$(systemctl show --value -p MainPID $unit)
	[ "$(readlink /proc/$pid/exe)" = /usr/bin/antimalware-agent ] || fail 'wrong agent exe'
	[ -s /usr/lib/antimalware/desktop-user ] && [ -s /usr/lib/antimalware/portable.sha256 ] || fail 'receipt missing'
	uid=$(id -u "$login")
	gid=$(id -g "$login")
	group=$(getent group antimalware) || fail 'antimalware group missing'
	agid=$(printf '%s\n' "$group" | cut -d: -f3)
	[ "$(cat /usr/lib/antimalware/desktop-user)" = "$login $uid $gid $agid added" ] || fail 'unexpected enrollment receipt'
	echo "desktop-user: $(cat /usr/lib/antimalware/desktop-user)"
	echo "antimalware group: $group"
	sha256sum /usr/bin/antimalware-agent /usr/bin/antimalware-ctl /usr/bin/antimalware-desktop \
		/usr/bin/antimalware-session /usr/lib/antimalware/desktop-access.sh
	# AppArmor: the installer detected the restriction, installed and loaded
	# Ubuntu's profile itself, recorded ownership and left the sysctl on.
	grep -i 'apparmor\|bwrap' "$root/install.log" || :
	[ "$(cat "$userns_sysctl")" = 1 ] || fail 'installer changed apparmor_restrict_unprivileged_userns'
	[ -f "$userns_profile" ] && cmp "$userns_profile" "$userns_source" || fail 'installer did not install the Ubuntu bwrap profile'
	bwrap_confined || fail 'bwrap AppArmor profile not loaded by the installer'
	grep -E '^(bwrap|unpriv_bwrap) ' /sys/kernel/security/apparmor/profiles
	read -r _ receipt_mode _ </usr/lib/antimalware/portable.sha256
	[ "$receipt_mode" = desktop-userns ] || fail "receipt mode $receipt_mode, expected desktop-userns"
	echo "PASS install.sh --desktop loaded $userns_profile itself; sysctl stays 1; receipt mode $receipt_mode"
	# Desktop caches refreshed by the installer.
	! grep -q 'could not refresh' "$root/install.log" || fail 'installer could not refresh desktop caches'
	grep -aq antimalware /usr/share/icons/hicolor/icon-theme.cache || fail 'icon cache lacks the antimalware icon'
	[ /usr/share/icons/hicolor/icon-theme.cache -nt /usr/share/icons/hicolor/scalable/apps/antimalware.svg ] ||
		[ "$(stat -c %Y /usr/share/icons/hicolor/icon-theme.cache)" -ge "$t0" ] || fail 'icon cache not refreshed'
	grep -x 'Icon=antimalware' /usr/share/applications/antimalware.desktop
	grep -x 'StartupWMClass=antimalware' /usr/share/applications/antimalware.desktop
	echo 'PASS hicolor icon cache refreshed with the Watcher icon'
	# Guarded facts from the running service.
	invocation=$(systemctl show --value -p InvocationID $unit)
	[ -n "$invocation" ] || fail 'missing invocation'
	tries=0
	while :; do
		ctl_status=$(ctl status) || fail 'root ctl status failed'
		if printf '%s\n' "$ctl_status" | awk '$1=="sensor.process.attached" && $2==1 {a=1} $1=="sensor.process.fork.attached" && $2==1 {f=1} $1=="sensor.process.exit.attached" && $2==1 {e=1} END { exit !(a&&f&&e) }'; then break; fi
		tries=$((tries + 1))
		[ "$tries" -lt 20 ] || fail 'sensor attach timeout'
		sleep 0.5
	done
	printf '%s\n' "$ctl_status" | awk '$1 ~ /^sensor\.process\.(fork\.|exit\.)?attached$/'
	printf '%s\n' "$ctl_status" | awk -v version="$version" '
		/^agent version / { agent=$3 }
		{ c[$1]=$2 }
		function check(k,v) { if (!(k in c) || c[k]!=v) { print k, "expected", v, "got", c[k]; bad=1 } }
		END {
			check("rules.pack.default.version",3); check("rules.loaded",1)
			check("sensor.process.built_in",1); check("alerts.store_available",1)
			check("alerts.raised",0); check("alerts.stored",0)
			n=split("rules.pack_refusals rules.local_skipped rules.overrides alerts.published alerts.failed alerts.store_failed alerts.store_refused control.panics", zero)
			for(i=1;i<=n;i++) check(zero[i],0)
			exit (bad || agent!=version)
		}' || fail 'unhealthy agent status after install'
	timeout -k 1 5 journalctl --sync
	timeout -k 1 5 journalctl -b --no-pager -o cat -n 150 "_SYSTEMD_INVOCATION_ID=$invocation" >"$root/journal"
	grep -F "process sensor: exec-sensor object sha256 $sensor" "$root/journal" || fail 'wrong running object'
	grep -F "rules loaded: pack default version 3 (manifest SHA-256 $pack_sha, 1 rules), 0 local rules, 0 overrides, 0 local files skipped" "$root/journal" || fail 'wrong active pack'
	[ "$(systemctl show --value -p MainPID $unit)" = "$pid" ] &&
		[ "$(systemctl show --value -p InvocationID $unit)" = "$invocation" ] &&
		[ "$(systemctl show --value -p NRestarts $unit)" = 0 ] || fail 'service restarted during install verification'
	echo "PASS service enabled active pid=$pid invocation=$invocation object, v3 pack and 3 hooks verified"
	printf '%s %s\n' "$pid" "$invocation" >"$root/service.before"

	# First access with no new login, no supplementary groups, no
	# capabilities: the numeric ACL is what makes this work.
	getfacl -p -n /run/antimalware/ctl.sock >"$root/acl"
	cat "$root/acl"
	grep -q "user:$uid:rw-" "$root/acl" || fail 'missing numeric user ACL'
	as_user "$login" /usr/bin/antimalware-ctl status --json >"$root/status-first.json" || fail 'non-root status --json failed'
	as_user "$login" /usr/bin/antimalware-ctl alerts list --limit 1 --json >"$root/alerts-first.json" || fail 'non-root alerts list failed'
	as_user "$login" /usr/bin/antimalware-ctl processes --json >"$root/processes-first.json" || fail 'non-root processes failed'
	grep -q '"agent_version"' "$root/status-first.json" || fail 'status json lacks agent_version'
	rc=0
	timeout -k 1 10 setpriv --no-new-privs --bounding-set=-all --clear-groups --reuid 65534 --regid 65534 \
		env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/antimalware-ctl status --json >"$root/status-nobody.out" 2>&1 || rc=$?
	[ "$rc" != 0 ] || fail 'nobody read the control socket'
	echo "PASS first non-root CLI access; nobody refused (exit $rc)"
	# The installed binary must refuse to start elevated.
	rc=0
	timeout -k 1 10 /usr/bin/antimalware-desktop >"$root/root-desktop.out" 2>&1 || rc=$?
	[ "$rc" != 0 ] && grep -q 'ordinary user' "$root/root-desktop.out" || fail 'desktop binary started as root'
	[ "$(systemctl show --value -p ActiveState $unit)" = active ] || fail 'service disturbed'
	echo 'PASS root desktop launch refused; service active'
}

op_severity() {
	say "rules set $rule --severity high (so the login helper notifies)"
	# install.sh created rules.local_dir; nothing is prepared by hand.
	[ "$(stat -c '%U:%G:%a' /etc/antimalware/rules.d)" = root:root:755 ] || fail 'installer did not create rules.d'
	ctl rules set "$rule" --severity high >"$root/cli/rules-set.txt" 2>&1 || { cat "$root/cli/rules-set.txt" >&2; fail 'rules set failed'; }
	cat "$root/cli/rules-set.txt"
	ctl status | awk '$1 ~ /^rules\.(overrides|loaded)$/'
	ctl status | awk '$1=="rules.overrides" { exit !($2==1) }' || fail 'override not in force'
	echo 'PASS rules set in force'
}

# The existing benign scenario as nobody.
run_fixture() {
	[ -f "$fixdir/fixture.sh" ] && [ ! -L "$fixdir/fixture.sh" ] &&
		[ "$(stat -c '%u:%g:%a:%h' "$fixdir/fixture.sh")" = 0:65534:440:1 ] ||
		fail 'unexpected fixture script'
	(
		cd /
		exec timeout -k 1 15 setpriv --reuid=65534 --regid=65534 --clear-groups sh "$fixdir/fixture.sh" --in-disposable-vm
	) >>"$root/fixture.log" 2>&1 || { cat "$root/fixture.log" >&2; fail 'scenario fixture failed'; }
}

# Ids (<boot id>/<event id>) of alerts list --json lines on stdin.
alert_ids() {
	sed -n 's/.*"alert":{"event_id":"\([0-9][0-9]*\)","boot_id":"\([0-9a-f-]*\)".*/\2\/\1/p'
}

op_trigger() {
	stage_sha=$1 login=$2
	require_digests "$stage_sha"
	stage_dir
	[ -r /usr/lib/antimalware/portable.sha256 ] || fail 'not installed'
	if any_graphical_session "$login" >/dev/null; then fail 'expected the desktop user to be logged out'; fi
	say 'raise a real scenario alert while the desktop user is logged out'
	run_fixture
	tries=0
	alert_id=
	while [ "$tries" -lt 40 ]; do
		tries=$((tries + 1))
		ctl alerts list --limit 10 --json >"$root/alerts.json" || fail 'alerts list failed'
		if grep -q "$rule" "$root/alerts.json"; then
			alert_id=$(grep "$rule" "$root/alerts.json" | alert_ids | tail -n 1)
			[ -z "$alert_id" ] || break
		fi
		sleep 0.5
	done
	[ -n "$alert_id" ] || fail 'scenario alert not stored'
	grep "$rule" "$root/alerts.json" | grep -q '"severity":"high"' || fail 'alert not stored at the overridden severity'
	echo "stored alert: $alert_id (high, open, user logged out)"
	as_user "$login" /usr/bin/antimalware-ctl alerts show "$alert_id" --json >"$root/alert-show.json" || fail 'non-root alerts show failed'
	grep -q "$rule" "$root/alert-show.json" || fail 'alert show lacks rule'
	ctl status | awk '$1 ~ /^(alerts\.(stored|raised)|sensor\.process\.sent)$/'
	echo 'PASS real scenario alert stored and readable by the non-root user'
}

# Login helper processes of the desktop user (comm is cut to 15 bytes).
helper_pids() {
	for pid in $(pgrep -u "$(id -u "$1")" -x antimalware-ses 2>/dev/null); do
		[ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = /usr/bin/antimalware-session ] && printf '%s\n' "$pid"
	done
	return 0
}

# Session variables of a process of the desktop user, for commands run in
# that graphical session.
session_env() {
	tr '\0' '\n' <"/proc/$1/environ" | grep -E '^(DISPLAY|XAUTHORITY|WAYLAND_DISPLAY|XDG_RUNTIME_DIR|DBUS_SESSION_BUS_ADDRESS|XDG_SESSION_TYPE|GDK_BACKEND|XDG_CURRENT_DESKTOP)=' || :
}
in_session() (
	login=$1 envpid=$2
	shift 2
	uid=$(id -u "$login")
	set -f
	# shellcheck disable=SC2046 # one NAME=value word per line
	exec timeout -k 1 20 setpriv --no-new-privs --bounding-set=-all --clear-groups \
		--reuid "$uid" --regid "$(id -g "$login")" \
		env -i PATH=/usr/bin:/bin LC_ALL=C HOME="/home/$login" $(session_env "$envpid") "$@"
)

op_session() {
	login=$1 type=$2
	require_type "$type"
	uid=$(id -u "$login")
	sess=$(graphical_session "$login" "$type") || fail "no active $type logind session for the desktop user"
	loginctl show-session "$sess" -p Id -p Type -p State -p Name -p Seat -p Class
	tries=0
	while [ -z "$(helper_pids "$login")" ]; do
		tries=$((tries + 1))
		[ "$tries" -lt 60 ] || fail 'antimalware-session did not start at login'
		sleep 0.5
	done
	sleep 3
	pids=$(helper_pids "$login")
	[ "$(printf '%s\n' "$pids" | wc -l)" = 1 ] || fail "expected one antimalware-session, got: $pids"
	pid=$pids
	session_env "$pid" >"$root/helper-env.$type"
	grep -E '^(XDG_SESSION_TYPE|WAYLAND_DISPLAY|DISPLAY)=' "$root/helper-env.$type" || :
	grep -qx "XDG_SESSION_TYPE=$type" "$root/helper-env.$type" || fail 'helper not in the expected session type'
	echo "helper pid=$pid cgroup=$(cut -d: -f3 "/proc/$pid/cgroup")"
	ps -o pid,user,etimes,args -p "$pid"
	# A second launcher (as XDG autostart plus a user unit would) exits 0 at
	# the runtime-directory lock and leaves the first one alone.
	rc=0
	in_session "$login" "$pid" timeout 5 /usr/bin/antimalware-session >"$root/helper-second.$type" 2>&1 || rc=$?
	[ "$rc" = 0 ] || fail "second antimalware-session exited $rc"
	[ "$(helper_pids "$login")" = "$pid" ] || fail 'second launcher changed the running helper'
	echo "PASS single antimalware-session pid=$pid; second launch exited 0"
	printf '%s\n' "$pid" >"$root/helper.$type"
	in_session "$login" "$pid" gnome-extensions list --enabled >"$root/extensions.$type" 2>&1 || :
	echo "enabled extensions: $(tr '\n' ' ' <"$root/extensions.$type")"
	sleep 2
	timeout -k 1 5 journalctl --sync
	timeout -k 1 5 journalctl -b --no-pager -o short-monotonic "_UID=$uid" _PID="$pid" >"$root/helper-journal.$type" || :
	timeout -k 1 5 journalctl -b --no-pager -o short-monotonic "_UID=$uid" | grep -F 'antimalware-session' >>"$root/helper-journal.$type" || :
	sed 's/^/    /' "$root/helper-journal.$type" | sort -u | tail -n 20
	! grep -qE 'notification failed|access to the agent denied|invalid alert stream|cannot lock' "$root/helper-journal.$type" ||
		fail 'helper reported a failure'
	if grep -q 'status indicator shown' "$root/helper-journal.$type"; then
		echo 'PASS status indicator shown (AppIndicator host accepted the item)'
	else
		echo 'NOTE no "status indicator shown" line from the helper'
	fi
}

op_cli() {
	login=$1
	say 'operational CLI as root and as the desktop user'
	run() {
		name=$1
		shift
		rc=0
		ctl "$@" >"$root/cli/$name.txt" 2>&1 || rc=$?
		printf -- '--- antimalware-ctl %s (exit %s, %s lines)\n' "$*" "$rc" "$(wc -l <"$root/cli/$name.txt")"
		head -n 12 "$root/cli/$name.txt" | sed 's/^/    /'
		[ "$rc" = 0 ] || fail "antimalware-ctl $* exited $rc"
	}
	run status status
	run processes processes
	tries=0
	until ctl observations >/dev/null 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt 5 ] || break
		sleep 1
	done
	run observations observations
	run rules-list rules list
	run config-show config show
	run incidents-list incidents list
	run allowlist-add allowlist add --scope path --value /opt/example/demo --reason 'installed acceptance test'
	run allowlist-list allowlist list
	run mode-audit mode audit
	run actions-list actions list
	run alerts-list alerts list
	grep -q "$rule" "$root/cli/alerts-list.txt" || fail 'alerts list lacks the scenario alert'
	grep -q '/opt/example/demo' "$root/cli/allowlist-list.txt" || fail 'allowlist entry not listed'
	# Rule overrides are files plus reloads, not action records.
	grep -q 'allowlist.add' "$root/cli/actions-list.txt" || fail 'actions list lacks the allowlist change'
	echo 'PASS root CLI workflows; allowlist entry and recorded actions kept for the GUI'
	for cmd in status processes observations 'rules list' 'config show' 'incidents list' 'allowlist list' \
		'actions list' 'alerts list'; do
		rc=0
		# shellcheck disable=SC2086 # cmd words
		as_user "$login" /usr/bin/antimalware-ctl $cmd >/dev/null 2>&1 || rc=$?
		echo "as $login: antimalware-ctl $cmd exit $rc"
	done
	rc=0
	as_user "$login" /usr/bin/antimalware-ctl allowlist add --scope path --value /opt/example/other \
		--reason refused >"$root/cli/user-allowlist-add.txt" 2>&1 || rc=$?
	[ "$rc" != 0 ] || fail 'desktop user changed the allowlist'
	echo "PASS desktop user refused allowlist add (exit $rc: $(head -n 1 "$root/cli/user-allowlist-add.txt"))"
}

# The installed executable's file name is longer than the 15-character
# Linux comm name shown by pgrep/ps; always confirm the resolved exe.
desktop_pid() {
	login=$1
	uid=$(id -u "$login")
	for pid in $(pgrep -u "$uid" -x antimalware-des 2>/dev/null); do
		if [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = /usr/bin/antimalware-desktop ]; then
			printf '%s\n' "$pid"
			return 0
		fi
	done
	return 1
}

# Display server connections of PID, by socket inode peers: which listening
# path (the Wayland socket or an X11 socket) its client sockets talk to.
display_peers() {
	ls -l "/proc/$1/fd" 2>/dev/null | sed -n 's/.*socket:\[\([0-9]*\)\]$/\1/p' >"$root/fds.$1"
	ss -xn | awk -v f="$root/fds.$1" '
		BEGIN { while ((getline l < f) > 0) mine[l] = 1 }
		($6 in mine) { next }
		($8 in mine) && $5 ~ /\/wayland-[0-9]+$/ { w++ }
		($8 in mine) && $5 ~ /\.X11-unix\/X[0-9]+$/ { x++ }
		END { printf "wayland=%d x11=%d\n", w, x }'
}

op_confirm() {
	login=$1 type=$2
	require_type "$type"
	uid=$(id -u "$login")
	pid=$(desktop_pid "$login") || fail 'antimalware-desktop not running for the desktop user'
	session_env "$pid" >"$root/desktop-env.$type"
	cat "$root/desktop-env.$type"
	grep -qx "XDG_SESSION_TYPE=$type" "$root/desktop-env.$type" || fail "desktop not started in the $type session"
	! grep -q '^GDK_BACKEND=' "$root/desktop-env.$type" || fail 'GDK_BACKEND is set'
	grep -q 'libgtk-3.so.0' "/proc/$pid/maps" || fail 'GTK3 not mapped in desktop process'
	grep -q 'libwebkit2gtk-4.1.so.0' "/proc/$pid/maps" || fail 'WebKitGTK 4.1 not mapped in desktop process'
	webprocess=$(pgrep -u "$uid" -f 'WebKitWebProcess' | head -n 1)
	[ -n "$webprocess" ] || fail 'no WebKit web process (sandboxed view not running)'
	# The web process runs inside bwrap, under the installer's profile stack.
	echo "web process $webprocess apparmor: $(cat "/proc/$webprocess/attr/current" 2>/dev/null || echo unknown)"
	peers=$(display_peers "$pid")
	echo "display connections of $pid: $peers"
	if [ "$type" = wayland ]; then
		grep -q '^WAYLAND_DISPLAY=' "$root/desktop-env.$type" || fail 'no WAYLAND_DISPLAY'
		grep -q 'libwayland-client.so' "/proc/$pid/maps" || fail 'libwayland-client not mapped'
		[ "$peers" = 'wayland=1 x11=0' ] || fail "expected one native Wayland connection and no X11 (XWayland) connection: $peers"
		backend=wayland
	else
		[ "$peers" = 'wayland=0 x11=1' ] || fail "expected one X11 connection: $peers"
		win=
		tries=0
		while [ "$tries" -lt 40 ]; do
			win=$(in_session "$login" "$pid" /usr/bin/xdotool search --onlyvisible --pid "$pid" --limit 1 2>/dev/null | head -n 1 || :)
			[ -n "$win" ] && break
			tries=$((tries + 1))
			sleep 0.25
		done
		[ -n "$win" ] || fail 'no visible window for desktop pid'
		in_session "$login" "$pid" /usr/bin/xdotool getwindowgeometry --shell "$win" >"$root/geom" || fail 'cannot read window geometry'
		cat "$root/geom"
		width=$(awk -F= '$1=="WIDTH" { print $2 }' "$root/geom")
		height=$(awk -F= '$1=="HEIGHT" { print $2 }' "$root/geom")
		[ "$width" -ge 800 ] && [ "$height" -ge 500 ] && [ "$width" -le 1280 ] && [ "$height" -le 800 ] ||
			fail "unexpected window size ${width}x${height}"
		in_session "$login" "$pid" /usr/bin/xprop -id "$win" WM_NAME WM_CLASS _GTK_THEME_VARIANT _GTK_FRAME_EXTENTS >"$root/props" 2>/dev/null || :
		cat "$root/props"
		grep -qi 'WM_NAME.*antimalware' "$root/props" || fail 'window title is not antimalware'
		grep -q 'WM_CLASS.*"antimalware"' "$root/props" || fail 'WM_CLASS does not match StartupWMClass'
		grep -q '_GTK_THEME_VARIANT.*"dark"' "$root/props" || fail 'window does not request the dark titlebar'
		backend=x11
	fi
	printf 'desktop_pid=%s backend=%s gtk=%s webkit=%s web_process=%s\n' "$pid" "$backend" \
		"$(dpkg-query -W -f='${Version}' libgtk-3-0t64)" "$(dpkg-query -W -f='${Version}' libwebkit2gtk-4.1-0)" "$webprocess"
	echo "PASS native GTK3/WebKitGTK 4.1 window on the GDK $backend backend in the installed GNOME $type session"
}

op_close() {
	login=$1 type=$2
	require_type "$type"
	read -r pid_before invocation <"$root/service.before"
	helper=$(cat "$root/helper.$type")
	# The runner pressed Alt+F4 on the real display: GNOME asks the window
	# to close. Expect the client to exit by itself, not by a signal.
	tries=0
	while desktop_pid "$login" >/dev/null; do
		tries=$((tries + 1))
		[ "$tries" -lt 40 ] || fail 'desktop window did not close on request'
		sleep 0.25
	done
	sleep 1
	[ "$(systemctl show --value -p ActiveState $unit)" = active ] || fail 'service stopped with the window'
	[ "$(systemctl show --value -p InvocationID $unit)" = "$invocation" ] || fail 'service restarted with the window'
	[ "$(systemctl show --value -p MainPID $unit)" = "$pid_before" ] || fail 'agent pid changed with the window'
	[ "$(helper_pids "$login")" = "$helper" ] || fail 'antimalware-session did not survive the window'
	as_user "$login" /usr/bin/antimalware-ctl status --json >/dev/null || fail 'non-root access lost after window closed'
	echo "PASS closing the app left the agent pid=$pid_before and antimalware-session pid=$helper running"
}

op_live() {
	login=$1
	helper=$(cat "$root/helper.x11")
	[ "$(helper_pids "$login")" = "$helper" ] || fail 'helper not running'
	! desktop_pid "$login" >/dev/null || fail 'app still open'
	say 'live notification with the app closed: acknowledge, then the scenario again'
	ctl alerts list --unacked --json | alert_ids >"$root/open-alerts"
	while read -r id; do
		ctl alerts ack "$id" >>"$root/cli/alerts-ack.txt" 2>&1 || fail "alerts ack $id failed"
	done <"$root/open-alerts"
	cat "$root/cli/alerts-ack.txt"
	uid=$(id -u "$login")
	(
		set -f
		# shellcheck disable=SC2046
		exec timeout -k 1 40 setpriv --no-new-privs --bounding-set=-all --clear-groups \
			--reuid "$uid" --regid "$(id -g "$login")" env -i PATH=/usr/bin:/bin LC_ALL=C HOME="/home/$login" \
			$(session_env "$helper") dbus-monitor --session \
			"type='method_call',interface='org.freedesktop.Notifications',member='Notify'"
	) >"$root/notify-monitor.txt" 2>&1 &
	monitor=$!
	sleep 2
	run_fixture
	tries=0
	until grep -q 'Open Antimalware to review' "$root/notify-monitor.txt"; do
		tries=$((tries + 1))
		[ "$tries" -lt 50 ] || { kill "$monitor" 2>/dev/null || :; cat "$root/notify-monitor.txt" >&2; fail 'no live notification'; }
		sleep 0.5
	done
	sleep 0.5
	kill "$monitor" 2>/dev/null || :
	wait "$monitor" 2>/dev/null || :
	grep -E 'member=Notify|string "(Antimalware|[0-9]+ alert)' "$root/notify-monitor.txt" | head -n 6
	[ "$(helper_pids "$login")" = "$helper" ] || fail 'helper changed'
	echo "PASS live notification submitted by antimalware-session pid=$helper with the app closed"
}

op_relogin() {
	login=$1
	read -r pid_before invocation <"$root/service.before"
	helper=$(cat "$root/helper.x11")
	say 'log out of GNOME on Xorg as the user does, then autologin again on native Wayland'
	gdm_session wayland
	in_session "$login" "$helper" gnome-session-quit --logout --no-prompt || fail 'gnome-session-quit failed'
	tries=0
	while kill -0 "$helper" 2>/dev/null; do
		tries=$((tries + 1))
		if [ "$tries" -ge 80 ]; then
			loginctl list-sessions --no-legend
			loginctl show-user "$login" -p State -p Sessions -p Linger || :
			ps -o pid,stat,etimes,cgroup:60,args -u "$login" || :
			fail 'antimalware-session survived logout'
		fi
		sleep 0.5
	done
	echo "helper pid=$helper ended $((tries / 2))s after logout"
	systemctl restart gdm3
	[ -z "$(helper_pids "$login")" ] || [ -n "$(any_graphical_session "$login" || :)" ] ||
		fail 'helper running without a graphical session'
	[ "$(systemctl show --value -p ActiveState $unit)" = active ] &&
		[ "$(systemctl show --value -p MainPID $unit)" = "$pid_before" ] &&
		[ "$(systemctl show --value -p InvocationID $unit)" = "$invocation" ] || fail 'agent disturbed by logout'
	echo "PASS logout ended antimalware-session pid=$helper; agent pid=$pid_before unchanged"
}

op_reconnect() {
	login=$1
	type=wayland
	[ -s "$root/helper.$type" ] || type=x11
	helper=$(cat "$root/helper.$type")
	uid=$(id -u "$login")
	[ "$(helper_pids "$login")" = "$helper" ] || fail 'helper not running'
	say "agent restart: helper pid=$helper reconnects"
	since=$(date +%s)
	systemctl restart $unit
	tries=0
	until [ "$(systemctl show --value -p ActiveState $unit)" = active ] && [ -S /run/antimalware/ctl.sock ]; do
		tries=$((tries + 1))
		[ "$tries" -lt 40 ] || fail 'agent did not come back'
		sleep 0.5
	done
	pid=$(systemctl show --value -p MainPID $unit)
	printf '%s %s\n' "$pid" "$(systemctl show --value -p InvocationID $unit)" >"$root/service.before"
	tries=0
	until timeout -k 1 5 journalctl -b --no-pager -o cat "_UID=$uid" --since "@$since" | grep -q 'antimalware-session: .*reconnecting'; do
		tries=$((tries + 1))
		[ "$tries" -lt 30 ] || fail 'helper did not report reconnecting'
		sleep 0.5
	done
	sleep 4
	timeout -k 1 5 journalctl -b --no-pager -o short-monotonic "_UID=$uid" --since "@$since" | grep -F 'antimalware-session' |
		tee "$root/helper-reconnect.log"
	! grep -qE 'denied|invalid alert stream' "$root/helper-reconnect.log" || fail 'helper failed after reconnect'
	[ "$(helper_pids "$login")" = "$helper" ] || fail 'helper exited on agent restart'
	echo "PASS antimalware-session pid=$helper survived the agent restart (new agent pid=$pid) and reconnected"
	say 'denial: a user without socket access runs the helper on a private bus'
	d=/run/acceptance-denial
	install -d -m 0700 -o 65534 -g 65534 "$d"
	rc=0
	(
		cd /
		exec setpriv --no-new-privs --bounding-set=-all --clear-groups --reuid 65534 --regid 65534 \
			env -i PATH=/usr/bin:/bin LC_ALL=C HOME=/nonexistent XDG_RUNTIME_DIR="$d" \
			timeout -k 1 8 dbus-run-session -- /usr/bin/antimalware-session
	) >"$root/denial.txt" 2>&1 || rc=$?
	rm -rf "$d"
	cat "$root/denial.txt"
	grep -q 'read access to the agent denied' "$root/denial.txt" || fail 'no denial message'
	[ "$rc" = 124 ] || fail "denied helper exited $rc instead of staying up for retry"
	echo 'PASS denied helper says so once and keeps running (stopped by timeout)'
	ctl rules reset "$rule" >"$root/cli/rules-reset.txt" 2>&1 || { cat "$root/cli/rules-reset.txt" >&2; fail 'rules reset failed'; }
	cat "$root/cli/rules-reset.txt"
	ctl status | awk '$1=="rules.overrides" { exit !($2==0) }' || fail 'override still in force'
	ctl actions list >"$root/cli/actions-final.txt" || fail 'actions list failed'
	head -n 12 "$root/cli/actions-final.txt"
	echo 'PASS rules reset; actions list records the changes'
}

op_remove() {
	login=$1
	read -r pid_before invocation <"$root/service.before"
	say 'remove.sh --desktop keeps the service and state'
	sh /usr/lib/antimalware/remove.sh --desktop </dev/null >"$root/remove.log" 2>&1 || { cat "$root/remove.log" >&2; fail 'remove.sh --desktop failed'; }
	sed 's/^/    /' "$root/remove.log"
	for f in /usr/bin/antimalware-desktop /usr/bin/antimalware-session /usr/share/applications/antimalware.desktop \
		/etc/xdg/autostart/antimalware-session.desktop /usr/share/icons/hicolor/scalable/apps/antimalware.svg \
		/usr/lib/antimalware/desktop-access.sh /usr/lib/antimalware/desktop-user "$userns_profile"; do
		[ ! -e "$f" ] || fail "remove.sh --desktop left $f"
	done
	! bwrap_confined || fail 'bwrap AppArmor profile still loaded'
	[ "$(cat "$userns_sysctl")" = 1 ] || fail 'sysctl changed by removal'
	[ -r "$userns_source" ] || fail 'removal touched the apparmor-profiles source'
	read -r _ receipt_mode _ </usr/lib/antimalware/portable.sha256
	[ "$receipt_mode" = cli ] || fail "receipt mode $receipt_mode after desktop removal"
	[ "$(systemctl show --value -p ActiveState $unit)" = active ] &&
		[ "$(systemctl show --value -p MainPID $unit)" = "$pid_before" ] &&
		[ "$(systemctl show --value -p InvocationID $unit)" = "$invocation" ] || fail 'agent disturbed by desktop removal'
	[ -x /usr/bin/antimalware-agent ] && [ -x /usr/bin/antimalware-ctl ] && [ -d /var/lib/antimalware ] || fail 'core install or state removed'
	ctl alerts list | grep -q "$rule" || fail 'stored alerts lost'
	ctl allowlist list | grep -q '/opt/example/demo' || fail 'allowlist lost'
	[ -d /etc/antimalware/rules.d ] && [ -f /etc/antimalware/agent.toml ] || fail 'configuration not retained'
	echo "PASS desktop files and installer-owned AppArmor profile removed; agent pid=$pid_before, alerts and allowlist retained; sysctl 1"
}

# Quiet probe for the runner: an active graphical session of TYPE with GNOME Shell.
op_up() {
	require_type "$2"
	graphical_session "$1" "$2" >/dev/null && pgrep -u "$(id -u "$1")" -x gnome-shell >/dev/null
}

op_collect() {
	login=$1
	echo '--- installed binaries'
	sha256sum /usr/bin/antimalware-agent /usr/bin/antimalware-ctl
	/usr/bin/antimalware-ctl --version || :
	/usr/bin/antimalware-ctl status | head -n 8
	echo '--- installed package versions'
	dpkg-query -W -f='${Package} ${Version}\n' ubuntu-desktop-minimal gnome-shell gnome-session-bin gdm3 mutter xserver-xorg xwayland libgtk-3-0t64 libwebkit2gtk-4.1-0 libjavascriptcoregtk-4.1-0 apparmor apparmor-profiles
	echo '--- os and kernel'
	. /etc/os-release
	echo "$PRETTY_NAME kernel=$(uname -r) systemd=$(systemctl --version | head -n 1 | awk '{print $2}') gdm=$(dpkg-query -W -f='${Version}' gdm3) gnome=$(dpkg-query -W -f='${Version}' gnome-shell)"
	echo '--- session'
	sess=$(any_graphical_session "$login" || :)
	[ -z "$sess" ] || loginctl show-session "$sess" -p Type -p State -p Name -p Seat
	echo '--- service'
	systemctl show $unit -p ActiveState -p UnitFileState -p MainPID -p NRestarts
	echo '--- recent agent journal'
	timeout -k 1 5 journalctl --sync
	timeout -k 1 5 journalctl -b -u $unit --no-pager -n 8
}

case $op in
provision | install | severity | trigger | up | session | cli | confirm | close | live | relogin | reconnect | remove | collect)
	"op_$op" "$@" ;;
*) fail "unknown operation $op" ;;
esac
