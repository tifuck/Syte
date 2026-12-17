#!/bin/sh
# Installed Ubuntu graphical desktop acceptance. Runs ONLY as root inside a
# disposable KVM guest created by tests/desktop/installation.sh. See README.md.
#
# operations (called by installation.sh):
#   sh guest.sh provision
#   sh guest.sh install STAGE_SHA ARCHIVE_SHA MANIFEST_SHA SENSOR_SHA LOGIN
#   sh guest.sh confirm LOGIN
#   sh guest.sh trigger STAGE_SHA LOGIN
#   sh guest.sh close LOGIN
#   sh guest.sh collect LOGIN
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
mkdir -m 0700 -p "$root"
[ "$(stat -c '%u:%g:%a' "$root")" = 0:0:700 ] || fail 'guest workdir not private'
# /root itself is root-only, so the one scenario script the nobody fixture
# runner executes lives in its own root-owned, nobody-traversable directory
# on the disposable /run tmpfs.
fixdir=/run/desktop-acceptance-fixture
trap 'exit 1' HUP INT TERM
# The disposable test account cloud-init created for this run.
tester_home=$(getent passwd tester | cut -d: -f6)
[ -n "$tester_home" ] || fail 'missing test account'
work=$tester_home/stage

user_uid() { id -u "$1"; }
user_gid() { id -g "$1"; }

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

# The test transport is itself a logind session for the same account; the
# graphical session is the active X11 one on the virtual seat.
x11_session() {
	for id in $(loginctl list-sessions --no-legend | awk -v u="$1" '$3 == u { print $1 }'); do
		if [ "$(loginctl show-session "$id" -p Type --value)" = x11 ] &&
			[ "$(loginctl show-session "$id" -p State --value)" = active ]; then
			printf '%s\n' "$id"
			return 0
		fi
	done
	return 1
}

session_type() {
	login=$1
	sess=$(x11_session "$login") || fail 'no active X11 logind session for desktop user'
	loginctl show-session "$sess" -p Id -p Type -p State -p Name -p Seat -p Display
}

require_digests() {
	for hash do
		case $hash in '' | *[!0-9a-f]*) fail 'invalid digest' ;; esac
		[ "${#hash}" = 64 ] || fail 'invalid digest length'
	done
}

stage_dir() {
	[ -d "$work" ] || fail 'missing stage directory'
	cd "$work"
}

op_provision() {
	say 'install minimal Ubuntu desktop and runtime prerequisites from signed archive'
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -q >"$root/apt-update.log" 2>&1 || { tail -n 40 "$root/apt-update.log" >&2; fail 'apt update failed'; }
	t0=$(date +%s)
	apt-get install -y --no-install-recommends ubuntu-desktop-minimal libgtk-3-0t64 libwebkit2gtk-4.1-0 \
		libjavascriptcoregtk-4.1-0 acl policykit-1 pkexec polkitd xdotool x11-utils xserver-xorg binutils \
		apparmor apparmor-profiles \
		>"$root/apt-install.log" 2>&1 || { tail -n 60 "$root/apt-install.log" >&2; fail 'apt install failed'; }
	say "apt install completed in $(( $(date +%s) - t0 ))s"
	# Every installed package was authenticated by dpkg against the signed
	# Ubuntu archive metadata. Record versions and archive origins.
	dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' \
		ubuntu-desktop-minimal gnome-shell gnome-session-bin ubuntu-session gdm3 mutter xwayland xserver-xorg binutils \
		libgtk-3-0t64 libwebkit2gtk-4.1-0 libjavascriptcoregtk-4.1-0 acl policykit-1 polkitd pkexec xdotool x11-utils \
		apparmor apparmor-profiles \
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
	# GDM starts the ephemeral test account in the stock Ubuntu Xorg session.
	install -d -m 0755 /etc/gdm3
	cat >/etc/gdm3/custom.conf <<'EOF'
[daemon]
WaylandEnable=false
AutomaticLoginEnable=true
AutomaticLogin=tester
EOF
	install -d -m 0755 /var/lib/AccountsService/users
	cat >/var/lib/AccountsService/users/tester <<'EOF'
[User]
Session=ubuntu-xorg
XSession=ubuntu-xorg
SystemAccount=false
EOF
	chmod 0600 /var/lib/AccountsService/users/tester
	# No update notifier, initial-setup or tour on first login of the
	# ephemeral account.
	for f in gnome-initial-setup-first-login gnome-tour update-notifier; do
		cat >"/etc/xdg/autostart/zz-acceptance-$f.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Acceptance disabled $f
Hidden=true
EOF
	done
	install -d -m 0700 -o tester -g tester "$tester_home/.config"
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
	dconf update || fail 'dconf update failed'
	systemctl set-default graphical.target
	# Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor
	# (kernel.apparmor_restrict_unprivileged_userns=1). WebKitGTK's enabled
	# sandbox runs /usr/bin/bwrap, which has no profile by default, so its
	# web process cannot start on a stock guest. Enable the signed
	# Ubuntu-provided bwrap-userns-restrict profile; system-wide userns
	# restriction stays on.
	say "apparmor userns restriction=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo unknown)"
	[ -e /etc/apparmor.d/bwrap ] && fail 'unexpected pre-existing bwrap AppArmor profile'
	profile=/usr/share/apparmor/extra-profiles/bwrap-userns-restrict
	[ -r "$profile" ] || fail 'missing signed Ubuntu bwrap-userns-restrict profile'
	install -m 0644 "$profile" /etc/apparmor.d/bwrap-userns-restrict
	apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict || fail 'could not load bwrap AppArmor profile'
	grep -q '^bwrap \| bwrap (' /sys/kernel/security/apparmor/profiles || fail 'bwrap AppArmor profile not active'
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
	unit=antimalware-agent.service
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
	unit=antimalware-agent.service
	bootlink=/etc/systemd/system/multi-user.target.wants/$unit
	say 'install the guarded desktop bundle as root inside the guest'
	t0=$(date +%s)
	( cd "$bundle" && timeout -k 5 120 sh ./install.sh --desktop --user "$login" --sha256 "$manifest" ) \
		>"$root/install.log" 2>&1 || { tail -n 40 "$root/install.log" >&2; fail 'install.sh failed'; }
	sed 's/^/    /' "$root/install.log"
	say "install completed in $(( $(date +%s) - t0 ))s"
	for f in /usr/bin/antimalware-agent /usr/bin/antimalware-ctl /usr/bin/antimalware-desktop \
		/usr/bin/antimalware-session /usr/lib/antimalware/remove.sh /usr/share/antimalware/rules/pack.manifest; do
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
	# Guarded facts from the running service.
	invocation=$(systemctl show --value -p InvocationID $unit)
	[ -n "$invocation" ] || fail 'missing invocation'
	tries=0
	while :; do
		ctl_status=$(env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/antimalware-ctl status) || fail 'root ctl status failed'
		if printf '%s\n' "$ctl_status" | awk '$1=="sensor.process.attached" && $2==1 {a=1} $1=="sensor.process.fork.attached" && $2==1 {f=1} $1=="sensor.process.exit.attached" && $2==1 {e=1} END { exit !(a&&f&&e) }'; then break; fi
		tries=$((tries + 1))
		[ "$tries" -lt 20 ] || fail 'sensor attach timeout'
		sleep 0.5
	done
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
	echo "PASS service enabled active pid=$pid invocation=$invocation object and pack verified"
	printf '%s %s\n' "$pid" "$invocation" >"$root/service.before"

	# Already logged-in desktop session: first access with no relogin, no new
	# supplementary groups, no capabilities. The installing shell predates
	# group creation, so the numeric ACL is what makes this work.
	session_type "$login"
	[ -S /run/antimalware/ctl.sock ] || fail 'socket missing'
	getfacl -p -n /run/antimalware/ctl.sock >"$root/acl"
	cat "$root/acl"
	grep -q "user:$uid:rw-" "$root/acl" || fail 'missing numeric user ACL'
	as_user "$login" /usr/bin/antimalware-ctl status --json >"$root/status-first.json" || fail 'non-root status --json failed before relogin'
	as_user "$login" /usr/bin/antimalware-ctl alerts list --limit 1 --json >"$root/alerts-first.json" || fail 'non-root alerts list failed before relogin'
	as_user "$login" /usr/bin/antimalware-ctl processes --json >"$root/processes-first.json" || fail 'non-root processes failed before relogin'
	grep -q '"agent_version"' "$root/status-first.json" || fail 'status json lacks agent_version'
	head -c 300 "$root/status-first.json"; echo
	rc=0
	timeout -k 1 10 setpriv --no-new-privs --bounding-set=-all --clear-groups --reuid 65534 --regid 65534 \
		env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/antimalware-ctl status --json >"$root/status-nobody.out" 2>&1 || rc=$?
	[ "$rc" != 0 ] || fail 'nobody read the control socket'
	echo "PASS first non-root CLI access before relogin; nobody refused (exit $rc)"
	# The installed binary must refuse to start elevated.
	rc=0
	timeout -k 1 10 /usr/bin/antimalware-desktop >"$root/root-desktop.out" 2>&1 || rc=$?
	[ "$rc" != 0 ] && grep -q 'ordinary user' "$root/root-desktop.out" || fail 'desktop binary started as root'
	[ "$(systemctl show --value -p ActiveState $unit)" = active ] || fail 'service disturbed'
	echo 'PASS root desktop launch refused; service active'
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

op_confirm() {
	login=$1
	uid=$(id -u "$login")
	pid=$(desktop_pid "$login") || fail 'antimalware-desktop not running for the desktop user'
	[ "$(readlink /proc/$pid/exe)" = /usr/bin/antimalware-desktop ] || fail 'unexpected desktop exe'
	tr '\0' '\n' </proc/"$pid"/environ >"$root/desktop-env"
	disp=$(sed -n 's/^DISPLAY=//p' "$root/desktop-env")
	auth=$(sed -n 's/^XAUTHORITY=//p' "$root/desktop-env")
	rd=$(sed -n 's/^XDG_RUNTIME_DIR=//p' "$root/desktop-env")
	[ -n "$disp" ] && [ -n "$rd" ] || fail 'desktop process lacks session display'
	as_session() {
		rc=0
		timeout -k 1 20 setpriv --no-new-privs --bounding-set=-all --clear-groups \
			--reuid "$uid" --regid "$(id -g "$login")" \
			env -i PATH=/usr/bin:/bin LC_ALL=C HOME="/home/$login" DISPLAY="$disp" \
			${auth:+XAUTHORITY="$auth"} XDG_RUNTIME_DIR="$rd" "$@" || rc=$?
		[ "$rc" != 124 ] && [ "$rc" != 137 ] || fail "session command timed out: $1"
		return "$rc"
	}
	# Ask the X server for the visible window owned by the desktop process.
	# GNOME on Xorg reparents it under a window-manager frame, so search all
	# depths. Bounded polling; no blocking --sync.
	win=
	tries=0
	while [ "$tries" -lt 40 ]; do
		win=$(as_session /usr/bin/xdotool search --onlyvisible --pid "$pid" --limit 1 2>/dev/null | head -n 1 || :)
		[ -n "$win" ] && break
		tries=$((tries + 1))
		sleep 0.25
	done
	[ -n "$win" ] || fail 'no visible window for desktop pid'
	as_session /usr/bin/xdotool getwindowgeometry --shell "$win" >"$root/geom" || fail 'cannot read window geometry'
	cat "$root/geom"
	width=$(awk -F= '$1=="WIDTH" { print $2 }' "$root/geom")
	height=$(awk -F= '$1=="HEIGHT" { print $2 }' "$root/geom")
	# GTK asks for 1280x800; GNOME's work area on the 1280x800 virtual
	# display placed and sized the decorated window to fit.
	[ "$width" -ge 800 ] && [ "$height" -ge 500 ] && [ "$width" -le 1280 ] && [ "$height" -le 800 ] ||
		fail "unexpected window size ${width}x${height}"
	as_session /usr/bin/xprop -id "$win" WM_NAME _NET_WM_NAME >"$root/props" 2>/dev/null || :
	cat "$root/props"
	grep -qi 'antimalware' "$root/props" || fail 'window title is not antimalware'
	# The window is a real GTK/WebKit client linked to the installed runtime;
	# native backend is GTK's X11 backend because DISPLAY is set and
	# GDK_BACKEND is unset in the session.
	backend=$(sed -n 's/^GDK_BACKEND=//p' "$root/desktop-env")
	grep -q 'libgtk-3.so.0' /proc/"$pid"/maps || fail 'GTK3 not mapped in desktop process'
	grep -q 'libwebkit2gtk-4.1.so.0' /proc/"$pid"/maps || fail 'WebKitGTK 4.1 not mapped in desktop process'
	webprocess=$(pgrep -u "$uid" -f 'WebKitWebProcess' | head -n 1)
	[ -n "$webprocess" ] || fail 'no WebKit web process (sandboxed view not running)'
	[ "$(tr '\0' ' ' </proc/"$webprocess"/cmdline)" != '' ] || fail 'empty web process cmdline'
	tr '\0' '\n' </proc/"$webprocess"/cmdline | grep -q 'WebKitWebProcess' || fail 'unexpected web process'
	printf 'desktop_pid=%s display=%s gdk_backend_env=%s gtk=%s webkit=%s web_process=%s window=%s size=%sx%s\n' \
		"$pid" "$disp" "${backend:-default-x11}" \
		"$(dpkg-query -W -f='${Version}' libgtk-3-0t64)" \
		"$(dpkg-query -W -f='${Version}' libwebkit2gtk-4.1-0)" \
		"$webprocess" "$win" "$width" "$height"
	echo "PASS native GTK3/WebKitGTK 4.1 window mapped in the installed GNOME X11 session"
}

op_trigger() {
	stage_sha=$1 login=$2
	require_digests "$stage_sha"
	stage_dir
	[ -r /usr/lib/antimalware/portable.sha256 ] || fail 'not installed'
	say 'raise a real scenario alert (existing EOF-only fixture as nobody)'
	[ -f "$fixdir/fixture.sh" ] && [ ! -L "$fixdir/fixture.sh" ] &&
		[ "$(stat -c '%u:%g:%a:%h' "$fixdir/fixture.sh")" = 0:65534:440:1 ] ||
		fail 'unexpected fixture script'
	(
		cd /
		exec timeout -k 1 15 setpriv --reuid=65534 --regid=65534 --clear-groups sh "$fixdir/fixture.sh" --in-disposable-vm
	) >"$root/fixture.log" 2>&1 || { cat "$root/fixture.log" >&2; fail 'scenario fixture failed'; }
	tries=0
	alert_id=
	while [ "$tries" -lt 40 ]; do
		tries=$((tries + 1))
		timeout -k 1 5 /usr/bin/antimalware-ctl alerts list --limit 10 --json >"$root/alerts.json" || fail 'alerts list failed'
		alert_id=$(tr ',' '\n' <"$root/alerts.json" | sed -n 's/.*"boot_id":"\([0-9a-f-]*\)"*.*/\1/p' | head -n 1)
		evid=$(tr ',' '\n' <"$root/alerts.json" | sed -n 's/.*"event_id":"\([0-9][0-9]*\)".*/\1/p' | head -n 1)
		[ -n "$alert_id" ] && [ -n "$evid" ] && alert_id="$alert_id/$evid"
		if [ -n "$alert_id" ] && grep -q 'LNX-EXEC-0004' "$root/alerts.json"; then break; fi
		alert_id=
		sleep 0.5
	done
	[ -n "$alert_id" ] || fail 'scenario alert not stored'
	echo "stored alert: $alert_id"
	as_user "$login" /usr/bin/antimalware-ctl alerts show "$alert_id" --json >"$root/alert-show.json" || fail 'non-root alerts show failed'
	grep -q 'LNX-EXEC-0004' "$root/alert-show.json" || fail 'alert show lacks rule'
	timeout -k 1 5 /usr/bin/antimalware-ctl status >"$root/status-after"
	awk '$1=="alerts.stored" { print "alerts.stored="$2 } $1=="alerts.raised" { print "alerts.raised="$2 } $1=="sensor.process.sent" { print "sensor.process.sent="$2 }' "$root/status-after"
	echo "PASS real scenario alert stored and readable by the non-root user"
}

op_close() {
	login=$1
	unit=antimalware-agent.service
	uid=$(id -u "$login")
	read -r pid_before invocation <"$root/service.before"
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
	as_user "$login" /usr/bin/antimalware-ctl status --json >/dev/null || fail 'non-root access lost after window closed'
	echo "PASS closing the app left the agent active pid=$pid_before invocation=$invocation and non-root reads working"
}

op_collect() {
	login=$1
	unit=antimalware-agent.service
	echo '--- installed binaries'
	sha256sum /usr/bin/antimalware-agent /usr/bin/antimalware-ctl /usr/bin/antimalware-desktop /usr/bin/antimalware-session
	/usr/bin/antimalware-ctl --version || :
	/usr/bin/antimalware-ctl status | head -n 8
	echo '--- installed package versions'
	dpkg-query -W -f='${Package} ${Version}\n' ubuntu-desktop-minimal gnome-shell gnome-session-bin gdm3 mutter xserver-xorg xwayland libgtk-3-0t64 libwebkit2gtk-4.1-0 libjavascriptcoregtk-4.1-0
	echo '--- os and kernel'
	. /etc/os-release
	echo "$PRETTY_NAME kernel=$(uname -r) systemd=$(systemctl --version | head -n 1 | awk '{print $2}') gdm=$(dpkg-query -W -f='${Version}' gdm3) gnome=$(dpkg-query -W -f='${Version}' gnome-shell)"
	echo '--- session'
	uid=$(id -u "$login")
	sess=$(x11_session "$login")
	loginctl show-session "$sess" -p Type -p State -p Name -p Seat -p Display
	dpid=$(desktop_pid "$login" || :)
	if [ -n "$dpid" ]; then
		echo "uid=$uid groups=$(id -nG "$login") desktop_caps=$(awk '/^CapEff:/ { print $2 }' /proc/$dpid/status)"
		ps -o pid,user,comm,args -p "$dpid"
	fi
	echo '--- service'
	systemctl show $unit -p ActiveState -p UnitFileState -p MainPID -p NRestarts
	echo '--- session output of the client (if any)'
	echo '--- recent agent journal'
	timeout -k 1 5 journalctl --sync
	timeout -k 1 5 journalctl -b -u $unit --no-pager -n 8
}

case $op in
provision|install|confirm|trigger|close|collect) "op_$op" "$@" ;;
*) fail "unknown operation $op" ;;
esac
