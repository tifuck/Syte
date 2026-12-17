#!/bin/sh
# P5.3.5: real installation, only in a fresh vm-test.sh overlay. See README.md.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
unset CDPATH TAR_OPTIONS GZIP
umask 077
fail() { echo "FAIL $*" >&2; exit 1; }
[ "$#" = 5 ] && [ "$1" = --in-disposable-vm ] ||
	fail 'expected --in-disposable-vm STAGE_SHA ARCHIVE_SHA MANIFEST_SHA SENSOR_SHA'
shift
for hash do
	[ "${#hash}" = 64 ] || fail 'invalid digest length'
	case $hash in *[!0-9a-f]*) fail 'invalid digest' ;; esac
done
stage=$1 archive=$2 manifest=$3 sensor=$4
[ "$(id -u)" = 0 ] || fail 'guest root required'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
[ "$(cat /proc/1/comm)" = systemd ] && grep -Eq '^run\.[[:alnum:]]{6}$' /var/lib/cloud/data/instance-id ||
	fail 'expected a fresh vm-test.sh NoCloud guest'
[ -r /sys/kernel/btf/vmlinux ] && [ "$(getconf CLK_TCK)" = 100 ] || fail 'need BTF and 100 Hz process ticks'
for tool in setpriv timeout tar gzip ldd journalctl systemctl; do
	command -v "$tool" >/dev/null || fail "missing $tool"
done
unit=antimalware-agent.service
bootlink=/etc/systemd/system/multi-user.target.wants/$unit
config=/etc/antimalware/agent.toml
db=/var/lib/antimalware/store.db
receipt=/usr/lib/antimalware/portable.sha256
pack=/usr/share/antimalware/rules
absent() {
	for item do [ ! -e "$item" ] && [ ! -L "$item" ] || fail "unexpected $item"; done
}
no_desktop() {
	absent /usr/bin/antimalware-desktop /usr/bin/antimalware-session \
		/usr/share/applications/antimalware.desktop /etc/xdg/autostart/antimalware-session.desktop \
		/usr/share/icons/hicolor/scalable/apps/antimalware.svg /usr/lib/antimalware/desktop-access.sh \
		/usr/lib/antimalware/desktop-user /usr/lib/systemd/system/$unit.d/50-portable-desktop.conf
}
prop() { timeout -k 1 5 systemctl show --value -p "$1" "$unit"; }
absent /etc/antimalware /var/lib/antimalware /run/antimalware /usr/lib/antimalware "$pack" "$bootlink" \
	/usr/bin/antimalware-agent /usr/bin/antimalware-ctl /usr/lib/systemd/system/$unit
no_desktop
[ "$(prop LoadState)" = not-found ] || fail 'existing service'
group_rc=0
timeout -k 1 5 getent group antimalware >/dev/null || group_rc=$?
[ "$group_rc" = 2 ] || fail 'existing group or failed lookup'

root=$(mktemp -d /tmp/portable-cli.XXXXXXXX)
work=$root/private
fixture=
cleanup() {
	rc=$?
	trap - EXIT
	if [ -n "$fixture" ]; then wait "$fixture" || :; fi
	if [ "$rc" != 0 ]; then
		[ ! -s "$work/status" ] || tail -n 100 "$work/status" >&2
		timeout -k 1 5 journalctl -b -u "$unit" --no-pager -n 30 >&2 || :
	fi
	cd /
	rm -rf "$root"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work"
# Verify private copies, not files that remain writable by the transfer user.
set -- portable-cli.sh exec-sensor-lib.sh live-alert-json LNX-EXEC-0004.sh pack.manifest bundle.tar.gz
install -m 0600 "$@" "$work/"
cd "$work"
sha256sum "$@" >stage.sha256
printf '%s  stage.sha256\n%s  bundle.tar.gz\n' "$stage" "$archive" | sha256sum --strict -c -
cat stage.sha256
. ./exec-sensor-lib.sh
chmod 0700 live-alert-json
install -m 0440 -g 65534 LNX-EXEC-0004.sh "$root/fixture.sh"
chgrp 65534 "$root"
chmod 0710 "$root"
tar -xzf bundle.tar.gz
set -- antimalware-*-linux-*-cli
[ "$#" = 1 ] && [ -d "$1" ] || fail 'expected one CLI bundle'
bundle=$work/$1
(
	cd "$bundle"
	printf '%s  release.manifest\n' "$manifest" | sha256sum --strict -c -
	tail -n +2 release.manifest >"$work/payload"
	sha256sum --strict -c "$work/payload"
)
read -r format version arch offset bytes object <"$bundle/release.manifest"
[ "$format" = portable-v1 ] && [ "$object" = "$sensor" ] || fail 'wrong sensor or format'
sed 's|  install[.]sh$|  usr/lib/antimalware/remove.sh|' payload >installed
pack_sha=$(sha256sum <pack.manifest)
pack_sha=${pack_sha%% *}
grep -qx '#version: 3' pack.manifest || fail 'expected v3 pack'
printf '%s  %s%s/pack.manifest\n' "$pack_sha" "$bundle" "$pack" | sha256sum --strict -c -
grep -qx 'response: \[\]' "$bundle$pack/behavior/execution/LNX-EXEC-0004.yaml" || fail 'expected no actions'

install_cli() (cd "$bundle" && timeout -k 5 90 sh ./install.sh --cli --sha256 "$manifest")
ctl() { timeout -k 1 3 /usr/bin/antimalware-ctl "$@"; }
json() { timeout -k 1 3 ./live-alert-json "$@"; }
value() { awk -v key="$1" '$1 == key {print $2}' status; }
health() {
	process_status status || fail 'sensor coverage or loss'
	awk -v stored="$1" -v version="$version" '
		/^agent version / { agent=$3 }
		{ c[$1]=$2 }
		function check(k,v) { if (!(k in c) || c[k]!=v) { print k, "expected", v, "got", c[k]; bad=1 } }
		END {
			check("rules.pack.default.version",3); check("rules.loaded",1)
			check("sensor.process.built_in",1); check("alerts.store_available",1)
			check("alerts.raised",stored); check("alerts.stored",stored); check("control.clients",1)
			n=split("rules.pack_refusals rules.local_skipped rules.overrides control.subscribers " \
				"alerts.published alerts.failed alerts.store_failed alerts.store_refused control.panics", zero)
			for(i=1;i<=n;i++) check(zero[i],0)
			exit (bad || agent!=version)
		}' status || fail 'agent, rules, clients or store health'
}
ready() {
	no_desktop
	(cd / && sha256sum --strict -c "$work/installed")
	printf '%s  %s/pack.manifest\n' "$pack_sha" "$pack" | sha256sum --strict -c -
	[ "$(prop ActiveState)" = active ] && [ "$(prop UnitFileState)" = enabled ] &&
		[ -L "$bootlink" ] && [ -S /run/antimalware/ctl.sock ] || fail 'service not enabled and running'
	pid=$(prop MainPID)
	[ "$(readlink "/proc/$pid/exe")" = /usr/bin/antimalware-agent ] || fail 'wrong agent'
	invocation=$(prop InvocationID)
	[ -n "$invocation" ] || fail 'missing systemd invocation'
	# READY=1 can precede sensor attachment after a systemctl restart.
	tries=0
	while :; do
		ctl status >status
		if [ "$(value sensor.process.attached)" = 1 ] && [ "$(value sensor.process.fork.attached)" = 1 ] &&
			[ "$(value sensor.process.exit.attached)" = 1 ]; then break; fi
		tries=$((tries + 1))
		[ "$tries" -lt 20 ] || fail 'sensor attach timeout'
		sleep 0.5
	done
	health 0
	host=$(awk '/^host id / {print $3}' status)
	boot=$(awk '/^boot id / {print $3}' status)
	[ -n "$host" ] && [ -n "$boot" ] || fail 'missing agent identity'
	timeout -k 1 5 journalctl --sync
	timeout -k 1 5 journalctl -b --no-pager -o cat -n 100 "_SYSTEMD_INVOCATION_ID=$invocation" >journal
	grep -F "process sensor: exec-sensor object sha256 $sensor" journal || fail 'wrong running object'
	grep -F "rules loaded: pack default version 3 (manifest SHA-256 $pack_sha, 1 rules), 0 local rules, 0 overrides, 0 local files skipped" journal || fail 'wrong active pack'
	[ "$(prop InvocationID)" = "$invocation" ] && [ "$(prop NRestarts)" = 0 ] || fail 'unexpected restart'
	echo "PASS $1: enabled, active pid=$pid boot=$boot, hooks and store healthy"
}

install_cli
ready install
for bin in /usr/bin/antimalware-agent /usr/bin/antimalware-ctl; do
	timeout -k 1 5 ldd "$bin" >libs 2>&1 || fail "ldd $bin"
	cat libs
	if grep -Ei 'not found|lib(gtk|gdk|webkit|javascriptcoregtk|adwaita|qt[0-9]|x11|wayland)' libs; then
		fail "GUI or unresolved dependency: $bin"
	fi
done
first_host=$host
first_boot=$boot
first_run=$invocation
# Between the two status snapshots the only client must be the second status itself.
accepted=$(value control.accepted)
case $accepted in ''|*[!0-9]*) fail 'missing connection count' ;; esac
(
	cd /
	exec timeout -k 1 15 setpriv --reuid=65534 --regid=65534 --clear-groups sh "$root/fixture.sh" --in-disposable-vm
) >A.report &
fixture=$!
tries=0
while [ ! -s A.report ]; do
	tries=$((tries + 1))
	[ "$tries" -lt 50 ] || fail 'fixture timeout'
	sleep 0.1
done
json observe A "$host" "$boot" >A.proc
wait "$fixture" || fail 'fixture failed'
fixture=
ctl status >status
health 1
[ "$(value control.accepted)" = "$((accepted + 1))" ] && [ "$(prop InvocationID)" = "$first_run" ] ||
	fail 'another client connected or service restarted'
ctl alerts list --json >A.list
json id A >A.id
read -r id cursor <A.id
ctl alerts show "$id" --json >A.show
json check A
echo "PASS stored $id at $cursor without an open client"

retained() { stat -c '%d:%i:%u:%a' "$config" "$db"; grep '^antimalware:' /etc/group; }
retained >before
recheck() {
	ready "$1"
	[ "$host" = "$first_host" ] && [ "$boot" != "$first_boot" ] && [ "$invocation" != "$first_run" ] ||
		fail 'wrong identity after restart'
	ctl alerts show "$id" --json >again.show
	[ "$(sha256sum <A.show)" = "$(sha256sum <again.show)" ] || fail 'stored evidence changed'
}
timeout -k 5 55 systemctl restart "$unit"
recheck restart
second_boot=$boot
install_cli
recheck reinstall
[ "$boot" != "$second_boot" ] || fail 'reinstall did not start a new agent'
[ -s "$receipt" ] || fail 'receipt missing'
timeout -k 5 45 sh /usr/lib/antimalware/remove.sh --all
[ "$(prop LoadState)" = not-found ] && [ "$(prop ActiveState)" = inactive ] || fail 'unit still present'
absent "$bootlink" "$receipt" /run/antimalware /usr/lib/antimalware/portable-retry.sha256 \
	"$bootlink.portable-old" "$bootlink.portable-new" "$receipt.portable-old" "$receipt.portable-new"
no_desktop
while read -r digest path; do
	if [ "/$path" = "$config" ]; then
		printf '%s  %s\n' "$digest" "$config" | sha256sum --strict -c -
	else
		absent "/$path"
	fi
	case /$path in
		"$pack"/*) side=$pack.${path##*/} ;;
		*) side=/$path ;;
	esac
	absent "$side.portable-new" "$side.portable-old"
done <installed
retained >after
[ -s "$db" ] && [ "$(sha256sum <before)" = "$(sha256sum <after)" ] || fail 'configuration, group or store lost'
echo 'PASS restart and same-bundle reinstall preserved evidence; removed CLI and service, retained configuration, group and database'
