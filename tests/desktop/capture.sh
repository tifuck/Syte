#!/bin/sh
# Capture the native desktop client on a fresh Ubuntu Xvfb screen.
set -eu
umask 077
PATH=/usr/bin:/bin
export PATH

fail() {
	printf '%s\n' "$*" >&2
	exit 1
}

case ${1-} in
	--check) [ "$#" -eq 1 ] || fail 'usage: capture.sh --check' ;;
	1280x800|1024x768)
		[ "$#" -ge 2 ] && [ -f "$2" ] && [ -x "$2" ] || fail 'expected a client executable'
		;;
	*) fail 'usage: capture.sh --check | {1280x800|1024x768} CLIENT [ACTION...]' ;;
esac

[ "$(id -u)" != 0 ] || fail 'run as an unprivileged user'
bin=${XVFB_BIN:-/usr/bin}
case $bin in
	*:*|[!/]*) fail 'XVFB_BIN must be one absolute directory' ;;
esac
for tool in Xvfb xvfb-run; do
	[ -x "$bin/$tool" ] || fail "missing $bin/$tool"
done
for tool in xauth mcookie xkbcomp dbus-run-session xdotool ffmpeg timeout setsid pkill pgrep; do
	command -v "$tool" >/dev/null || fail "missing $tool"
done
env -i /usr/bin/ffmpeg -hide_banner -devices 2>&1 | grep -q 'x11grab' || fail 'FFmpeg lacks x11grab'
for lib in libgtk-3.so.0 libwebkit2gtk-4.1.so.0; do
	/sbin/ldconfig -p | grep -Fq "$lib " || fail "missing $lib"
done
[ "$1" != --check ] || exit 0

size=$1
client=$(realpath -- "$2")
shift 2
[ "${client##*/}" = antimalware-desktop ] || fail 'expected antimalware-desktop'
[ "$#" -le 12 ] || fail 'too many actions'
for action do
	case $action in
		search|Escape|Tab|Return|Up|Down|Left|Right) ;;
		click:*:*)
			x=${action#click:}; x=${x%:*}; y=${action##*:}
			case $x:$y in *[!0-9:]*|:*|*:|*:*:*) fail 'expected click:X:Y' ;; esac
			[ "$x" -lt "${size%x*}" ] && [ "$y" -lt "${size#*x}" ] || fail 'click outside screen'
			;;
		*) fail 'unknown action' ;;
	esac
done
# env -i does not close inherited descriptors. Redirect 0..2; refuse other sockets.
for fd in /proc/$$/fd/*; do
	case ${fd##*/} in 0|1|2) continue ;; esac
	[ ! -S "$fd" ] || fail 'unexpected inherited socket'
done
out=$(mktemp -d /tmp/desktop-capture.XXXXXXXX)
state=$out/state
printf 'Capture directory: %s\n' "$out"
cleanup() {
	status=$?
	trap - EXIT
	trap '' HUP INT TERM
	if [ -n "${session:-}" ]; then
		# Include helpers in other process groups, but only in our new session.
		tries=0
		while :; do
			pgrep -s "$session" >/dev/null || {
				[ "$?" -eq 1 ] || fail 'cannot verify session cleanup'
				kill -0 "$session" 2>/dev/null || break
			}
			[ "$tries" -lt 40 ] || fail "session $session still running; retained $state"
			signal=TERM
			[ "$tries" -lt 20 ] || signal=KILL
			pkill "-$signal" -s "$session" || :
			tries=$((tries + 1))
			sleep 0.1
		done
		printf 'Session %s ended\n' "$session" >>"$out/session.log"
	fi
	rm -rf -- "$state"
	exit "$status"
}
session=
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$state" "$state/home" "$state/runtime"
: >"$state/auth"
# A collision must fail, not fall back to a different or inherited server.
number=$((10000 + $$ % 40000))
cd "$state"
# With job control off the background child is not a group leader: setsid
# execs in place and its private session ID is $!. Cover the launch race.
set +m
aborted=0
trap 'aborted=1' HUP INT TERM
env -i PATH="$bin:$PATH" LANG=C.UTF-8 HOME="$state/home" TMPDIR="$state" \
	XDG_RUNTIME_DIR="$state/runtime" XDG_CONFIG_HOME="$state/config" \
	XDG_DATA_HOME="$state/data" XDG_CACHE_HOME="$state/cache" XDG_STATE_HOME="$state/state" \
	DBUS_SYSTEM_BUS_ADDRESS="unix:path=$state/no-system-bus" \
	GDK_BACKEND=x11 GSETTINGS_BACKEND=memory LIBGL_ALWAYS_SOFTWARE=1 \
	setsid timeout -k 5s 60s "$bin/xvfb-run" -n "$number" -f "$state/auth" -e "$out/xvfb.log" \
	-s "-screen 0 ${size}x24 -dpi 96" \
	dbus-run-session -- sh -eu -s -- "$number" "$size" "$out" "$client" "$@" >"$out/session.log" 2>&1 <<'SESSION' &
PATH=/usr/bin:/bin
[ "$DISPLAY" = ":$1" ] && [ "$XAUTHORITY" = "$TMPDIR/auth" ] && [ -s "$XAUTHORITY" ] || exit 1
read -r server <"/tmp/.X$1-lock"
read -r session <"$TMPDIR/session"
printf 'Session %s, display %s\n' "$session" "$DISPLAY"
pgrep -s "$session" -x Xvfb | grep -Fxq -- "$server"
size=$2
out=$3
client=$4
shift 4
[ "$(xdotool getdisplaygeometry)" = "${size%x*} ${size#*x}" ]
"$client" </dev/null >"$out/client.log" 2>&1 &
pid=$!
window=$(timeout 20s xdotool search --sync --onlyvisible --maxdepth 1 --limit 1 --pid "$pid")
xdotool windowmove "$window" 0 0 windowsize "$window" "${size%x*}" "${size#*x}" windowfocus "$window"

geometry() {
	kill -0 "$pid" || return 1
	xdotool search --onlyvisible --maxdepth 1 --pid "$pid" | grep -Fxq "$window" || return 1
	xdotool getwindowgeometry --shell "$window" >geometry || return 1
	for field in X=0 Y=0 WIDTH="${size%x*}" HEIGHT="${size#*x}" SCREEN=0; do
		grep -Fxq "$field" geometry || return 1
	done
}

# Judge the same frame we save. Ignore window edges and require interior
# contrast plus a visible response to input, not just a mapped GTK window.
: >previous
: >baseline
capture() {
	printf 'Waiting for %s\n' "$1"
	tries=0
	while [ "$tries" -lt 30 ]; do
		tries=$((tries + 1))
		if geometry; then
			ffmpeg -nostdin -v error -y -filter_threads 1 -probesize 32 -f x11grab -draw_mouse 0 \
				-video_size "$size" -i "$DISPLAY" -frames:v 1 -threads 1 -f rawvideo -pix_fmt bgr0 frame \
				-vf 'crop=iw-48:ih-96,scale=128:80:flags=area,format=gray' -frames:v 1 -threads 1 -f rawvideo sample
			od -An -v -tu1 sample >current
			if awk -v change="$2" -v stage="$1" '
				FILENAME == ARGV[1] { for (i=1; i<=NF; i++) old[++n]=$i; next }
				FILENAME == ARGV[2] { for (i=1; i<=NF; i++) start[++b]=$i; next }
				{ for (i=1; i<=NF; i++) {
					if ($i < 32) dark++
					if ($i > 55) light++
					d=$i-old[++k]; if (d > 3 || d < -3) changed++
					d=$i-start[k]; if (d > 3 || d < -3) from_start++
				} }
				END {
					# A fading scrollbar can change enough pixels while search is still open.
					if (stage == "dismissed" && (b != k || from_start >= changed)) exit 1
					exit !(k == 10240 && dark >= 100 && light >= 20 && (!n || changed >= change))
				}
			' previous baseline current && geometry; then
				ffmpeg -nostdin -v error -filter_threads 1 -f rawvideo -video_size "$size" \
					-pixel_format bgr0 -i frame -frames:v 1 -threads 1 -update 1 frame.png
				test -s frame.png
				mv current previous
				mv geometry "$out/$1.geometry"
				mv frame.png "$out/$1.png"
				return
			fi
		fi
		sleep 0.15
	done
	printf 'No visible paint or wrong geometry: %s\n' "$1" >&2
	exit 1
}

capture initial 0
cp previous baseline
# A non-uniform but frozen splash must not pass as a working WebView.
xdotool key ctrl+k
capture search 32
xdotool key Escape
capture dismissed 32
index=0
for action do
	case $action in
		search) xdotool key ctrl+k ;;
		click:*) point=${action#click:}; xdotool mousemove --window "$window" "${point%:*}" "${point#*:}" click 1 ;;
		*) xdotool key "$action" ;;
	esac
	index=$((index + 1))
	capture "$(printf '%02d-%s' "$index" "${action%%:*}")" 1
done
SESSION
session=$!
trap 'exit 1' HUP INT TERM
[ "$aborted" -eq 0 ] || exit 1
printf '%s\n' "$session" >"$state/session"
wait "$session"
test -s "$out/dismissed.png"
