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
	*) fail 'usage: capture.sh --check | {1280x800|1024x768} CLIENT [ARG...]' ;;
esac

[ "$(id -u)" != 0 ] || fail 'run as an unprivileged user'
bin=${XVFB_BIN:-/usr/bin}
case $bin in
	*:*|[!/]*) fail 'XVFB_BIN must be one absolute directory' ;;
esac
for tool in Xvfb xvfb-run; do
	[ -x "$bin/$tool" ] || fail "missing $bin/$tool"
done
for tool in xauth mcookie xkbcomp dbus-run-session xdotool ffmpeg timeout; do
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
out=$(mktemp -d /tmp/desktop-capture.XXXXXXXX)
state=$out/state
printf 'Capture directory: %s\n' "$out"
trap 'rm -rf -- "$state"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$state" "$state/home" "$state/runtime"
: >"$state/auth"
# A collision must fail, not fall back to a different or inherited server.
number=$((10000 + $$ % 40000))
cd "$state"
env -i PATH="$bin:$PATH" LANG=C.UTF-8 HOME="$state/home" TMPDIR="$state" \
	XDG_RUNTIME_DIR="$state/runtime" XDG_CONFIG_HOME="$state/config" \
	XDG_DATA_HOME="$state/data" XDG_CACHE_HOME="$state/cache" XDG_STATE_HOME="$state/state" \
	DBUS_SYSTEM_BUS_ADDRESS="unix:path=$state/no-system-bus" \
	GDK_BACKEND=x11 GSETTINGS_BACKEND=memory LIBGL_ALWAYS_SOFTWARE=1 \
	timeout -k 5s 60s "$bin/xvfb-run" -n "$number" -f "$state/auth" -e "$out/xvfb.log" \
	-s "-screen 0 ${size}x24 -dpi 96" \
	dbus-run-session -- sh -eu -s -- "$number" "$size" "$out" "$client" "$@" <<'SESSION'
[ "$DISPLAY" = ":$1" ] && [ "$XAUTHORITY" = "$TMPDIR/auth" ] && [ -s "$XAUTHORITY" ] || exit 1
size=$2
out=$3
shift 3
"$@" </dev/null >"$out/client.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; wait "$pid" || :' EXIT
window=$(timeout 20s xdotool search --sync --onlyvisible --limit 1 --pid "$pid")
xdotool windowmove "$window" 0 0 windowsize "$window" "${size%x*}" "${size#*x}" windowfocus "$window"

capture() {
	sleep 1
	kill -0 "$pid"
	xdotool getwindowgeometry --shell "$window" >"$out/$1.geometry"
	ffmpeg -nostdin -v error -f x11grab -draw_mouse 0 -video_size "$size" -i "$DISPLAY" \
		-frames:v 1 -threads 1 -update 1 "$out/$1.png"
	test -s "$out/$1.png"
}

capture initial
grep -qx "WIDTH=${size%x*}" "$out/initial.geometry"
grep -qx "HEIGHT=${size#*x}" "$out/initial.geometry"
SESSION
