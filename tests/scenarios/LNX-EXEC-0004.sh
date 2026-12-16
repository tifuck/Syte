#!/bin/sh
# T1059.004: a direct Bash invocation, with no script content.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-EXEC-0004.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(id -u)" -gt 0 ] || { echo 'run as an unprivileged guest user' >&2; exit 1; }

umask 077
dir=$(mktemp -d /dev/shm/job.XXXXXXXX)
fifo=$dir/input.sh
cleanup() {
	rm -f "$fifo"
	rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkfifo -m 600 "$fifo"

# Bound the whole process group, including either side of a blocked open.
timeout -k 1 10 sh -eu -c '
	fifo=$1
	env -i /usr/bin/bash "$fifo" </dev/null &
	pid=$!
	stop_reader() {
		kill "$pid" 2>/dev/null || :
		wait "$pid" 2>/dev/null || :
	}
	trap stop_reader EXIT
	until [ "$(readlink "/proc/$pid/exe")" = /usr/bin/bash ]; do
		kill -0 "$pid"
		sleep 0.1
	done
	printf "pid=%s fifo=%s\n" "$pid" "$fifo"
	sleep 2
	# Opening and immediately closing the writer delivers only EOF.
	: >"$fifo"
	wait "$pid"
	trap - EXIT
' sh "$fifo"
