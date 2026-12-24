#!/bin/sh
# No technique: a copy of the system's own sleep, run twice from a new path.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-EXEC-0009.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(id -u)" -gt 0 ] || { echo 'run as an unprivileged guest user' >&2; exit 1; }

umask 077
dir=$(mktemp -d /var/tmp/job.XXXXXXXX)
# A multi-call coreutils selects the program by this name.
program=$dir/sleep
cleanup() {
	rm -f "$program"
	rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cp /usr/bin/sleep "$program"
printf 'program=%s\n' "$program"
timeout -k 1 10 "$program" 2
timeout -k 1 10 "$program" 1
