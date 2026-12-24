#!/bin/sh
# T1059.004: a shell with network sockets as stdin and stdout, and no peer.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-EXEC-0001.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(id -u)" -gt 0 ] || { echo 'run as an unprivileged guest user' >&2; exit 1; }

# Connecting a UDP socket sends no packet. The shell takes its fixed command
# from argv, never reads the socket and writes nothing to it.
# shellcheck disable=SC2016
exec timeout -k 1 10 env -i /usr/bin/bash -c '
	printf "pid=%s\n" "$$"
	exec 3<>/dev/udp/127.0.0.1/9
	exec /bin/sh -c "sleep 2; :" <&3 >&3 3>&-
' </dev/null
