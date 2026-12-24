#!/bin/sh
# T1071: TCP connection attempts to an unlisted and a listed loopback address.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-C2-0001.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(id -u)" -gt 0 ] || { echo 'run as an unprivileged guest user' >&2; exit 1; }

# The discard port is normally closed: the attempt is refused, and that is
# enough. Nothing is sent if it is open. 127.0.0.2 is what the test lists.
# shellcheck disable=SC2016
exec timeout -k 1 10 env -i /usr/bin/bash -c '
	printf "pid=%s\n" "$$"
	for address in 127.0.0.1 127.0.0.2; do
		{ : <>"/dev/tcp/$address/9"; } 2>/dev/null || :
	done
	/usr/bin/sleep 2
' </dev/null
