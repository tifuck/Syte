#!/bin/sh
# T1071: TCP attempts from /dev/shm in a new loopback-only network namespace.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-C2-0002.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(uname -n)" = testvm ] || { echo 'test VM required' >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'guest root required' >&2; exit 1; }
grep -Eq '^run\.[[:alnum:]]{6}$' /var/lib/cloud/data/instance-id ||
	{ echo 'fresh vm-test.sh NoCloud guest required' >&2; exit 1; }

# A missing route would not exercise the SYN_SENT hook. Give only lo a
# documentation address, then drop privileges before staging the program.
exec timeout -k 2 15 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin unshare --net sh -eu -c '
	ip link set lo up
	ip address add 192.0.2.1/32 dev lo
	exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs sh -eu
' <<'GUEST'
umask 077
dir=$(mktemp -d /dev/shm/job.XXXXXXXX)
program=$dir/python3
cleanup() {
	rm -f "$program"
	rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cp /usr/bin/python3 "$program"
"$program" -I -S - <<'PY'
import errno
import os
import socket
import time

program = os.readlink('/proc/self/exe')
if os.geteuid() != 65534 or not program.startswith('/dev/shm/'):
    raise SystemExit('wrong actor')
if [name for _, name in socket.if_nameindex()] != ['lo']:
    raise SystemExit('expected only loopback')
print(f'pid={os.getpid()} program={program}', flush=True)
time.sleep(1)
for address in ('127.0.0.1', '192.0.2.1'):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(1)
        if client.connect_ex((address, 9)) != errno.ECONNREFUSED:
            raise SystemExit('expected a closed local port')
time.sleep(2)
PY
GUEST
