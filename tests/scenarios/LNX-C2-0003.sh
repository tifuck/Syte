#!/bin/sh
# T1071 negative control: an ordinary linked image with a fileless-looking argument.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-C2-0003.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(uname -n)" = testvm ] || { echo 'test VM required' >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'guest root required' >&2; exit 1; }
grep -Eq '^run\.[[:alnum:]]{6}$' /var/lib/cloud/data/instance-id ||
	{ echo 'fresh vm-test.sh NoCloud guest required' >&2; exit 1; }

exec timeout -k 2 15 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin unshare --net sh -eu -c '
	ip link set lo up
	ip address add 192.0.2.1/32 dev lo
	exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
		/usr/bin/python3 -I -S - "/memfd:example (deleted)"
' <<'PY'
import errno
import os
import socket
import time

if os.geteuid() != 65534 or not os.path.samefile('/proc/self/exe', '/usr/bin/python3'):
    raise SystemExit('unexpected process identity')
if [name for _, name in socket.if_nameindex()] != ['lo']:
    raise SystemExit('expected only loopback')
print(f'pid={os.getpid()} program={os.readlink("/proc/self/exe")}', flush=True)
time.sleep(1)
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
    client.settimeout(1)
    if client.connect_ex(('192.0.2.1', 9)) != errno.ECONNREFUSED:
        raise SystemExit('expected a closed local port')
time.sleep(2)
PY
