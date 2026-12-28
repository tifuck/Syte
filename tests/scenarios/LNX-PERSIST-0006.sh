#!/bin/sh
# T1546.004: an empty, non-executable file with a unique profile.d name.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-PERSIST-0006.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(uname -n)" = testvm ] || { echo 'test VM required' >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'guest root required' >&2; exit 1; }
grep -Eq '^run\.[[:alnum:]]{6}$' /var/lib/cloud/data/instance-id ||
	{ echo 'fresh vm-test.sh NoCloud guest required' >&2; exit 1; }

umask 077
exec timeout -k 2 10 /usr/bin/python3 -I -S - <<'PY'
import os
import signal
import time

directory = os.O_DIRECTORY | os.O_NOFOLLOW
etc = os.open('/etc', directory)
root = os.open('profile.d', directory, dir_fd=etc)
for parent in (etc, root):
    meta = os.fstat(parent)
    if meta.st_uid != 0 or meta.st_mode & 0o022:
        raise SystemExit('unsafe fixture directory')
signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGHUP, signal.SIGINT, signal.SIGTERM))
name = 'syte-empty-' + os.urandom(8).hex() + '.sh'
fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
owned = os.fstat(fd)
try:
    os.close(fd)
    print(f'path=/etc/profile.d/{name}', flush=True)
    time.sleep(2)
finally:
    current = os.stat(name, dir_fd=root, follow_symlinks=False)
    if not os.path.samestat(owned, current) or current.st_size or current.st_nlink != 1:
        raise SystemExit('refusing to remove changed fixture')
    os.unlink(name, dir_fd=root)
PY
