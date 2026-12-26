#!/bin/sh
# T1574.006: exercise the loader path with empty files only.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-PERSIST-0003.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(uname -n)" = testvm ] || { echo 'test VM required' >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'guest root required' >&2; exit 1; }

exec python3 -I - <<'EOF'
import ctypes
import os
import signal
import time

directory = os.O_DIRECTORY | os.O_NOFOLLOW
etc = os.open('/etc', directory)
cron = os.open('cron.d', directory, dir_fd=etc)
target = (etc, b'ld.so.preload')
sibling = (etc, b'ld.so.preload.syte-test')
# Only a source in a watched root gives a paired rename instead of a create.
staged = (cron, b'syte-preload-stage')
for parent, name in (target, sibling, staged):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        continue
    raise SystemExit(f'refusing existing fixture path: {name!r}')

rename = ctypes.CDLL(None, use_errno=True).renameat2
RENAME_NOREPLACE = 1
owned = {}


def empty(path):
    parent, name = path
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    try:
        owned[path] = os.fstat(fd)
        if path == target:
            os.fchmod(fd, 0o400)
    finally:
        os.close(fd)


def check(path):
    parent, name = path
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not os.path.samestat(current, owned[path]) or current.st_size or current.st_nlink != 1:
        raise SystemExit(f'refusing to touch changed fixture: {name!r}')


def remove(path):
    check(path)
    parent, name = path
    os.unlink(name, dir_fd=parent)
    del owned[path]


# Finish the short sequence and cleanup even if the harness is interrupted.
signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGHUP, signal.SIGINT, signal.SIGTERM))
try:
    empty(sibling)
    remove(sibling)
    empty(target)
    time.sleep(1)
    remove(target)
    empty(staged)
    time.sleep(1)
    check(staged)
    if rename(*staged, *target, RENAME_NOREPLACE) != 0:
        raise OSError(ctypes.get_errno(), 'cannot move fixture without replacement')
    owned[target] = owned.pop(staged)
    time.sleep(1)
finally:
    for path in list(owned):
        remove(path)
print('path=/etc/ld.so.preload')
EOF
