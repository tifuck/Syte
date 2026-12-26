#!/bin/sh
# T1547.013: move an empty, non-executable file to a unique autostart name.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-PERSIST-0007.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(uname -n)" = testvm ] || { echo 'test VM required' >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'guest root required' >&2; exit 1; }
grep -Eq '^run\.[[:alnum:]]{6}$' /var/lib/cloud/data/instance-id ||
	{ echo 'fresh vm-test.sh NoCloud guest required' >&2; exit 1; }

umask 077
exec timeout -k 2 50 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
	setpriv --reuid=tester --regid="$(id -g tester)" --clear-groups --no-new-privs \
	/usr/bin/python3 -I -S - <<'PY'
import ctypes
import os
import pwd
import signal
import time

uid = os.geteuid()
user = pwd.getpwuid(uid)
if not 1000 <= uid < 60000 or user.pw_name != 'tester' or user.pw_dir != '/home/' + user.pw_name:
    raise SystemExit('unexpected guest account')
directory = os.O_DIRECTORY | os.O_NOFOLLOW
base = os.open('/home', directory)
root = os.open(user.pw_name, directory, dir_fd=base)
for parent, owner in ((base, 0), (root, uid)):
    meta = os.fstat(parent)
    if meta.st_uid != owner or meta.st_mode & 0o022:
        raise SystemExit('unsafe fixture directory')
rename = ctypes.CDLL(None, use_errno=True).renameat2
RENAME_NOREPLACE = 1
created = []
signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGHUP, signal.SIGINT, signal.SIGTERM))
try:
    for part in ('.config', 'autostart'):
        try:
            os.mkdir(part, 0o700, dir_fd=root)
        except FileExistsError:
            pass
        else:
            created.append((root, part, os.stat(part, dir_fd=root, follow_symlinks=False)))
        root = os.open(part, directory, dir_fd=root)
        meta = os.fstat(root)
        if meta.st_uid != uid or meta.st_mode & 0o022:
            raise SystemExit('unsafe autostart directory')
    if created:
        time.sleep(32)  # Allow one home watch refresh.
    target = ('syte-empty-' + os.urandom(8).hex() + '.desktop').encode()
    name = target + b'.tmp'
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
    owned = os.fstat(fd)
    try:
        os.close(fd)
        if rename(root, name, root, target, RENAME_NOREPLACE) != 0:
            raise OSError(ctypes.get_errno(), 'cannot move fixture without replacement')
        name = target
        print(f'path={user.pw_dir}/.config/autostart/{name.decode()}', flush=True)
        time.sleep(2)
    finally:
        current = os.stat(name, dir_fd=root, follow_symlinks=False)
        if not os.path.samestat(owned, current) or current.st_size or current.st_nlink != 1:
            raise SystemExit('refusing to remove changed fixture')
        os.unlink(name, dir_fd=root)
finally:
    for parent, part, owned in reversed(created):
        if not os.path.samestat(owned, os.stat(part, dir_fd=parent, follow_symlinks=False)):
            raise SystemExit('refusing to remove replaced directory')
        os.rmdir(part, dir_fd=parent)
PY
