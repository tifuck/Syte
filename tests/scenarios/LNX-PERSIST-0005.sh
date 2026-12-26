#!/bin/sh
# T1543.002: one comment-only writable close from a temporary executable.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-PERSIST-0005.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(uname -n)" = testvm ] || { echo 'test VM required' >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'guest root required' >&2; exit 1; }
grep -Eq '^run\.[[:alnum:]]{6}$' /var/lib/cloud/data/instance-id ||
	{ echo 'fresh vm-test.sh NoCloud guest required' >&2; exit 1; }

umask 077
exec /usr/bin/python3 -I - <<'PY'
import os
import shutil
import signal
import subprocess
import tempfile

# Pin the directory and create a non-unit name exclusively. Only the copied
# Bash holds the writable descriptor when it writes and closes stdout.
directory = os.O_DIRECTORY | os.O_NOFOLLOW
etc = os.open('/etc', directory)
systemd = os.open('systemd', directory, dir_fd=etc)
root = os.open('system', directory, dir_fd=systemd)
os.close(systemd)
os.close(etc)
name = 'syte-comment-' + os.urandom(8).hex()
comment = b'# syte observation only\n'
# Keep Bash alive for both exec enrichment and close attribution.
script = r'''
[[ /proc/$$/exe -ef "$BASH" ]]
read -r line
/usr/bin/sleep 1
printf '%s\n' "$line"
exec 1>&-
/usr/bin/sleep 2
:
'''
signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGHUP, signal.SIGINT, signal.SIGTERM))
with tempfile.TemporaryDirectory(dir='/var/tmp') as tmp:
    program = shutil.copy('/usr/bin/bash', tmp)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
    owned = os.fstat(fd)
    try:
        with os.fdopen(fd, 'wb') as out:
            actor = subprocess.Popen([program, '-ec', script], env={}, stdin=subprocess.PIPE, stdout=out)
        # Release the writer only after closing the parent's descriptor.
        with actor:
            try:
                actor.communicate(comment, timeout=10)
            except subprocess.TimeoutExpired:
                actor.kill()
                raise
        print(f'pid={actor.pid} program={program} path=/etc/systemd/system/{name}')
        if actor.returncode or os.stat(name, dir_fd=root, follow_symlinks=False).st_size != len(comment):
            raise SystemExit('fixture write failed')
    finally:
        if not os.path.samestat(owned, os.stat(name, dir_fd=root, follow_symlinks=False)):
            raise SystemExit('refusing to remove replaced fixture')
        os.unlink(name, dir_fd=root)
os.close(root)
PY
