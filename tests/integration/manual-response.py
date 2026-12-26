"""Manual response acceptance. Only in an isolated, disposable vm-test.sh guest."""

import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess as sp
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


UNPRIVILEGED = dict(user=65534, group=65534, extra_groups=[])
# Linux x86_64 UAPI, linux/fsverity.h.
FS_IOC_ENABLE_VERITY = 0x40806685
FS_IOC_MEASURE_VERITY = 0xC0046686


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def check_guest():
    require(sys.argv[1:] == ['--in-disposable-vm'] and sys.flags.isolated
            and sys.dont_write_bytecode, 'requires python3 -I -B and --in-disposable-vm')
    require(sys.platform == 'linux' and os.getresuid() == os.getresgid() == (0, 0, 0),
            'guest root required')
    require(os.uname().nodename == 'testvm' and Path.cwd().name == 'artifacts'
            and Path('/proc/1/comm').read_text().strip() == 'systemd'
            and re.fullmatch(r'run\.[a-zA-Z0-9]{6}\n?',
                             Path('/var/lib/cloud/data/instance-id').read_text()),
            'fresh vm-test.sh NoCloud guest required')
    require(not os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net')
            and [name for _, name in socket.if_nameindex()] == ['lo'],
            'a fresh isolated network namespace is required')
    for ns, inode in [('pid', 0xEFFFFFFC), ('time', 0xEFFFFFFA)]:
        require(os.stat('/proc/self/ns/' + ns).st_ino == inode, 'initial namespaces required')
    virt = sp.check_output(['/usr/bin/systemd-detect-virt', '--vm'], timeout=5).strip()
    require(virt in (b'kvm', b'qemu'), 'disposable QEMU guest required')
    for path in ('/etc/syte', '/var/lib/syte', '/run/syte', '/usr/bin/syte-agent',
                 '/usr/lib/systemd/system/syte-agent.service'):
        require(not os.path.lexists(path), 'unexpected existing product paths')
    for parent in ('/var', '/var/lib'):
        meta = os.lstat(parent)
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022
                and meta.st_dev == os.stat('/').st_dev, 'untrusted state ancestry')
    stage = os.lstat('/var/tmp')
    require(stat.S_ISDIR(stage.st_mode) and stat.S_IMODE(stage.st_mode) == 0o1777
            and stage.st_uid == 0 and stage.st_dev == os.stat('/').st_dev
            and os.sysconf('SC_CLK_TCK') == 100, 'need sticky local staging and 100 Hz ticks')
    # The x86_64 Linux UAPI defines SO_PEERPIDFD as 77; Python may lack the name.
    require(os.uname().machine == 'x86_64', 'x86_64 runner required')
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with left, right:
        try:
            pidfd = left.getsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_PEERPIDFD', 77))
        except OSError as error:
            raise RuntimeError('working SO_PEERPIDFD required for manual response') from error
        os.close(pidfd)


@contextmanager
def fixture():
    # The vault accepts only direct children of sticky staging directories.
    # Create a new inode exclusively; never use an existing file as the target.
    with open('/usr/bin/sleep', 'rb') as source:
        data = source.read(1 << 20) + os.urandom(32)
    require(32 < len(data) <= 1 << 20, 'unexpected fixture size')
    fd, name = tempfile.mkstemp(dir='/var/tmp', prefix='manual-')
    original = os.fstat(fd)
    path = Path(name)
    try:
        with os.fdopen(fd, 'wb') as out:
            require(out.write(data) == len(data), 'short fixture write')
            # Pin the inode before releasing the exclusive creator's descriptor.
            pin = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_NONBLOCK)
        try:
            meta = os.fstat(pin)
            require(os.path.samestat(original, meta) and os.path.samestat(meta, path.lstat())
                    and stat.S_ISREG(meta.st_mode) and stat.S_IMODE(meta.st_mode) == 0o600
                    and meta.st_uid == meta.st_gid == 0 and meta.st_nlink == 1
                    and os.pread(pin, len(data) + 1, 0) == data, 'fixture changed before fs-verity')
            # No writer remains. Version 1, SHA-256, 4096-byte blocks, no salt or signature.
            try:
                fcntl.ioctl(pin, FS_IOC_ENABLE_VERITY, struct.pack('<III116x', 1, 1, 4096))
                measured = fcntl.ioctl(pin, FS_IOC_MEASURE_VERITY, struct.pack('<HH32x', 0, 32))
            except OSError as error:
                raise RuntimeError('guest kernel and /var/tmp mount must support fs-verity') from error
            require(struct.unpack_from('<HH', measured) == (1, 32), 'expected SHA-256 fs-verity')
            yield path, pin, hashlib.sha256(data).hexdigest()
        finally:
            os.close(pin)
    finally:
        if os.path.lexists(path):
            require(os.path.samestat(original, path.lstat()), 'refusing to unlink replacement')
            path.unlink()


@contextmanager
def owned_child(args, **options):
    child = sp.Popen(args, stdin=sp.DEVNULL, **options)
    try:
        yield child
    finally:
        child.terminate()
        try:
            child.wait(timeout=10)
        except sp.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
            raise


def run(work, path, pin, digest):
    state = work / 'state'
    rules = work / 'rules.d'
    state.mkdir()
    rules.mkdir()
    (rules / 'manual.ioc.txt').write_text(
        '#ioc-list 1\n#type: sha256\n#id: local-manual\n#source: in-house\n'
        '#license: MIT OR Apache-2.0\n#severity: high\n#confidence: high\n'
        + digest + ' Benign.Sleep\n')
    config = work / 'agent.toml'
    sock = work / 'ctl.sock'
    # A read-only peer must reach this private socket, not fail at connect(2).
    cli = work / 'syte-ctl'
    shutil.copyfile('./syte-ctl', cli)
    for item in (work, cli):
        os.chown(item, 0, 65534)
        item.chmod(0o710)

    def configure(mode):
        config.write_text(f'''[agent]
state_dir = "{state}"
[control]
socket_path = "{sock}"
admin_group = "nogroup"
[response]
mode = "{mode}"
[rules]
packaged_dir = "{work}/no-pack"
local_dir = "{rules}"
''')

    def ctl(*args, peer=False, code=0):
        result = sp.run([cli, '--socket', sock, *args, '--json'], stdin=sp.DEVNULL,
                        capture_output=True, timeout=12, **(UNPRIVILEGED if peer else {}))
        require(result.returncode == code, f'{args[0]}: expected {code}, got {result.returncode}')
        if code == 1:
            require(not result.stdout and b'permission_denied' in result.stderr
                    and b'`respond` needs root' in result.stderr, 'not an agent authorization denial')
        return result.stdout

    def wait_for(condition, reason):
        end = time.monotonic() + 12
        while not (answer := condition()):
            require(agent.poll() is None and time.monotonic() < end, reason)
            time.sleep(0.1)
        return answer

    def counter(name, peer=False):
        rows = json.loads(ctl('status', peer=peer))['pipeline']
        return {row['name']: row['value'] for row in rows}[name]

    def check_config(mode, generation):
        current = json.loads(ctl('config', 'show'))
        require(current['boot_id'] == key['boot_id'] and current['generation'] == str(generation)
                and current['configured_mode'] == mode, f'expected {mode} generation {generation} on alert boot')
        require(current['effective_mode'] == 'audit' and current['enforcement_supported'] is False,
                'automatic enforcement must remain disabled')

    def reload(mode, count):
        configure(mode)
        agent.send_signal(signal.SIGHUP)
        wait_for(lambda: counter('config.reloads') == str(count), 'reload failed')
        check_config(mode, count)

    def matches():
        alerts = (json.loads(line)['body']['alert'] for line in ctl('alerts', 'list').splitlines())
        return [a for a in alerts if a['payload']['rule_id'] == 'ioc:local-manual']

    def running():
        require(child.poll() is None, 'fixture exited')
        fields = Path(f'/proc/{child.pid}/stat').read_text().rsplit(')', 1)[1].split()
        require(fields[0] in ('S', 'R') and int(fields[1]) == os.getpid()
                and os.path.samestat(os.stat(f'/proc/{child.pid}/exe'), os.fstat(pin)),
                'fixture stopped or changed')
        return {'pid': child.pid, 'start_ns': str(int(fields[19]) * 10_000_000)}

    def check_file(sealed=None):
        actual = path if sealed is None else state / 'quarantine' / sealed
        meta = actual.lstat()
        require(os.path.samestat(os.fstat(pin), meta) and meta.st_uid == meta.st_gid == 0
                and meta.st_nlink == 1 and stat.S_IMODE(meta.st_mode) == (0o700 if not sealed else 0)
                and os.path.lexists(path) == (sealed is None), 'unexpected file identity or mode')
        require(hashlib.sha256(os.pread(pin, 1 << 20, 0)).hexdigest() == digest,
                'fixture contents changed')

    configure('audit')
    log = work / 'agent.log'
    with log.open('w') as out, owned_child(['./syte-agent', '--config', config],
                                            stdout=out, stderr=out) as agent:
        wait_for(lambda: 'agent ready' in log.read_text(), 'agent not ready')
        wait_for(lambda: counter('sensor.process.attached', peer=True) == '1',
                 'live exec sensor required')
        # Grant only execute access to the fixture group for this one exec.
        os.fchown(pin, 0, 65534)
        os.fchmod(pin, 0o710)
        with owned_child([path, '120'], **UNPRIVILEGED) as child:
            alert, = wait_for(matches, 'missing exec IOC alert')
            os.fchmod(pin, 0o700)
            os.fchown(pin, 0, 0)
            check_file()
            meta = os.fstat(pin)
            identity = f'{meta.st_dev}:{meta.st_ino}'
            key = {'boot_id': alert['boot_id'], 'event_id': alert['event_id']}
            selector = key['boot_id'] + '/' + key['event_id']
            header, cited = map(json.loads, ctl('alerts', 'show', selector).splitlines())
            event = cited['body']
            body = alert['payload']
            snapshot = event['proc']['snapshot']
            require(header['body']['alert'] == alert and cited['type'] == 'event'
                    and event['kind'] == 'process.exec' and event['proc'] == alert['proc']
                    and event['proc']['key'] == running() and snapshot['exe_id'] == identity
                    and snapshot['creds']['euid'] == '65534' and body['count'] == 1
                    and body['category'] == 'malware' and body['severity'] == body['confidence'] == 'high'
                    and body['evidence']['events'] == [{'boot_id': key['boot_id'],
                                                        'event_id': event['event_id']}]
                    and event['boot_id'] == key['boot_id']
                    and body['evidence']['files'] == [{'path': str(path), 'id': identity,
                                                       'sha256': digest}], 'wrong exec evidence')

            history = []

            def audit():
                page = json.loads(ctl('actions', 'list'))
                require(page['boot_id'] == key['boot_id'] and not page.get('next_before')
                        and len(page['actions']) == len(history), 'unexpected actions')
                for row, expected in zip(page['actions'], reversed(history)):
                    require(all(row[k] == v for k, v in expected.items()), 'incorrect action log')

            def respond(action, *flags, apply=None, refusal=None):
                args = ['respond', action, selector, *flags]
                if apply is not None:
                    args.extend(['--apply', key['boot_id'] + '/' + apply])
                reply = json.loads(ctl(*args, code=14 if refusal else 0))
                seq = reply['seq']
                dry = apply is None
                outcome = 'refused' if refusal else ('simulated' if dry else 'done')
                require(reply['boot_id'] == key['boot_id'] and reply['alert'] == key
                        and reply['action'] == action and reply['dry_run'] is dry
                        and reply['outcome']['outcome'] == outcome
                        and reply['outcome'].get('guard') == refusal
                        and int(seq) > (int(history[-1]['seq']) if history else 0),
                        f'unexpected {action} answer')
                if not refusal:
                    require(f'"{path}" id={identity} mode=700 sha256={digest}' in reply['summary'],
                            'wrong selection in response')
                history.append(dict(seq=seq, action='manual.' + action, actor='operator',
                                    outcome=outcome, dry_run=dry, alert=key))
                audit()
                running()
                return seq

            check_config('audit', 0)
            audit()
            ctl('respond', 'quarantine', selector, '--force', peer=True, code=1)
            audit()
            respond('quarantine', refusal='package_file')
            preview = respond('quarantine', '--force')
            check_file()
            respond('quarantine', '--force', apply=preview, refusal='response_mode')
            check_file()
            print('PASS read-only peer denied; audit preview and refusal recorded')

            stale = respond('quarantine', '--force')
            reload('protect', 1)
            respond('quarantine', '--force', apply=stale, refusal='stale_preview')
            # A child of the runner is in the operator login, not a separate local login.
            guarded = (snapshot.get('login_ip') or snapshot.get('container')
                       or body['evidence'].get('login_ip'))
            respond('suspend', refusal='process_evidence' if guarded else 'critical_process')
            preview = respond('quarantine', '--force')
            ctl('respond', 'quarantine', selector, '--force', '--apply',
                key['boot_id'] + '/' + preview, peer=True, code=1)
            audit()
            respond('restore', '--receipt', preview, refusal='invalid_receipt')
            check_file()
            receipt = respond('quarantine', '--force', apply=preview)
            check_file(receipt)
            respond('quarantine', '--force', apply=preview, refusal='stale_preview')
            check_file(receipt)
            respond('resume', '--receipt', receipt, refusal='invalid_receipt')
            print('PASS stale token and protected child refused; confirmed quarantine and replay refusal')

            reload('audit', 2)
            preview = respond('restore', '--receipt', receipt)
            check_file(receipt)
            respond('restore', '--receipt', receipt, apply=preview)
            check_file()
            respond('restore', '--receipt', receipt, refusal='invalid_receipt')
            check_file()
    require(agent.returncode == 0 and not os.path.lexists(sock), 'unclean agent shutdown')
    print('PASS audit-mode recovery preview, restore, spent receipt refusal and action history')


if __name__ == '__main__':
    check_guest()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir='/var/lib') as tmp, fixture() as target:
        run(Path(tmp), *target)
