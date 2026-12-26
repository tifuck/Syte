"""Offline exec permission acceptance. Fresh disposable vm-test.sh guest only."""

import errno
import hashlib
import json
import os
import pwd
import re
import select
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


SELECTED = 'local-fixture'
RENDEZVOUS = '/run/preexec-acceptance/actor'
ARTIFACTS = Path('/var/lib/artifacts')
PREEXEC_GAUGES = (
    'sensor.process.built_in', 'sensor.process.attached', 'sensor.process.fork.attached',
    'sensor.process.exit.attached', 'sensor.process.connect.attached',
    'sensor.file.ld_so_preload.watched', 'sensor.file.cron_d.watched',
    'sensor.file.systemd_system.watched',
)


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def check_guest():
    require(sys.platform == 'linux' and os.getresuid() == os.getresgid() == (0, 0, 0)
            and os.uname().machine == 'x86_64' and os.uname().nodename == 'testvm',
            'requires root in the x86_64 testvm guest')
    instance = Path('/var/lib/cloud/data/instance-id').read_text().strip()
    tester = pwd.getpwnam('tester')
    require(re.fullmatch(r'run\.[a-zA-Z0-9]{6}', instance)
            and Path('/var/lib/cloud/instance').resolve(strict=True)
            == Path('/var/lib/cloud/instances') / instance
            and Path.cwd() == ARTIFACTS and 1000 <= tester.pw_uid == tester.pw_gid < 60000
            and Path('/proc/1/comm').read_text().strip() == 'systemd'
            and float(Path('/proc/uptime').read_text().split()[0]) < 900
            and Path('/etc/debian_version').read_text().startswith('13.'),
            'fresh vm-test.sh Debian 13 NoCloud guest required')
    require(not os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net')
            and [name for _, name in socket.if_nameindex()] == ['lo'],
            'require isolated loopback-only network namespace')
    # PID 1 starts the agent, not this namespace. Check the guest too.
    interfaces = Path('/proc/1/net/dev').read_text().splitlines()[2:]
    require([line.split(':')[0].strip() for line in interfaces] == ['lo'],
            'the guest itself must have no network device except loopback')
    for ns, inode in [('pid', 0xEFFFFFFC), ('time', 0xEFFFFFFA), ('user', 0xEFFFFFFD)]:
        require(os.stat('/proc/self/ns/' + ns).st_ino == inode, 'initial namespaces required')
    for path in ('/etc/syte', '/var/lib/syte', '/run/syte', '/usr/bin/syte-agent',
                 '/usr/lib/systemd/system/syte-agent.service', '/run/preexec-acceptance'):
        require(not os.path.lexists(path), 'unexpected installation or reused guest')
    for path in ('/', '/var', '/var/lib', '/var/tmp', ARTIFACTS):
        meta = os.lstat(path)
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == meta.st_gid == 0
                and meta.st_dev == os.stat('/').st_dev
                and (stat.S_IMODE(meta.st_mode) == 0o1777 if path == '/var/tmp'
                     else not meta.st_mode & 0o022), 'untrusted staging or state directory')
    for name in ('syte-agent', 'syte-agent-ordinary', 'syte-ctl', 'preexec.py'):
        meta = (ARTIFACTS / name).lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o6022,
                'untrusted acceptance artifact')
    virt = sp.check_output(['/usr/bin/systemd-detect-virt', '--vm'], timeout=5).strip()
    require(virt == b'kvm', 'KVM required')
    return tester.pw_uid


def wait_for(condition, reason, seconds=8):
    end = time.monotonic() + seconds
    while not (answer := condition()):
        require(time.monotonic() < end, reason)
        time.sleep(0.05)
    return answer


def true_bytes():
    with open('/usr/bin/true', 'rb') as source:
        meta = os.fstat(source.fileno())
        data = source.read(1 << 20)
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o6022
                and data.startswith(b'\x7fELF') and len(data) == meta.st_size, 'unexpected true')
    return data


def benign():
    return true_bytes() + os.urandom(32)


@contextmanager
def fixture(uid, data, prefix='fixture'):
    path = Path('/var/tmp') / (prefix + '-' + os.urandom(12).hex())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    original = os.fstat(fd)
    try:
        with os.fdopen(fd, 'wb') as out:
            require(out.write(data) == len(data), 'short fixture write')
            out.flush()
            pin = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            meta = os.fstat(pin)
            require(os.path.samestat(meta, original) and os.path.samestat(meta, path.lstat())
                    and stat.S_ISREG(meta.st_mode) and meta.st_uid == meta.st_gid == 0
                    and meta.st_nlink == 1 and os.pread(pin, len(data) + 1, 0) == data,
                    'fixture changed')
            os.fchown(pin, uid, uid)
            os.fchmod(pin, 0o700)
            require(not os.listxattr(pin), 'fixture has extended attributes')
            yield path
        finally:
            os.close(pin)
    finally:
        require(os.path.samestat(original, path.lstat()), 'refusing to unlink replacement')
        path.unlink()


def indicator(name, digest, confidence):
    return (f'#ioc-list 1\n#type: sha256\n#id: {name}\n#source: in-house\n'
            f'#license: MIT OR Apache-2.0\n#severity: high\n#confidence: {confidence}\n'
            f'{digest} Benign.True\n').encode()


def prepare(work, digest, control):
    (work / 'state').mkdir()
    (work / 'rules.d').mkdir()
    (work / 'rules.d/fixture.ioc.txt').write_bytes(indicator(SELECTED, digest, 'high'))
    # A pack without a behavior member has PackStatus::Absent.
    members = {
        'behavior/execution/LNX-EXEC-0001.yaml': (
            b'format: 1\nid: LNX-EXEC-0001\ntitle: Fixture\ndescription: Test only\n'
            b'false_positives: [none known]\nseverity: low\nconfidence: low\n'
            b'event: process.exec\nmatch:\n  process.exe: /nonexistent/fixture\nresponse: []\n'),
        'ioc/control.ioc.txt': indicator('control', control, 'medium'),
    }
    manifest = ('#pack-manifest 1\n#pack: default\n#version: 1\n#min_agent: 0.0.0\n'
                '#created: 2026-12-13\n#format_behavior: 1\n#format_ioc: 1\n\n')
    for name, member in members.items():
        path = work / 'pack' / name
        path.parent.mkdir(parents=True)
        path.write_bytes(member)
        manifest += f'{hashlib.sha256(member).hexdigest()} {len(member)} {name}\n'
    (work / 'pack/pack.manifest').write_text(manifest)


def peer(conn):
    return struct.unpack('iII', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


def console():
    # No impersonation by the controller: this endpoint runs in a genuine VT login.
    uid = pwd.getpwnam('tester').pw_uid
    require(os.uname().nodename == 'testvm' and 1000 <= uid < 60000
            and os.getresuid() == os.getresgid() == (uid, uid, uid)
            and set(os.getgroups()) <= {uid} and Path.cwd() == ARTIFACTS
            and [name for _, name in socket.if_nameindex()] == ['lo']
            and re.fullmatch(r'/dev/tty(?:[1-9]|[1-5][0-9]|6[0-3])', os.ttyname(0))
            and int(Path('/proc/self/loginuid').read_text()) == uid
            and int(Path('/proc/self/sessionid').read_text()) < 2**32 - 1
            and re.fullmatch(rf'0::/user\.slice/user-{uid}\.slice/session-\d+\.scope\n',
                             Path('/proc/self/cgroup').read_text())
            and 'NoNewPrivs:\t1\n' in Path('/proc/self/status').read_text(),
            'need an unprivileged local tester login with NoNewPrivs')
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as channel:
        channel.settimeout(20)
        channel.connect(RENDEZVOUS)
        require(peer(channel)[1:] == (0, 0), 'requires guarded root controller')
        original = true_bytes()
        while True:
            request = channel.recv(256)
            if request == b'end':
                return
            path, digest = request.decode('ascii').split()
            require(re.fullmatch(r'/var/tmp/(?:fixture|systemd-fixture)-[0-9a-f]{24}', path),
                    'not a generated fixture')
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as source:
                meta = os.fstat(fd)
                require(stat.S_ISREG(meta.st_mode) and stat.S_IMODE(meta.st_mode) == 0o700
                        and meta.st_uid == meta.st_gid == uid and meta.st_nlink == 1
                        and meta.st_size == len(original) + 32 and not os.listxattr(fd),
                        'incorrect fixture metadata')
                data = source.read(meta.st_size)
                require(data[:-32] == original and hashlib.sha256(data).hexdigest() == digest
                        and os.path.samestat(meta, os.lstat(path)), 'incorrect fixture')
            # Popen's timeout does not cover a blocked exec. Fork first and bound the wait.
            pid = os.fork()
            if pid == 0:
                try:
                    os.execve(path, [path], {})
                except OSError as error:
                    os._exit(77 if error.errno in (errno.EPERM, errno.EACCES) else 78)
                finally:
                    os._exit(79)
            # Keep the parent asleep while the analyst checks the console lineage.
            end = time.monotonic() + 3
            pin = os.pidfd_open(pid)
            try:
                poller = select.poll()
                poller.register(pin, select.POLLIN)
                events = poller.poll(max(0, int((end - time.monotonic()) * 1000)))
                require(events and events[0][1] & select.POLLIN and time.monotonic() < end,
                        'exec stalled or child pidfd unavailable')
                _, status = os.waitpid(pid, 0)
            finally:
                os.close(pin)
            result = os.waitstatus_to_exitcode(status)
            require(result in (0, 77), 'fixture failed for a reason other than denial')
            channel.sendall(b'deny' if result else b'allow')


def check_lineage(pid, uid):
    def task(proc):
        fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
        return tuple(int(fields[i]) for i in (1, 3, 4, 19))  # parent, session, tty, start

    def audit(proc):
        return int((proc / 'loginuid').read_text()), int((proc / 'sessionid').read_text())

    def ordinary(proc):
        status = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines())
        require(all(status[key].split() == [str(uid)] * 4 for key in ('Uid', 'Gid'))
                and set(status['Groups'].split()) <= {str(uid)}
                and all(int(status[key], 16) == 0 for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'))
                and int(status['TracerPid']) == 0 and int(status['Threads']) == 1,
                'need ordinary unprivileged console processes')

    console = Path(f'/proc/{pid}')
    ordinary(console)
    shell_pid, session, tty, start = task(console)
    require(shell_pid > 1 and session > 1 and session != pid and 0x401 <= tty <= 0x43f,
            'console must run from a real VT shell')
    shell = Path(f'/proc/{shell_pid}')
    ordinary(shell)
    parent, sid, device, ticks = task(shell)
    require(os.path.samefile(shell / 'exe', pwd.getpwnam('tester').pw_shell)
            and (sid, device) == (session, tty) and 0 < ticks <= start,
            'run the console directly from the tester login shell')
    if parent == 1:
        require(session == shell_pid, 'init-supervised shell must lead the VT session')
        return
    login = Path(f'/proc/{parent}')
    init, leader, terminal, born = task(login)
    status = dict(line.split(':', 1) for line in (login / 'status').read_text().splitlines())
    require(parent > 1 and init == 1 and leader == parent and 0 < born <= ticks
            and (login / 'comm').read_text().strip() == 'login'
            and os.path.samefile(login / 'exe', '/usr/bin/login')
            and status['Uid'].split()[:2] == ['0', '0'], 'need PID 1 supervised root login')
    if session == shell_pid:  # util-linux fork_session: login relinquished its VT
        require(terminal == 0 and audit(login) == audit(shell) == audit(console),
                'detached login must share the shell and console audit identity')
    else:
        require(session == leader and tty == terminal, 'not a shared login VT session')


@contextmanager
def actor(uid):
    # Leave the directory as a one-use latch until the overlay is discarded.
    directory = Path(RENDEZVOUS).parent
    directory.mkdir()
    directory.chmod(0o711)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        listener.bind(RENDEZVOUS)
        os.chown(RENDEZVOUS, 0, uid)
        os.chmod(RENDEZVOUS, 0o660)
        listener.listen(1)
        listener.settimeout(60)
        print('Waiting for the local tester console (60 seconds)', flush=True)
        channel, _ = listener.accept()
        with channel:
            channel.settimeout(5)
            pid, user, group = peer(channel)
            require(user == group == uid, 'wrong console user')
            for ns in ('net', 'mnt', 'user', 'pid', 'time', 'ipc', 'uts', 'cgroup'):
                require(os.path.samefile(f'/proc/{pid}/ns/{ns}', f'/proc/1/ns/{ns}'),
                        'console is outside initial guest namespaces')
            check_lineage(pid, uid)

            def attempt(path, digest, deny=False):
                channel.sendall(f'{path} {digest}'.encode('ascii'))
                require(channel.recv(16) == (b'deny' if deny else b'allow'),
                        'expected permission denial' if deny else 'expected successful exec')

            yield attempt
            channel.sendall(b'end')


@contextmanager
def service(work, binary):
    # PID 1 must supervise the agent directly. No unit file or installation.
    sock = work / 'ctl.sock'
    unit = 'preexec-test-' + os.urandom(12).hex() + '.service'

    def ready():
        require(runner.poll() is None, 'transient agent failed')
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(3)
            try:
                client.connect(str(sock))
            except (FileNotFoundError, ConnectionRefusedError):
                return None
            pid, user, _ = peer(client)
            require(user == 0 and os.path.samefile(f'/proc/{pid}/exe', ARTIFACTS / binary),
                    'wrong daemon')
            # Linux x86_64 SO_PEERPIDFD. Never signal a bare PID.
            return pid, client.getsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_PEERPIDFD', 77))

    pin = None
    runner = sp.Popen(['/usr/bin/systemd-run', '--quiet', '--wait', '--collect', '--unit', unit,
                       '-p', 'Type=exec', '-p', 'TimeoutStartSec=10', '-p', 'RuntimeMaxSec=90',
                       '-p', 'TimeoutStopSec=5', '-p', 'SendSIGKILL=yes',
                       ARTIFACTS / binary, '--config', work / 'agent.toml'], stdin=sp.DEVNULL)
    try:
        pid, pin = wait_for(ready, 'agent socket unavailable', 12)
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        require(fields[1] == '1' and fields[4] == '0', 'not an init-supervised daemon')
        yield pid, pin
    finally:
        if pin is not None:
            os.close(pin)
        # Stop the unique unit even if startup failed before obtaining a pidfd.
        try:
            if runner.poll() is None:
                sp.run(['/usr/bin/systemctl', '--no-block', 'stop', unit], check=True,
                       stdin=sp.DEVNULL, timeout=5)
        finally:
            result = runner.wait(timeout=12)
        require(result == 0 and not os.path.lexists(sock), 'forced or unclean agent shutdown')


def permission_marks(pid):
    found = []
    for entry in Path(f'/proc/{pid}/fdinfo').iterdir():
        try:
            info = entry.read_text()
        except FileNotFoundError:
            continue  # transient client descriptor
        for line in info.splitlines():
            if line.startswith('fanotify ') and ' mask:' in line:
                fields = dict(part.split(':', 1) for part in line.split()[1:] if ':' in part)
                if int(fields['mask'], 16) & 0x70000:  # FAN_ALL_PERM_EVENTS
                    found.append((int(fields['ino'], 16), int(fields['mask'], 16) & 0x70000))
    return found


def exercise(work, uid, attempt, lab):
    data, other = benign(), benign()
    digest, control = (hashlib.sha256(value).hexdigest() for value in (data, other))
    require(digest != control, 'non-unique fixtures')
    prepare(work, digest, control)
    config = work / 'agent.toml'
    sock = work / 'ctl.sock'
    generation = 0
    history = []

    def configure(mode, selected=SELECTED, timeout=250, cap=67108864):
        config.write_text(f'''[agent]
state_dir = "{work}/state"
[control]
socket_path = "{sock}"
admin_group = "nogroup"
[response]
mode = "{mode}"
pre_exec_list = "{selected}"
pre_exec_timeout_ms = {timeout}
pre_exec_max_bytes = {cap}
[rules]
packaged_dir = "{work}/pack"
local_dir = "{work}/rules.d"
''')

    def ctl(*args):
        return json.loads(sp.check_output([ARTIFACTS / 'syte-ctl', '--socket', sock, *args,
                                           '--json'], stdin=sp.DEVNULL, timeout=5))

    def snapshot():
        status = ctl('status')
        rows = {r['name']: int(r['value']) for r in status['pipeline']}
        return status, rows, all(rows.get(name) == 1 for name in PREEXEC_GAUGES)

    def counters():
        status, rows, covered = snapshot()
        require(not lab or covered, 'lost live pre-exec sensor coverage')
        require(rows['rules.pack.default.version'] == 1 and rows['rules.loaded'] == 1
                and rows['rules.pack_refusals'] == rows['rules.local_skipped'] == 0
                and rows['config.reload_failures'] == 0, 'pack, local rule or reload failure')
        content = {r['name']: int(r['value']) for r in status['rule_health']['content']}
        require(content['ioc.local_skipped'] == 0 and content['ioc.sha256'] == 2,
                'wrong active lists')
        pre = {k[8:]: v for k, v in rows.items() if k.startswith('preexec.')}
        require(bool(pre) == lab, 'wrong build: preexec counters')
        if lab:
            require(pre['errors'] == pre['saturated'] == pre['timed_out'] == 0,
                    'unexpected responder failure or overload')
        return rows['config.reloads'], pre

    def check(mode, armed=False, selected=SELECTED, initial=False, **options):
        nonlocal generation
        if not initial:
            configure(mode, selected, **options)
            generation += 1
            signal.pidfd_send_signal(pin, signal.SIGHUP)
        wait_for(lambda: counters()[0] == generation, 'missing reload')
        cfg = ctl('config', 'show')
        require(cfg['boot_id'] == boot and cfg['generation'] == str(generation)
                and cfg['configured_mode'] == mode and cfg['enforcement_supported'] is False
                and cfg['effective_mode'] == ('off' if mode == 'off' else 'audit'),
                'wrong serving generation or rule mode')
        if lab:
            def settled():
                pre = counters()[1]
                return pre['armed'] == int(armed) and pre['configured'] == int(bool(selected))

            wait_for(settled, 'wrong permission group state or list selection')
        marks = [(os.stat('/var/tmp').st_ino, 0x40000)] if armed else []
        require(permission_marks(pid) == marks, 'unexpected permission marks')

    def audit():
        page = ctl('actions', 'list')
        require(page['boot_id'] == boot and not page.get('next_before'), 'wrong audit page')
        records = page['actions']
        if any(row['outcome'] == 'pending' for row in records):
            return False
        require(len(records) == len(history), 'unexpected action count')
        last = 0
        for row, (name, exemption) in zip(reversed(records), history):
            require(int(row['seq']) > last and int(row['at']) > 0, 'bad audit order')
            last = int(row['seq'])
            require(row == dict(seq=row['seq'], at=row['at'], action=name,
                                actor='operator' if exemption else 'rule',
                                outcome='ok' if exemption else 'done', dry_run=False,
                                alert=None, allowlist=exemption), 'wrong or nonpublic audit data')
        return True

    def probe(path, sha=digest, *, deny=False, reason=None, cold=False):
        before = counters()[1]
        attempt(path, sha, deny)
        if deny:
            history.append(('block_exec', None))
        wait_for(audit, 'intent never finalized')
        after = counters()[1]
        if lab:
            require(before['armed'] == after['armed'], 'lost responder')
            require(after['seen'] - before['seen'] == before['armed']
                    and after['denied'] - before['denied'] == int(deny)
                    and after['allowed'] - before['allowed'] == before['armed'] - int(deny),
                    'exec result and responder counters disagree')
            for name in ('protected', 'missed', 'audit_failed'):
                require(after[name] - before[name] == int(name == reason),
                        f'unexpected {name} count; expected reason {reason}')
            if cold:
                require(after['cached'] == before['cached'], 'expected a cold hash')

    initial = 'audit' if lab else 'protect'
    configure(initial)
    binary = 'syte-agent' if lab else 'syte-agent-ordinary'
    with fixture(uid, data) as path, fixture(uid, other) as alternate:
        with service(work, binary) as (pid, pin):
            boot = ctl('config', 'show')['boot_id']
            if lab:
                wait_for(lambda: snapshot()[2], 'incomplete pre-exec sensor coverage', 8)
            check(initial, initial=True)
            probe(path)
            if lab:
                check('off')
                probe(path)
                check('protect', selected='')
                probe(path)
                check('protect', selected='local-missing')
                probe(path)
                local = work / 'rules.d/fixture.ioc.txt'
                local.write_bytes(indicator(SELECTED, digest, 'medium'))
                check('protect')
                probe(path)
                local.write_bytes(indicator(SELECTED, digest, 'high'))
                check('protect', armed=True)
                # Earlier allowed execs can warm the shared cache. Use a fresh inode.
                with fixture(uid, data) as cold:
                    probe(cold, deny=True, cold=True)
                probe(alternate, control)
                with fixture(uid, data, 'systemd-fixture') as critical:
                    probe(critical, reason='protected')
                entry = ctl('allowlist', 'add', '--scope', 'hash', '--value', digest,
                            '--reason', 'Benign fixture')['body']['entry']
                exemption = dict(id=entry['id'], scope='hash')
                history.append(('allowlist.add', exemption))
                probe(path, reason='audit_failed')
                ctl('allowlist', 'remove', entry['id'])
                history.append(('allowlist.remove', exemption))
                probe(path, deny=True)
                check('protect', armed=True, cap=1)
                probe(path, reason='missed')
                check('protect', timeout=0)
                probe(path)
                # Republish the same ID with unrelated bytes. A cached old hit cannot deny.
                local.write_bytes(indicator(SELECTED, hashlib.sha256(benign()).hexdigest(), 'high'))
                check('protect', armed=True)
                probe(path)
                local.write_bytes(indicator(SELECTED, digest, 'high'))
                check('protect', armed=True)
                probe(path, deny=True)
                check('audit')
                probe(path)
                check('protect', armed=True)
                probe(path, deny=True)
        attempt(path, digest)  # same inode must execute after shutdown


def main():
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.argv[1:] in
            (['--in-disposable-vm'], ['--in-disposable-vm', '--console']),
            'requires python3 -I -B and --in-disposable-vm')

    def expired(signum, frame):
        raise TimeoutError('guest acceptance deadline exceeded')

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(150)
    if '--console' in sys.argv:
        console()
        return
    uid = check_guest()
    os.umask(0o077)
    with actor(uid) as attempt:
        for lab in (False, True):
            with tempfile.TemporaryDirectory(dir='/var/lib') as tmp:
                exercise(Path(tmp), uid, attempt, lab)
    print('PASS ordinary and lab builds, permission outcomes, public audit and shutdown')


if __name__ == '__main__':
    main()
