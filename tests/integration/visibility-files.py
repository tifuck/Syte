"""Audit-only file observations. Fresh disposable Debian 13 KVM guest only.

B: stock release with require-exec-sensor, SHA: embedded object SHA-256.
sh scripts/vm-test.sh --accel kvm --timeout 180 debian13 "$B/syte-agent" "$B/syte-ctl" \
    rules tests/integration/visibility-files.py -- timeout -k 20 150 unshare --net \
    python3 -I -B visibility-files.py --in-disposable-vm "$SHA"
"""

import ctypes
import hashlib
import json
import os
import pwd
import re
import signal
import socket
import stat
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path


IOC = 'ioc:local-visibility'
SYSTEM = 'LNX-PERSIST-0006'
USER = 'LNX-PERSIST-0007'
SLEEP = Path('/usr/bin/sleep')
PROFILE = Path('/etc/profile.d')
GAUGES = {
    'sensor.process.built_in': 1, 'sensor.process.attached': 1,
    'sensor.process.fork.attached': 1, 'sensor.process.exit.attached': 1,
    'sensor.process.connect.attached': 1, 'alerts.store_available': 1,
    'sensor.file.profile_d.watched': 1, 'sensor.file.shell_startup.watched': 1,
    'sensor.home.downloads.watched': 1, 'sensor.home.persistence.watched': 4,
    'rules.loaded': 13,
}


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def check_guest():
    require(sys.flags.isolated and sys.dont_write_bytecode and len(sys.argv) == 3
            and sys.argv[1] == '--in-disposable-vm' and re.fullmatch('[a-f0-9]{64}', sys.argv[2]),
            'requires python3 -I -B, disposable VM flag and embedded object SHA-256')
    require(sys.platform == 'linux' and os.getresuid() == os.getresgid() == (0, 0, 0)
            and os.uname().machine == 'x86_64' and os.uname().nodename == 'testvm'
            and os.environ.get('SUDO_USER') == 'tester' and os.sysconf('SC_CLK_TCK') == 100
            and Path('/etc/debian_version').read_text().startswith('13.')
            and time.clock_gettime(time.CLOCK_BOOTTIME) < 900
            and Path('/proc/1/comm').read_text().strip() == 'systemd', 'stock Debian 13 guest required')
    instance = Path('/var/lib/cloud/data/instance-id').read_text().strip()
    require(re.fullmatch(r'run\.[a-zA-Z0-9]{6}', instance)
            and Path('/var/lib/cloud/instance').resolve(strict=True) == Path('/var/lib/cloud/instances') / instance
            and sp.check_output(['/usr/bin/systemd-detect-virt', '--vm'], timeout=5).strip() == b'kvm',
            'fresh vm-test.sh KVM guest required')
    require(not os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net')
            and [name for _, name in socket.if_nameindex()] == ['lo'], 'require isolated network namespace')
    for ns in ('pid', 'user', 'mnt', 'time'):
        require(os.path.samefile('/proc/self/ns/' + ns, '/proc/1/ns/' + ns), 'unexpected namespace: ' + ns)
    for path in ('/etc/syte', '/var/lib/syte', '/run/syte', '/usr/bin/syte-agent',
                 '/usr/lib/systemd/system/syte-agent.service'):
        require(not os.path.lexists(path), 'existing installation')
    tester = pwd.getpwnam('tester')
    home = Path(tester.pw_dir)
    require(1000 <= tester.pw_uid == tester.pw_gid < 60000 and home == Path('/home') / tester.pw_name
            and Path.cwd() == home / 'artifacts', 'unexpected runner account')
    # One run per overlay, including failed attempts. Only this empty latch survives cleanup.
    Path('/run/syte-visibility-files').mkdir(mode=0o700)
    return home, tester.pw_uid


def bounded(path, limit):
    require(path.resolve(strict=True) == path.absolute() and stat.S_ISREG(path.lstat().st_mode),
            'unexpected artifact type')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, 'invalid artifact size')
    return data


def copy_pack(pack):
    source = Path('rules')
    manifest = bounded(source / 'pack.manifest', 16384)
    entries = [line for line in manifest.decode().splitlines() if line and not line.startswith('#')]
    require(len(entries) == 19 and b'\n#min_agent: 0.1.5\n' in manifest, 'unexpected inventory')
    pack.mkdir()
    (pack / 'pack.manifest').write_bytes(manifest)
    for line in entries:
        digest, size, name = line.split()
        require(re.fullmatch(r'(?:[a-z-]+/){1,2}[A-Za-z0-9_-][A-Za-z0-9_.-]*', name), 'unsafe member')
        data = bounded(source / name, 1 << 20)
        require(str(len(data)) == size and hashlib.sha256(data).hexdigest() == digest, 'bad pack member')
        (pack / name).parent.mkdir(exist_ok=True, parents=True)
        with (pack / name).open('xb') as out:
            out.write(data)
    return hashlib.sha256(manifest).hexdigest()


class Fixtures:
    """Keep parents pinned and remove only entries we created, in reverse order."""

    def __init__(self, cleanup, home, uid, work):
        self.cleanup = cleanup
        self.dirs = {}
        self.owned = {}
        self.renamed = {}
        for path in (Path('/'), Path('/etc'), PROFILE, Path('/home'), home, home / '.ssh',
                     Path('/var'), Path('/var/lib'), work):
            self.directory(path, uid if path.is_relative_to(home) else 0)
        for name in ('Downloads', 'Downloads/nested', '.config', '.config/autostart',
                     '.config/systemd', '.config/systemd/user'):
            self.directory(home / name, uid, create=True)

    def slot(self, path):
        return self.dirs[path.parent], path.name

    def check(self, path):
        parent, name = self.slot(path)
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        require(os.path.samestat(current, self.owned[path]), 'fixture replaced: ' + str(path))
        return current

    def remove(self, path):
        path = self.renamed.get(path, path)
        current = self.check(path)
        parent, name = self.slot(path)
        remove = os.rmdir if stat.S_ISDIR(current.st_mode) else os.unlink
        remove(name, dir_fd=parent)

    def track(self, path, meta):
        self.owned[path] = meta
        self.cleanup.callback(self.remove, path)

    def directory(self, path, uid, create=False):
        parent, name = self.slot(path) if path != Path('/') else (None, path)
        if create:
            # Create as the account rather than chowning a slot below a user-writable parent.
            os.setegid(uid)
            try:
                os.seteuid(uid)
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                if name not in ('.config', 'systemd'):
                    raise
                create = False
            finally:
                os.seteuid(0)
                os.setegid(0)
        fd = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        self.cleanup.callback(os.close, fd)
        if create:
            self.track(path, os.fstat(fd))
        meta = os.fstat(fd)
        require(meta.st_uid == uid and not meta.st_mode & 0o022 and meta.st_dev == os.stat('/').st_dev,
                'untrusted directory: ' + str(path))
        self.dirs[path] = fd

    def write(self, path, data, append=False):
        parent, name = self.slot(path)
        flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        flags |= os.O_APPEND if append else os.O_CREAT | os.O_EXCL
        with os.fdopen(os.open(name, flags, 0o600, dir_fd=parent), 'wb', buffering=0) as out:
            meta = os.fstat(out.fileno())
            if append:
                require(os.path.samestat(meta, self.check(path)) and meta.st_nlink == 1, 'changed fixture')
            else:
                self.track(path, meta)
                uid = os.fstat(parent).st_uid
                os.fchown(out.fileno(), uid, uid)
            require(out.write(data) == len(data), 'short fixture write')
            return os.fstat(out.fileno())

    def move(self, old, new):
        parent, name = self.slot(old)
        dest, target = self.slot(new)
        self.check(old)
        # Linux RENAME_NOREPLACE: even a racing destination must never be overwritten.
        rename = ctypes.CDLL(None, use_errno=True).renameat2
        if rename(parent, os.fsencode(name), dest, os.fsencode(target), 1) != 0:
            raise OSError(ctypes.get_errno(), 'renameat2')
        # Keep the original cleanup order: children precede a renamed directory.
        self.renamed[old] = new
        self.owned[new] = self.owned.pop(old)
        return self.check(new)


def process_key(pid):
    ticks = int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19])
    return dict(pid=pid, start_ns=str(ticks * 10_000_000))


def identity(meta):
    return f'{meta.st_dev}:{meta.st_ino}'


def stop(child):
    child.terminate()
    try:
        child.wait(timeout=10)
    except sp.TimeoutExpired:
        child.kill()
        child.wait(timeout=3)
        raise


def run(work, home, uid, files):
    manifest = copy_pack(work / 'pack')
    marker = 'syte-' + os.urandom(10).hex()
    comment = f'# {marker}\n'.encode()
    digest = hashlib.sha256(comment).hexdigest()
    sleep_hash = hashlib.sha256(bounded(SLEEP, 1 << 20)).hexdigest()
    (work / 'state').mkdir()
    (work / 'rules.d').mkdir()
    (work / 'rules.d/visibility.ioc.txt').write_text(
        '#ioc-list 1\n#type: sha256\n#id: local-visibility\n#source: in-house\n'
        '#license: MIT OR Apache-2.0\n#severity: high\n'
        f'{digest} Benign.Comment\n{sleep_hash} Benign.Sleep\n')
    config, sock = work / 'agent.toml', work / 'ctl.sock'
    config.write_text(f'''[agent]
state_dir = "{work}/state"
scan_downloads = true
watch_user_persistence = true
[control]
socket_path = "{sock}"
[response]
mode = "audit"
[rules]
packaged_dir = "{work}/pack"
local_dir = "{work}/rules.d"
''')

    def ctl(*args):
        require(agent.poll() is None, 'agent exited')
        data = sp.check_output(['./syte-ctl', '--socket', sock, *args, '--json'], timeout=5)
        if args[0] == 'alerts':
            return [json.loads(line) for line in data.splitlines()]
        return json.loads(data)

    def wait(condition, reason):
        end = time.monotonic() + 20
        while not (result := condition()):
            require(agent.poll() is None and time.monotonic() < end, reason)
            time.sleep(0.15)
        return result

    def counters():
        status = ctl('status')
        require(status['boot_id'] == boot, 'agent restarted')
        values = {row['name']: int(row['value']) for row in status['pipeline']}
        for sensor in status['sensors']:
            values[sensor['name'] + '.dropped'] = int(sensor['dropped'])
        return values

    def live():
        values = counters()
        return values if all(values.get(k) == v for k, v in GAUGES.items()) else None

    def alerts():
        rows = ctl('alerts', 'list', '--limit', '1000')
        require(len(rows) < 1000, 'incomplete alert list')
        return [r['body']['alert'] for r in rows]

    def finding(path, rule, key=None):
        def matches():
            return [a for a in alerts() if a['payload']['rule_id'] == rule
                    and any(f['path'] == str(path) for f in a['payload']['evidence']['files'])
                    and (not key or (a['proc'] or {}).get('key') == key)]

        alert, = wait(matches, f'missing {rule} for {path}')
        header, cited = ctl('alerts', 'show', boot + '/' + alert['event_id'])
        require(header['type'] == 'alert' and header['body']['alert'] == alert
                and alert['boot_id'] == boot and cited['type'] == 'event', 'stored alert mismatch')
        event = cited['body']
        payload = alert['payload']
        evidence = payload['evidence']
        require(event['boot_id'] == boot and evidence['events'] == [dict(boot_id=boot, event_id=event['event_id'])]
                and event['proc'] == alert['proc'] and payload['count'] == 1, 'wrong event reference')
        if rule == IOC:
            require(payload['category'] == 'malware' and payload['severity'] == 'high', 'wrong IOC classification')
        else:
            require(payload['category'] == 'behavior' and payload['severity'] == 'medium'
                    and payload['confidence'] == 'low', 'wrong persistence classification')
        return event, evidence

    def check_file(path, rule, meta, kind):
        event, evidence = finding(path, rule)
        target = dict(path=str(path), id=identity(meta))
        attributes = dict(mode=meta.st_mode, owner=str(meta.st_uid), group=str(meta.st_gid),
                          size=str(meta.st_size), mtime=str(meta.st_mtime_ns), ctime=str(meta.st_ctime_ns))
        require(event['kind'] == kind and event['payload'] == dict(target, meta=attributes),
                f'wrong file observation: {path}')
        if rule == IOC:
            target['sha256'] = digest
        require(evidence['files'] == [target] and evidence['dedupe']['object'] == [
            dict(field='file.id', value=identity(meta))], f'wrong file evidence: {path}')
        if path.is_relative_to(home):
            require(event['proc'] is None and not evidence['processes'] and 'process' not in evidence['dedupe']
                    and 'user' not in evidence and 'target' not in evidence, 'guessed home attribution')
        elif event['proc'] is not None:
            require(event['proc']['key'] == process_key(os.getpid()), 'wrong system event lifetime')

    def check_sleep():
        # A fileless-looking argument is not evidence. Execute only the stock linked image.
        name = '/memfd:example (deleted)'
        child = sp.Popen([name, '40'], executable=SLEEP, user=uid, group=uid, extra_groups=[])
        try:
            key = process_key(child.pid)
            event, evidence = finding(SLEEP, IOC, key)
            exe_id = identity(SLEEP.stat())
            require(child.poll() is None and os.path.samefile(f'/proc/{child.pid}/exe', SLEEP)
                    and event['kind'] == 'process.exec' and event['proc']['snapshot']['exe_id'] == exe_id
                    and event['payload']['argv'][0] == name and 'fileless' not in event['payload']
                    and evidence['files'] == [dict(path=str(SLEEP), id=exe_id, sha256=sleep_hash)],
                    'linked sleep misclassified or not verified')
        finally:
            stop(child)

    with (work / 'agent.log').open('w+b') as log:
        agent = sp.Popen(['./syte-agent', '--config', config], stdin=sp.DEVNULL, stdout=log, stderr=log)
        try:
            wait(lambda: b'agent ready' in os.pread(log.fileno(), 65536, 0), 'agent not ready')
            require(b'process sensor: exec-sensor object sha256 ' + sys.argv[2].encode()
                    in os.pread(log.fileno(), 65536, 0), 'wrong embedded sensor')
            current = ctl('config', 'show')
            boot = current['boot_id']
            require(current['configured_mode'] == current['effective_mode'] == 'audit'
                    and current['enforcement_supported'] is False, 'expected audit-only agent')
            rules = ctl('rules', 'list')
            require(rules['boot_id'] == boot and rules['pack'] == dict(id='default', version='11', manifest_sha256=manifest)
                    and rules['total'] == 13 and not rules['pack_refused'] and not rules['local_skipped'], 'wrong pack')
            by_id = {r['id']: r for r in rules['rules']}
            for rule in (SYSTEM, USER, 'LNX-C2-0003'):
                row = by_id[rule]
                require(row['status'] == 'experimental' and row['source'] == 'packaged'
                        and row['policy_mode'] == row['effective_mode'] == 'audit', 'wrong policy: ' + rule)
            initial = wait(live, 'missing sensor coverage')
            require(initial['alerts.download_checked'] == 0, 'unexpected initial download activity')
            check_sleep()

            downloads = home / 'Downloads'
            partial = downloads / (marker + '.part')
            direct = downloads / (marker + '.txt')
            moved = downloads / (marker + '.bin')
            system = PROFILE / (marker + '.sh')
            excluded = [partial, downloads / 'nested' / marker, home / '.ssh/authorized_keys.bak',
                        home / '.zshrc.bak', home / '.config/autostart/ignored.desktop.bak',
                        home / '.config/systemd/user/ignored.socket']
            for path in excluded:
                files.write(path, comment)
            foreign = work / 'root-owned'
            files.write(foreign, comment)
            excluded.append(downloads / foreign.name)
            require(files.move(foreign, excluded[-1]).st_uid == 0, 'expected root-owned negative control')
            ignored = PROFILE / (marker + '.sh.disabled')
            files.write(ignored, b'# not a startup file\n')
            # Every user persistence fixture contains the same IOC bytes. Only path evidence may appear.
            sensitive = [home / '.ssh/authorized_keys2', home / '.zshrc',
                         home / '.config/autostart' / (marker + '.desktop'),
                         home / '.config/systemd/user' / (marker + '.service'),
                         home / '.config/systemd/user' / (marker + '.timer')]
            for path in sensitive:
                check_file(path, USER, files.write(path, comment), 'file.write_close')
            stage = work / marker
            files.write(stage, comment)
            system_meta = files.move(stage, system)
            check_file(system, SYSTEM, system_meta, 'file.create')
            check_file(system, IOC, system_meta, 'file.create')
            check_file(direct, IOC, files.write(direct, comment), 'file.write_close')
            files.write(direct, b'# changed\n', append=True)
            wait(lambda: counters()['alerts.download_checked'] >= initial['alerts.download_checked'] + 2,
                 'missing second download scan')
            # The stored moved-to hit fences the earlier non-IOC rewrite and negative controls.
            check_file(moved, IOC, files.move(partial, moved), 'file.create')
            forbidden = set(map(str, excluded + [ignored]))
            for alert in alerts():
                payload = alert['payload']
                for item in payload['evidence']['files']:
                    path = item['path']
                    require(path not in forbidden, 'out-of-scope alert: ' + path)
                    if Path(path) in sensitive:
                        require(payload['rule_id'] == USER and 'sha256' not in item, 'user startup content scanned')
                    if Path(path) in (direct, moved):
                        require(payload['rule_id'] == IOC, 'unexpected download finding')
            final = live()
            require(final and final['alerts.download_checked'] == initial['alerts.download_checked'] + 3,
                    'unexpected download scan count or lost coverage')
            require(final['sensor.home.records.rejected'] == initial['sensor.home.records.rejected'] + 1,
                    'expected only the wrong-owner download to be rejected')
            for key in ('sensor.home.failed', 'sensor.home.passwd.failed', 'sensor.home.lost.overflow',
                        'sensor.home.roots.unsupported', 'sensor.home.homes.limited', 'sensor.home.roots.expired',
                        'sensor.file.lost.overflow', 'home.dropped', 'file.dropped',
                        'alerts.download_missed', 'alerts.download_saturated', 'alerts.live_abandoned',
                        'alerts.store_failed', 'alerts.store_refused', 'queue.refused', 'queue.evicted'):
                require(final[key] == 0, 'unexpected loss: ' + key)
            files.move(downloads, home / marker)
            wait(lambda: (values := counters())['sensor.home.roots.expired'] > final['sensor.home.roots.expired']
                 and values['sensor.home.downloads.watched'] == 0, 'renamed watch did not expire')
        finally:
            stop(agent)
        require(agent.returncode == 0 and not sock.exists(), 'unclean agent shutdown')


if __name__ == '__main__':
    home, uid = check_guest()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    with tempfile.TemporaryDirectory(dir='/var/lib') as tmp, ExitStack() as cleanup:
        run(Path(tmp), home, uid, Fixtures(cleanup, home, uid, Path(tmp)))
    print('PASS audit-only downloads, startup paths, linked sleep control and watch expiry')
