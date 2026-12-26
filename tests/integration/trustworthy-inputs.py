"""Local IOC, capability and seeded observation checks. Disposable VM only."""

import datetime
import hashlib
import json
import os
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def counters(rows):
    return {row['name']: row['value'] for row in rows}


def check_probes(status, debian13):
    probes = {row['name']: row for row in status['capabilities']}
    require(probes['fanotify']['required'], 'base fanotify not required')
    if debian13:
        require(probes['fanotify']['available'], 'fanotify unavailable on Debian 13')
    for name in ('kernel.version_floor', 'fanotify.permission', 'fanotify.mark_ignore',
                 'fanotify.mark_evictable', 'fanotify.report_target_fid'):
        probe = probes[name]
        require(not probe.get('required') and isinstance(probe['available'], bool), name)
        require(probe['available'] or probe.get('detail'), f'{name}: no reason')
        if debian13:
            require(probe['available'], f"{name} unavailable on Debian 13: {probe.get('detail')}")
        print(name, 'available' if probe['available'] else 'unavailable')


def check_lists(status, lists, stale, future, undated, entries, skipped):
    health = status['rule_health']
    expected = {'ioc.ip.local.' + name: str(value) for name, value in
                [('lists', lists), ('stale', stale), ('future', future), ('undated', undated)]}
    quality = counters(health['ip_quality'])
    require(quality == expected, f'expected {expected}, got {quality}')
    require(quality.keys().isdisjoint(counters(status['pipeline'])), 'quality in pipeline')
    content = counters(health.get('content', []))
    if lists or skipped:
        require(content['ioc.ip'] == str(entries) and content['ioc.local_skipped'] == str(skipped),
                f'wrong IOC counts: {content}')
    else:
        require(not content, 'removed lists still loaded')
    print('PASS local IP lists', quality, 'entries', entries, 'skipped', skipped)


def process_key(pid):
    ticks = int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19])
    return {'pid': pid, 'start_ns': str(ticks * 1_000_000_000 // os.sysconf('SC_CLK_TCK'))}


def check_sockets(sample, listener, endpoints, udp, package):
    # The runner's setsid starts timeout as session leader, this script as its child.
    owner = process_key(os.getpid())
    leader = process_key(os.getsid(0))
    require(owner != leader and not sample['stale'], 'need a fresh sample and distinct leader')
    process = next(p for p in sample['processes'] if p['key'] == owner)
    if package:
        exe = process['executable']
        require(exe['path'] == os.readlink('/proc/self/exe') and exe.get('package') == package,
                f'expected listener executable owned by {package}')
        print('PASS dpkg owner', package)
    ns = os.stat('/proc/self/ns/net')
    require(process['net_namespace'] == f'{ns.st_dev}:{ns.st_ino}', 'wrong network namespace')
    require(process['session_leader'] == leader, 'wrong session leader')

    def observed(sock, protocol, remote=None):
        inode = str(os.fstat(sock.fileno()).st_ino)
        local = '127.0.0.1:' + str(sock.getsockname()[1])
        rows = [s for s in sample['sockets'] if s['inode'] == inode]
        require(len(rows) == 1 and rows[0]['owner'] == owner, f'wrong holder for {protocol} {local}')
        connection = {'protocol': protocol, 'local': local}
        if remote is not None:
            connection['remote'] = remote
        require(rows[0]['connection'] == connection, f'wrong socket addresses or direction: {local}')
        return rows[0]

    row = observed(listener, 'tcp')
    require(row['listening'] and row['tcp_state'] == 'listen', 'wrong listener state')
    print('PASS seeded listener, network namespace and session leader')
    for endpoint in endpoints:
        remote = '127.0.0.1:' + str(endpoint.getpeername()[1])
        row = observed(endpoint, 'tcp', remote)
        require(not row['listening'] and row['tcp_state'] == 'established',
                f'wrong established state for peer {remote}')
    row = observed(udp, 'udp')
    require(row['listening'] and 'tcp_state' not in row, 'wrong unconnected UDP state')
    print('PASS seeded TCP listener, both established loopback endpoints and UDP without TCP state')


def check_live_file(local, reload, wait_for, command, ctl):
    first, extra = b'# syte observation only\n', b'# changed comment\n'
    previous = hashlib.sha256(first).hexdigest()
    (local / 'local-file.ioc.txt').write_text(
        '#ioc-list 1\n#type: sha256\n#id: local-file\n#source: in-house\n'
        '#license: MIT OR Apache-2.0\n#severity: high\n' + previous + ' Benign.Comment\n')
    status = reload(3)
    require(counters(status['rule_health']['content'])['ioc.sha256'] == '1', 'missing local SHA')
    require(counters(status['pipeline'])['sensor.file.systemd_system.watched'] == '1',
            'systemd directory not watched')
    actor = {'key': process_key(os.getpid())}
    name = 'syte-comment-' + os.urandom(8).hex()
    path = '/etc/systemd/system/' + name

    def alerts(*args):
        rows = sp.check_output([*command, 'alerts', *args, '--json'], timeout=5).splitlines()
        return [json.loads(line) for line in rows]

    def matches(rule, target=path):
        return [row['body']['alert'] for row in alerts('list', '--limit', '1000')
                if row['body']['alert']['payload']['rule_id'] == rule
                and any(f['path'] == target for f in row['body']['alert']['payload']['evidence']['files'])]

    def finding(rule, category, severity, data, s, target=path):
        wait_for(lambda: matches(rule, target), f'missing {rule} for {target}')
        alert, = matches(rule, target)
        header, cited = alerts('show', alert['boot_id'] + '/' + alert['event_id'])
        require(header['type'] == 'alert' and header['body']['alert'] == alert
                and cited['type'] == 'event', 'alert show mismatch')
        event = cited['body']
        payload = alert['payload']
        evidence = payload['evidence']
        identity = f'{s.st_dev}:{s.st_ino}'
        meta = {'mode': s.st_mode, 'owner': str(s.st_uid), 'group': str(s.st_gid),
                'size': str(s.st_size), 'mtime': str(s.st_mtime_ns), 'ctime': str(s.st_ctime_ns)}
        require(event['kind'] == 'file.write_close' and event['proc'] == alert['proc'] == actor
                and event['payload'] == {'path': target, 'id': identity, 'meta': meta},
                'wrong stable writer or file metadata')
        require(payload['category'] == category and payload['severity'] == severity
                and payload['count'] == 1, f'wrong {rule} classification or count')
        digest = hashlib.sha256(data).hexdigest()
        parts = [('file.id', identity)]
        if category == 'integrity':
            parts = [('file.path', target), *parts, ('fim.previous_sha256', previous),
                     ('fim.current_sha256', digest)]
        require(evidence['events'] == [{'boot_id': event['boot_id'], 'event_id': event['event_id']}]
                and evidence['processes'] == [actor]
                and evidence['files'] == [{'path': target, 'id': identity, 'sha256': digest}]
                and evidence['dedupe'] == {'process': actor['key'], 'object': [
                    {'field': k, 'value': v} for k, v in parts]}, f'wrong {rule} evidence')
        return alert

    # Pin each parent. Never open an existing name for the first write, or
    # modify or unlink a replacement. This is not a unit or a drop-in.
    directory = os.O_DIRECTORY | os.O_NOFOLLOW
    etc = os.open('/etc', directory)
    systemd = os.open('systemd', directory, dir_fd=etc)
    root = os.open('system', directory, dir_fd=systemd)
    os.close(systemd)
    os.close(etc)
    flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK

    @contextmanager
    def fixture(entry):
        fd = os.open(entry, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=root)
        owned = os.fstat(fd)
        try:
            with os.fdopen(fd, 'wb', buffering=0) as out:
                require(out.write(first) == len(first), 'short first write')
                snapshot = os.fstat(out.fileno())
            yield snapshot
        finally:
            require(os.path.samestat(os.stat(entry, dir_fd=root, follow_symlinks=False), owned),
                    'refusing to remove changed fixture')
            os.unlink(entry, dir_fd=root)

    def pipeline():
        return counters(ctl('status')['pipeline'])

    with fixture(name) as before:
        # The stored SHA match is the barrier: observation finished before append.
        finding('ioc:local-file', 'malware', 'high', first, before)
        require(not matches('fim:content-changed'), 'first observation reported as a change')
        with os.fdopen(os.open(name, flags | os.O_APPEND, dir_fd=root), 'ab', buffering=0) as out:
            s = os.fstat(out.fileno())
            require(os.path.samestat(s, before) and s.st_nlink == 1, 'fixture replaced')
            require(out.write(extra) == len(extra), 'short append')
            after = os.fstat(out.fileno())
        changed = first + extra
        fim = finding('fim:content-changed', 'integrity', 'info', changed, after)

        # Rewrite the non-IOC bytes. A matching IOC would mask a spurious change.
        prior = pipeline()
        with os.fdopen(os.open(name, flags, dir_fd=root), 'wb', buffering=0) as out:
            s = os.fstat(out.fileno())
            require(os.path.samestat(s, after) and s.st_nlink == 1 and s.st_size == len(changed),
                    'changed fixture replaced')
            require(out.write(changed) == len(changed), 'short unchanged rewrite')
        wait_for(lambda: int(pipeline()['alerts.live_checked']) > int(prior['alerts.live_checked']),
                 'unchanged rewrite not checked')
        # The counter advances before the consumer sees the result. A later
        # stored match on a distinct inode fences both the worker and store.
        with fixture(name + '-barrier') as marker:
            finding('ioc:local-file', 'malware', 'high', first, marker, path + '-barrier')
            done = pipeline()
            for key in ('alerts.live_missed', 'alerts.live_saturated', 'alerts.live_abandoned'):
                require(done[key] == prior[key], f'live check lost: {key}')
            require(matches('fim:content-changed') == [fim], 'unchanged rewrite raised or merged FIM')
    os.close(root)
    print('PASS live file SHA-256, verified change, unchanged rewrite and cited writer')


def run(work, listener, endpoints, udp):
    release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines()
                   if '=' in line)
    debian13 = (release['ID'].strip('"') == 'debian'
                and release.get('VERSION_ID', '').strip('"') == '13')
    local = work / 'rules.d'
    local.mkdir()
    (work / 'state').mkdir()
    config = work / 'agent.toml'
    config.write_text(f'''[agent]
state_dir = "{work}/state"
[control]
socket_path = "{work}/ctl.sock"
[response]
mode = "audit"
[rules]
packaged_dir = "{work}/no-pack"
local_dir = "{local}"
''')

    def write_list(name, entries, date=None):
        header = (f'#ioc-list 1\n#type: ip\n#id: local-{name}\n#source: in-house\n'
                  '#license: MIT OR Apache-2.0\n')
        if date:
            header += f'#date: {date}\n'
        (local / f'local-{name}.ioc.txt').write_text(header + entries + '\n')

    client = ['./syte-ctl', '--socket', str(work / 'ctl.sock')]

    def ctl(command):
        return json.loads(sp.check_output([*client, command, '--json'], timeout=10,
                                          stderr=sp.PIPE if command == 'observations' else None))

    def fresh_sample():
        for attempt in range(3):
            if attempt:
                time.sleep(5)  # Minimum interval between sampler starts.
            try:
                sample = ctl('observations')
            except sp.CalledProcessError as error:
                unavailable = b'syte-ctl: this agent cannot serve the request: '
                if error.returncode != 1 or not error.stderr.startswith(unavailable):
                    raise
            else:
                if not sample['stale']:
                    return sample
        raise RuntimeError('observations unavailable or stale after three requests')

    def wait_for(condition, reason):
        end = time.monotonic() + 20
        while not condition():
            require(agent.poll() is None and time.monotonic() < end, reason)
            time.sleep(0.1)

    def reload(number):
        agent.send_signal(signal.SIGHUP)
        wait_for(lambda: counters(ctl('status')['pipeline'])['config.reloads'] == str(number),
                 f'reload {number} not applied')
        return ctl('status')

    today = datetime.datetime.now(datetime.timezone.utc).date()
    future = today + datetime.timedelta(days=7)
    write_list('current', '192.0.2.1', today)
    write_list('old', '192.0.2.2\n192.0.2.3', today - datetime.timedelta(days=60))
    write_list('future', '192.0.2.4', future)
    write_list('undated', '192.0.2.5')
    write_list('bad', 'not-an-ip', future)
    log = work / 'agent.log'
    with log.open('w') as output:
        agent = sp.Popen(['./syte-agent', '--config', str(config)], stdout=output, stderr=output)
        try:
            wait_for(lambda: 'agent ready' in log.read_text(), 'agent not ready')
            status = ctl('status')
            check_probes(status, debian13)
            check_lists(status, 4, 1, 1, 1, 5, 1)
            (local / 'local-old.ioc.txt').unlink()
            write_list('bad', '192.0.2.6', future)
            check_lists(reload(1), 4, 0, 2, 1, 4, 0)
            for path in local.glob('*.ioc.txt'):
                path.unlink()
            check_lists(reload(2), 0, 0, 0, 0, 0, 0)
            if counters(status['pipeline'])['sensor.process.built_in'] == '0':
                print('No process sensor in build; seeded observations not covered')
            else:
                wait_for(lambda: not ctl('processes')['seeding'], 'seed not published')
                package = None
                if debian13:
                    path = os.readlink('/proc/self/exe')
                    result = sp.check_output(['dpkg-query', '--search', path], text=True, timeout=5)
                    package, _, owned = result.strip().partition(': ')
                    require(package and owned == path and ',' not in package,
                            'expected one dpkg owner for the Python interpreter')
                check_sockets(fresh_sample(), listener, endpoints, udp, package)
            probes = {p['name']: p['available'] for p in status['capabilities']}
            if debian13 or (probes['fanotify.report_target_fid'] and
                            tuple(map(int, os.uname().release.split('.')[:2])) >= (5, 17)):
                check_live_file(local, reload, wait_for, client, ctl)
            else:
                print('Legacy guest: live file checks require target FID and PIDFD support')
        finally:
            agent.terminate()
            try:
                agent.wait(timeout=10)
            except sp.TimeoutExpired:
                agent.kill()
                agent.wait(timeout=5)
                raise
        require(agent.returncode == 0 and not (work / 'ctl.sock').exists(), 'unclean shutdown')


if __name__ == '__main__':
    require(sys.argv[1:] == ['--in-disposable-vm'] and os.geteuid() == 0,
            'requires --in-disposable-vm and guest root')
    sp.run(['systemd-detect-virt', '--quiet', '--vm'], check=True, timeout=5)
    require(os.uname().nodename == 'testvm', 'test VM required')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp, socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(5)
        with socket.socket() as first, socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind(('127.0.0.1', 0))
            first.settimeout(5)
            first.connect(listener.getsockname())
            with listener.accept()[0] as second:
                run(Path(tmp), listener, (first, second), udp)
