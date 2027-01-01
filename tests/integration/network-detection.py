"""Stored detection acceptance. Fresh disposable Debian 13 x86_64 KVM only.

Use the restricted user NIC (restrict=on; only the runner's SSH forward), no
--keep. Stock release with require-exec-sensor, both binaries and rules from
the same checkout. SHA is the verified embedded object SHA-256; IMAGE_PIN is
the Debian image SHA-512. Needs BTF, iproute2, Python sqlite3, an ext/XFS/
Btrfs root and free loopback UDP/53. Stages root-owned copies at installed
paths in the guest, not a package installer or service-manager test.

sh scripts/vm-test.sh --accel kvm --check --pin "$IMAGE_PIN" --timeout 480 debian13 \
  "$B/syte-agent" "$B/syte-ctl" rules tests/integration/network-visibility.py \
  tests/integration/network-evidence.py tests/integration/network-detection.py \
  -- setsid --fork --wait timeout -k 20 440 env \
  AGENT_SUM="$(sha256sum < "$B/syte-agent" | cut -d' ' -f1)" \
  CTL_SUM="$(sha256sum < "$B/syte-ctl" | cut -d' ' -f1)" \
  PACK_SUM="$(sha256sum < rules/pack.manifest | cut -d' ' -f1)" \
  python3 -I -B network-detection.py --in-disposable-vm "$SHA"

0 all checks passed, 1 contradiction or harness failure, 2 missing evidence.
First-peer and periodic findings are transient. Without per-signal evidence
this test reports them UNAVAILABLE even if their inputs and no-alert checks pass.
"""

import datetime
import errno
import hashlib
import json
import os
import re
import runpy
import signal
import socket
import sqlite3
import stat
import subprocess as sp
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path
from types import SimpleNamespace


net = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name('network-evidence.py'))))
base, require, observed = net.base, net.require, net.observed
AGENT, CTL = Path('/usr/bin/syte-agent'), Path('/usr/bin/syte-ctl')
ETC, PACK, STATE, RUN = map(Path, ('/etc/syte', '/usr/share/syte/rules', '/var/lib/syte', '/run/syte'))
CONFIG, CONTROL = ETC / 'agent.toml', RUN / 'ctl.sock'
APPROVAL = ETC / 'network-indicators.approved'
ORDINARY = ETC / 'rules.d/local-ordinary.ioc.txt'
LOCAL, LISTED, EXTRA, DOC = '127.0.0.1', '127.0.0.2', '127.0.0.3', '192.0.2.77'
DIRECT = 'LNX-C2-0001'
TITLE = 'Network connection with an IP address on an indicator list'
DETECT = dict(net.TCP, detection=True)
UDP = dict(DETECT, udp=True, accounting=True)
HISTORY = dict(DETECT, history_ms=180000)
DNS = dict(HISTORY, udp=True, accounting=True, dns=True)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stage_artifacts():
    require(len(sys.argv) == 3 and sys.flags.isolated and sys.dont_write_bytecode, 'use documented guest command')
    base.check_guest()
    require(os.uname().machine == 'x86_64' and sp.check_output(
        ['/usr/bin/systemd-detect-virt', '--vm'], timeout=5).strip() == b'kvm', 'KVM required')
    existing = (AGENT, CTL, PACK.parent, '/usr/lib/systemd/system/syte-agent.service')
    require(not any(os.path.lexists(p) for p in existing), 'guest already provisioned')
    os.umask(0o077)
    for directory in (ETC, ETC / 'rules.d', ETC / 'network.d', PACK.parent, PACK, STATE, RUN):
        directory.mkdir()

    def copy(source, target, expected, limit):
        require(source.resolve(strict=True) == source.absolute(), 'linked artifact')
        with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, 'invalid artifact')
            data = stream.read(limit + 1)
        require(len(data) == info.st_size and digest(data) == expected, 'artifact digest mismatch')
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as output:
            output.write(data)
        return data

    for path, key in ((AGENT, 'AGENT_SUM'), (CTL, 'CTL_SUM')):
        copy(Path(path.name), path, os.environ[key], 256 << 20)
        path.chmod(0o700)
    manifest = copy(Path('rules/pack.manifest'), PACK / 'pack.manifest', os.environ['PACK_SUM'], 16384)
    for line in manifest.decode().splitlines():
        if not line or line.startswith('#'):
            continue
        sha, size, name = line.split()
        require(re.fullmatch(r'(?:[a-z-]+/){1,5}[A-Za-z0-9_-][A-Za-z0-9_.-]*', name)
                and 0 < int(size) <= 2 << 20, 'invalid pack member')
        copy(Path('rules') / name, PACK / name, sha, int(size))


def indicators(kind, name, entries, published):
    day = datetime.datetime.fromtimestamp(published // base.SECOND, datetime.UTC).date()
    return (f'#ioc-list 1\n#type: {kind}\n#id: {name}\n#source: in-house\n#license: MIT OR Apache-2.0\n'
            f'#date: {day}\n{entries}\n').encode()


def approval(case, now):
    expired = case == 'expired'
    published = now - (7200 if expired else 60) * base.SECOND
    expires = published + 3600 * base.SECOND
    kind, entries = ('domain', 'sy4.example.com') if case == 'domain' else ('ip', LISTED + '\n' + EXTRA)
    name = 'local-approved-' + kind
    data = indicators(kind, name, entries, published)
    pin = (f'syte-network-approval-v1\n{kind}\tin-house\tMIT OR Apache-2.0\t{name}\t{digest(data)}\t'
           f'{published}\t{expires}\n').encode()
    if case == 'tampered':
        data += b'127.0.0.4\n'  # Still parseable; the operator never approved these bytes.
    return name, data, pin


def lists(ordinary=False, approved=None):
    # All writes are to files created by this harness, between daemon runs.
    APPROVAL.unlink(missing_ok=True)
    if not ordinary:
        ORDINARY.unlink(missing_ok=True)
    elif not ORDINARY.exists():
        ORDINARY.write_bytes(indicators('ip', 'local-ordinary', LISTED, time.time_ns()))
    if approved:
        name, data, pin = approval(approved, time.time_ns())
        (ETC / 'network.d' / (name + '.list')).write_bytes(data)
        APPROVAL.write_bytes(pin)


def configure(state, scope):
    options = [('enabled', 'network_monitor'), ('detection', 'network_detection'), ('udp', 'udp_monitor'),
               ('accounting', 'network_accounting'), ('dns', 'dns_queries')]
    lines = ['[agent]', f'state_dir = "{state}"'] + [f'{key} = true' for name, key in options if scope[name]]
    if scope['history_ms']:
        lines.extend(['[store]', f'network_history_ms = {scope["history_ms"]}'])
    lines.extend(['[response]', 'mode = "audit"', ''])
    CONFIG.write_text('\n'.join(lines))


def command(*args):
    # No CLI output is sent to the runner. Check raw bytes before decoding.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        rc = sp.run([CTL, *args], stdin=sp.DEVNULL, stdout=out, stderr=err, timeout=8).returncode
        require(out.tell() <= 2 << 20 and err.tell() <= 65536, 'oversized CLI response')
        data = os.pread(out.fileno(), out.tell(), 0)
        base.privacy(data)
        base.privacy(os.pread(err.fileno(), err.tell(), 0))
        require(rc == 0, f'ctl {args[0]} failed: {rc}')
        return data.decode()


def ctl(*args):
    return json.loads(command(*args, '--json'))


def wait(probe, why, seconds=8):
    end = time.monotonic() + seconds
    while True:
        result = probe()
        if result:
            return result
        observed(time.monotonic() < end, why)
        time.sleep(0.15)


def status():
    row = ctl('status')
    return row, {k: base.number(c['value']) for k, c in base.indexed(row['pipeline']).items()}


def stored():
    lines = command('alerts', 'list', '--limit', '16', '--json').splitlines()
    require(len(lines) < 16, 'truncated alert inventory')
    rows = [json.loads(line) for line in lines]
    require(all(r['type'] == 'alert' for r in rows), 'unexpected list response')
    return [r['body'] for r in rows]


def verify_alert(item, boot, rule, severity):
    event = item['alert']
    p = event['payload']
    require(event['boot_id'] == boot and event['kind'] == 'alert.raise' and p['rule_id'] == rule
            and p['severity'] == severity and p['count'] == 1, f'wrong boot, rule, severity or merged count: {rule}')
    return p


def citation(item, lines, kind, remote, owner):
    alert = item['alert']
    header, cause = lines
    event = cause['body']
    connection = event['payload']
    require(header['type'] == 'alert' and header['body']['alert'] == alert and cause['type'] == 'event'
            and event['boot_id'] == alert['boot_id'] and event['kind'] == kind
            and event['proc']['key'] == owner and connection['protocol'] == 'tcp'
            and connection['direction'] == ('outbound' if kind == 'net.connect' else 'inbound')
            and connection['remote'] == remote, 'wrong stored TCP citation')
    require(alert['payload']['evidence']['events'] == [dict(boot_id=event['boot_id'], event_id=event['event_id'])],
            'missing or extra cited events')


def readback(item):
    alert = item['alert']
    lines = command('alerts', 'show', alert['boot_id'] + '/' + alert['event_id'], '--json').splitlines()
    rows = [json.loads(line) for line in lines]
    require(rows and rows[0]['type'] == 'alert' and rows[0]['body']['alert'] == alert, 'full-ID readback mismatch')
    return rows


def settle(expected):
    if expected:
        deadline = time.monotonic() + 8
        while len(stored()) < len(expected):
            require(time.monotonic() < deadline, 'missing committed alert: ' + expected[-1])
            time.sleep(0.15)
    time.sleep(1.2)  # More than the live worker's 500 ms TCP linking hold.
    items = stored()
    require(len(items) == len(expected), f'expected {len(expected)} stored alerts, got {len(items)}')
    require([i['alert']['payload']['rule_id'] for i in items] == expected, 'wrong stored alert order or rule')
    for item in items:
        require(item['alert']['payload']['count'] == 1, 'duplicate match merged into stored alert')
        readback(item)
    return items


def inspect_store(state, *, empty=False):
    # Read only after clean shutdown. Check actual rows, not just the display scope.
    with closing(sqlite3.connect((state / 'store.db').as_uri() + '?mode=ro', uri=True, timeout=2)) as db:
        require(not db.execute('SELECT 1 FROM action_audit LIMIT 1').fetchone(), 'response audit entry found')
        if empty:
            require(not db.execute('SELECT 1 FROM network_history LIMIT 1').fetchone(), 'history not cleared')
        for query in ('SELECT event FROM alerts', 'SELECT event FROM events', 'SELECT record FROM network_history'):
            for index, (value,) in enumerate(db.execute(query + ' LIMIT 4097')):
                require(index < 4096 and len(value) <= 1 << 20, 'store privacy scan exceeded bound')
                base.privacy(value.encode())


class Session:
    def __init__(self, agent, state, scope):
        self.agent, self.state, self.scope = agent, state, scope
        self.owner = base.process_key(os.getpid())
        self.ns = str(os.stat('/proc/self/ns/net').st_ino)
        policy = ctl('config', 'show')
        self.boot = policy['boot_id']
        require(policy['configured_mode'] == policy['effective_mode'] == 'audit'
                and policy['enforcement_supported'] is False, 'not audit-only')
        rules = ctl('rules', 'list')
        require(not rules['pack_refused'] and rules['pack']['manifest_sha256'] == os.environ['PACK_SUM']
                and rules['local_skipped'] == 0 and rules['overrides'] == 0, 'pack refused or changed')
        row, values = status()
        require(row['boot_id'] == self.boot and not any(k.startswith('preexec.') for k in values), 'lab or wrong boot')
        content = base.indexed(row['rule_health']['content'])
        require(base.number(content['ioc.ip']['value']) == int(ORDINARY.exists())
                and content['ioc.local_skipped']['value'] == '0', 'wrong ordinary IP list inventory')

        def ready():
            counters = status()[1]
            return (counters['sensor.process.connect.attached'] == counters['alerts.store_available'] == 1
                    and (not scope['udp'] or counters.get('network.udp.active') == 1))

        wait(ready, 'TCP sensor, requested datagram monitor or store unavailable')
        self.generation = None
        if scope['enabled']:
            observed('alerts.network_observed' in values, 'network detection not connected to alert path')
            page = self.page()
            checks = base.indexed(page['coverage']['checks'])
            for name in ('network_detection', 'network_history'):
                if name == 'network_detection' or scope['history_ms']:
                    observed(checks[name]['state'] not in ('off', 'unavailable', 'paused'), name + ' unavailable')

    def page(self):
        before = base.now()
        data = net.net_reply(self.agent, CONTROL, {}, False)
        generation = base.number(data['generation'])
        require(before <= base.number(data['at']) <= base.now(), 'stale network page')
        if self.generation is None:
            self.generation = generation
        net.check_page(data, self.scope, self.boot, self.generation, {})
        require(not data['gaps']['cursor_lost'] and not data['coverage']['paused'], 'network page lost or paused')
        return data

    def find(self, phase, local, peer=None):
        return wait(lambda: net.rows(self.page(), phase, local, peer), 'missing live ' + phase)

    def consumed(self, minimum=1):
        wait(lambda: status()[1]['alerts.network_observed'] >= minimum, 'no detector input evidence')

    def opt_out(self):
        generation = base.number(ctl('config', 'show')['generation'])
        configure(self.state, net.OFF)
        self.agent.send_signal(signal.SIGHUP)
        wait(lambda: base.number(ctl('config', 'show')['generation']) == generation + 1, 'opt-out reload refused')
        old, self.generation, self.scope = self.generation, None, net.OFF
        self.page()
        require(self.generation > old, 'network generation not invalidated')


@contextmanager
def running(state, scope):
    state.mkdir(exist_ok=True)
    configure(state, scope)
    with tempfile.TemporaryFile() as output:
        agent = sp.Popen([AGENT, '--config', CONFIG], stdin=sp.DEVNULL, stdout=output, stderr=output)
        try:
            def ready():
                observed(agent.poll() is None, 'agent exited before readiness')
                log = os.pread(output.fileno(), 65536, 0)
                return log if b'agent ready' in log else None

            log = wait(ready, 'agent startup timeout', 25)
            require(b'process sensor: exec-sensor object sha256 ' + sys.argv[2].encode() in log,
                    'sensor digest mismatch')
            session = Session(agent, state, scope)
            yield session
            actions = ctl('actions', 'list')
            require(actions['boot_id'] == session.boot and actions['actions'] == [] and actions['next_before'] is None,
                    'response action observed')
        finally:
            agent.terminate()
            try:
                agent.wait(timeout=12)
            except sp.TimeoutExpired:
                agent.kill()
                agent.wait(timeout=3)
                raise
            require(os.fstat(output.fileno()).st_size <= 1 << 20, 'oversized daemon log')
            base.privacy(os.pread(output.fileno(), 1 << 20, 0))
            if (state / 'store.db').is_file():
                inspect_store(state)
        require(agent.returncode == 0 and not CONTROL.exists(), 'unclean agent shutdown')


def local_socket(address=LOCAL, port=0, kind=socket.SOCK_STREAM):
    require(address in (LOCAL, LISTED, EXTRA, DOC), 'unexpected fixture address')
    sock = socket.socket(socket.AF_INET, kind)
    try:
        sock.settimeout(4)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'lo\0')
        sock.bind((address, port))
        return sock
    except BaseException:
        sock.close()
        raise


def refuse(reserved):
    with local_socket() as caller:
        require(caller.connect_ex(reserved.getsockname()) == errno.ECONNREFUSED, 'expected local refusal')
        return base.endpoint(caller)


def direct(session, *, approved=False):
    with local_socket(LISTED) as target:
        local, peer = refuse(target), base.endpoint(target)
        if session.scope['enabled']:
            session.find('attempt', local, peer)
            session.consumed()
        item, = settle([DIRECT])
        p = verify_alert(item, session.boot, DIRECT, 'high')
        citation(item, readback(item), 'net.connect', peer, session.owner)
        if approved:
            require('; approved list local-approved-ip (127.0.0.2/32, published ' in p['title']
                    and ', expires ' in p['title'], 'approved source not identified')
        else:
            require(p['title'] == TITLE, 'ordinary alert attributed to approval')
        return item, peer


def outbound(state, scope, approval_case):
    lists(ordinary=approval_case != 'valid', approved=approval_case)
    with running(state, scope) as session:
        if approval_case in ('expired', 'tampered'):
            with local_socket(EXTRA) as target:
                local = refuse(target)
                session.find('attempt', local, base.endpoint(target))
                session.consumed()
                settle([])
        direct(session, approved=approval_case == 'valid')
        if not scope['enabled']:
            # The daemon without a network worker returns unavailable, not an empty live stream.
            row, values = status()
            require(not any(k.startswith(('network.socket.', 'alerts.network_')) for k in values)
                    and not row['coverage']['running']['udp_monitor'], 'default monitoring active')
            code = sp.run([CTL, 'network', '--json'], capture_output=True, timeout=5)
            require(code.returncode != 0 and not code.stdout and b'unavailable' in code.stderr,
                    'default network.list did not report unavailable')
    inspect_store(state, empty=True)


def inbound(state):
    lists(approved='valid')
    with running(state, DETECT) as session, local_socket(LISTED) as idle, local_socket() as listener:
        idle.listen(1)
        session.find('listen', base.endpoint(idle))
        session.consumed()
        settle([])
        listener.listen(1)
        with local_socket(LISTED) as client:
            client.connect(listener.getsockname())
            peer = base.endpoint(client)
            settle([])  # A completed handshake is not an accept.
            with listener.accept()[0]:
                session.find('accept', base.endpoint(listener), peer)
                item, = settle([DIRECT])
                p = verify_alert(item, session.boot, DIRECT, 'high')
                require('approved list local-approved-ip' in p['title'], 'missing inbound approval')
                citation(item, readback(item), 'net.accept', peer, session.owner)


def connected(state):
    lists(approved='valid')
    with (running(state, UDP) as session, local_socket(kind=socket.SOCK_DGRAM) as client,
          local_socket(LISTED, kind=socket.SOCK_DGRAM) as peer):
        client.connect(peer.getsockname())
        local, remote = base.endpoint(client), base.endpoint(peer)
        net.message(peer, client, 71, to=client.getsockname())
        received, = session.find('udp_receive', local, remote)
        require(received['peer_source'] == 'connected_socket' and received['process'] == session.owner,
                'wrong connected receive evidence')
        session.consumed()
        settle([])
        net.message(client, peer, 91, named=True)
        sent, = session.find('udp_send', local, remote)
        require(sent['peer_source'] == 'connected_socket' and sent['socket'] == received['socket'],
                'wrong connected send evidence')
        item, = settle(['network:listed-peer'])
        p = verify_alert(item, session.boot, 'network:listed-peer', 'medium')
        require(item['alert']['proc']['key'] == session.owner and 'UDP send' in p['title']
                and 'connected socket' in p['title'] and p['evidence']['connections'] == [sent['connection']],
                'wrong stored UDP evidence')


@contextmanager
def local_route():
    # A guest-only local route, not an interface address; no packet leaves lo.
    def route(action):
        sp.run(['/usr/sbin/ip', '-4', 'route', action, 'local', DOC + '/32', 'dev', 'lo'], check=True, timeout=5)
    route('add')
    try:
        yield
    finally:
        route('del')


def failures(state):
    lists()
    with local_route(), running(state, DETECT) as session, local_socket(DOC) as target:
        peer = base.endpoint(target)
        lifetimes = set()
        for i in range(5):
            local = refuse(target)
            fact, = session.find('failed', local, peer)
            require(fact['process'] == session.owner and fact['connection']['direction'] == 'outbound',
                    'wrong refused actor')
            lifetimes.add(fact['socket']['lifetime'])
            if i == 3:
                session.consumed(4)
                settle([])
        require(len(lifetimes) == 5, 'not five distinct sockets')
        item, = settle(['network:failures'])
        p = verify_alert(item, session.boot, 'network:failures', 'low')
        require(p['evidence']['connections'][0]['remote'] == peer, 'wrong failure peer')


def periodic_window(times):
    require(len(times) == 6, 'need six periodic sends')
    gaps = [b - a for a, b in zip(times, times[1:])]
    observed(all(10 * base.SECOND <= gap <= 300 * base.SECOND and abs(gap - gaps[0]) <= gaps[0] // 20
                 for gap in gaps), 'insufficient periodic timing precision')


def pattern(state):
    lists()
    with local_route(), running(state, UDP) as session, local_socket(kind=socket.SOCK_DGRAM) as sender:
        start, port = time.monotonic(), 0
        # Six sends, 13 s apart. Rebinding the same service spans >60 s
        # before a new bind. Keep both the actor and namespace unchanged.
        for i in range(6):
            time.sleep(max(0, start + 13 * i - time.monotonic()))
            with local_socket(DOC, port, socket.SOCK_DGRAM) as sink:
                port = sink.getsockname()[1]
                net.message(sender, sink, 73, to=sink.getsockname(), named=True)
                if i == 5:
                    with local_socket(DOC, 0, socket.SOCK_DGRAM) as changed:
                        session.find('udp_bind', base.endpoint(changed))
        page = session.page()
        sends = net.rows(page, 'udp_send', base.endpoint(sender), f'{DOC}:{port}')
        observed(len(sends) == 6, 'periodic inputs missing')
        require(all(f['process'] == session.owner for f in sends), 'periodic caller changed')
        periodic_window(sorted(base.number(f['at']) for f in sends))
        session.consumed(6)
        item, = settle(['network:udp-bind-change'])
        verify_alert(item, session.boot, 'network:udp-bind-change', 'info')
        print('PASS 6 bind info, periodic inputs and no persisted novelty or periodic alerts', flush=True)
        raise net.Unavailable('first-peer and periodic are transient; no per-finding runtime counters')


def dns(state):
    lists(approved='domain')
    with (running(state, DNS) as session, local_socket(kind=socket.SOCK_DGRAM) as resolver,
          local_socket(LOCAL, 53, socket.SOCK_DGRAM) as sink, local_socket(kind=socket.SOCK_DGRAM) as sender,
          local_socket(kind=socket.SOCK_DGRAM) as receiver):
        resolver.connect(sink.getsockname())
        sender.connect(receiver.getsockname())
        query, _, name, qtype, _ = net.dns_payload(socket.AF_INET)
        # SendProof needs a settled 5 s interval, later batches (>32 records)
        # and refreshed loss counters. Use only an unrelated local sink.
        for tick in range(440):
            if tick == 240:
                require(resolver.send(query) == len(query) and sink.recvfrom(512) == (query, resolver.getsockname()),
                        'DNS loopback control failed')
                send, = session.find('udp_send', base.endpoint(resolver), base.endpoint(sink))
                require(send.get('peer_source') == 'connected_socket' and send['actor'] == 'caller'
                        and send['process'] == session.owner, 'wrong resolver socket attribution')
            net.message(sender, receiver, 47, named=True)
            time.sleep(0.025)
        session.consumed()
        page = session.page()
        questions = [q for q in page['dns'] if q['local'] == base.endpoint(resolver)
                     and q['remote'] == base.endpoint(sink) and 'answer' not in q]
        observed(questions, 'no live DNS question')
        question, = questions
        require(question['question'] == name and question['qtype'] == qtype, 'wrong DNS question')
        item, = settle(['network:listed-domain'])
        p = verify_alert(item, session.boot, 'network:listed-domain', 'medium')
        require('live DNS question' in p['title'] and not p['evidence']['connections'], 'wrong stored DNS basis')
        if 'requester' not in question:
            require(item['alert']['proc'] is None, 'stored a guessed DNS requester')
            raise net.Unavailable('connected DNS requester unavailable')
        require(question['requester'] == session.owner and question['netns'] == session.ns
                and item['alert']['proc'] is not None and item['alert']['proc']['key'] == session.owner,
                'wrong DNS caller')
        observed(status()[1]['alerts.network_stored'] > 0, 'DNS history control missing')


def history(state, opt_out=False):
    lists(approved='valid')
    with running(state, HISTORY) as first:
        item, peer = direct(first, approved=True)
        record, = [r for r in first.page()['records'] if r['fact']['phase'] == 'attempt'
                   and r['fact']['connection'].get('remote') == peer]
        observed(status()[1]['alerts.network_stored'] > 0, 'no history commit')
        if opt_out:
            first.opt_out()
            before = status()[1]['alerts.network_observed']
            with local_socket(EXTRA) as target:
                refuse(target)
            require(settle([DIRECT]) == [item], 'new detection or changed alert after opt-out')
            first.page()
            require(status()[1]['alerts.network_observed'] == before, 'continued collecting after opt-out')
    if opt_out:
        inspect_store(state, empty=True)
        return
    with running(state, HISTORY) as second:
        require(first.boot != second.boot and settle([DIRECT]) == [item], 'restart lost or duplicated alert')
        retained = second.page()['records']
        require(retained.count(record) == 1, 'retained attempt absent or duplicated')
        citation(item, readback(item), 'net.connect', peer, first.owner)
        require(status()[1]['alerts.raised'] == 0, 'history replayed into detection')


def compare_cli(raw, parsed, text):
    for name in ('boot_id', 'generation', 'records', 'traffic', 'dns', 'gaps', 'next_before'):
        require(raw.get(name) == parsed.get(name), 'CLI JSON differs from network.list: ' + name)
    require(text.startswith(f'Network boot={raw["boot_id"]} generation={raw["generation"]} at_ns='),
            'CLI text scope mismatch')
    policy = ('enabled', 'udp', 'dns', 'accounting', 'detection', 'history_ms', 'paused')
    for key in policy:
        require(raw['coverage'][key] == parsed['coverage'][key], 'CLI policy mismatch')
    expected = ' '.join(f'{k}={str(raw["coverage"][k]).lower()}' for k in policy)
    require('Policy (not coverage): ' + expected + '\n' in text, 'CLI text policy mismatch')
    gaps = ' '.join(f'{k}={str(raw["gaps"].get(k, "unknown")).lower()}' for k in (*net.GAPS, 'cursor_lost'))
    require('Gaps: ' + gaps + '\n' in text, 'CLI text gap mismatch')

    def sources(page):
        return [(c['name'], c['state'], c['reason'], str(c['required']).lower()) for c in page['coverage']['checks']]

    shown = re.findall(r'^Coverage: (\S+) state=(\S+) reason=(\S+) required=(\S+) ', text, re.M)
    require(shown == sources(raw) == sources(parsed) and shown, 'CLI source coverage mismatch')
    records = re.findall(r'^  \S+ (\w+) boot=(\S+) seq=(\d+) at_ns=(\d+) (\w+) direction=(\S+) local=(\S+) peer=(\S+)',
                         text, re.M)
    expected, actors = [], []
    for row in raw['records']:
        fact = row['fact']
        proc = fact.get('process')
        actor = f'{row["boot_id"]}/{proc["pid"]}@{proc["start_ns"]}' if proc else 'unknown'
        actors.append((fact['actor'], actor))
        conn = fact['connection']
        expected.append((fact['phase'], row['boot_id'], row['seq'], fact['at'], conn['protocol'],
                         conn.get('direction', 'unknown'), conn.get('local', 'unknown'), conn.get('remote', 'unknown')))
    require(records == expected and records, 'CLI text records differ from network.list')
    require(re.findall(r'^    actor=(\S+) process=(\S+) ', text, re.M) == actors, 'CLI actor mismatch')


def cli(state):
    lists()
    with running(state, DETECT) as session, local_socket() as listener:
        listener.listen(1)
        session.find('listen', base.endpoint(listener))
        session.consumed()
        raw = session.page()
        parsed, text = ctl('network'), command('network')
        after = session.page()
        observed(raw['records'] == after['records'] and raw['gaps'] == after['gaps'], 'unstable network sample')
        compare_cli(raw, parsed, text)
        settle([])


def main():
    stage_artifacts()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    stages = [('1 defaults', outbound, net.OFF, None), ('2 ordinary', outbound, DETECT, None),
              ('3 approved', outbound, DETECT, 'valid'), ('3 expired', outbound, DETECT, 'expired'),
              ('3 tampered', outbound, DETECT, 'tampered'), ('4 inbound', inbound), ('5 connected UDP', connected),
              ('6 failures', failures), ('6 periodic/novelty', pattern), ('7 DNS', dns), ('8 restart', history),
              ('9 opt-out', history, True), ('10 CLI', cli)]
    failed = unavailable = False
    for index, (name, stage, *args) in enumerate(stages):
        print('START', name, flush=True)
        try:
            stage(STATE / str(index), *args)
        except net.Unavailable as error:
            unavailable = True
            print('UNAVAILABLE', name, str(error), flush=True)
        except (RuntimeError, OSError, ValueError, TypeError, KeyError, IndexError,
                sqlite3.Error, sp.SubprocessError) as error:
            failed = True
            print('FAIL', name, str(error) if isinstance(error, RuntimeError) else type(error).__name__, flush=True)
        else:
            print('PASS', name, flush=True)
    try:
        for index in range(len(stages)):
            state = STATE / str(index)
            observed((state / 'store.db').is_file(), 'missing store for audit verification')
            inspect_store(state)
    except net.Unavailable as error:
        unavailable = True
        print('UNAVAILABLE 11', str(error))
    except (RuntimeError, sqlite3.Error, OSError) as error:
        failed = True
        print('FAIL 11', str(error) if isinstance(error, RuntimeError) else type(error).__name__)
    else:
        print('PASS 11 audit-only: no action entries')
    return 1 if failed else 2 if unavailable else 0


if __name__ == '__main__':
    sys.exit(main())
