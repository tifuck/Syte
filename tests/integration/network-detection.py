"""Stored detection acceptance. Fresh disposable Debian 13 x86_64 KVM only.

Use the restricted user NIC (restrict=on; only the runner's SSH forward), no
--keep. Stock release with require-exec-sensor, both binaries and rules from
the same checkout. SHA is the verified embedded object SHA-256; IMAGE_PIN is
the Debian image SHA-512. Needs BTF, iproute2, dummy interfaces, Python 3.13
with sqlite3 and netns support, an ext/XFS/Btrfs root and free loopback UDP/53.
Stage 6 reserves 65 seconds for five 13-second gaps, plus setup and readback.
Stages root-owned copies at installed paths in the guest, not a package
installer or service-manager test.

sh scripts/vm-test.sh --accel kvm --check --pin "$IMAGE_PIN" --timeout 600 debian13 \
  "$B/syte-agent" "$B/syte-ctl" rules tests/integration/network-visibility.py \
  tests/integration/network-evidence.py tests/integration/network-detection.py \
  -- setsid --fork --wait timeout -k 20 560 env \
  AGENT_SUM="$(sha256sum < "$B/syte-agent" | cut -d' ' -f1)" \
  CTL_SUM="$(sha256sum < "$B/syte-ctl" | cut -d' ' -f1)" \
  PACK_SUM="$(sha256sum < rules/pack.manifest | cut -d' ' -f1)" \
  python3 -I -B network-detection.py --in-disposable-vm "$SHA"

0 all checks passed, 1 contradiction or harness failure, 2 missing evidence.
Activity is transient. Check the notification input stream (not a desktop),
the stored alert and incident inventories, and the raw page against both CLI views.
"""

import datetime
import errno
import hashlib
import json
import os
import re
import runpy
import select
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
SOURCE = '192.0.2.78'
PEERS = (DOC, *(f'192.0.2.{i}' for i in range(100, 132)))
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
                    and (not scope['udp'] or counters.get('network.udp.active') == 1)
                    and net.sources_ready(agent, CONTROL, scope))

        wait(ready, 'TCP sensor, requested datagram monitor or store unavailable')
        self.generation = None
        self.reported_activity = False
        if scope['enabled']:
            observed('alerts.network_observed' in values, 'network detection not connected to alert path')
            page = self.page()
            checks = base.indexed(page['coverage']['checks'])
            for name in ('network_detection', 'network_history'):
                if name == 'network_detection' or scope['history_ms']:
                    observed(checks[name]['state'] not in ('off', 'unavailable', 'paused'), name + ' unavailable')

    def page(self):
        before = base.now()
        data = net.net_reply(self.agent, CONTROL, {}, False, disabled=not self.scope['enabled'])
        generation = base.number(data['generation'])
        require(before <= base.number(data['at']) <= base.now(), 'stale network page')
        if self.generation is None:
            self.generation = generation
        net.check_page(data, self.scope, self.boot, self.generation, {})
        check_scope(data)
        if self.scope['detection'] and not data['coverage']['paused']:
            require('activity' in data or not self.reported_activity, 'activity field disappeared')
            self.reported_activity = 'activity' in data
        require(not data['gaps']['cursor_lost'] and not data['coverage']['paused'], 'network page lost or paused')
        return data

    def find(self, phase, local, peer=None):
        def lookup():
            page = self.page()
            return net.rows(page, phase, local, peer)
        try:
            return wait(lookup, 'missing live ' + phase)
        except net.Unavailable:
            net.diagnostics(self.page())
            raise

    def consumed(self, minimum=1):
        wait(lambda: status()[1]['alerts.network_observed'] >= minimum, 'no detector input evidence')

    def opt_out(self, scope=net.OFF):
        generation = base.number(ctl('config', 'show')['generation'])
        configure(self.state, scope)
        self.agent.send_signal(signal.SIGHUP)
        wait(lambda: base.number(ctl('config', 'show')['generation']) == generation + 1, 'opt-out reload refused')
        old, self.generation, self.scope = self.generation, None, scope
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
    require(address in (LOCAL, LISTED, EXTRA, SOURCE, *PEERS), 'unexpected fixture address')
    sock = socket.socket(socket.AF_INET, kind)
    try:
        sock.settimeout(4)
        if address.startswith('127.'):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'lo\0')
        else:
            require(not os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net'), 'expected isolated network')
        sock.bind((address, port))
        return sock
    except BaseException:
        sock.close()
        raise


def refuse(reserved, session=None):
    with local_socket(SOURCE if reserved.getsockname()[0] == DOC else LOCAL) as caller:
        start = base.now()
        require(caller.connect_ex(reserved.getsockname()) == errno.ECONNREFUSED, 'expected local refusal')
        end = base.now()
        if session is not None and session.scope['enabled']:
            ns = str(os.stat('/proc/self/ns/net').st_ino)
            args = base.endpoint(reserved), base.endpoint(caller), session.owner, ns, start, end
            return wait(lambda: net.refusal(session.page(), *args), 'missing linked TCP attempt and failure')


def direct(session, *, approved=False):
    with local_socket(LISTED) as target:
        peer = base.endpoint(target)
        refuse(target, session)
        if session.scope['enabled']:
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
                refuse(target, session)
                session.consumed()
                settle([])
        direct(session, approved=approval_case == 'valid')
        if not scope['enabled']:
            row, values = status()
            require(not any(k.startswith(('network.socket.', 'alerts.network_')) for k in values)
                    and not row['coverage']['running']['udp_monitor'], 'default monitoring active')
            raw = session.page()
            compare_cli(raw, ctl('network'), command('network'))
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
        session.page()  # A listed loopback peer must still not become first-peer activity.
        p = verify_alert(item, session.boot, 'network:listed-peer', 'medium')
        require(item['alert']['proc']['key'] == session.owner and 'UDP send' in p['title']
                and 'connected socket' in p['title'] and p['evidence']['connections'] == [sent['connection']],
                'wrong stored UDP evidence')


@contextmanager
def dummy_network(addresses=(DOC,)):
    # Only the single-threaded controller moves. The agent stays in the guest's
    # initial namespace. Every destination is assigned locally before any send.
    def ip(*args):
        sp.run(['/usr/sbin/ip', *args], check=True, timeout=5)

    original = os.open('/proc/self/ns/net', os.O_RDONLY)
    try:
        os.unshare(os.CLONE_NEWNET)
        try:
            require([name for _, name in socket.if_nameindex()] == ['lo'], 'unexpected interface')
            ip('link', 'set', 'lo', 'up')
            ip('link', 'add', 'fixture0', 'type', 'dummy')
            ip('link', 'set', 'fixture0', 'up')
            for addr in (SOURCE, *addresses):
                ip('address', 'add', addr + '/32', 'dev', 'fixture0')
            yield str(os.stat('/proc/self/ns/net').st_ino)
        finally:
            os.setns(original, os.CLONE_NEWNET)
    finally:
        os.close(original)


def failures(state):
    lists()
    with running(state, DETECT) as session, dummy_network() as ns, local_socket(DOC) as target:
        peer = base.endpoint(target)
        lifetimes = set()
        first_at = None
        for i in range(5):
            attempt, fact = refuse(target, session)
            require(fact['socket']['netns'] == ns and fact['process'] == session.owner
                    and fact['connection']['direction'] == 'outbound',
                    'wrong refused actor')
            lifetimes.add(fact['socket']['lifetime'])
            if i == 0:
                first_at = attempt['at']
            if i == 3:
                session.consumed(4)
                settle([])
        require(len(lifetimes) == 5, 'not five distinct sockets')
        item, = settle(['network:failures'])
        p = verify_alert(item, session.boot, 'network:failures', 'low')
        require(p['evidence']['connections'][0]['remote'] == peer, 'wrong failure peer')
        page = session.page()
        if 'activity' in page:
            row, = page['activity']
            require(row['kind'] == 'first_peer' and row['at'] == first_at and row['peer'] == peer
                    and row['protocol'] == 'tcp' and 'peer_source' not in row and row['netns'] == ns
                    and row['process'] == session.owner, 'wrong TCP first contact')
            activity_cli(page)


def periodic_window(times):
    require(len(times) == 6, 'need six periodic sends')
    gaps = [b - a for a, b in zip(times, times[1:])]
    require(all(10 * base.SECOND <= gap <= 300 * base.SECOND and abs(gap - gaps[0]) <= gaps[0] // 20
                for gap in gaps), 'insufficient periodic timing precision')


def check_scope(page):
    scope = page['coverage']
    if scope['paused'] or not scope['enabled'] or not scope['detection']:
        require('activity' not in page, 'activity exposed outside detection scope')
    if 'activity' in page:
        require(base.number(page['gaps']['activity']) == 0, 'activity lost')
        previous = base.number(page['at'])
        for row in net.bounded(page['activity'], 64):
            at = base.number(row['at'])
            require(0 < at <= previous and base.number(page['at']) - at < 1800 * base.SECOND,
                    'stale or out-of-order activity')
            require(not row['peer'].startswith(('127.', '[::1]:', '[::ffff:127.')), 'loopback activity')
            previous = at


def check_pattern(page, owner, ns, port, times, contacts=1):
    check_scope(page)
    periodic_window(times)
    rows = page['activity']
    # Per-process omissions count displaced rows once, not once per visible
    # contact. Beyond 32 distinct peers the count is only a lower bound.
    known = min(32, contacts)
    omitted = max(0, known - 8)
    peers = PEERS[omitted:known][::-1]
    expected = [('first_peer', p) for p in peers]
    expected.insert(len(peers) - int(DOC in peers), ('periodic', DOC))
    require(len(rows) == len(expected), 'missing or duplicate activity')
    for row, (kind, address) in zip(rows, expected, strict=True):
        require(row['kind'] == kind and row['process'] == owner and row['netns'] == ns
                and row['protocol'] == 'udp' and row['peer'] == f'{address}:{port}'
                and row['peer_source'] == 'message', 'wrong activity source, peer or caller')
        first = kind == 'first_peer'
        require(base.number(row.get('omitted', '0')) == (omitted if first else 0)
                and row.get('incomplete', False) is (first and contacts > 32), 'wrong per-process omissions')
        if first:
            require({'started', 'interval_ns', 'samples'}.isdisjoint(row), 'period fields on first peer')
            if address == DOC:
                require(base.number(row['at']) == times[0], 'wrong first contact time')
        else:
            require(base.number(row['started']) == times[0] and base.number(row['at']) == times[-1]
                    and base.number(row['interval_ns']) == times[1] - times[0]
                    and type(row['samples']) is int and row['samples'] == len(times) >= 6,
                    'periodic evidence disagrees with measured sends')


def check_quiet(boot, incidents, counts, readable):
    require(incidents['boot_id'] == boot and incidents['incidents'] == []
            and incidents['more'] is False, 'activity created an incident')
    require(all(counts['alerts.' + key] == 0 for key in ('raised', 'stored', 'published', 'publish_failed'))
            and not readable, 'activity reached notification feed or feed lost')


@contextmanager
def quiet_feed(session):
    # Subscribe to the same live stream used for notifications. A disconnect
    # or a loss message is not a successful silence check.
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(str(CONTROL))
        client.sendall(b'{"v":1,"id":"1","type":"alerts.tail","body":{}}\n')
        with client.makefile('rb', buffering=0) as stream:
            reply = json.loads(stream.readline(4096))
            require(reply['v'] == 1 and reply['id'] == '1' and reply['type'] == 'subscribed'
                    and reply['body']['boot_id'] == session.boot, 'notification subscription failed')
            yield
            settle([])
            check_quiet(session.boot, ctl('incidents', 'list'), status()[1], select.select([client], [], [], 0.2)[0])


def activity_run(session, sender, ns):
    start, port = time.monotonic(), 0
    for i in range(6):
        time.sleep(max(0, start + 13 * i - time.monotonic()))
        with local_socket(DOC, port, socket.SOCK_DGRAM) as sink:
            port = sink.getsockname()[1]
            net.message(sender, sink, 73, to=sink.getsockname(), named=True)
        if i == 4:
            time.sleep(1.2)
            require(not any(r['kind'] == 'periodic' for r in session.page().get('activity', [])),
                    'periodic finding before six sends')
    time.sleep(1.2)
    page = session.page()
    net.diagnostics(page)
    sends = net.rows(page, 'udp_send', base.endpoint(sender), f'{DOC}:{port}')
    print('  periodic sends with matching endpoints:', len(sends), flush=True)
    require(len(sends) == 6 and all(f['process'] == session.owner and f['actor'] == 'caller'
                                  and f['socket']['netns'] == ns and f['peer_source'] == 'message' for f in sends),
            'missing or misattributed periodic inputs')
    times = sorted(base.number(f['at']) for f in sends)
    periodic_window(times)
    if 'activity' not in page:
        return port, False
    check_pattern(page, session.owner, ns, port, times)
    activity_cli(page)
    # Exercise exact displacement and the detector limit separately, keeping
    # the same port and operation so this does not trigger a service change.
    for count, address in enumerate(PEERS[1:], 2):
        with local_socket(address, port, socket.SOCK_DGRAM) as sink:
            net.message(sender, sink, 73, to=sink.getsockname(), named=True)
        if count in (9, 33):
            time.sleep(1.2)
            page = session.page()
            check_pattern(page, session.owner, ns, port, times, count)
            activity_cli(page)
    return port, True


def pattern(state):
    lists()
    with (running(state, UDP) as session, dummy_network(PEERS) as ns,
          local_socket(SOURCE, kind=socket.SOCK_DGRAM) as sender):
        require(ns != session.ns, 'traffic not isolated')
        with quiet_feed(session):
            port, reported = activity_run(session, sender, ns)
        # Only after the no-alert check, change the mature bind baseline.
        new_port = next(p for p in range(41000, 41003) if p not in (port, sender.getsockname()[1]))
        with local_socket(DOC, new_port, socket.SOCK_DGRAM) as changed:
            session.find('udp_bind', base.endpoint(changed))
        session.consumed(6)
        item, = settle(['network:udp-bind-change'])
        verify_alert(item, session.boot, 'network:udp-bind-change', 'info')
        observed(reported, 'network.list omitted activity')
        session.opt_out(net.UDP)
        activity_cli(session.page())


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


def compare_activity(raw, parsed, text):
    require(('activity' in raw) == ('activity' in parsed) and raw.get('activity') == parsed.get('activity'),
            'CLI JSON activity differs from network.list')
    loss = raw['gaps'].get('activity')
    require(parsed['gaps'].get('activity') == loss and f' activity={loss or "unknown"} cursor_lost=' in text,
            'CLI activity gap mismatch')
    shown = re.findall(r'^  \S+ ((?:first_peer|periodic) at_ns=[^\n]+\n    process=[^\n]+)$', text, re.M)
    if 'activity' not in raw:
        reason = ('unavailable, not reported by this agent' if raw['coverage']['detection']
                  else 'not available, detection is off')
        require(not shown and 'Activity: ' + reason in text, 'CLI wrong activity availability')
        return
    rows = raw['activity']
    require(f'Activity: {len(rows)}/{len(rows)} informational, not alerts or verdicts' in text,
            'CLI activity count or label mismatch')
    expected = []
    for row in rows:
        proc = row['process']
        line = f'{row["kind"]} at_ns={row["at"]} {row["protocol"]} peer={row["peer"]}'
        if row['protocol'] == 'udp':
            line += f' peer_source={row["peer_source"]}'
        line += f' netns={row["netns"]}\n    process={raw["boot_id"]}/{proc["pid"]}@{proc["start_ns"]}'
        line += ' exe_id=' + row.get('executable', 'unknown')
        if row['kind'] == 'periodic':
            line += f' started_ns={row["started"]} interval_ns={row["interval_ns"]} samples={row["samples"]}'
        if row.get('incomplete') or base.number(row.get('omitted', '0')):
            line += ' omitted_for_process=' + ('>=' if row.get('incomplete') else '') + row.get('omitted', '0')
        expected.append(line)
    require(shown == expected, 'CLI text activity differs from network.list')


def activity_cli(page):
    compare_activity(page, ctl('network'), command('network'))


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
    names = (*net.GAPS, 'activity', 'cursor_lost')
    gaps = ' '.join(f'{k}={str(raw["gaps"].get(k, "unknown")).lower()}' for k in names)
    require('Gaps: ' + gaps + '\n' in text, 'CLI text gap mismatch')

    def sources(page):
        return [(c['name'], c['state'], c['reason'], str(c['required']).lower()) for c in page['coverage']['checks']]

    shown = re.findall(r'^Coverage: (\S+) state=(\S+) reason=(\S+) required=(\S+) ', text, re.M)
    disabled = not raw['coverage']['enabled']
    require(shown == sources(raw) == sources(parsed) and (shown or (disabled and 'Coverage: unknown\n' in text)),
            'CLI source coverage mismatch')
    if disabled:
        net.check_page(parsed, net.OFF, raw['boot_id'], base.number(raw['generation']), {})
        require('No evidence accessible; discard previous pages\n' in text
                and not any(section in text for section in ('Records:', 'Traffic:', 'DNS:', 'Activity:', ' peer=')),
                'CLI text exposed evidence or omitted disabled state')
        return
    compare_activity(raw, parsed, text)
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
