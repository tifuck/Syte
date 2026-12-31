"""Loopback audit observations. Fresh disposable Debian 13 guest only.

Staged agent only, not installed clients. B: stock release with require-exec-sensor,
SHA: embedded object SHA-256, IMAGE_PIN: trusted Debian 13 image SHA-512.
The runner fetches vendor checksums even with --pin; not an offline command.
sh scripts/vm-test.sh --accel kvm --check --pin "$IMAGE_PIN" --timeout 240 debian13 "$B/syte-agent" \
    tests/integration/network-visibility.py -- setsid --fork --wait timeout -k 20 200 \
    python3 -I network-visibility.py --in-disposable-vm "$SHA"

Require a quiet guest, IPv6 and exclusive UDP/53 sinks. Append --topology
only for a separate guest run: also change one guest loopback address with
iproute2 during UDP/DNS activity. A reported loss is not a zero-loss pass.
"""

import errno
import json
import multiprocessing
import os
import re
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path


LO = {socket.AF_INET: '127.0.0.1', socket.AF_INET6: '::1'}
SECOND = 1_000_000_000
DROP_CAUSES = ('kernel_dropped', 'recheck_discarded', 'other_discarded')
HOOKS = ('built_in', 'attached', 'fork.attached', 'exit.attached', 'connect.attached', 'tcp.available')
PLAIN = b'syte-payload-not-for-storage'
QUESTION = (struct.pack('!6H', 1, 0x0100, 1, 0, 0, 0)
            + b'\x07ExAmPlE\x03CoM\x00\x00\x01\x00\x01')


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def check_guest():
    require(len(sys.argv) >= 3 and sys.argv[3:] in ([], ['--topology']) and sys.argv[1] == '--in-disposable-vm'
            and re.fullmatch('[a-f0-9]{64}', sys.argv[2]), 'need disposable VM flag and object SHA-256')
    require(sys.platform == 'linux' and os.getresuid() == os.getresgid() == (0, 0, 0)
            and os.uname().nodename == 'testvm' and os.environ.get('SUDO_USER') == 'tester'
            and Path.cwd() == Path('~tester').expanduser() / 'artifacts'
            and Path('/etc/debian_version').read_text().startswith('13.')
            and re.fullmatch(r'run\.[a-zA-Z0-9]{6}', Path('/var/lib/cloud/data/instance-id').read_text().strip())
            and time.clock_gettime(time.CLOCK_BOOTTIME) < 900
            and not any(os.path.lexists(p) for p in ('/etc/syte', '/var/lib/syte', '/run/syte')),
            'requires root in a fresh vm-test.sh Debian 13 guest')
    sp.run(['/usr/bin/systemd-detect-virt', '--quiet', '--vm'], timeout=5, check=True)
    for ns in ('user', 'net', 'pid', 'time'):
        require(os.path.samefile('/proc/self/ns/' + ns, '/proc/1/ns/' + ns), 'wrong namespace: ' + ns)
    require(os.access('/sys/kernel/btf/vmlinux', os.R_OK) and os.sysconf('SC_CLK_TCK') == 100
            and socket.has_ipv6, 'need kernel BTF, IPv6 and 100 Hz process ticks')


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def number(value):
    require(isinstance(value, str) and re.fullmatch('0|[1-9][0-9]{0,19}', value)
            and int(value) < 1 << 64, 'expected decimal u64')
    return int(value)


def privacy(data, allowed=0):
    require(PLAIN not in data and b'ExAmPlE' not in data and data.lower().count(b'example.com') == allowed,
            'raw payload or unexpected question exposed')


def request(agent, path, kind, dns=False):
    # Inspect the original wire fields, including any a typed client might discard.
    require(agent.poll() is None, 'agent exited')
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(str(path))
        peer = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        require(struct.unpack('iII', peer) == (agent.pid, 0, 0), 'unexpected control peer')
        client.sendall(json.dumps(dict(v=1, id='1', type=kind, body={})).encode() + b'\n')
        with client.makefile('rb') as stream:
            line = stream.readline((1 << 20) + 1)
    require(line.endswith(b'\n'), 'short/oversized control reply')
    reply = json.loads(line)
    packets = reply['body'].get('udp_activity', []) if dns and reply['type'] == 'observations' else []
    privacy(line, sum(p.get('query') == 'example.com' for p in packets))
    require(reply['id'] == '1' and reply['v'] == 1, 'wrong control envelope')
    if kind == 'observations' and reply['type'] == 'error' and reply['body']['code'] == 'unavailable':
        return None
    expected = 'config' if kind == 'config.show' else kind
    require(reply['type'] == expected, 'unexpected response to ' + kind)
    return reply['body']


def sample(agent, path, boot, dns):
    for attempt in range(3):
        if attempt:
            time.sleep(5.1)  # The sampler coalesces requests for five seconds.
        after, started = now(), time.monotonic_ns()
        result = request(agent, path, 'observations', dns)
        if result and result['stale'] is False and number(result['observed_ns']) >= after:
            require(result['boot_id'] == boot and number(result['age_ns']) <= 10 * SECOND
                    and number(result['observed_ns']) + number(result['age_ns']) <= now(),
                    'wrong observation boot or time')
            return result, publication(result, started, time.monotonic_ns())
    raise RuntimeError('no fresh observations')


def publication(result, started, finished):
    # Only this client asks for a sample. A fresh but incomplete first sample
    # cannot date a successful publication, even when both histories are present.
    fields = ('missing', 'denied', 'failed', 'malformed', 'stale', 'limited', 'other_namespace', 'unmatched')
    gaps = [result[key][field] for key in ('gaps', 'socket_gaps') for field in fields]
    require(all(type(n) is int and n >= 0 for n in gaps), 'invalid observation gap counters')
    require(type(result['incomplete']) is bool and result['offered'] <= result['eligible']
            and (result['incomplete'] or (not any(gaps) and result['offered'] == result['eligible'])),
            'partial observations marked complete')
    return None if result['incomplete'] else (started, finished)


def endpoint(sock):
    host, port = sock.getsockname()[:2]
    return f'[{host}]:{port}' if sock.family == socket.AF_INET6 else f'{host}:{port}'


def process_key(pid):
    ticks = int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19])
    return {'pid': pid, 'start_ns': str(ticks * 10_000_000)}


def check_holder(result, owner, inode, protocol, local):
    # This identifies a holder at sample time, not the sender of a packet.
    rows = [s for s in result['sockets'] if s['inode'] == str(inode)]
    require(len(rows) == 1 and rows[0]['owner'] == owner and rows[0]['listening'] is True
            and rows[0]['connection'] == dict(protocol=protocol, local=local)
            and (rows[0]['tcp_state'] == 'listen' if protocol == 'tcp' else 'tcp_state' not in rows[0]),
            'wrong sampled ' + protocol + ' holder, endpoint or state')


def loopback_sender(sock):
    sock.settimeout(4)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'lo\0')
    sock.bind((LO[sock.family], 0))


def exchange(listener):
    # The connector exits before a different lifetime transfers data and closes.
    with socket.socket(listener.family) as client:
        loopback_sender(client)
        child = multiprocessing.get_context('fork').Process(target=client.connect, args=(listener.getsockname(),))
        before = now()
        child.start()
        try:
            key = process_key(child.pid)  # Before join can reap the child.
            child.join(5)
            require(child.exitcode == 0, 'TCP connector failed')
        finally:
            if child.is_alive():
                child.kill()
                child.join(2)
            child.close()
        with listener.accept()[0] as server:
            server.settimeout(4)
            connected = now()
            sent, received = PLAIN.ljust(197, b'a'), PLAIN.ljust(1543, b'b')
            client.sendall(sent)
            with server.makefile('rb') as reader:
                require(reader.read(len(sent)) == sent, 'TCP request mismatch')
            server.sendall(received)
            closing = now()
            server.shutdown(socket.SHUT_WR)
            with client.makefile('rb') as reader:
                require(reader.read(len(received) + 1) == received, 'TCP reply mismatch')
            client.shutdown(socket.SHUT_WR)
            require(server.recv(1) == b'', 'expected client EOF')
    return key, before, connected, closing, len(sent), len(received)


def tcp(listener, reserved):
    listener.bind((LO[listener.family], 0))
    listener.listen(1)
    listener.settimeout(4)
    reserved.bind((LO[reserved.family], 0))  # No listen, no race to reuse a free port.
    key, before, connected, closing, sent, received = exchange(listener)
    with socket.socket(listener.family) as client:
        loopback_sender(client)
        refused = now()
        require(client.connect_ex(reserved.getsockname()) == errno.ECONNREFUSED, 'expected TCP refusal')
    end = now()

    def check(flows):
        require(len(flows) <= 64, 'unbounded TCP list')
        success, = [row for row in flows if row['remote'] == endpoint(listener)]
        failure, = [row for row in flows if row['remote'] == endpoint(reserved)]
        require(success['process'] == key and success['failed'] is False
                and before <= number(success['started']) <= number(success['established']) <= connected
                and closing <= number(success['closed']) <= now(), 'wrong TCP lifetime or transitions')
        # Linux counters are socket bytes, not frame sizes. Allow FIN accounting.
        require(sent <= number(success['sent']) <= sent + 1
                and received <= number(success['received']) <= received + 1, 'wrong TCP byte counts')
        require(failure['process'] == process_key(os.getpid()) and failure['failed'] is True
                and 'established' not in failure
                and refused <= number(failure['started']) <= number(failure['closed']) <= end,
                'wrong refused TCP lifetime or transitions')

    return check


def packets(sender, ordinary, sink, dns):
    loopback_sender(sender)
    ordinary.bind((LO[sender.family], 0))
    require(min(sender.getsockname()[1], ordinary.getsockname()[1]) >= 1024, 'expected high UDP ports')
    # Exclusive, receive only. Never contact a resolver.
    sink.bind(('::1' if sender.family == socket.AF_INET6 else '127.0.0.2', 53))
    return send_packets(sender, ordinary, sink, dns)


def send_packets(sender, ordinary, sink, dns):
    start = now()
    for dest, payload in ((ordinary, PLAIN), (sink, QUESTION)):
        dest.settimeout(4)
        require(sender.sendto(payload, dest.getsockname()) == len(payload), 'short UDP send')
        require(dest.recvfrom(512) == (payload, sender.getsockname()), 'UDP fixture not received')

    def check(rows):
        local = endpoint(sender)
        require(len(rows) <= 64, 'unbounded UDP list')
        require(dns or all('query' not in p for p in rows), 'DNS question exposed while disabled')
        ours = [p for p in rows if local in (p['local'], p['remote'])]
        require(len(ours) == 2, 'missing or double-counted loopback UDP')
        latest = now()
        for row, dest, payload in zip(ours, (sink, ordinary), (QUESTION, PLAIN), strict=True):
            expected = dict(local=local, remote=endpoint(dest), outbound=True, at=row['at'], bytes=len(payload))
            if dns and dest is sink:
                expected['query'] = 'example.com'
            require(row == expected and row['outbound'] is True and type(row['bytes']) is int
                    and start <= number(row['at']) <= latest, 'wrong UDP metadata or unexpected payload')
            latest = number(row['at'])

    return check


def indexed(rows):
    require(type(rows) is list, 'missing or truncated status evidence')
    entries = {row['name']: row for row in rows}
    require(len(entries) == len(rows), 'duplicate status evidence')
    return entries


def check_age(check, snapshot, success):
    field = 'last_success_age_s'
    if success is None:
        require(field not in check, 'unexpected success: ' + check['name'])
        return
    # Whole seconds, at an instant within the status request. Do not compare
    # a BOOTTIME age to agent uptime or date publication from observed_ns.
    age = check.get(field)
    require(type(age) is int and max(0, (snapshot[0] - success[1]) // SECOND) <= age
            <= (snapshot[1] - success[0]) // SECOND, 'wrong success age: ' + check['name'])


def udp_loss(values):
    counts = {k: values['network.udp.' + k] for k in (*DROP_CAUSES, 'dropped', 'stats_failed')}
    total = min(sum(counts[k] for k in DROP_CAUSES), (1 << 64) - 1)
    require(counts['dropped'] == total, f'unaccounted UDP drops: {counts}')
    return counts


def coverage(row, values, udp, dns, phase):
    report = row['coverage']
    checks = indexed(report['checks'])

    def expect(name, state, reason, required=True):
        check = checks[name]
        require(check['required'] is required and check['state'] == state and check['reason'] == reason,
                f'{phase}: unexpected {name} coverage, expected {state}/{reason}')

    for name, enabled in [('udp_monitor', udp), ('dns_queries', dns)]:
        require(report['running'][name] is report['requested'][name] is enabled, 'incorrect policy: ' + name)
        if not enabled:
            expect(name, 'off', 'not_requested', False)
            check_age(checks[name], None, None)
    expect('tcp_connect', 'live', 'attached')
    expect('tcp_flows', 'live', 'attached')
    expect('tcp_loss', 'live', 'no_reported_loss')
    expect('queue', 'live', 'no_reported_loss')
    expect('observations', 'live', 'worker_healthy')
    for key in ('tcp.missed', 'tcp.lost', 'tcp.invalid', 'connect.lost.ring', 'connect.lost.unreadable',
                'connect.records.malformed', 'count_read_failed'):
        require(values['sensor.process.' + key] == 0, f'{phase}: unexpected {key}')
    require(values['sensor.process.tcp.failed'] <= values['sensor.process.tcp.closed'],
            'failures not counted as closes')
    if not udp:
        require(not any(v for k, v in values.items() if k.startswith(('network.udp.', 'network.dns.'))),
                'network packet counters active while disabled')
        return checks
    loss = udp_loss(values)
    paused = phase == 'paused'
    require(values['network.udp.active'] == int(not paused)
            and values['network.dns.enabled'] == int(dns and not paused)
            and values['network.udp.invalid'] == 0, f'{phase}: invalid or unavailable capture')
    require(dns or values['network.dns.queries'] == 0, 'DNS counted while disabled')
    if phase in ('paused', 'resumed'):
        require(values['network.udp.pauses'] == 1, 'expected one topology pause')
    else:
        require(not any(loss.values()) and values['network.udp.pauses'] == 0,
                f'{phase}: unexpected UDP loss or pause: {loss}')
    for name, reason in [('udp_monitor', 'capture_active'), ('dns_queries', 'questions_enabled')]:
        if name == 'dns_queries' and not dns:
            continue
        if paused:
            expect(name, 'paused', 'capture_suspended', False)
        elif loss['dropped']:
            expect(name, 'degraded', 'loss_since_start', False)
        elif loss['stats_failed']:
            expect(name, 'degraded', 'drop_stats_failed', False)
        else:
            expect(name, 'live', reason, False)
    return checks


def topology(status, before, sockets, fresh):
    # This opt-in challenge runs only after the normal zero-loss checks.
    # The synthetic pairs can race revalidation. Never label a particular
    # packet as dropped, or treat a statistics read failure as a packet.
    def address(action):
        sp.run(['/usr/sbin/ip', '-4', 'address', action, '127.0.0.3/32', 'dev', 'lo'],
               check=True, timeout=4)

    def transition(phase, previous):
        deadline = time.monotonic() + 10
        active = int(phase == 'resumed')
        while True:
            row, values = status()
            if values['network.udp.active'] == values['network.dns.enabled'] == active:
                break
            require(time.monotonic() < deadline, 'did not reach ' + phase)
            time.sleep(0.1)
        coverage(row, values, True, True, phase)
        loss = udp_loss(values)
        require(all(n <= loss[k] for k, n in udp_loss(previous).items()), 'UDP loss history regressed')
        print('topology', phase, loss, flush=True)
        return values

    send_packets(*sockets, True)
    address('add')
    try:
        paused = transition('paused', before)
        # The monitor is paused. This pair must not be required in its counts.
        send_packets(*sockets, True)
    finally:
        address('del')
    resumed = transition('resumed', paused)
    check = send_packets(*sockets, True)
    time.sleep(1.2)
    # Do not use a cached sample from before the outage as recovery evidence.
    check(fresh()['udp_activity'])
    final = transition('resumed', resumed)
    require(final['network.udp.sent'] >= resumed['network.udp.sent'] + 2
            and final['network.dns.queries'] >= resumed['network.dns.queries'] + 1,
            'missing post-resume activity')
    require(not any(udp_loss(final).values()), 'topology zero-loss check failed')
    require(paused['network.udp.sent'] >= before['network.udp.sent'] + 2
            and paused['network.dns.queries'] >= before['network.dns.queries'] + 1,
            'activity around pause unverified despite zero reported drops')


def run(work, udp, dns):
    (work / 'state').mkdir()
    (work / 'rules.d').mkdir()
    config, path = work / 'agent.toml', work / 'ctl.sock'
    config.write_text(f'''[agent]
state_dir = "{work}/state"
log_level = "info"
udp_monitor = {str(udp).lower()}
dns_queries = {str(dns).lower()}
[control]
socket_path = "{path}"
[response]
mode = "audit"
[rules]
packaged_dir = "{work}/no-pack"
local_dir = "{work}/rules.d"
''')

    boot = None

    def status():
        row = request(agent, path, 'status')
        require(row['boot_id'] and (boot is None or boot == row['boot_id']), 'unexpected agent boot')
        values = {k: number(r['value']) for k, r in indexed(row['pipeline']).items()}
        return row, values

    def live(values):
        return (all(values['sensor.process.' + name] == 1 for name in HOOKS)
                and values['tree.seed_pending'] == 0
                and values.get('network.udp.active', 0) == udp
                and values.get('network.dns.enabled', -1 if udp else 0) == dns)

    def checkpoint(phase, activity=None, publication_time=None):
        start, mono = now(), time.monotonic_ns()
        row, values = status()
        snapshot, monotonic = (start, now()), (mono, time.monotonic_ns())
        require(live(values), 'lost coverage')
        checks = coverage(row, values, udp, dns, phase)
        if phase == 'idle':
            require(values['sensor.process.connect.records.accepted'] == 0
                    and values['sensor.process.tcp.established'] == values['sensor.process.tcp.closed'] == 0,
                    'need a quiet TCP start to test unknown ages')
            if udp:
                require(all(values[k] == initial[k] for k in ('network.udp.sent', 'network.udp.received'))
                        and values['network.dns.queries'] == 0, 'need a quiet UDP/DNS interval')
        for name in ('tcp_connect', 'tcp_flows'):
            check_age(checks[name], snapshot, activity)
        if udp:
            # Address and socket checks repeat each second even when idle.
            age = checks['udp_monitor'].get('last_success_age_s')
            require(type(age) is int and 0 <= age <= 1, 'missing fresh UDP recheck')
        if dns:
            check_age(checks['dns_queries'], snapshot, activity)
        check_age(checks['observations'], monotonic, publication_time)
        return values

    def log():
        return os.pread(output.fileno(), 65536, 0)

    with (work / 'agent.log').open('w+b') as output:
        agent = sp.Popen(['./syte-agent', '--config', config], stdin=sp.DEVNULL, stdout=output, stderr=output)
        try:
            deadline = time.monotonic() + 20
            while True:
                if b'agent ready' in log():
                    row, initial = status()
                    if live(initial):
                        break
                require(agent.poll() is None and time.monotonic() < deadline, 'agent or live hooks unavailable')
                time.sleep(0.1)
            require(b'process sensor: exec-sensor object sha256 ' + sys.argv[2].encode() in log(),
                    'wrong embedded sensor')
            boot = row['boot_id']
            policy = request(agent, path, 'config.show')
            require(policy['boot_id'] == boot and policy['configured_mode'] == policy['effective_mode'] == 'audit'
                    and policy['enforcement_supported'] is False and not any(k.startswith('preexec.') for k in initial),
                    'stock audit-only build required')
            coverage(row, initial, udp, dns, 'startup')
            time.sleep(2.2)  # At least two idle rechecks; attachment alone cannot prove success.
            idle = checkpoint('idle')
            with ExitStack() as stack:
                checks, holders, datagrams = [], [], {}
                start = now()
                for family in LO:
                    listener, reserved = (stack.enter_context(socket.socket(family)) for _ in range(2))
                    datagrams[family] = tuple(stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
                                              for _ in range(3))
                    checks.append((tcp(listener, reserved), packets(*datagrams[family], dns)))
                    holders.extend([(listener, 'tcp'), (datagrams[family][0], 'udp')])
                expected = {'sensor.process.tcp.established': 2, 'sensor.process.tcp.closed': 4,
                            'sensor.process.tcp.failed': 2, 'sensor.process.connect.records.accepted': 4}
                if udp:
                    expected.update({'network.udp.sent': 4, 'network.dns.queries': 2 * int(dns)})
                deadline = time.monotonic() + 10
                while True:
                    row, values = status()
                    coverage(row, values, udp, dns, 'traffic')
                    missing = [k for k, n in expected.items() if values[k] < idle[k] + n]
                    if not missing:
                        break
                    require(time.monotonic() < deadline, f'missing activity: {missing}')
                    time.sleep(0.1)
                time.sleep(1.2)  # Include late duplicates and the one-second kernel counter sample.
                activity = start, now()
                result, published = sample(agent, path, boot, dns)
                owner = process_key(os.getpid())
                ns = os.stat('/proc/self/ns/net')
                process, = [p for p in result['processes'] if p['key'] == owner]
                require(process['net_namespace'] == f'{ns.st_dev}:{ns.st_ino}', 'wrong holder namespace')
                for sock, protocol in holders:
                    check_holder(result, owner, os.fstat(sock.fileno()).st_ino, protocol, endpoint(sock))
                for check_tcp, check_udp in checks:
                    check_tcp(result['tcp_flows'])
                    if udp:
                        check_udp(result['udp_activity'])
                    else:
                        require('udp_activity' not in result, 'UDP activity present while disabled')
                time.sleep(2.2)  # UDP rechecks must advance, not the prior TCP or DNS evidence.
                final = checkpoint('active', activity, published)
                require(all(final[k] >= idle[k] + n for k, n in expected.items()), 'activity regressed')
                if udp:
                    require(final['network.udp.received'] >= idle['network.udp.received'], 'UDP count regressed')
                if dns and '--topology' in sys.argv:
                    topology(status, final, datagrams[socket.AF_INET], lambda: sample(agent, path, boot, dns)[0])
            require(agent.poll() is None, 'agent exited')
        finally:
            agent.terminate()
            try:
                agent.wait(timeout=10)
            except sp.TimeoutExpired:
                agent.kill()
                agent.wait(timeout=3)
                raise
            require(os.fstat(output.fileno()).st_size <= 65536, 'agent log too large to verify')
            privacy(log())
        require(agent.returncode == 0 and not path.exists(), 'unclean agent shutdown')
    observation = 'complete' if published else 'incomplete (success unknown)'
    print(f'PASS IPv4/IPv6 loopback: udp_monitor={udp}, dns_queries={dns}, observations={observation}', flush=True)


if __name__ == '__main__':
    check_guest()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    for udp, dns in [(False, False), (True, False), (True, True)]:
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
            run(Path(tmp), udp, dns)
