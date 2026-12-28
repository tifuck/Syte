"""Loopback audit observations. Fresh disposable Debian 13 guest only.

B: stock release with require-exec-sensor, SHA: embedded object SHA-256.
sh scripts/vm-test.sh --accel kvm --timeout 240 debian13 "$B/syte-agent" \
    tests/integration/network-visibility.py -- setsid --fork --wait timeout -k 20 200 \
    python3 -I network-visibility.py --in-disposable-vm "$SHA"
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
from pathlib import Path


LO = '127.0.0.1'
HOOKS = ('built_in', 'attached', 'fork.attached', 'exit.attached', 'connect.attached', 'tcp.available')
PLAIN = b'syte-payload-not-for-storage'
QUESTION = (struct.pack('!6H', 1, 0x0100, 1, 0, 0, 0)
            + b'\x07ExAmPlE\x03CoM\x00\x00\x01\x00\x01')


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def check_guest():
    require(len(sys.argv) == 3 and sys.argv[1] == '--in-disposable-vm'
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
    require(os.access('/sys/kernel/btf/vmlinux', os.R_OK) and os.sysconf('SC_CLK_TCK') == 100,
            'need kernel BTF and 100 Hz process ticks')


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def number(value):
    require(isinstance(value, str) and re.fullmatch('0|[1-9][0-9]{0,19}', value)
            and int(value) < 1 << 64, 'expected decimal u64')
    return int(value)


def request(agent, path, kind):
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
    require(line.endswith(b'\n') and PLAIN not in line and b'ExAmPlE' not in line,
            'short/oversized control reply or raw payload exposed')
    reply = json.loads(line)
    require(reply['id'] == '1' and reply['v'] == 1, 'wrong control envelope')
    if kind == 'observations' and reply['type'] == 'error' and reply['body']['code'] == 'unavailable':
        return None
    require(reply['type'] == kind, 'unexpected response to ' + kind)
    return reply['body']


def sample(agent, path, after):
    for attempt in range(3):
        if attempt:
            time.sleep(5.1)  # The sampler coalesces requests for five seconds.
        result = request(agent, path, 'observations')
        if result and not result['stale'] and number(result['observed_ns']) >= after:
            require(result['boot_id'] == request(agent, path, 'status')['boot_id'],
                    'wrong observation boot')
            return result
    raise RuntimeError('no fresh observations')


def endpoint(sock):
    host, port = sock.getsockname()
    return f'{host}:{port}'


def process_key(pid):
    ticks = int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19])
    return {'pid': pid, 'start_ns': str(ticks * 10_000_000)}


def loopback_sender(sock):
    sock.settimeout(4)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'lo\0')
    sock.bind((LO, 0))


def exchange(listener):
    # The connector exits before a different lifetime transfers data and closes.
    with socket.socket() as client:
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
            sent, received = b'a' * 197, b'b' * 1543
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
    listener.bind((LO, 0))
    listener.listen(1)
    listener.settimeout(4)
    reserved.bind((LO, 0))  # No listen, no race to reuse a free port.
    key, before, connected, closing, sent, received = exchange(listener)
    with socket.socket() as client:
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
    ordinary.bind((LO, 0))
    require(min(sender.getsockname()[1], ordinary.getsockname()[1]) >= 1024, 'expected high UDP ports')
    sink.bind(('127.0.0.2', 53))  # Exclusive, receive only. Never contact a resolver.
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

    def counters():
        return {r['name']: number(r['value']) for r in request(agent, path, 'status')['pipeline']}

    def live(values):
        return (all(values['sensor.process.' + name] == 1 for name in HOOKS)
                and values.get('network.udp.active', 0) == udp
                and values.get('network.dns.enabled', -1 if udp else 0) == dns)

    def log():
        return os.pread(output.fileno(), 65536, 0)

    with (work / 'agent.log').open('w+b') as output:
        agent = sp.Popen(['./syte-agent', '--config', config], stdin=sp.DEVNULL, stdout=output, stderr=output)
        try:
            deadline = time.monotonic() + 20
            while not (b'agent ready' in log() and live(initial := counters())):
                require(agent.poll() is None and time.monotonic() < deadline, 'agent or live hooks unavailable')
                time.sleep(0.1)
            require(b'process sensor: exec-sensor object sha256 ' + sys.argv[2].encode() in log(),
                    'wrong embedded sensor')
            with (socket.socket() as listener, socket.socket() as reserved,
                  socket.socket(type=socket.SOCK_DGRAM) as sender,
                  socket.socket(type=socket.SOCK_DGRAM) as ordinary,
                  socket.socket(type=socket.SOCK_DGRAM) as sink):
                check_tcp = tcp(listener, reserved)
                check_udp = packets(sender, ordinary, sink, dns)
                expected = {'sensor.process.tcp.established': 1, 'sensor.process.tcp.closed': 2,
                            'sensor.process.tcp.failed': 1, 'sensor.process.connect.records.accepted': 2}
                if udp:
                    expected.update({'network.udp.sent': 2, 'network.dns.queries': int(dns)})
                deadline = time.monotonic() + 10
                while True:
                    values = counters()
                    missing = [k for k, n in expected.items() if values[k] < initial[k] + n]
                    if not missing:
                        break
                    require(time.monotonic() < deadline, f'missing activity: {missing}')
                    time.sleep(0.1)
                time.sleep(1.2)  # Include late duplicates and the one-second kernel counter sample.
                result = sample(agent, path, now())
                check_tcp(result['tcp_flows'])
                if udp:
                    check_udp(result['udp_activity'])
                else:
                    require('udp_activity' not in result, 'UDP activity present while disabled')
            final = counters()
            require(live(final) and agent.poll() is None, 'lost coverage')
            require(final['sensor.process.tcp.failed'] <= final['sensor.process.tcp.closed'],
                    'failures not counted as closes')
            for name in ('missed', 'lost', 'invalid'):
                counter = 'sensor.process.tcp.' + name
                require(final[counter] == initial[counter], 'unexpected ' + counter)
            if udp:
                require(initial['network.udp.stats_failed'] == final['network.udp.stats_failed'] == 0,
                        'unverified UDP socket statistics')
                causes = ('network.udp.kernel_dropped', 'network.udp.recheck_discarded',
                          'network.udp.other_discarded')
                for counter in causes:
                    require(final[counter] == initial[counter], 'unexpected ' + counter)
                for snapshot in (initial, final):
                    require(snapshot['network.udp.dropped'] == sum(snapshot[key] for key in causes),
                            'unaccounted UDP drops')
                require(final['network.udp.received'] >= initial['network.udp.received']
                        and final['network.udp.invalid'] == initial['network.udp.invalid']
                        and final['network.udp.dropped'] == initial['network.udp.dropped'],
                        'invalid or lost UDP observations')
                require(dns or final['network.dns.queries'] == 0, 'DNS counted while disabled')
            else:
                require(not any(v for k, v in final.items() if k.startswith(('network.udp.', 'network.dns.'))),
                        'network packet counters active while disabled')
        finally:
            agent.terminate()
            try:
                agent.wait(timeout=10)
            except sp.TimeoutExpired:
                agent.kill()
                agent.wait(timeout=3)
                raise
        require(agent.returncode == 0 and not path.exists(), 'unclean agent shutdown')
        require(PLAIN not in log() and b'ExAmPlE' not in log(), 'raw payload logged')
    print(f'PASS TCP and loopback UDP: udp_monitor={udp}, dns_queries={dns}', flush=True)


if __name__ == '__main__':
    check_guest()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    for udp, dns in [(False, False), (True, False), (True, True)]:
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
            run(Path(tmp), udp, dns)
