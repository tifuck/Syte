"""Stock v1 network.list acceptance. Disposable, egress-isolated Debian 13 KVM only.

Use the same revision of both scripts and a release syte-agent built with
require-exec-sensor (no test hooks/lab features). B is its release directory;
SHA is the verified embedded object SHA-256, IMAGE_PIN the Debian SHA-512.
Require the vm-test.sh prerequisites plus QEMU user networking restricted to
its loopback SSH forward, kernel BTF, IPv6 and exclusive loopback UDP/53.
The runner fetches the vendor checksum on the host. Do not use --keep.

sh scripts/vm-test.sh --accel kvm --check --pin "$IMAGE_PIN" --timeout 420 debian13 \
    "$B/syte-agent" tests/integration/network-visibility.py tests/integration/network-evidence.py \
    -- setsid --fork --wait timeout -k 20 380 python3 -I -B network-evidence.py --in-disposable-vm "$SHA"

Exit 0 requires all stages, 1 means a contradiction or harness failure,
2 means unavailable evidence. A scope bit is NOT a positive detector test.
No installed clients, approved enrichment dataset or external resolver needed.
"""

import ctypes
import errno
import json
import multiprocessing
import os
import re
import runpy
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace


base = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name('network-visibility.py'))))
require, number, now = base.require, base.number, base.now
OFF = dict(enabled=False, udp=False, dns=False, accounting=False, detection=False, history_ms=0)
TCP = dict(OFF, enabled=True)
ACCOUNT = dict(TCP, accounting=True)
UDP = dict(ACCOUNT, udp=True)
DNS = dict(UDP, dns=True)
FULL = dict(DNS, detection=True)
GAPS = ('tracking', 'ring', 'invalid', 'queue', 'history', 'traffic', 'dns', 'store')
FAMILIES = ((socket.AF_INET, 'IPv4'), (socket.AF_INET6, 'IPv6'))


class Unavailable(RuntimeError):
    """Missing support or insufficient positive evidence, never a pass."""


def observed(ok, reason):
    if not ok:
        raise Unavailable(reason)


def bounded(rows, limit):
    require(type(rows) is list and len(rows) <= limit, 'truncated or oversized evidence list')
    return rows


def check_traffic(traffic):
    fields = ('sent', 'received', 'sent_packets', 'received_packets')
    require(traffic['source'] in ('syscall', 'socket_counter') and set(traffic) <= {'source', *fields}
            and len(traffic) > 1, 'invalid measurement basis or fields')
    for key in fields:
        if key in traffic:
            number(traffic[key])
    for key in ('sent', 'received'):
        require(traffic.get(key, '0') == '0' or traffic.get(key + '_packets') != '0',
                'positive bytes with zero packets')


def check_totals(page, scope, at):
    if 'totals' not in page:
        return
    require(scope['accounting'] and not page['coverage']['paused'], 'running totals outside accounting scope')
    groups = set()
    since = None
    for row in bounded(page['totals'], 64):
        if since is None:
            since = number(row['since'])
        last = number(row['last'])
        require(number(row['since']) == since and 0 < since <= last <= at and number(row['netns']),
                'invalid running total interval or namespace')
        require(row['protocol'] == 'tcp' or (scope['udp'] and row['protocol'] == 'udp'), 'wrong totals protocol')
        require(row['source'] == 'syscall' or (row['source'] == 'socket_counter' and row['protocol'] == 'tcp'
                and 'process' not in row), 'socket total attributed to caller or UDP')
        if 'process' in row:
            require(row['process']['pid'] > 0 and number(row['process']['start_ns']) <= last, 'invalid total caller')
        if 'executable' in row:
            require('process' in row and re.fullmatch(r'(0|[1-9][0-9]*):[1-9][0-9]*', row['executable']),
                    'unverified total executable')
        require(row.get('incomplete', False) is False, 'incomplete running total')
        require('sent' in row or 'received' in row, 'empty running total')
        for field in ('sent', 'received'):
            if field in row:
                number(row[field])
        actor = row.get('process', {})
        key = (row['netns'], row['protocol'], row['source'], actor.get('pid'), actor.get('start_ns'),
               row.get('executable'))
        require(key not in groups, 'duplicate running total')
        groups.add(key)


def check_caller_total(page, protocol, ns, owner, *, sent, received=None):
    # These small fixtures fit on one page. Check against syscall records
    # and known payload sizes, never buckets or cumulative socket samples.
    observed('totals' in page, 'running totals unavailable')
    calls, totals = {}, {}
    for record in page['records']:
        fact = record['fact']
        delta = fact.get('traffic', {})
        if (record['boot_id'] != page['boot_id'] or fact['connection']['protocol'] != protocol
                or fact.get('process') != owner or delta.get('source') != 'syscall'):
            continue
        require(fact['actor'] == 'caller' and fact['socket']['netns'] == ns, 'wrong running total basis')
        entry = calls.setdefault(record.get('executable'), {})
        entry['last'] = max(entry.get('last', 0), number(fact['at']))
        for field in ('sent', 'received'):
            if field in delta:
                entry[field] = entry.get(field, 0) + number(delta[field])
    for row in page['totals']:
        if row.get('process') == owner and row['protocol'] == protocol and row['netns'] == ns:
            require(row['source'] == 'syscall' and not row.get('incomplete'), 'wrong running total basis')
            totals[row.get('executable')] = {k: number(row[k]) for k in ('sent', 'received', 'last') if k in row}
    require(totals == calls and totals, 'running totals differ from caller operations')
    for field, expected in [('sent', sent), ('received', received)]:
        values = [row[field] for row in totals.values() if field in row]
        require((sum(values) if values else None) == expected, 'wrong running total: ' + field)
    print(f'  {protocol} caller total verified: sent={sent} received={received}', flush=True)


def check_source(item, operation):
    # The stock sensor always says where a UDP peer came from. Absence is a failure, not a guess.
    if operation and 'remote' in item['connection']:
        require(item.get('peer_source') in ('message', 'connected_socket'), 'UDP peer without its source')
    else:
        require('peer_source' not in item, 'peer source without a UDP peer')


def check_page(page, scope, boot, generation, params):
    at, wall = number(page['at']), number(page['wall'])
    require(page['boot_id'] == boot and number(page['generation']) == generation and at and wall,
            'wrong network boot, generation or clock')
    cov, gaps = page['coverage'], page['gaps']
    for key, value in scope.items():
        require(type(cov[key]) is type(value) and cov[key] == value, 'wrong effective scope: ' + key)
    require(type(cov['paused']) is bool and type(gaps['cursor_lost']) is bool, 'missing pause or cursor status')
    checks = base.indexed(bounded(cov['checks'], 16))
    for check in checks.values():
        require(all(re.fullmatch('[a-z0-9_.-]{1,128}', check[key]) for key in ('name', 'reason')),
                'unexpected coverage code')
        require(check['state'] in ('live', 'off', 'restart_required', 'paused', 'degraded', 'stale',
                                   'unavailable', 'unknown') and check['reason'] and type(check['required']) is bool,
                'invalid source coverage')
        if 'last_success_age_s' in check:
            age = check['last_success_age_s']
            require(type(age) is int and 0 <= age < 1 << 32 and age <= at // base.SECOND, 'invalid source age')
    for name in GAPS:
        if name in gaps:
            number(gaps[name])
    records = bounded(page['records'], params.get('limit', 64))
    traffic, dns = bounded(page['traffic'], 64), bounded(page['dns'], 64)
    require('context' not in page, 'unexpected peer enrichment without a dataset')
    require(not traffic or scope['accounting'], 'traffic without accounting')
    check_totals(page, scope, at)
    require(not dns or scope['dns'], 'DNS without consent')
    if not scope['enabled'] or cov['paused']:
        require(not records and not traffic and not dns and 'activity' not in page and 'next_before' not in page,
                'evidence exposed while disabled or paused')
    if not scope['enabled']:
        require(not cov['paused'] and not gaps['cursor_lost'], 'disabled scope is not a pause or cursor gap')
    cursor = page.get('next_before')
    if 'next_before' in page:
        require(number(cursor) and records and not gaps['cursor_lost']
                and ('before' not in params or number(cursor) < number(params['before']))
                and (scope['history_ms'] or cursor == records[-1]['seq']), 'invalid continuation')
    previous = {}
    for record in records:
        origin, seq, fact = record['boot_id'], number(record['seq']), record['fact']
        require(0 < seq < previous.get(origin, 1 << 64), 'non-descending sequence')
        previous[origin] = seq
        require('event' not in record or record['event']['boot_id'] == origin, 'cross-boot citation')
        if scope['history_ms']:
            require(0 <= wall - number(fact['wall']) < scope['history_ms'] * 1_000_000, 'expired history')
        else:
            require(origin == boot and ('before' not in params or seq < number(params['before'])),
                    'wrong boot or repeated cursor')
        stamp = number(fact['at'])
        require(stamp and number(fact['wall']) and (origin != boot or stamp <= at), 'future or zero fact time')
        require(scope['udp'] or fact['connection']['protocol'] == 'tcp', 'UDP outside scope')
        require(fact['actor'] in ('unknown', 'caller', 'originator'), 'unknown actor type')
        if fact['actor'] == 'unknown':
            require('process' not in fact and 'cgroup' not in fact and 'executable' not in record,
                    'invented identity on unknown actor')
        else:
            require(fact['process']['pid'] > 0 and number(fact['process']['start_ns']) <= stamp,
                    'actor lifetime postdates measurement')
        if fact['actor'] == 'caller':
            require(fact['phase'] not in ('established', 'closed'), 'transition mislabelled as caller')
        if 'socket' in fact:
            require(number(fact['socket']['netns']) and number(fact['socket']['lifetime']), 'zero socket key')
        if 'started' in fact:
            require(0 < number(fact['started']) <= stamp, 'invalid linked start')
        if 'errno' in fact:
            require(fact['phase'] in ('failed', 'closed') and type(fact['errno']) is int
                    and 0 < fact['errno'] <= 4095, 'invalid operation errno')
        if fact['actor'] == 'originator':
            require('socket' in fact and fact['phase'] in ('established', 'failed', 'closed', 'udp_close', 'transfer'),
                    'invalid originator claim')
        if fact['phase'] == 'transfer':
            require('traffic' in fact, 'unmeasured transfer')
        conn = fact['connection']
        if fact['phase'] == 'udp_bind':
            require(fact['actor'] == 'caller' and 'local' in conn and not {'remote', 'direction'} & conn.keys()
                    and 'traffic' not in fact, 'invalid UDP bind')
        if fact['phase'] in ('udp_send', 'udp_receive'):
            require(conn['direction'] == ('outbound' if fact['phase'] == 'udp_send' else 'inbound')
                    and ('remote' in conn or 'socket' in fact), 'UDP operation without direction, peer or socket')
        check_source(fact, fact['phase'] in ('udp_send', 'udp_receive'))
        if 'traffic' in fact:
            require(scope['accounting'], 'record counters outside accounting scope')
            check_traffic(fact['traffic'])
            if fact['traffic']['source'] == 'socket_counter':
                require('socket' in fact and fact['actor'] != 'caller', 'socket total attributed to caller')
    for bucket in traffic:
        require(number(bucket['start']) < number(bucket['end']) <= at, 'invalid traffic window')
        require(scope['udp'] or bucket['connection']['protocol'] == 'tcp', 'UDP bucket outside scope')
        check_traffic(bucket['traffic'])
        require('remote' in bucket['connection'] or (bucket['connection']['protocol'] == 'udp'
                and 'direction' in bucket['connection'] and 'socket' in bucket
                and bucket['traffic']['source'] == 'syscall'), 'unsourced bucket without a peer')
        check_source(bucket, bucket['connection']['protocol'] == 'udp')
        if bucket['traffic']['source'] == 'socket_counter':
            require('socket' in bucket and 'process' not in bucket and 'executable' not in bucket,
                    'socket delta attributed to process')
    for item in dns:
        stamp = number(item['at'])
        require(0 < stamp <= at < stamp + 300 * base.SECOND and item['question'] == item['question'].lower(),
                'stale or noncanonical DNS')
        if 'requester' in item:
            require(number(item['netns']) and number(item['requester']['start_ns']) <= stamp,
                    'unsourced DNS requester')
        if 'answer' in item:
            require(number(item['netns']) and type(item['ttl_s']) is int
                    and at < number(item['expires']) <= stamp + item['ttl_s'] * base.SECOND,
                    'invalid or expired DNS link')
        else:
            require('expires' not in item and 'ttl_s' not in item, 'partial DNS link')


def diagnostics(page):
    checks = page['coverage']['checks']
    states = ','.join(f'{c["name"]}:{c["state"]}/{c["reason"]}' for c in checks) or 'unreported'
    gaps = ' '.join(f'{key}={page["gaps"].get(key, "?")}' for key in GAPS)
    print(f'  records={len(page["records"])} buckets={len(page["traffic"])} dns={len(page["dns"])} '
          f'checks={states} {gaps}', flush=True)


def check_loss(page, *, ambiguity=False):
    # Only the deliberate two-caller DNS conflict expects a gap. Never use
    # a nonzero startup value as a baseline, even before a generation change.
    for key, value in page['gaps'].items():
        if key != 'cursor_lost' and not (ambiguity and key == 'dns'):
            require(number(value) == 0, 'nonzero gap: ' + key)
    for check in page['coverage']['checks']:
        if not (ambiguity and check['name'] == 'dns_queries'):
            require(check['reason'] != 'loss_since_start', 'reported loss: ' + check['name'])


def unmeasured(page, scope):
    required = ['tracking', 'ring', 'invalid', 'queue', 'history']
    for flag, name in [('accounting', 'traffic'), ('dns', 'dns'), ('history_ms', 'store')]:
        if scope[flag]:
            required.append(name)
    return [key for key in required if key not in page['gaps']]


def clean(page, *, ambiguity=False):
    diagnostics(page)
    check_loss(page, ambiguity=ambiguity)
    checks = page['coverage']['checks']
    observed(any(c['state'] == 'live' for c in checks), 'no live source coverage')
    observed(all(not c['required'] or c['state'] == 'live' for c in checks), 'required source not live')
    missing = unmeasured(page, page['coverage'])
    observed(not missing, 'unknown gap count: ' + ', '.join(missing))


def net_reply(agent, path, params, invalid, *, disabled=False):
    require(agent.poll() is None, 'agent exited')
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(str(path))
        peer = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        require(struct.unpack('iII', peer) == (agent.pid, 0, 0), 'wrong control peer')
        request = dict(v=1, id='1', type='network.list', body=params)
        client.sendall(json.dumps(request).encode() + b'\n')
        with client.makefile('rb') as stream:
            line = stream.readline((1 << 20) + 1)
    return decode_reply(line, invalid, disabled=disabled)


def decode_reply(line, invalid, *, disabled=False):
    require(line.endswith(b'\n'), 'short or oversized reply')
    reply = json.loads(line)
    require(reply['v'] == 1 and reply['id'] == '1', 'wrong control envelope')
    body = reply['body']
    if disabled:
        require(reply['type'] == 'network' and body['coverage']['enabled'] is False,
                'disabled network.list must return an explicit disabled page')
    if reply['type'] == 'error':
        base.privacy(line)
        observed(body['code'] not in ('unavailable', 'unknown_request'), 'network.list unavailable')
        require(invalid and body['code'] == 'invalid_request', 'unexpected network request error')
        return None
    require(not invalid and reply['type'] == 'network', 'unsupported filter accepted or wrong response type')
    names = sum(d['question'].endswith('.example.com') for d in bounded(body['dns'], 64))
    base.privacy(line, names)
    return body


def config(work, scope):
    flags = {'enabled': 'network_monitor', 'accounting': 'network_accounting', 'detection': 'network_detection',
             'udp': 'udp_monitor', 'dns': 'dns_queries'}
    # Omit false settings, including all new keys on the default run.
    lines = [f'{key} = true' for name, key in flags.items() if scope[name]]
    if scope['history_ms']:
        lines += ['[store]', f'network_history_ms = {scope["history_ms"]}']
    path = work / 'agent.toml'
    path.write_text('\n'.join(['[agent]', f'state_dir = "{work}/state"', 'log_level = "info"', *lines,
                              '[control]', f'socket_path = "{work}/control"', '[response]', 'mode = "audit"',
                              '[rules]', f'packaged_dir = "{work}/no-pack"', f'local_dir = "{work}/rules.d"', '']))
    return path


def source_sample(agent, path, scope, *, requester=False):
    # The legacy connect flag is published before TCP and UDP hook setup.
    counts = base.indexed(base.request(agent, path, 'status')['pipeline'])
    attached = counts['sensor.process.attached']['value'] == '1'
    if not scope['enabled']:
        return attached, None
    before = now()
    page = net_reply(agent, path, {}, False)
    require(before <= number(page['at']) <= now(), 'stale startup page')
    checks = base.indexed(page['coverage']['checks'])
    required = ['network_monitor', 'tcp_listen', 'tcp_accept']
    for flag, name in [('udp', 'udp_monitor'), ('accounting', 'network_accounting'), ('dns', 'dns_queries')]:
        if scope[flag]:
            required.append(name)
    if requester and scope['dns']:
        required.append('dns_requester')
    live = attached and all(checks.get(name, {}).get('state') == 'live' for name in required)
    return live, page


def sources_ready(agent, path, scope, *, requester=False):
    return source_sample(agent, path, scope, requester=requester)[0]


def wait_for_measurements(agent, path, scope, deadline):
    # Attachment can precede the first kernel count sample. Require zeroes
    # throughout a full feed interval, not just one transient ready page.
    first = None
    previous = None
    while time.monotonic() < deadline:
        live, page = source_sample(agent, path, scope, requester=True)
        if page is None:
            if live and time.monotonic() < deadline:
                return
        else:
            check_loss(page)
            missing = unmeasured(page, scope)
            if previous != (live, missing):
                print(f'  startup hooks_live={live} unmeasured={missing}', flush=True)
                previous = live, missing
            if first is not None:
                require((page['boot_id'], page['generation']) == (first['boot_id'], first['generation']),
                        'startup scope changed after measurement')
                observed(live and not missing, 'lost measurement readiness')
            if live and not missing:
                check_page(page, scope, page['boot_id'], number(page['generation']), {})
                require(not page['gaps']['cursor_lost'] and not page['coverage']['paused'], 'invalid startup page')
                if first is None:
                    first = page
                elif number(page['at']) >= number(first['at']) + base.SECOND:
                    observed(time.monotonic() < deadline, 'late measurement readiness')
                    clean(page)
                    return
        time.sleep(0.1)
    raise Unavailable('requested hooks or measured gaps unavailable at startup')


class Reader:
    def __init__(self, work, agent, scope):
        self.work, self.agent, self.scope = work, agent, scope
        self.path = work / 'control'
        policy = base.request(agent, self.path, 'config.show')
        require(policy['configured_mode'] == policy['effective_mode'] == 'audit'
                and policy['enforcement_supported'] is False, 'audit-only build required')
        self.boot, self.config_generation = policy['boot_id'], number(policy['generation'])
        self.worker = scope['enabled']
        # UDP host verification changes the network generation without a config reload.
        self.generation = None
        status = base.request(agent, self.path, 'status')
        counters = base.indexed(status['pipeline'])
        require(status['boot_id'] == self.boot and not any(k.startswith('preexec.') for k in counters),
                'wrong boot or lab build')
        self.ns = str(os.stat('/proc/self/ns/net').st_ino)
        self.owner = base.process_key(os.getpid())

    def page(self, *, lost=False, ambiguity=False, **params):
        before = now()
        page = net_reply(self.agent, self.path, params, False, disabled=not self.scope['enabled'])
        require(before <= number(page['at']) <= now(), 'stale network page')
        if self.generation is None:
            self.generation = number(page['generation'])
        check_page(page, self.scope, self.boot, self.generation, params)
        check_loss(page, ambiguity=ambiguity)
        require(page['gaps']['cursor_lost'] is lost, 'unexpected or missing cursor gap')
        observed(not page['coverage']['paused'], 'network coverage paused')
        return page

    def wait(self, predicate, why, seconds=6, *, required=False, ambiguity=False):
        deadline = time.monotonic() + seconds
        while True:
            page = self.page(ambiguity=ambiguity)
            if predicate(page):
                return page
            if time.monotonic() >= deadline:
                diagnostics(page)
                if required:
                    raise RuntimeError(why)
                raise Unavailable(why)
            time.sleep(0.15)

    def reload(self, requested, effective):
        config(self.work, requested)
        self.agent.send_signal(signal.SIGHUP)
        deadline = time.monotonic() + 10
        while True:
            policy = base.request(self.agent, self.path, 'config.show')
            require(policy['boot_id'] == self.boot and policy['effective_mode'] == 'audit', 'unexpected restart/mode')
            if number(policy['generation']) == self.config_generation + 1:
                break
            require(time.monotonic() < deadline, 'reload not accepted')
            time.sleep(0.1)
        self.config_generation += 1
        if effective != self.scope:
            require(self.worker and all(effective[k] <= v for k, v in self.scope.items()), 'scope expanded')
            self.generation += 1
        self.scope = effective
        return self.page()


@contextmanager
def running(work, scope):
    with (work / 'agent.log').open('w+b') as log:
        agent = sp.Popen(['./syte-agent', '--config', config(work, scope)], stdin=sp.DEVNULL, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 20
            while True:
                output = os.pread(log.fileno(), 65536, 0)
                if b'agent ready' in output:
                    break
                observed(agent.poll() is None and time.monotonic() < deadline, 'agent or requested hooks unavailable')
                time.sleep(0.1)
            require(b'process sensor: exec-sensor object sha256 ' + sys.argv[2].encode() in output,
                    'wrong embedded sensor')
            wait_for_measurements(agent, work / 'control', scope, deadline)
            reader = Reader(work, agent, scope)
            reader.page()
            yield reader
        finally:
            agent.terminate()
            try:
                agent.wait(timeout=10)
            except sp.TimeoutExpired:
                agent.kill()
                agent.wait(timeout=3)
                raise
            require(os.fstat(log.fileno()).st_size <= 1 << 20, 'agent log too large to verify')
            base.privacy(os.pread(log.fileno(), 1 << 20, 0))
        require(agent.returncode == 0 and not reader.path.exists(), 'unclean shutdown')


def child_call(function, *args):
    child = multiprocessing.get_context('fork').Process(target=function, args=args)
    child.start()
    try:
        key = base.process_key(child.pid)
        child.join(5)
        require(child.exitcode == 0, 'child operation failed')
        return key
    finally:
        if child.is_alive():
            child.kill()
            child.join(2)
        child.close()


def rows(page, phase, local, peer=None):
    return [r['fact'] for r in page['records'] if r['boot_id'] == page['boot_id'] and r['fact']['phase'] == phase
            and r['fact']['connection'].get('local') == local and r['fact']['connection'].get('remote') == peer]


def operation(page, phase, local, peer, direction, actor, key, ns, start, source='message'):
    matches = rows(page, phase, local, peer)
    observed(matches, 'missing ' + phase + ' with known endpoints')
    require(len(matches) == 1, 'duplicate ' + phase)
    fact = matches[0]
    protocol = 'udp' if phase.startswith('udp_') else 'tcp'
    require(fact['connection']['protocol'] == protocol and fact['connection'].get('direction') == direction
            and number(fact['at']) >= start, 'wrong transport, direction or time: ' + phase)
    observed(fact['actor'] != 'unknown' and 'socket' in fact, 'unattributed ' + phase)
    actors = (actor,) if isinstance(actor, str) else actor
    require(fact['actor'] in actors and fact['process'] == key, 'wrong actor lifetime: ' + phase)
    require(fact['socket']['netns'] == ns and number(fact['socket']['lifetime']), 'wrong socket scope: ' + phase)
    named = peer is not None and phase in ('udp_send', 'udp_receive')
    require(fact.get('peer_source') == (source if named else None), 'wrong peer source: ' + phase)
    if 'ifindex' in fact:
        require(fact['ifindex'] == socket.if_nametoindex('lo'), 'wrong loopback index')
    return fact


def check_socket_counters(page, local, peer, sock, originator, sent, received):
    # Samples are cumulative. Check deltas against their own baseline, not
    # against the syscall windows, which may supersede socket buckets.
    initial, = rows(page, 'established', local, peer)
    final, = rows(page, 'closed', local, peer)
    transfers = rows(page, 'transfer', local, peer)
    samples = [f for f in transfers if f['traffic']['source'] == 'socket_counter']
    chain = [initial, *reversed(samples), final]
    for fact in chain:
        require(fact['socket'] == sock and fact['actor'] == 'originator' and fact['process'] == originator,
                'wrong TCP snapshot origin')
        require(fact.get('traffic', {}).get('source') == 'socket_counter'
                and {'sent', 'received'} <= fact['traffic'].keys(), 'missing cumulative TCP snapshot')
    buckets = [b for b in page['traffic'] if b.get('socket') == sock and b['traffic']['source'] == 'socket_counter']
    if buckets or len(samples) == len(transfers):
        require(len(buckets) == len(chain) - 1, 'missing TCP sample delta')
    for index, (a, b) in enumerate(zip(chain, chain[1:])):
        bucket = buckets[-1 - index] if buckets else None
        if bucket is not None:
            require(bucket['start'] == a['at'] and bucket['end'] == b['at'] and 'process' not in bucket
                    and bucket['connection'] == initial['connection'], 'wrong TCP delta window or invented caller')
        for field in ('sent', 'received'):
            delta = number(b['traffic'][field]) - number(a['traffic'][field])
            require(delta >= 0 and (bucket is None or number(bucket['traffic'][field]) == delta),
                    'wrong TCP socket delta')
    for field, size in (('sent', sent), ('received', received)):
        total = number(final['traffic'][field]) - number(initial['traffic'][field])
        require(size <= total <= size + 1, 'wrong TCP measured totals')


def caller_measurements(page, local, peer, sock):
    calls = [f for f in rows(page, 'transfer', local, peer) if f['traffic']['source'] == 'syscall']
    buckets = [b for b in page['traffic'] if b.get('socket') == sock and b['traffic']['source'] == 'syscall']
    return calls, buckets


def caller_ready(page, local, peer, sock):
    return all(any(field in item['traffic'] and number(item['traffic'][field]) > 0 for item in items)
               for items in caller_measurements(page, local, peer, sock) for field in ('sent', 'received'))


def check_transfer(page, local, peer, sock, owner, originator, sent, received):
    # The parent transferred both directions after the connecting child exited.
    require(owner != originator, 'transfer control requires different lifetimes')
    calls, buckets = caller_measurements(page, local, peer, sock)
    for label, items in [('call', calls), ('bucket', buckets)]:
        totals = dict(sent=0, received=0)
        for item in items:
            conn = item['connection']
            require(item.get('socket') == sock and conn['protocol'] == 'tcp'
                    and conn.get('local') == local and conn.get('remote') == peer, 'wrong TCP transfer socket')
            require(item.get('process') == owner and (label == 'bucket' or item['actor'] == 'caller'),
                    'wrong TCP transfer caller: ' + label)
            traffic = item['traffic']
            if label == 'call':
                require(('sent' in traffic) != ('received' in traffic), 'expected one direction per TCP syscall')
            for field in totals:
                if field in traffic:
                    totals[field] += number(traffic[field])
        require(totals == dict(sent=sent, received=received), f'wrong TCP syscall {label} bytes: {totals}')


def refusal(page, peer, local, owner, ns, start, end):
    # SYN_SENT precedes source selection. Match the boot, peer and actual
    # caller lifetime in this connect_ex interval, then the exact socket.
    attempts = [f for f in rows(page, 'attempt', None, peer) if start <= number(f['at']) <= end]
    if not attempts:
        return None
    require(len(attempts) == 1, 'duplicate refusal attempt')
    attempt, = attempts
    require(attempt['actor'] == 'caller' and attempt['process'] == owner and attempt['socket']['netns'] == ns
            and attempt['connection'] == dict(protocol='tcp', remote=peer, direction='outbound')
            and attempt['started'] == attempt['at'], 'wrong refusal attempt')
    outcomes = [r['fact'] for r in page['records'] if r['boot_id'] == page['boot_id']
                and r['fact'].get('socket') == attempt['socket'] and r['fact']['phase'] != 'attempt']
    if not outcomes:
        return None
    require(len(outcomes) == 1, 'duplicate or contradictory refusal outcome')
    failure, = outcomes
    connection = failure['connection']
    require(failure['phase'] == 'failed' and failure['actor'] == 'originator' and failure['process'] == owner
            and failure['started'] == attempt['at'] and number(attempt['at']) <= number(failure['at']) <= end
            and connection['protocol'] == 'tcp' and connection['direction'] == 'outbound'
            and connection['remote'] == peer and ('local' not in connection or connection['local'] == local)
            and ('errno' not in failure or failure['errno'] == errno.ECONNREFUSED), 'wrong refused socket outcome')
    return attempt, failure


def tcp(reader, family, account=False):
    with socket.socket(family) as listener, socket.socket(family) as client, socket.socket(family) as reserved:
        for sock in (listener, client, reserved):
            base.loopback_sender(sock)
        server, local, refused = map(base.endpoint, (listener, client, reserved))
        start = now()
        listener.listen(1)
        connector = child_call(client.connect, listener.getsockname())
        # Force an observation between handshake and accept; these are distinct operations.
        page = reader.wait(lambda p: rows(p, 'established', local, server), 'no outbound establishment')
        require(not rows(page, 'accept', server, local), 'reported accept before the syscall')
        accepting = now()
        with listener.accept()[0] as accepted:
            accepted.settimeout(4)
            sent, received = base.PLAIN.ljust(197, b'a'), base.PLAIN.ljust(1543, b'b')
            for writer, receiver, data in ((client, accepted, sent), (accepted, client, received)):
                writer.sendall(data)
                with receiver.makefile('rb') as stream:
                    require(stream.read(len(data)) == data, 'TCP data mismatch')
            accepted.shutdown(socket.SHUT_WR)
            require(client.recv(1) == b'', 'missing peer EOF')
            client.shutdown(socket.SHUT_WR)
            require(accepted.recv(1) == b'', 'missing local EOF')
        with socket.socket(family) as failed:
            base.loopback_sender(failed)
            source, refusing = base.endpoint(failed), now()
            require(failed.connect_ex(reserved.getsockname()) == errno.ECONNREFUSED, 'expected TCP refusal')
            end = now()
        owner, ns = reader.owner, reader.ns
        args = refused, source, owner, ns, refusing, end
        page = reader.wait(lambda p: refusal(p, *args) and rows(p, 'closed', local, server),
                           'no explicit failure or close')
        listening = operation(page, 'listen', server, None, None, 'caller', owner, ns, start)
        inbound = operation(page, 'accept', server, local, 'inbound', 'caller', owner, ns, accepting)
        attempt = operation(page, 'attempt', None, server, 'outbound', 'caller', connector, ns, start)
        established = operation(page, 'established', local, server, 'outbound', 'originator', connector, ns, start)
        closed = operation(page, 'closed', local, server, 'outbound', 'originator', connector, ns, accepting)
        retry, failure = refusal(page, *args)
        require(attempt['at'] == established['started'] == closed['started'], 'wrong connection start link')
        require(attempt['socket'] == established['socket'] == closed['socket'] and retry['socket'] == failure['socket']
                and len({f['socket']['lifetime'] for f in (listening, inbound, attempt, retry)}) == 4,
                'TCP socket lifetime collision or split')
        require(number(attempt['at']) <= number(established['at']) <= number(closed['at'])
                and number(retry['at']) <= number(failure['at']) and not rows(page, 'established', source, refused)
                and not rows(page, 'failed', local, server)
                and ('errno' not in failure or failure['errno'] == errno.ECONNREFUSED),
                'contradictory TCP transitions')
        if account:
            traffic = closed.get('traffic', {})
            observed(traffic.get('source') == 'socket_counter' and {'sent', 'received'} <= traffic.keys(),
                     'no TCP close counters')
            for field, payload in [('sent', sent), ('received', received)]:
                require(len(payload) <= number(traffic[field]) <= len(payload) + 1, 'wrong TCP socket bytes')
            print('  TCP close counters verified; checking transfer basis separately', flush=True)
            sock = attempt['socket']
            page = reader.wait(lambda p: caller_ready(p, local, server, sock),
                               'missing bidirectional TCP syscall records or caller buckets', required=True)
            check_socket_counters(page, local, server, sock, connector, len(sent), len(received))
            check_transfer(page, local, server, sock, owner, connector, len(sent), len(received))
            # The same parent performed both ends of both transfers, not the connecting child.
            size = len(sent) + len(received)
            check_caller_total(page, 'tcp', ns, owner, sent=size, received=size)
            require(not any(t.get('process') == connector for t in page['totals']), 'connector credited with transfer')
            clean(page)
        else:
            clean(page)


def datagram(sender, receiver, data, child=False):
    dest = receiver.getsockname()
    if child:
        key = child_call(sender.sendto, data, dest)
    else:
        require(sender.sendto(data, dest) == len(data), 'short UDP send')
        key = base.process_key(os.getpid())
    require(receiver.recvfrom(512) == (data, sender.getsockname()), 'UDP loopback data mismatch')
    return key


def check_bucket(page, fact, field, size):
    hits = [b for b in page['traffic'] if b['connection'] == fact['connection']
            and b.get('peer_source') == fact.get('peer_source')
            and b['traffic']['source'] == 'syscall' and field in b['traffic']]
    observed(hits, 'missing caller accounting bucket')
    require(all(b.get('socket') == fact['socket'] and b.get('process') == fact['process'] for b in hits),
            'wrong UDP bucket actor or socket')
    require(sum(number(b['traffic'][field]) for b in hits) == size, 'wrong UDP accounting delta')


def check_lifecycle(page, local, sock, owner, ns, start, end):
    # An open has no endpoint yet, so only its socket lifetime can link it.
    opens = [r['fact'] for r in page['records'] if r['boot_id'] == page['boot_id']
             and r['fact']['phase'] == 'udp_open' and r['fact'].get('socket') == sock]
    observed(opens, 'missing udp_open')
    require(len(opens) == 1 and opens[0]['actor'] == 'caller' and opens[0]['process'] == owner
            and opens[0]['connection'] == {'protocol': 'udp'}, 'wrong UDP open')
    bind = operation(page, 'udp_bind', local, None, None, 'caller', owner, ns, start)
    require(bind['socket'] == sock and 'traffic' not in opens[0] and 'traffic' not in bind
            and start <= number(opens[0]['at']) <= number(bind['at']) <= end, 'wrong UDP open or bind lifetime')


def check_peerless(page, phase, local, sock, owner, ns, start, size):
    sending = phase == 'udp_send'
    fact = operation(page, phase, local, None, 'outbound' if sending else 'inbound', 'caller', owner, ns, start)
    require('remote' not in fact['connection'] and fact['socket'] == sock, 'guessed peer or wrong socket')
    check_measured(page, fact, size)
    # Sizes are unique, so the same bytes with a peer mean it was guessed as well.
    field = 'sent' if sending else 'received'
    for item in [r['fact'] for r in page['records']] + page['traffic']:
        require(item.get('socket') != sock or 'remote' not in item['connection']
                or item.get('traffic', {}).get(field) != str(size), 'unknown peer credited to a known one')
    return fact


def check_measured(page, fact, size):
    field = 'sent' if fact['phase'] == 'udp_send' else 'received'
    traffic = fact.get('traffic', {})
    observed(field in traffic, 'missing operation bytes')
    require(traffic == {'source': 'syscall', field: str(size)}, 'wrong operation delta')
    check_bucket(page, fact, field, size)


def disconnect(sock):
    # connect(2) with AF_UNSPEC. Python has no address of that family for an IP socket.
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.connect(sock.fileno(), struct.pack('=H26x', socket.AF_UNSPEC), 28) == 0, 'disconnect failed')


def message(sender, receiver, size, *, to=None, named=False):
    # Without a name, send(2) and recv(2) leave the peer to the socket.
    data = base.PLAIN.ljust(size, b'z')
    sent = sender.send(data) if to is None else sender.sendto(data, to)
    require(sent == size and (receiver.recvfrom(512)[0] if named else receiver.recv(512)) == data, 'UDP data mismatch')


def connected_udp(reader, family, a, b, c):
    owner, ns = reader.owner, reader.ns
    local, peer, connected = map(base.endpoint, (a, b, c))
    start = now()
    c.connect(b.getsockname())
    message(c, b, 83, named=True)
    message(b, c, 89, to=c.getsockname())
    # An unconnected receiver that asks for no address must not get a guessed one.
    message(a, b, 97, to=b.getsockname())
    with socket.socket(family, socket.SOCK_DGRAM) as d:
        base.loopback_sender(d)
        before = base.endpoint(d)
        d.connect(b.getsockname())
        message(d, b, 101, named=True)
        disconnect(d)
        base.loopback_sender(d)  # Disconnecting also released the unlocked port.
        after = base.endpoint(d)
        message(b, d, 103, to=d.getsockname())
        page = reader.wait(lambda p: rows(p, 'udp_receive', after)
                           and any(x['connection'].get('local') == after for x in p['traffic']),
                           'missing receive after a disconnect')

        def fact(phase, src, dst, source, size):
            direction = 'outbound' if phase == 'udp_send' else 'inbound'
            row = operation(page, phase, src, dst, direction, 'caller', owner, ns, start, source)
            check_measured(page, row, size)
            return row['socket']

        third = fact('udp_send', connected, peer, 'connected_socket', 83)
        require(fact('udp_receive', connected, peer, 'connected_socket', 89) == third, 'connected UDP socket split')
        right = fact('udp_receive', peer, connected, 'message', 83)
        require(fact('udp_send', peer, connected, 'message', 89) == right and third != right, 'UDP socket collision')
        check_peerless(page, 'udp_receive', peer, right, owner, ns, start, 97)
        fourth = fact('udp_send', before, peer, 'connected_socket', 101)
        require(fourth not in (third, right), 'UDP socket collision')
        check_peerless(page, 'udp_receive', after, fourth, owner, ns, start, 103)
        require(not rows(page, 'udp_receive', after, peer), 'disconnected socket kept its old peer')
        clean(page)
    return third


def mapped_udp(reader):
    # IPv4 through AF_INET6 sockets, by the connected socket and by the message.
    lo = '127.0.0.1'
    with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink,
          socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as e,
          socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as f):
        sink.settimeout(4)
        sink.bind((lo, 0))
        target = '::ffff:' + lo, sink.getsockname()[1]
        for sock in (e, f):
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            sock.bind(('::ffff:' + lo, 0))
        start = now()
        e.connect(target)
        message(e, sink, 107, named=True)
        message(f, sink, 109, to=target, named=True)
        remote = base.endpoint(sink)
        cases = [(f'{lo}:{e.getsockname()[1]}', 'connected_socket', 107),
                 (f'{lo}:{f.getsockname()[1]}', 'message', 109)]
        page = reader.wait(lambda p: all(any(b['connection'].get('local') == local for b in p['traffic'])
                                         for local, _, _ in cases), 'missing IPv4-mapped sends')
        for local, source, size in cases:
            row = operation(page, 'udp_send', local, remote, 'outbound', 'caller', reader.owner, reader.ns, start,
                            source)
            check_measured(page, row, size)


def udp(reader, family):
    opening = now()
    with (socket.socket(family, socket.SOCK_DGRAM) as a, socket.socket(family, socket.SOCK_DGRAM) as b,
          socket.socket(family, socket.SOCK_DGRAM) as c):
        for sock in (a, b, c):
            base.loopback_sender(sock)
        local, peer, connected = map(base.endpoint, (a, b, c))
        start = now()
        child = datagram(a, b, base.PLAIN.ljust(137, b'x'), True)
        owner = datagram(b, a, base.PLAIN.ljust(271, b'y'))
        expected = [('udp_send', local, peer, child, 137), ('udp_receive', peer, local, owner, 137),
                    ('udp_send', peer, local, owner, 271), ('udp_receive', local, peer, owner, 271)]
        page = reader.wait(lambda p: all(rows(p, *e[:3]) for e in expected), 'missing UDP operations')
        facts = []
        for phase, src, dst, key, size in expected:
            sending = phase == 'udp_send'
            direction = 'outbound' if sending else 'inbound'
            fact = operation(page, phase, src, dst, direction, 'caller', key, reader.ns, start)
            field, other = ('sent', 'received') if sending else ('received', 'sent')
            traffic = fact.get('traffic', {})
            observed(field in traffic, 'missing UDP operation bytes')
            require(traffic['source'] == 'syscall' and number(traffic[field]) == size
                    and other not in traffic and other + '_packets' not in traffic, 'wrong UDP operation delta')
            facts.append((fact, field, size))
        left, right, reply, received = [fact['socket'] for fact, _, _ in facts]
        require(left == received and right == reply and left != right, 'UDP socket split or collision')
        check_caller_total(page, 'udp', reader.ns, child, sent=137)
        check_caller_total(page, 'udp', reader.ns, owner, sent=271, received=137 + 271)
        page = reader.wait(lambda p: all(any(b['connection'] == f['connection'] for b in p['traffic'])
                                        for f, _, _ in facts), 'missing UDP accounting windows')
        for fact, field, size in facts:
            check_bucket(page, fact, field, size)
        clean(page)
        third = connected_udp(reader, family, a, b, c)
        page = reader.page()
        for address, key in ((local, left), (peer, right), (connected, third)):
            check_lifecycle(page, address, key, reader.owner, reader.ns, opening, start)
        extra = 83 + 89 + 97 + 101 + 103
        if family == socket.AF_INET6:
            mapped_udp(reader)
            page = reader.page()
            extra += 107 + 109
        check_caller_total(page, 'udp', reader.ns, child, sent=137)
        check_caller_total(page, 'udp', reader.ns, owner, sent=271 + extra, received=137 + 271 + extra)
        clean(page)


def dns_payload(family, ambiguous=False):
    v4 = family == socket.AF_INET
    qtype, answer = (1, '192.0.2.8') if v4 else (28, '2001:db8::8')
    label = b'Dup' if ambiguous else (b'Sy4' if v4 else b'Sy6')
    question = b'\x03' + label + b'\x07ExAmPlE\x03CoM\x00' + struct.pack('!HH', qtype, 1)
    address = socket.inet_pton(family, answer)
    query = struct.pack('!6H', 7, 0x0100, 1, 0, 0, 0) + question
    reply = (struct.pack('!6H', 7, 0x8180, 1, 1, 0, 0) + question
             + struct.pack('!HHHIH', 0xc00c, qtype, 1, 5, len(address)) + address)
    return query, reply, label.decode().lower() + '.example.com', qtype, answer


def ambiguity_settled(page, local, remote, before, last_send):
    # dns::Tracker holds both questions for its two-second matching window.
    # A page before settlement, or an absent gap counter, proves nothing.
    latest, questions = last_send, 0
    for item in page['dns']:
        if item['local'] == local and item['remote'] == remote:
            questions += 1
            require('requester' not in item, 'ambiguous DNS question or reply credited to a caller')
            require('answer' not in item, 'ambiguous DNS reply accepted')
            latest = max(latest, number(item['at']))
    require(questions <= 2, 'duplicate DNS ambiguity evidence')
    return (questions == 2 and number(page['at']) >= latest + 2 * base.SECOND
            and before is not None and 'dns' in page['gaps']
            and number(page['gaps']['dns']) > number(before))


def check_ambiguity(page, local, remote, keys, before, last_send):
    require(ambiguity_settled(page, local, remote, before, last_send), 'no settled DNS ambiguity gap')
    senders = rows(page, 'udp_send', local, remote)
    require(all(any(f.get('process') == k and f['actor'] == 'caller' for f in senders) for k in keys),
            'both DNS callers not observed')
    require(len(senders) == 2 and all(number(s['at']) <= last_send for s in senders),
            'wrong ambiguous DNS send count or time')
    first, second = sorted(senders, key=lambda s: number(s['at']))
    require(first['socket'] == second['socket'] and first['process'] == keys[0] and second['process'] == keys[1]
            and number(first['at']) < number(second['at']), 'wrong ambiguous DNS socket or caller order')


def check_requester(page, key, ns, local, remote, opening, start, wire):
    query, reply, name, qtype, answer = wire
    items = [d for d in page['dns'] if d['local'] == local and d['remote'] == remote]
    observed(any('answer' not in item for item in items), 'no DNS question')
    require(len(items) == 2 and sum('answer' in item for item in items) == 1, 'extra or duplicate DNS evidence')
    question, = [item for item in items if 'answer' not in item]
    response, = [item for item in items if 'answer' in item]
    asked, answered, sample = number(question['at']), number(response['at']), number(page['at'])
    require(start <= asked <= answered < asked + 2 * base.SECOND, 'wrong DNS question or reply time')
    require(response['answer'] == answer and response['ttl_s'] == 5
            and sample < number(response['expires']) <= answered + 5 * base.SECOND, 'wrong DNS address or TTL')
    for item in items:
        require(item['question'] == name and item['qtype'] == qtype, 'incorrect DNS question or type')
        if 'requester' in item:
            require(item['requester'] == key and item['netns'] == ns, 'wrong DNS requester or namespace')
    clean(page)
    send = operation(page, 'udp_send', local, remote, 'outbound', 'caller', key, ns, start)
    check_lifecycle(page, local, send['socket'], key, ns, opening, start)
    require(send.get('traffic') == dict(source='syscall', sent=str(len(query))), 'wrong DNS send measurement')
    sent = number(send['at'])
    print('  DNS send minus question (ns):', sent - asked, flush=True)
    if not any('requester' in item for item in items):
        return False
    require(all('requester' in item for item in items) and key['pid'] > 0
            and 0 < number(key['start_ns']) <= min(sent, asked), 'partial or impossible DNS requester')
    checks = base.indexed(page['coverage']['checks'])
    require('next_before' not in page and not page['gaps']['cursor_lost'] and sample >= asked + 2 * base.SECOND
            and all(page['coverage'][k] for k in ('udp', 'accounting', 'dns')) and not page['coverage']['paused']
            and all(checks.get(k, {}).get('state') == 'live' for k in
                    ('udp_monitor', 'network_accounting', 'dns_queries', 'dns_requester'))
            and checks['dns_requester']['reason'] == 'sends_complete', 'incomplete DNS observation window')

    # The single query uses an exclusive client. Count competing returns
    # before checking caller, socket or length, including unknown callers.
    calls = [r['fact'] for r in page['records'] if r['boot_id'] == page['boot_id']
             and r['fact']['connection'].get('local') == local]
    reads = [fact for fact in calls if fact['phase'] == 'udp_receive']
    require(sum(f['phase'] == 'udp_send' for f in calls) == 1 and len(reads) <= 1, 'ambiguous DNS operations')
    skew = 250_000_000
    if sent <= asked or not reads:
        require(asked - skew <= sent <= asked, 'DNS requester outside preceding send window')
    else:
        # A late return is not proof by proximity. A successful recvfrom
        # can itself precede the reply packet's observation by the worker.
        require(reads[0]['connection'].get('remote') == remote and reads[0]['actor'] == 'caller'
                and reads[0].get('socket') == send['socket'], 'unverified DNS receive peer, caller or socket')
        read = operation(page, 'udp_receive', local, remote, 'inbound', 'caller', key, ns, start)
        require(sent <= answered <= asked + skew and sent <= number(read['at']) <= asked + skew,
                'DNS corroboration outside drained window')
        require(read.get('traffic') == dict(source='syscall', received=str(len(reply))), 'wrong DNS receive length')
        print('  DNS late return corroborated by one measured receive:', len(reply), 'bytes', flush=True)
    return True


def dns(reader, family, ambiguous=False):
    opening = now()
    with socket.socket(family, socket.SOCK_DGRAM) as client, socket.socket(family, socket.SOCK_DGRAM) as sink:
        base.loopback_sender(client)
        sink.settimeout(4)
        try:
            sink.bind((base.LO[family], 53))  # Exclusive synthetic peer. No resolver access.
        except OSError as error:
            if error.errno == errno.EADDRINUSE:
                raise Unavailable('exclusive loopback UDP/53 unavailable') from error
            raise
        wire = dns_payload(family, ambiguous)
        query, reply, name, qtype, _ = wire
        local, remote = base.endpoint(client), base.endpoint(sink)
        before = reader.page()['gaps'].get('dns') if reader.scope['dns'] else None
        start = now()
        key = datagram(client, sink, query)
        if ambiguous:
            child_call_key = datagram(client, sink, query, True)
            last_send = now()
            require(child_call_key != key, 'ambiguous DNS requires distinct lifetimes')
        elif reader.scope['dns']:
            # Keep the question outstanding across unrelated, non-DNS UDP.
            with socket.socket(family, socket.SOCK_DGRAM) as noise, socket.socket(family, socket.SOCK_DGRAM) as dest:
                for sock in (noise, dest):
                    base.loopback_sender(sock)
                background = base.endpoint(noise), base.endpoint(dest)
                datagram(noise, dest, base.PLAIN)
        datagram(sink, client, reply)
        if not reader.scope['dns']:
            time.sleep(0.5)
            reader.page()  # Scope and raw-privacy checks also apply when no rows are expected.
            if reader.scope['udp']:
                page = reader.wait(lambda p: rows(p, 'udp_send', local, remote), 'no UDP control for DNS opt-out')
                clean(page)
            return

        def matching(page):
            return [d for d in page['dns'] if d['local'] == local and d['remote'] == remote]

        if ambiguous:
            require(before is not None, 'unknown pre-query DNS gap count')
            page = reader.wait(lambda p: ambiguity_settled(p, local, remote, before, last_send),
                               f'DNS ambiguity not settled or gap did not advance from {before}', 4,
                               required=True, ambiguity=True)
            clean(page, ambiguity=True)
            require(all(d['question'] == name and d['qtype'] == qtype and number(d['at']) >= start
                        for d in matching(page)), 'wrong ambiguous DNS question or type')
            check_ambiguity(page, local, remote, (key, child_call_key), before, last_send)
            return
        page = reader.wait(lambda p: any('answer' in d for d in matching(p)) and rows(p, 'udp_send', *background),
                           'missing DNS reply or concurrent local UDP control', 4, required=True)
        operation(page, 'udp_send', *background, 'outbound', 'caller', key, reader.ns, start)
        credited = check_requester(page, key, reader.ns, local, remote, opening, start, wire)
        response, = [d for d in matching(page) if 'answer' in d]
        expires = number(response['expires'])
        time.sleep(max(0, (expires - now()) / base.SECOND) + 0.1)
        require(not any('answer' in d for d in matching(reader.page())), 'DNS answer survived TTL')
        observed(credited, 'TTL verified but DNS requester unknown')


def defaults(work):
    with running(work, OFF) as reader:
        for params in ({'pid': 1}, {'before': '0'}, {'before': 5}, {'limit': 0}, {'limit': 65}):
            net_reply(reader.agent, reader.path, params, True)
        for family, _ in FAMILIES:
            with socket.socket(family) as listener:
                base.loopback_sender(listener)
                listener.listen(1)
                base.exchange(listener)
            dns(reader, family)
        reader.reload(FULL, OFF)


def narrowing(work):
    with running(work, FULL) as reader:
        with socket.socket() as listener:
            base.loopback_sender(listener)
            listener.listen(1)
            base.exchange(listener)
        reader.wait(lambda p: len(p['records']) >= 2, 'not enough live rows to page')
        first = reader.page(limit=1)
        observed('next_before' in first, 'missing memory continuation')
        cursor = first['next_before']
        older = reader.page(before=cursor, limit=1)
        require(len(older['records']) == 1, 'empty continuation')
        clean(older)
        narrowed = reader.reload(TCP, TCP)
        prior = first['records'] + older['records']
        require(not any(item in prior for item in narrowed['records']), 'stale page after narrowing')
        reader.page(before=cursor, lost=True)
        reader.reload(FULL, TCP)
        dns(reader, socket.AF_INET)
        reader.reload(OFF, OFF)
        reader.reload(FULL, OFF)


def history(work):
    scope = dict(DNS, history_ms=60000)
    with running(work, scope) as reader:
        with socket.socket() as listener:
            base.loopback_sender(listener)
            local = base.endpoint(listener)
            listener.listen(1)
            base.exchange(listener)
        page = reader.wait(lambda p: rows(p, 'listen', local), 'no persistent listener evidence')
        clean(page)
        record, = [r for r in page['records'] if r['fact'] in rows(page, 'listen', local)]
        # Still check durable record readback if the transient DNS source is unavailable.
        missing = None
        try:
            dns(reader, socket.AF_INET)
        except Unavailable as error:
            missing = error
    with running(work, scope) as restarted:
        require(restarted.boot != reader.boot, 'agent boot did not change')
        page = restarted.wait(lambda p: record in p['records'], 'missing boot-scoped retained record')
        require(not page['dns'], 'DNS evidence persisted across restart')
        clean(page)
        restarted.reload(DNS, DNS)
        if missing:
            raise Unavailable(f'history verified, DNS non-retention unverified: {missing}')


def exercise(scope, operation, family, *args):
    def stage(work):
        with running(work, scope) as reader:
            operation(reader, family, *args)
    return stage


def main():
    require(len(sys.argv) == 3 and sys.flags.isolated and sys.dont_write_bytecode, 'use documented -I -B command')
    base.check_guest()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    stages = [('defaults/filters', defaults)]
    for family, label in FAMILIES:
        stages.extend([(label + ' TCP lifecycle', exercise(TCP, tcp, family)),
                       (label + ' TCP counters/transfer', exercise(ACCOUNT, tcp, family, True)),
                       (label + ' UDP callers/accounting', exercise(UDP, udp, family)),
                       (label + ' DNS off', exercise(UDP, dns, family)),
                       (label + ' DNS/TTL', exercise(DNS, dns, family)),
                       (label + ' DNS ambiguity', exercise(DNS, dns, family, True))])
    stages.extend([('paging/reload/opt-out', narrowing), ('history/restart', history)])
    failed = unavailable = False
    for name, stage in stages:
        print('START', name, flush=True)
        try:
            with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
                work = Path(tmp)
                (work / 'state').mkdir()
                (work / 'rules.d').mkdir()
                stage(work)
        except Unavailable as error:
            unavailable = True
            print('UNAVAILABLE', name, str(error), flush=True)
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, IndexError, sp.TimeoutExpired) as error:
            failed = True
            detail = str(error) if isinstance(error, RuntimeError) else type(error).__name__
            print('FAIL', name, detail, flush=True)
        else:
            print('PASS', name, flush=True)
    print('UNVERIFIED detector matches: scope only, no specified positive loopback rule', flush=True)
    return 1 if failed else 2 if unavailable else 0


if __name__ == '__main__':
    sys.exit(main())
