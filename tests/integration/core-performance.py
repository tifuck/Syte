"""P1.5.1, P1.5.8. Disposable KVM guest only; see the integration README."""

import errno
import hashlib
import math
import json
import os
import re
import select
import subprocess as sp
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Event


CTL = ['./syte-ctl', '--socket', str(Path.cwd() / 'ctl.sock')]
BUILD = ['make', '-s', '-B', '-j2']
PACK = Path('rules/pack.manifest')
SENSOR = 'sensor.process.'
LOSS = ['queue.refused', 'queue.evicted', 'control.alerts.lost', 'alerts.store_refused',
        'alerts.store_failed', 'alerts.publish_failed', 'process.dropped',
        SENSOR + 'lost.assembly', SENSOR + 'count_read_failed', SENSOR + 'records.unknown_kind']
LOSS += [SENSOR + hook + field for hook in ('', 'fork.', 'exit.')
         for field in ('lost.ring', 'records.malformed', 'records.no_key')]


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def ctl(*args):
    return sp.check_output([*CTL, *args, '--json'], timeout=15)


def status():
    report = json.loads(ctl('status'))
    counters = {c['name']: int(c['value']) for c in report['pipeline']}
    counters['process.dropped'] = int(next(s for s in report['sensors']
                                           if s['name'] == 'process')['dropped'])
    for key in ('alerts.store_available', SENSOR + 'built_in', SENSOR + 'attached',
                SENSOR + 'fork.attached', SENSOR + 'exit.attached'):
        require(counters[key] == 1, key)
    require(counters['rules.loaded'] == 13, 'rules.loaded')
    require(counters['rules.pack_refusals'] == 0, 'pack refused')
    return counters


def usage(pid):
    proc = Path('/proc') / str(pid)
    # Process ticks can round the entire idle run to zero. Check that the
    # same threads survive. New threads (e.g. YARA's timer) start at zero.
    cpu = {p.name: int((p / 'schedstat').read_text().split()[0]) for p in (proc / 'task').iterdir()}
    kb = {k: int(v) for k, v in re.findall(r'(VmRSS|VmHWM):\s+(\d+) kB', (proc / 'status').read_text())}
    return cpu, kb['VmRSS'], kb['VmHWM']


@contextmanager
def daemon(version=11):
    with tempfile.TemporaryDirectory(dir=os.getcwd()) as state, open('daemon.log', 'w') as log:
        Path('agent.toml').write_text(f'''[agent]
state_dir = "{state}"
[control]
socket_path = "{CTL[-1]}"
[response]
mode = "audit"
[rules]
packaged_dir = "{PACK.resolve().parent}"
local_dir = "{Path.cwd()}/local"
''')
        agent = sp.Popen(['./syte-agent', '--config', str(Path('agent.toml').resolve())],
                         stdout=log, stderr=log)
        try:
            end = time.monotonic() + 20
            ready = ('agent ready', 'process sensor attached: exec=true fork=true exit=true')
            while not all(mark in Path(log.name).read_text() for mark in ready):
                require(agent.poll() is None and time.monotonic() < end, 'not ready')
                time.sleep(0.05)
            text = Path(log.name).read_text()
            digest = hashlib.sha256(PACK.read_bytes()).hexdigest()
            require(f'process sensor: exec-sensor object sha256 {sys.argv[2]}' in text, 'object')
            require(f'pack default version {version} (manifest SHA-256 {digest}, 13 rules)' in text, 'pack')
            # The process view can still be a partial startup snapshot.
            while status()['tree.seed_pending']:
                require(time.monotonic() < end, 'seed pending')
                time.sleep(0.1)
            time.sleep(1.25)  # Allow the one-second process-view publication.
            yield agent.pid
        except Exception:
            print(Path(log.name).read_text()[-1500:], file=sys.stderr)
            raise
        finally:
            agent.terminate()
            require(agent.wait(timeout=15) == 0, 'daemon exit')


def refresh(stop):
    samples, errors = [], 0
    due = time.monotonic()
    while not stop.wait(max(0, due - time.monotonic())):
        due += 5
        try:
            ctl('status')
            samples.append(json.loads(ctl('observations')))
        except (sp.CalledProcessError, sp.TimeoutExpired):
            errors += 1
    require(samples, 'no successful refresh')
    return dict(refresh=len(samples), errors=errors,
                cached=len(samples) - len({s['observed_ns'] for s in samples}),
                stale=sum(s['stale'] for s in samples), incomplete=sum(s['incomplete'] for s in samples),
                offered=[s['offered'] for s in samples], eligible=[s['eligible'] for s in samples],
                gaps=sum(sum(s['gaps'].values()) for s in samples),
                socket_gaps=sum(sum(s['socket_gaps'].values()) for s in samples))


def measure(pid, mode, label, work):
    result = dict(mode=mode, test=label)
    if pid:
        before = status()
        cpu, result['start_kib'], result['start_peak_kib'] = usage(pid)
    with ThreadPoolExecutor(1) as pool:
        stop = Event()
        start = time.monotonic()
        if mode == 'refresh':
            reader = pool.submit(refresh, stop)
        try:
            result.update(work() or {})
        finally:
            stop.set()
        elapsed = time.monotonic() - start
        if mode == 'refresh':
            result.update(reader.result())
    result['seconds'] = round(elapsed, 5)
    if pid:
        end_cpu, result['rss_kib'], result['peak_kib'] = usage(pid)
        require(cpu.keys() <= end_cpu.keys(), 'daemon thread exited during measurement')
        runtime = sum(end_cpu.values()) - sum(cpu.values())
        result['cpu_pct'] = round(100 * runtime / 1e9 / elapsed, 4)
        time.sleep(0.25)  # Allow the consumer to drain before the second counter snapshot.
        after = status()
        result['loss'] = {k: after[k] - before[k] for k in LOSS if after[k] != before[k]}
        result['queued'] = after['queue.length']
        result['consumed'] = after['queue.consumed'] - before['queue.consumed']
        result['accepted_bytes'] = after['queue.bytes_accepted'] - before['queue.bytes_accepted']
        result['accepted'] = after['queue.accepted'] - before['queue.accepted']
        result['high_water'] = after['queue.high_water']
    print(json.dumps(result), flush=True)


def scan():
    rows = [json.loads(line) for line in ctl('scan', 'zeros.sh').splitlines()]
    item, summary = rows
    require(item['type'] == 'scan_file' and item['body']['outcome'] == 'clean' and
            item['body']['ioc_check'] == item['body']['yara_check'] == 'checked', 'missing file verdict')
    require(summary['type'] == 'scan', 'missing summary')
    summary = summary['body']
    require(summary['complete'] is True and summary['files'] == summary['clean'] == 1 and
            summary['skipped'] == summary['timed_out'] == summary['matched'] == 0 and
            summary['findings_queued'] == summary['findings_dropped'] == 0 and summary['stopped'] is None and
            int(summary['bytes']) == 32 << 20 and int(summary['ioc_hashes']) == 311 and
            int(summary['yara_rules']) == 67, 'incomplete scan or wrong content')


def flood(width):
    def worker():
        for _ in range(2000):
            sp.run(['x' * width] * 256, executable='/usr/bin/true', check=True, timeout=5)

    with ThreadPoolExecutor(4) as pool:
        jobs = [pool.submit(worker) for _ in range(4)]
        for job in jobs:
            job.result()


def send_eof(fifo):
    # Under load the alert can arrive before Bash opens its input.
    deadline = time.monotonic() + 3
    while True:
        try:
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            return
        except OSError as error:
            if error.errno != errno.ENXIO or time.monotonic() >= deadline:
                raise
            time.sleep(0.001)


def latency():
    # Keep an unprivileged Bash alive for enrichment, then deliver only EOF.
    # The alert carries the exec's original timestamp, not publication time.
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='job.') as folder:
        fifo = str(Path(folder) / 'input.sh')
        os.mkfifo(fifo)
        os.chmod(fifo, 0o644)
        os.chmod(folder, 0o711)
        tail = sp.Popen([*CTL, 'alerts', 'tail', '--json'], stdout=sp.PIPE)
        try:
            deadline = time.monotonic() + 5
            while status()['control.subscribers'] != 1:
                require(time.monotonic() < deadline, 'subscription failed')
                time.sleep(0.05)
            times = []
            for _ in range(200):
                with sp.Popen(['/usr/bin/bash', fifo], env={}, user=65534, group=65534,
                              extra_groups=[]) as child:
                    try:
                        require(select.select([tail.stdout], [], [], 3)[0], 'missing alert')
                        line = tail.stdout.readline(1 << 20)
                        received = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                        event = json.loads(line)['body']['alert']
                        require(event['proc']['key']['pid'] == child.pid and
                                event['payload']['rule_id'] == 'LNX-EXEC-0004', 'wrong alert')
                        delta = received - int(event['ts_mono_ns'])
                        require(delta >= 0, 'clock mismatch')
                        times.append(delta / 1e6)
                        send_eof(fifo)
                        require(child.wait(timeout=3) == 0, 'fixture exit')
                    finally:
                        if child.poll() is None:
                            child.kill()
                time.sleep(0.03)
            p99 = sorted(times)[math.ceil(0.99 * len(times)) - 1]
            return dict(alerts=len(times), p99_ms=p99, max_ms=max(times))
        finally:
            tail.terminate()
            tail.wait(timeout=5)


def prepare_build():
    # Recompile independent optimized libraries with the guest's stock Rust.
    Path('mix.rs').write_text(''.join(
        f'pub fn mix{i}(mut n: u64, s: &[u64]) -> u64 {{ for x in s {{ n = '
        f'n.rotate_left({i % 63 + 1}) ^ x.wrapping_mul({2*i + 1}); }} n }}\n' for i in range(128)))
    Path('Makefile').write_text('all: ' + ' '.join(f'lib{i}.rlib' for i in range(256)) +
                                '\nlib%.rlib: mix.rs\n\t+rustc -O --crate-type=lib --crate-name mix$* $< -o $@\n')


def build():
    sp.run(BUILD, check=True, timeout=90)


def latency_build():
    with ThreadPoolExecutor(1) as pool:
        job = pool.submit(latency)
        while not job.done():
            build()
        return job.result()


def pad_pack():
    # Stress the raw-byte limit, not a second behavior rule set. The current
    # loader verifies FIM bytes but does not parse watchlists yet.
    pad = (b'#' + b'x' * 126 + b'\n') * (63 << 13)
    sha = hashlib.sha256(pad).hexdigest()
    extra = ''
    for i in range(4):
        name = f'fim/pad{i}.yaml'
        (PACK.parent / name).write_bytes(pad)
        extra += f'{sha} {len(pad)} {name}\n'
    text = PACK.read_text().replace('#version: 11', '#version: 12')
    first = next(line for line in text.splitlines() if line.endswith(' fim/sensitive.yaml'))
    PACK.write_text(text.replace(first, extra + first))


def main():
    require(len(sys.argv) == 3 and sys.argv[1] == '--in-disposable-vm' and
            re.fullmatch('[0-9a-f]{64}', sys.argv[2]), 'expected disposable VM flag and object SHA-256')
    require(os.geteuid() == 0 and Path('/sys/kernel/btf/vmlinux').is_file(), 'guest root and BTF required')
    sp.run(['systemd-detect-virt', '--quiet', '--vm'], check=True, timeout=5)
    os.umask(0o077)
    Path('local').mkdir()
    # The scanner selects scripts by suffix; without it we would only hash.
    with open('zeros.sh', 'wb') as f:
        f.truncate(32 << 20)
    prepare_build()
    build()  # Warm compiler, source and output pages; not a timed sample.
    for capped in (False, True):
        with ExitStack() as stack:
            if capped:
                for _ in range(140):
                    sleeper = stack.enter_context(sp.Popen(['/usr/bin/sleep', '600']))
                    stack.callback(sleeper.terminate)
            print('window', 'crowded' if capped else 'ordinary', flush=True)
            for mode in ('alone', 'refresh'):
                with daemon() as pid:
                    measure(pid, mode, 'idle', lambda: time.sleep(27))
                    measure(pid, mode, 'latency', latency)
                    measure(pid, mode, 'latency_build', latency_build)
                if not capped:
                    with daemon() as pid:
                        measure(pid, mode, 'scan', scan)
                    for size in (1, 32):
                        with daemon() as pid:
                            measure(pid, mode, f'argv{size}', lambda: flood(size))
            # Rotate the order to spread drift over all three conditions.
            modes = ['off', 'alone', 'refresh']
            for _ in range(3):
                for mode in modes:
                    if mode == 'off':
                        measure(None, mode, 'build', build)
                    else:
                        with daemon() as pid:
                            measure(pid, mode, 'build', build)
                modes = modes[1:] + modes[:1]
    pad_pack()
    for mode in ('alone', 'refresh'):
        with daemon(12) as pid:
            measure(pid, mode, 'padded', scan)


if __name__ == '__main__':
    main()
