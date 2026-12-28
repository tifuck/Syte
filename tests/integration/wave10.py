"""Real portable CLI install. Fresh vm-test.sh Debian 13 KVM overlay only; never --keep.

Use the directory from packaging/bundle.sh --cli and independently authenticated
release.manifest and production sensor digests from that build. No desktop session.

lib=tests/integration/exec-sensor-lib.sh
sh scripts/vm-test.sh --accel kvm --check --timeout 300 debian13 \
    "$BUNDLE/install.sh" "$BUNDLE/release.manifest" "$BUNDLE/usr" "$BUNDLE/etc" \
    "$lib" tests/integration/wave10.py -- timeout -k 35 240 unshare --net \
    python3 -I -B wave10.py --in-disposable-vm "$MANIFEST_SHA" "$SHA" "$(sha256sum <"$lib" | cut -d' ' -f1)"

Only the controller uses the private network namespace. PID 1 starts the stock
unit. Discard the overlay including the installation and store on every exit.
"""

import hashlib
import json
import os
import pwd
import re
import selectors
import signal
import socket
import stat
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path


UNIT = 'syte-agent.service'
CONFIG = Path('/etc/syte/agent.toml')
PACK = Path('/usr/share/syte/rules/pack.manifest')
CTL = '/usr/bin/syte-ctl'
RULE = 'yara:syte-test:eicar_test_file'
REFUSAL = 'agent:pack-refused'
OFF = dict(udp_monitor=False, dns_queries=False, scan_downloads=False, watch_user_persistence=False)
LIVE = ('sensor.process.built_in', 'sensor.process.attached', 'sensor.process.fork.attached',
        'sensor.process.exit.attached', 'sensor.process.connect.attached', 'alerts.store_available',
        'sensor.process.tcp.available', 'sensor.file.ld_so_preload.watched', 'sensor.file.profile_d.watched',
        'sensor.file.cron_d.watched', 'sensor.file.shell_startup.watched', 'sensor.file.systemd_system.watched')


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def run(*args, code=0, error=None, timeout=8, **kwargs):
    # Drain both pipes under one deadline and byte budget. Never echo guest output.
    deadline = time.monotonic() + timeout
    budget = 2 << 20
    out, err = bytearray(), bytearray()
    child = sp.Popen(args, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, start_new_session=True,
                     env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}, **kwargs)
    try:
        with child.stdout, child.stderr, selectors.DefaultSelector() as pipes:
            pipes.register(child.stdout, selectors.EVENT_READ, out)
            pipes.register(child.stderr, selectors.EVENT_READ, err)
            while pipes.get_map():
                remaining = deadline - time.monotonic()
                require(remaining > 0, f'{args[0]}: timed out')
                for key, _ in pipes.select(remaining):
                    data = os.read(key.fd, min(65536, budget + 1))
                    if not data:
                        pipes.unregister(key.fd)
                        continue
                    budget -= len(data)
                    require(budget >= 0, f'{args[0]}: oversized command output')
                    key.data.extend(data)
        rc = child.wait(timeout=max(0, deadline - time.monotonic()))
    finally:
        if child.returncode is None:
            # The unreaped leader pins this new process group, including pipe writers.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=3)
    require(rc == code, f'{args[0]}: exit {rc}, expected {code}')
    require(not error or error in err, 'missing CLI error reason')
    return out.decode()


def prop(name):
    return run('systemctl', 'show', '--value', '-p', name, UNIT).strip()


def service(action):
    run('systemctl', action, UNIT, timeout=55)


def check_guest():
    require(sys.flags.isolated and sys.dont_write_bytecode and len(sys.argv) == 5
            and sys.argv[1] == '--in-disposable-vm' and all(re.fullmatch('[0-9a-f]{64}', x) for x in sys.argv[2:]),
            'need python3 -I -B, disposable VM flag and manifest, object and helper SHA-256')
    require(sys.platform == 'linux' and os.getresuid() == os.getresgid() == (0, 0, 0)
            and os.uname().nodename == 'testvm' and os.uname().machine == 'x86_64'
            and os.environ.get('SUDO_USER') == 'tester' and os.sysconf('SC_CLK_TCK') == 100
            and Path('/etc/debian_version').read_text().startswith('13.')
            and Path('/proc/1/comm').read_text().strip() == 'systemd'
            and time.clock_gettime(time.CLOCK_BOOTTIME) < 900, 'fresh Debian 13 runner guest required')
    account = pwd.getpwnam('tester')
    home = Path(account.pw_dir)
    instance = Path('/var/lib/cloud/data/instance-id').read_text().strip()
    require(1000 <= account.pw_uid == account.pw_gid < 60000 and home == Path('/home') / account.pw_name
            and Path.cwd() == home / 'artifacts' and re.fullmatch(r'run\.[a-zA-Z0-9]{6}', instance)
            and Path('/var/lib/cloud/instance').resolve(strict=True) == Path('/var/lib/cloud/instances') / instance
            and run('/usr/bin/systemd-detect-virt', '--vm', timeout=5).strip() == 'kvm'
            and os.access('/sys/kernel/btf/vmlinux', os.R_OK), 'vm-test.sh KVM guest with BTF required')
    require(not os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net')
            and [name for _, name in socket.if_nameindex()] == ['lo'], 'need isolated network namespace')
    for ns in ('pid', 'user', 'mnt', 'time'):
        require(os.path.samefile('/proc/self/ns/' + ns, '/proc/1/ns/' + ns), 'unexpected namespace: ' + ns)
    for path in (CONFIG.parent, PACK.parent, '/usr/lib/syte', '/var/lib/syte', '/run/syte', CTL,
                 '/usr/bin/syte-agent', '/usr/bin/syte-session', '/usr/bin/syte-desktop',
                 '/usr/lib/systemd/system/' + UNIT, home / 'Downloads'):
        require(not os.path.lexists(path), 'guest is not pristine')
    require(prop('LoadState') == 'not-found', 'existing unit')
    run('getent', 'group', 'syte', code=2)
    return home / 'Downloads', account.pw_uid


def digest(data):
    return hashlib.sha256(data).hexdigest()


def install(work, uid):
    # Authenticate root-private copies before executing the helper or installer.
    def copy(name, expected, limit):
        src = Path(name)
        require(src.resolve(strict=True) == src.absolute(), 'linked artifact')
        with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            meta = os.fstat(stream.fileno())
            require(stat.S_ISREG(meta.st_mode) and meta.st_uid == uid and 0 < meta.st_size <= limit,
                    'invalid artifact')
            data = stream.read(limit + 1)
        require(len(data) == meta.st_size and digest(data) == expected, 'artifact digest mismatch')
        target = work / src
        target.parent.mkdir(exist_ok=True, parents=True)
        with target.open('xb') as out:
            out.write(data)
        return data

    manifest, sensor, helper = sys.argv[2:]
    copy('exec-sensor-lib.sh', helper, 65536)
    header, *members = copy('release.manifest', manifest, 16384).decode().splitlines()
    scheme, version, arch, _, _, embedded = header.split()
    require(scheme == 'portable-v1' and arch == 'x86_64' and embedded == sensor and len(members) == 27,
            'expected stock CLI bundle with matching production object and v12 pack')
    for line in members:
        want, name = line.split('  ')
        require(re.fullmatch(r'(?:[a-z-]+/){0,6}[A-Za-z0-9_-][A-Za-z0-9_.-]*', name), 'unsafe member')
        binary = name in ('usr/bin/syte-agent', 'usr/bin/syte-ctl')
        data = copy(name, want, (256 if binary else 1) << 20)
        require(b'SYTE_TEST_' not in data and b'SYTE_CTL_TEST_TIMEOUT_MS' not in data, 'test build')
    require((work / 'install.sh').is_file(), 'missing installer')
    run('/bin/sh', './install.sh', '--cli', '--sha256', manifest, cwd=work, timeout=95)
    return version


def wait(probe, why):
    end = time.monotonic() + 15
    while not (result := probe()):
        require(time.monotonic() < end, why)
        time.sleep(0.15)
    return result


def ctl(*args):
    return json.loads(run(CTL, *args, '--json'))


def counters(rows):
    values = {r['name']: r['value'] for r in rows}
    require(len(values) == len(rows), 'duplicate counters')
    return values


def status(boot=None):
    row = ctl('status')
    require((boot is None or row['boot_id'] == boot) and re.fullmatch('[1-9][0-9]{0,19}', row['uptime_ns']),
            'unexpected agent boot or observation time')
    values = counters(row['pipeline'])
    require(not any(k.startswith('preexec.') for k in values), 'unexpected lab build')
    for key in ('alerts.store_refused', 'alerts.update_refused', 'alerts.store_failed', 'alerts.update_failed',
                'alerts.failed', 'alerts.merged', 'alerts.suppressed', 'alerts.allowlist_entries',
                'queue.refused', 'queue.evicted', 'sensor.file.lost.overflow'):
        require(values[key] == '0', 'unexpected loss or duplicate: ' + key)
    delivery = row['coverage']['delivery']
    require(delivery['degraded'] is delivery['over_budget'] is False
            and delivery['losses'] == delivery['retries'] == delivery['episodes'] == '0', 'delivery failure')
    return row, values


def checks(report):
    rows = {c['name']: c for c in report['checks']}
    require(len(rows) == len(report['checks']) and all(c['reason'] for c in rows.values()),
            'duplicate coverage or missing reason')
    return rows


def health(expected):
    text = run(CTL, 'status')
    require(re.findall(r'^health +([a-z]+)$', text, re.M) == [expected], 'unexpected CLI health: expected ' + expected)
    return text


def coverage(work, version, *, pack=True, downloads='off', reloaded=None):
    def ready():
        row, values = status(reloaded)
        if (all(values.get(k) == '1' for k in LIVE) and values['tree.seed_pending'] == '0'
                and (pack or row['coverage']['delivery']['last_write_age_s'] is not None)
                and (downloads != 'live' or values.get('sensor.home.downloads.watched') == '1')):
            return row, values

    row, values = wait(ready, 'missing live hooks, watches or store')
    boot, report = row['boot_id'], row['coverage']
    generation = '1' if reloaded else '0'
    config, rules = ctl('config', 'show'), ctl('rules', 'list')
    require(row['agent_version'] == version and boot == config['boot_id'] == rules['boot_id']
            and generation == report['generation'] == config['generation'] == rules['generation']
            and config['configured_mode'] == config['effective_mode'] == 'audit'
            and config['enforcement_supported'] is False, 'wrong version, generation or policy')
    expected = dict(id='default', version='12', manifest_sha256=digest((work / PACK.relative_to('/')).read_bytes()))
    require(rules['pack'] == (expected if pack else None) and rules['pack_refused'] is (not pack)
            and rules['overrides'] == rules['local_skipped'] == 0 and not any((CONFIG.parent / 'rules.d').iterdir())
            and len(rules['rules']) == rules['total'] == (13 if pack else 0)
            and all(r['source'] == 'packaged' and r['policy_mode'] == r['effective_mode'] == 'audit'
                    and r['overrides'] is None for r in rules['rules']), 'unexpected rules or local policy')
    content = counters(row['rule_health'].get('content', []))
    require(content == ({'ioc.lists': '1', 'ioc.sha256': '311', 'ioc.ip': '0', 'ioc.local_skipped': '0',
                         'yara.rules': '67'} if pack else {}), 'unexpected detectors')
    require(report['requested'] == dict(OFF, scan_downloads=downloads != 'off')
            and report['running'] == dict(OFF, scan_downloads=downloads == 'live')
            and values.get('sensor.home.downloads.watched', '0') == ('1' if downloads == 'live' else '0'),
            'wrong monitor settings or watch count')
    observed = checks(report)
    if pack:
        require(values['yara.public_rules'] == '56' and observed['yara']['state'] == 'live',
                'expected 56 public YARA rules, not just loaded definitions')
    for key in OFF:
        check = observed[key]
        require(check['state'] == (downloads if key == 'scan_downloads' else 'off')
                and not check['required'], 'wrong optional coverage: ' + key)
    # A new boot cannot reuse a previous boot's write proof. A refused pack
    # itself raises a health alert, which must reach the store on this boot.
    gaps = {} if reloaded else {'delivery': 'unknown'}
    if not pack:
        gaps = {'rule_pack': 'unavailable', 'detectors': 'unavailable'}
    required = {k: c['state'] for k, c in observed.items() if c['required']}
    observed_gaps = {k: state for k, state in required.items() if state != 'live'}
    require({'process_exec', 'rule_pack', 'detectors', 'scan_worker', 'store', 'delivery'} <= required.keys()
            and observed_gaps == gaps, f'unexpected required coverage gaps: {observed_gaps}')
    require((report['delivery']['last_write_age_s'] is None) == ('delivery' in gaps), 'wrong write evidence')
    if reloaded:
        require(observed['last_scan']['state'] == 'stale' and report['last_scan']['generation'] == '0'
                and values['config.last_reload_failed'] == '0', 'reload lost generation boundary')
    else:
        require(report['last_scan'] is None and values['config.reloads'] == '0', 'stale scan or generation')
        invocation = prop('InvocationID')
        require(invocation and prop('NRestarts') == '0' and prop('UnitFileState') == 'enabled'
                and os.readlink(f"/proc/{prop('MainPID')}/exe") == '/usr/bin/syte-agent', 'wrong service')
        run('journalctl', '--sync')
        log = run('journalctl', '-b', '--no-pager', '-o', 'cat', '-n', '100', '_SYSTEMD_INVOCATION_ID=' + invocation)
        require('process sensor: exec-sensor object sha256 ' + sys.argv[3] in log, 'wrong running object')
    text = health('degraded' if gaps else 'ok')
    (work / 'status').write_text(text)
    run('/bin/sh', '-ec', '. ./exec-sensor-lib.sh; process_status status', cwd=work)
    require('scan_downloads state=' + downloads + ' ' in text, 'unexpected CLI monitor state')
    return boot


def scan(boot, path, code, expected):
    rows = [json.loads(line) for line in run(CTL, 'scan', path, '--json', code=code).splitlines()]
    require([r['type'] for r in rows] == ['scan_file'] * len(expected) + ['scan'], 'incomplete scan stream')
    counts = dict(matched=0, clean=0, skipped=0, timed_out=0)
    size = 0
    for row, (target, outcome) in zip(rows[:-1], sorted(expected.items()), strict=True):
        item = row['body']
        verdict = outcome if outcome in counts else 'skipped'
        counts[verdict] += 1
        check = 'unavailable' if outcome == 'no_detector' else 'skipped' if verdict == 'skipped' else 'checked'
        data = None if check == 'skipped' else target.read_bytes()
        size += len(data or b'')
        require(item['path'] == str(target) and item['outcome'] == verdict
                and item['reason'] == (outcome if verdict == 'skipped' else None)
                and item['ioc_check'] == item['yara_check'] == check
                and item['matches'] == ([RULE] if verdict == 'matched' else [])
                and item['sha256'] == (digest(data) if data is not None else None), 'wrong scan evidence: ' + outcome)
    summary = rows[-1]['body']
    loaded = 'no_detector' not in expected.values()
    require(summary['boot_id'] == boot and summary['generation'] == '0' and summary['files'] == len(expected)
            and all(summary[k] == v for k, v in counts.items()) and summary['bytes'] == str(size)
            and summary['ioc_hashes'] == ('311' if loaded else '0') and summary['yara_rules'] == ('67' if loaded else '0')
            and summary['complete'] is (counts['skipped'] == 0) and summary['stopped'] is None
            and summary['findings_queued'] == counts['matched'] and summary['findings_dropped'] == 0,
            'wrong scan summary or delivery')
    current, _ = status(boot)
    report = current['coverage']
    require(report['last_scan'] == summary and str(path) not in json.dumps(current)
            and checks(report)['last_scan']['state'] == ('live' if summary['complete'] else 'degraded'),
            'status has stale scan or leaked path')


def alerts(*args, maximum=2):
    rows = run(CTL, 'alerts', 'list', '--limit', str(maximum + 1), *args, '--json').splitlines()
    require(len(rows) <= maximum, 'unexpected alert backlog')
    items = []
    cursor = 0
    for line in rows:
        row = json.loads(line)
        item = row['body']
        require(row['type'] == 'alert' and re.fullmatch('c[1-9][0-9]{0,18}', item['cursor'])
                and cursor < int(item['cursor'][1:]), 'invalid or repeated alert cursor')
        cursor = int(item['cursor'][1:])
        items.append(item)
    return items


def committed(boot, target, prior):
    def stored():
        row, values = status(boot)
        if values['alerts.stored'] == '1' and row['coverage']['delivery']['last_write_age_s'] is not None:
            require(values['alerts.raised'] == '1' and checks(row['coverage'])['delivery']['state'] == 'live',
                    'missing verified write')
            return alerts()

    items = wait(stored, 'finding queued but not stored')
    health('ok')
    require(len(items) == 1 + len(prior) and all(p in items for p in prior), 'extra or lost alert')
    item, = [i for i in items if i not in prior]
    readback(boot, item, target, target.stat(), target.read_bytes(), download=False)
    return item


def readback(boot, item, target, meta, data, *, download):
    event = item['alert']
    payload = event['payload']
    evidence = payload['evidence']
    require(event['boot_id'] == boot and event['proc'] is None and payload['count'] == 1
            and payload['rule_id'] == RULE and payload['category'] == 'malware' and payload['severity'] == 'high'
            and 'acknowledged' not in item['state'] and not evidence['processes']
            and evidence['files'] == [dict(path=str(target), id=f'{meta.st_dev}:{meta.st_ino}',
                                          sha256=digest(data))], 'wrong stored finding')
    key = boot + '/' + event['event_id']
    header, *cited = [json.loads(line) for line in run(CTL, 'alerts', 'show', key, '--json').splitlines()]
    require(header['type'] == 'alert' and header['body']['alert'] == event, 'full ID readback failed')
    if not download:
        require(not evidence['events'] and not cited, 'manual scan attributed to an event')
        return
    line, = cited
    cause = line['body']
    require(line['type'] == 'event' and cause['kind'] == 'file.write_close' and cause['proc'] is None
            and cause['boot_id'] == boot and cause['payload']['path'] == str(target)
            and cause['payload']['id'] == f'{meta.st_dev}:{meta.st_ino}'
            and evidence['events'] == [dict(boot_id=boot, event_id=cause['event_id'])], 'wrong download citation')


def pristine(work, version, target):
    require(CONFIG.read_bytes() == (work / CONFIG.relative_to('/')).read_bytes(), 'modified default config')
    boot = coverage(work, version)
    require(not alerts(), 'unexpected first-run alert')
    folder = work / 'samples'
    folder.mkdir()
    near, benign = folder / 'near.sh', folder / 'benign.sh'
    near.write_bytes(target.read_bytes() + b' ')
    benign.write_bytes(b'#!/bin/sh\n# harmless\n')
    expected = {near: 'clean', benign: 'clean'}
    scan(boot, folder, 0, expected)
    link, large = folder / 'link.sh', folder / 'large.sh'
    link.symlink_to(target)
    with large.open('xb') as out:
        out.truncate((32 << 20) + 1)
    scan(boot, folder, 16, {**expected, link: 'symlink', large: 'too_large'})
    require(not run(CTL, 'scan', folder / 'missing', '--json', code=1, error=b'not_found')
            and status(boot)[0]['coverage']['last_scan'] is None and not alerts(), 'false success or alert')
    scan(boot, target, 13, {target: 'matched'})
    item = committed(boot, target, [])
    service('restart')
    require(coverage(work, version) != boot and alerts() == [item] and not alerts('--since', item['cursor']),
            'restart lost or duplicated first-run alert')
    print('PASS pristine: scan exits 0/16/1/13, Activity=0, review=1 retained once; notifications untested', flush=True)


def offline_download(boot, parent, name, uid, data, cleanup):
    # Between snapshots the only control connections allowed are our status reads.
    before = status(boot)[1]
    accepted = int(before['control.accepted'])
    require(before['control.clients'] == '1' and before['control.subscribers'] == '0', 'reader still connected')

    def remove(owned):
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        require(os.path.samestat(current, owned), 'refusing to remove a replaced download')
        os.unlink(name, dir_fd=parent)

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, 0o600, dir_fd=parent), 'wb', buffering=0) as out:
        cleanup.callback(remove, os.fstat(out.fileno()))
        require(out.write(data) == len(data), 'short download write')
        os.fchown(out.fileno(), uid, uid)
        meta = os.fstat(out.fileno())

    def stored():
        nonlocal accepted
        values = status(boot)[1]
        accepted += 1
        require(values['control.accepted'] == str(accepted) and values['control.clients'] == '1'
                and values['control.subscribers'] == values['alerts.published'] == '0'
                and values['alerts.reads'] == before['alerts.reads'], 'another reader or publication')
        # Worker and store counters are sampled separately, not atomically.
        counts = ('alerts.stored', 'alerts.raised', 'alerts.download_checked')
        changes = [int(values[key]) - int(before[key]) for key in counts]
        require(all(n in (0, 1) for n in changes), 'unexpected offline count')
        return all(changes)

    wait(stored, 'missing offline download alert')
    return meta


def configured(work, version, target, downloads, parent, uid, cleanup):
    service('stop')
    require(not run(CTL, 'status', '--json', code=3, error=b'agent is not running'), 'status while unreachable')
    (work / 'state').mkdir()
    base = f'[agent]\nstate_dir = "{work}/state"\n'
    CONFIG.write_text(base + f'[rules]\npackaged_dir = "{work}/absent"\n')
    service('start')
    boot = coverage(work, version, pack=False)
    scan(boot, target, 16, {target: 'no_detector'})
    prior = wait(alerts, 'no refused-pack alert')
    refusal, = prior
    payload = refusal['alert']['payload']
    require(refusal['alert']['boot_id'] == boot and 'acknowledged' not in refusal['state']
            and payload['rule_id'] == REFUSAL and payload['count'] == 1 and payload['severity'] == 'critical',
            'unexpected alert without detectors')
    CONFIG.write_text(base + 'dns_queries = true\n')
    service('reload')
    wait(lambda: status(boot)[1]['config.last_reload_failed'] == '1', 'invalid reload not refused')
    require(ctl('config', 'show')['generation'] == '0' and ctl('rules', 'list')['pack'] is None
            and checks(status(boot)[0]['coverage'])['configuration']['state'] == 'stale',
            'refused reload changed the running policy or was not reported')
    health('degraded')
    CONFIG.write_text(base + 'scan_downloads = true\n')
    service('reload')
    wait(lambda: status(boot)[1]['config.reloads'] == '1', 'valid reload not applied')
    coverage(work, version, downloads='restart_required', reloaded=boot)
    service('restart')
    current = coverage(work, version, downloads='live')
    require(current != boot and alerts() == prior, 'configured restart lost or duplicated alert')
    folder = work / 'mixed'
    folder.mkdir()
    hit, link = folder / 'test.sh', folder / 'link.sh'
    hit.write_bytes(target.read_bytes())
    link.symlink_to(hit)
    scan(current, folder, 13, {hit: 'matched', link: 'symlink'})
    item = committed(current, hit, prior)
    require(alerts('--since', refusal['cursor']) == [item], 'unexpected replay after configured restart')

    seen = [refusal, item]
    require(os.path.samestat(os.fstat(parent), downloads.lstat()), 'replaced Downloads directory')
    data = target.read_bytes()
    for restart, name in ((False, 'first.sh'), (True, 'second.sh')):
        saved = seen[-1]['cursor']
        require(not alerts('--since', saved), 'unexpected alert before disconnect')
        meta = offline_download(current, parent, name, uid, data, cleanup)
        if restart:
            service('restart')
            require(coverage(work, version, downloads='live') != current, 'missing restart before replay')
        # First alert read since the write. The citation belongs to the original boot.
        unseen, = alerts('--since', saved)
        readback(current, unseen, downloads / name, meta, data, download=True)
        seen.append(unseen)
        require(not alerts('--since', unseen['cursor']) and alerts(maximum=len(seen)) == seen,
                'duplicate, changed or missing retained alert')


def remove_downloads(path, uid, owned):
    require(os.path.samestat(owned, path.lstat()), 'refusing to remove a replaced directory')
    run('/usr/bin/rmdir', path, user=uid, group=uid, extra_groups=[])


if __name__ == '__main__':
    downloads, uid = check_guest()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    with tempfile.TemporaryDirectory(dir='/var/lib') as tmp, ExitStack() as cleanup:
        work = Path(tmp)
        version = install(work, uid)
        try:
            # Inert YARA control, generated at runtime. Never executable. The rule stops at 128 bytes.
            marker = b''.join([rb'X5O!P%@AP[4\PZX54(P^)7CC)7}$', b'EICAR-STANDARD-', b'ANTIVIRUS-TEST-FILE!$H+H*'])
            target = work / 'test.sh'
            target.write_bytes(marker.ljust(128))
            pristine(work, version, target)
            run('/usr/bin/mkdir', '-m', '0700', downloads, user=uid, group=uid, extra_groups=[])
            parent = os.open(downloads, os.O_DIRECTORY | os.O_NOFOLLOW)
            cleanup.callback(os.close, parent)
            owned = os.fstat(parent)
            require(owned.st_uid == uid and stat.S_IMODE(owned.st_mode) == 0o700, 'unsafe Downloads directory')
            cleanup.callback(remove_downloads, downloads, uid, owned)
            cleanup.callback(CONFIG.write_bytes, (work / CONFIG.relative_to('/')).read_bytes())
            configured(work, version, target, downloads, parent, uid, cleanup)
        finally:
            service('stop')
    print('PASS configured: no detector exit 16, reload refusal, restart-only downloads, partial match exit 13; '
          'two offline downloads replayed once, one across restart; Activity=0, review=4 including pack refusal; '
          'notifications and forced pruning untested', flush=True)
