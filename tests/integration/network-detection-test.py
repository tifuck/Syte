"""Offline verifier tests only: python3 -I -B tests/integration/network-detection-test.py -v"""

import copy
import datetime
import hashlib
import runpy
import sqlite3
import tempfile
import time
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace


detect = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name('network-detection.py'))))
BOOT = str(uuid.uuid4())
OWNER = dict(pid=41, start_ns='10000000')


class DetectionChecks(unittest.TestCase):
    def test_approval_pins_exact_file_and_publication_day(self):
        now = time.time_ns()
        for mode in ('valid', 'expired', 'tampered', 'domain'):
            name, data, pin = detect.approval(mode, now)
            magic, row = pin.decode().splitlines()
            self.assertEqual(magic, 'syte-network-approval-v1')
            kind, source, license_id, approved, sha, pub, exp = row.split('\t')
            self.assertEqual((source, license_id, approved), ('in-house', 'MIT OR Apache-2.0', name))
            self.assertEqual(kind, 'domain' if mode == 'domain' else 'ip')
            self.assertEqual(sha == hashlib.sha256(data).hexdigest(), mode != 'tampered')
            self.assertEqual(int(pub) <= now < int(exp), mode != 'expired')
            self.assertTrue(0 < int(exp) - int(pub) <= 30 * 86400 * detect.base.SECOND)
            date = datetime.datetime.fromtimestamp(int(pub) // detect.base.SECOND, datetime.UTC).date()
            self.assertIn(f'#date: {date}\n'.encode(), data)
            self.assertTrue(data.startswith(f'#ioc-list 1\n#type: {kind}\n#id: {name}\n'.encode()))
            self.assertIn(b'sy4.example.com' if kind == 'domain' else b'127.0.0.2', data)

    def test_rule_severity_count_and_boot(self):
        p = dict(rule_id=detect.DIRECT, severity='high', count=1)
        event = dict(kind='alert.raise', boot_id=BOOT, payload=p)
        self.assertEqual(detect.verify_alert(dict(alert=event), BOOT, detect.DIRECT, 'high'), p)
        for bad in (dict(p, count=2), dict(p, severity='medium'), dict(p, rule_id='network:listed-peer')):
            with self.assertRaisesRegex(RuntimeError, 'wrong boot'):
                detect.verify_alert(dict(alert=dict(event, payload=bad)), BOOT, detect.DIRECT, 'high')
        with self.assertRaisesRegex(RuntimeError, 'wrong boot'):
            detect.verify_alert(dict(alert=event), str(uuid.uuid4()), detect.DIRECT, 'high')

    def test_citation_is_the_actual_call_not_another_process_or_boot(self):
        peer = '127.0.0.2:45200'
        key = dict(boot_id=BOOT, event_id='42')
        alert = dict(boot_id=BOOT, payload=dict(evidence=dict(events=[key])))
        item = dict(alert=alert)
        for kind, direction in [('net.connect', 'outbound'), ('net.accept', 'inbound')]:
            cause = dict(key, kind=kind, proc=dict(key=OWNER),
                         payload=dict(protocol='tcp', direction=direction, remote=peer))
            header = dict(type='alert', body=item)
            detect.citation(item, [header, dict(type='event', body=cause)], kind, peer, OWNER)
            for bad in (dict(cause, event_id='43'), dict(cause, boot_id=str(uuid.uuid4())),
                        dict(cause, proc=dict(key=dict(OWNER, start_ns='20000000')))):
                with self.assertRaises(RuntimeError):
                    detect.citation(item, [header, dict(type='event', body=bad)], kind, peer, OWNER)

    def test_periodicity_thresholds(self):
        for gap in (10, 13, 300):
            detect.periodic_window([n * gap * detect.base.SECOND for n in range(6)])
        for times in ([0, 9, 18, 27, 36, 45], [0, 20, 40, 60, 80, 102], [0, 301, 602, 903, 1204, 1505]):
            with self.assertRaises(detect.net.Unavailable):
                detect.periodic_window([t * detect.base.SECOND for t in times])
        with self.assertRaisesRegex(RuntimeError, 'six'):
            detect.periodic_window(list(range(5)))

    def test_store_privacy_opt_out_and_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with closing(sqlite3.connect(root / 'store.db', isolation_level=None)) as db:
                db.executescript('CREATE TABLE alerts(event TEXT); CREATE TABLE events(event TEXT);'
                                 'CREATE TABLE network_history(record TEXT); CREATE TABLE action_audit(seq INTEGER);')
                detect.inspect_store(root, empty=True)
                for table in ('alerts', 'events', 'network_history'):
                    db.execute(f'INSERT INTO {table} VALUES (?)', ('sy4.example.com',))
                    with self.assertRaisesRegex(RuntimeError, 'exposed'):
                        detect.inspect_store(root)
                    db.execute(f'DELETE FROM {table}')
                db.execute("INSERT INTO network_history VALUES ('{}')")
                with self.assertRaisesRegex(RuntimeError, 'history not cleared'):
                    detect.inspect_store(root, empty=True)
                db.execute('INSERT INTO action_audit VALUES (1)')
                with self.assertRaisesRegex(RuntimeError, 'response audit'):
                    detect.inspect_store(root)

    def test_cli_equivalence_ignores_only_changing_sample_clocks(self):
        check = dict(name='tcp_listen', state='live', reason='attached', required=False)
        fact = dict(phase='listen', at='50', connection=dict(protocol='tcp', local='127.0.0.1:45300'),
                    actor='caller', process=OWNER)
        row = dict(boot_id=BOOT, seq='1', fact=fact)
        page = dict(boot_id=BOOT, generation='0', records=[row], dns=[], traffic=[], gaps=dict(cursor_lost=False),
                    coverage=dict(detect.DETECT, paused=False, checks=[check]))
        text = (f'Network boot={BOOT} generation=0 at_ns=70 wall=2026-01-01T00:00:00Z\n'
                'Policy (not coverage): enabled=true udp=false dns=false accounting=false detection=true '
                'history_ms=0 paused=false\nCoverage: tcp_listen state=live reason=attached required=false '
                'last_success_age_s=0\nGaps: tracking=unknown ring=unknown invalid=unknown queue=unknown '
                'history=unknown traffic=unknown dns=unknown store=unknown cursor_lost=false\n'
                f'  2026-01-01T00:00:00Z listen boot={BOOT} seq=1 at_ns=50 tcp direction=unknown '
                'local=127.0.0.1:45300 peer=unknown netns=42 lifetime=17\n'
                f'    actor=caller process={BOOT}/41@10000000 exe_id=unknown\n')
        parsed = copy.deepcopy(page)
        parsed['coverage']['checks'][0]['last_success_age_s'] = 1
        detect.compare_cli(page, parsed, text)
        for old, new in [('tracking=unknown', 'tracking=0'), ('seq=1', 'seq=2'), ('caller', 'originator'),
                         ('state=live', 'state=off'), ('enabled=true', 'enabled=false')]:
            with self.assertRaises(RuntimeError):
                detect.compare_cli(page, parsed, text.replace(old, new))
        with self.assertRaisesRegex(RuntimeError, 'JSON'):
            detect.compare_cli(page, dict(parsed, records=[]), text)


if __name__ == '__main__':
    unittest.main()
