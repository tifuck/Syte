"""Offline synthetic checks; no agent, network sockets, VM or privileges.

python3 -I -B tests/integration/network-visibility-test.py
"""

import runpy
import socket
import unittest
from pathlib import Path
from types import SimpleNamespace


fixture = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name('network-visibility.py'))))


def report(udp=True, dns=True):
    settings = dict(udp_monitor=udp, dns_queries=dns)
    checks = [dict(name=name, state='live', reason=reason, required=True) for name, reason in (
        ('tcp_connect', 'attached'), ('tcp_flows', 'attached'), ('tcp_loss', 'no_reported_loss'),
        ('queue', 'no_reported_loss'), ('observations', 'worker_healthy'))]
    for name, reason in [('udp_monitor', 'capture_active'), ('dns_queries', 'questions_enabled')]:
        checks.append(dict(name=name, state='live' if settings[name] else 'off', required=False,
                           reason=reason if settings[name] else 'not_requested'))
    values = {'sensor.process.' + name: 0 for name in (
        'tcp.missed', 'tcp.lost', 'tcp.invalid', 'tcp.failed', 'tcp.closed', 'connect.lost.ring',
        'connect.lost.unreadable', 'connect.records.malformed', 'count_read_failed')}
    if udp:
        values.update({'network.udp.' + name: 0 for name in (
            'kernel_dropped', 'recheck_discarded', 'other_discarded', 'dropped', 'stats_failed', 'pauses', 'invalid')})
        values.update({'network.udp.active': 1, 'network.dns.enabled': int(dns), 'network.dns.queries': 0})
    return dict(coverage=dict(requested=settings.copy(), running=settings, checks=checks)), values


class NetworkEvidence(unittest.TestCase):
    def test_opt_in(self):
        for udp, dns in ((False, False), (True, False), (True, True)):
            row, values = report(udp, dns)
            fixture.coverage(row, values, udp, dns, 'idle')
            row['coverage']['requested']['udp_monitor'] = not udp
            with self.assertRaisesRegex(RuntimeError, 'incorrect policy'):
                fixture.coverage(row, values, udp, dns, 'idle')
        row, values = report(dns=False)
        values['network.dns.queries'] = 1
        with self.assertRaisesRegex(RuntimeError, 'DNS counted'):
            fixture.coverage(row, values, True, False, 'traffic')

    def test_loss_and_recovery(self):
        for cause, reason in [('recheck_discarded', 'loss_since_start'), ('stats_failed', 'drop_stats_failed')]:
            row, values = report()
            values['network.udp.' + cause] = 2
            values['network.udp.dropped'] = 0 if cause == 'stats_failed' else 2
            with self.assertRaisesRegex(RuntimeError, 'unexpected UDP loss'):
                fixture.coverage(row, values, True, True, 'traffic')
            values['network.udp.pauses'] = 1
            values['network.udp.active'] = values['network.dns.enabled'] = 0
            monitors = row['coverage']['checks'][-2:]
            for check in monitors:
                check.update(state='paused', reason='capture_suspended')
            fixture.coverage(row, values, True, True, 'paused')
            values['network.udp.active'] = values['network.dns.enabled'] = 1
            for check in monitors:
                check.update(state='degraded', reason=reason)
            fixture.coverage(row, values, True, True, 'resumed')
            monitors[1].update(state='live', reason='questions_enabled')
            with self.assertRaisesRegex(RuntimeError, 'dns_queries coverage'):
                fixture.coverage(row, values, True, True, 'resumed')

    def test_inconsistent_evidence(self):
        row, values = report()
        values['network.udp.kernel_dropped'] = 1
        with self.assertRaisesRegex(RuntimeError, 'unaccounted'):
            fixture.udp_loss(values)
        checks = row['coverage']['checks']
        for bad in (checks + checks[:1], dict(items=checks, truncated=True)):
            with self.assertRaises(RuntimeError):
                fixture.indexed(bad)

    def test_observation_gaps_and_whole_seconds(self):
        gaps = dict(missing=0, denied=0, failed=0, malformed=0, stale=0, limited=0, other_namespace=0, unmatched=0)
        result = dict(gaps=gaps, socket_gaps=gaps.copy(), offered=2, eligible=2, incomplete=False)
        second = fixture.SECOND
        window = fixture.publication(result, second, second + 1)
        snapshot = (4 * second, 4 * second + 1)
        check = dict(name='observations', last_success_age_s=3)
        fixture.check_age(check, snapshot, window)
        with self.assertRaisesRegex(RuntimeError, 'wrong success age'):
            fixture.check_age(dict(check, last_success_age_s=0), snapshot, window)
        result['socket_gaps']['unmatched'] = 1
        with self.assertRaisesRegex(RuntimeError, 'partial observations'):
            fixture.publication(result, 0, second)
        result['incomplete'] = True
        self.assertIsNone(fixture.publication(result, 0, second))
        with self.assertRaisesRegex(RuntimeError, 'unexpected success'):
            fixture.check_age(check, snapshot, None)

    def test_ipv6_holder_is_not_packet_attribution(self):
        owner = dict(pid=7, start_ns='100')
        local = '[::1]:40000'
        holder = dict(owner=owner, inode='42', listening=True, connection=dict(protocol='udp', local=local))
        result = dict(sockets=[holder])
        fixture.check_holder(result, owner, 42, 'udp', local)
        with self.assertRaisesRegex(RuntimeError, 'wrong sampled udp holder'):
            fixture.check_holder(result, dict(owner, start_ns='200'), 42, 'udp', local)
        sender = SimpleNamespace(family=socket.AF_INET6, getsockname=lambda: ('::1', 40000, 0, 0),
                                 sendto=lambda data, _: len(data))

        def sink(port, data):
            return SimpleNamespace(family=socket.AF_INET6, getsockname=lambda: ('::1', port, 0, 0),
                                   settimeout=lambda _: None, recvfrom=lambda _: (data, sender.getsockname()))

        check = fixture.send_packets(sender, sink(40001, fixture.PLAIN), sink(53, fixture.QUESTION), True)
        at = str(fixture.now())
        rows = [dict(local=local, remote='[::1]:53', outbound=True, at=at, bytes=len(fixture.QUESTION),
                     query='example.com'),
                dict(local=local, remote='[::1]:40001', outbound=True, at=at, bytes=len(fixture.PLAIN))]
        check(rows)
        rows[0]['process'] = owner
        with self.assertRaisesRegex(RuntimeError, 'wrong UDP metadata'):
            check(rows)

    def test_payload_privacy(self):
        fixture.privacy(b'"query":"example.com"', 1)
        for leak in (fixture.PLAIN, fixture.QUESTION, b'example.com'):
            with self.assertRaisesRegex(RuntimeError, 'exposed'):
                fixture.privacy(leak)


if __name__ == '__main__':
    unittest.main()
