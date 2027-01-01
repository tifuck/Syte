"""Synthetic verifier tests only; no guest, sockets, agent or sensor.

python3 -I -B tests/integration/network-evidence-test.py -v
"""

import io
import json
import runpy
import socket
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


net = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name('network-evidence.py'))))
LOCAL, PEER = '[::1]:45100', '[::1]:53'
PARENT, CHILD = dict(pid=7, start_ns='5'), dict(pid=8, start_ns='10')
SOCK = dict(netns='42', lifetime='90')


def record(seq, phase='attempt', key=CHILD, **extra):
    protocol = 'udp' if phase.startswith('udp_') else 'tcp'
    conn = dict(protocol=protocol, local=LOCAL, remote=PEER, direction='outbound')
    fact = dict(at='70', wall='99', phase=phase, socket=SOCK, connection=conn, actor='caller', process=key)
    if phase in ('udp_send', 'udp_receive'):
        fact['peer_source'] = 'message'
    fact.update(extra)
    if 'remote' not in fact['connection']:
        fact.pop('peer_source', None)
    return dict(boot_id='current', seq=str(seq), fact=fact)


def page(scope, *records):
    checks = [dict(name='source', state='live', reason='attached', required=True)]
    return dict(boot_id='current', generation='0', at='100', wall='100', records=list(records), traffic=[], dns=[],
                coverage=dict(scope, paused=False, checks=checks),
                gaps=dict(cursor_lost=False, **dict.fromkeys(net.GAPS, '0')))


def dns_page(sent, received=None):
    query, reply, name, qtype, answer = net.dns_payload(socket.AF_INET6)
    opened = record(1, 'udp_open', PARENT, at='6', connection=dict(protocol='udp'))
    bind = record(2, 'udp_bind', PARENT, at='7', connection=dict(protocol='udp', local=LOCAL))
    send = record(3, 'udp_send', PARENT, at=sent, traffic=dict(source='syscall', sent=str(len(query))))
    data = page(net.DNS, send, bind, opened)
    if received is not None:
        read = record(4, 'udp_receive', PARENT, at=received, traffic=dict(source='syscall', received=str(len(reply))),
                      connection=dict(send['fact']['connection'], direction='inbound'))
        data['records'].insert(0, read)
    data['at'] = '2250000010'
    question = dict(at='250000010', local=LOCAL, remote=PEER, question=name, qtype=qtype, requester=PARENT, netns='42')
    response = dict(question, at='250000020', answer=answer, ttl_s=5, expires='5250000020')
    data['dns'] = [response, question]
    for source in ('udp_monitor', 'network_accounting', 'dns_queries', 'dns_requester'):
        reason = 'sends_complete' if source == 'dns_requester' else 'attached'
        data['coverage']['checks'].append(dict(name=source, state='live', reason=reason, required=False))
    return data


def requester(data, key=PARENT):
    with redirect_stdout(io.StringIO()):
        return net.check_requester(data, key, '42', LOCAL, PEER, 6, 8, net.dns_payload(socket.AF_INET6))


def validate(data, scope, **params):
    net.check_page(data, scope, 'current', 0, params)


def reply(body, kind='network'):
    return json.dumps(dict(v=1, id='1', type=kind, body=body)).encode() + b'\n'


class EvidenceChecks(unittest.TestCase):
    def test_config_uses_real_defaults_and_explicit_opt_ins(self):
        with tempfile.TemporaryDirectory() as work:
            off = tomllib.loads(net.config(Path(work), net.OFF).read_text())
            self.assertEqual(set(off['agent']), {'state_dir', 'log_level'})
            self.assertNotIn('store', off)
            on = tomllib.loads(net.config(Path(work), dict(net.FULL, history_ms=60000)).read_text())
            self.assertEqual(on['response']['mode'], 'audit')
            self.assertEqual(on['store']['network_history_ms'], 60000)
            for flag in ('network_monitor', 'network_accounting', 'udp_monitor', 'dns_queries', 'network_detection'):
                self.assertIs(on['agent'][flag], True)

    def test_filters_unavailable_and_privacy(self):
        self.assertIsNone(net.decode_reply(reply(dict(code='invalid_request'), 'error'), True))
        with self.assertRaises(net.Unavailable):
            net.decode_reply(reply(dict(code='unknown_request'), 'error'), False)
        data = page(net.DNS)
        data['dns'].append(dict(question='sy6.example.com'))
        net.decode_reply(reply(data), False)
        with self.assertRaisesRegex(RuntimeError, 'unsupported filter'):
            net.decode_reply(reply(data), True)
        for value in (net.base.PLAIN.decode(), 'ExAmPlE', 'sy6.example.com'):
            with self.assertRaisesRegex(RuntimeError, 'exposed'):
                net.decode_reply(reply(dict(data, extra=value)), False)

    def test_disabled_requires_explicit_success_without_evidence(self):
        empty = page(net.OFF)
        validate(net.decode_reply(reply(empty), False, disabled=True), net.OFF)
        for line in (reply(dict(code='unavailable'), 'error'), reply(dict(code='unknown_request'), 'error'),
                     reply(page(net.TCP))):
            with self.assertRaisesRegex(RuntimeError, 'explicit disabled page'):
                net.decode_reply(line, False, disabled=True)
        for bad in (dict(empty, activity=[]), dict(empty, traffic=[{}]), dict(empty, dns=[{}]),
                    dict(empty, next_before='10'), dict(empty, coverage=dict(empty['coverage'], paused=True))):
            with self.assertRaises(RuntimeError):
                validate(bad, net.OFF)

    def test_refusal_join_uses_socket_and_start_not_a_guessed_local_port(self):
        conn = dict(protocol='tcp', direction='outbound', remote=PEER)
        attempt = record(1, connection=conn, started='70')
        failed = record(2, 'failed', connection=conn, actor='originator', started='70', at='73')
        args = PEER, LOCAL, CHILD, '42', 68, 74
        data = page(net.TCP, failed, attempt)
        self.assertEqual(net.refusal(data, *args), (attempt['fact'], failed['fact']))
        failed['fact']['socket'] = dict(SOCK, lifetime='91')
        self.assertIsNone(net.refusal(data, *args))
        failed['fact'].update(socket=SOCK, connection=dict(conn, local=PEER))
        with self.assertRaisesRegex(RuntimeError, 'refused socket'):
            net.refusal(data, *args)

    def test_scope_pause_and_generation(self):
        validate(page(net.OFF), net.OFF)
        with self.assertRaisesRegex(RuntimeError, 'while disabled'):
            validate(page(net.OFF, record(2)), net.OFF)
        data = page(net.TCP, record(2))
        with self.assertRaisesRegex(RuntimeError, 'wrong effective scope'):
            validate(data, net.FULL)
        with self.assertRaisesRegex(RuntimeError, 'generation'):
            validate(dict(data, generation='1'), net.TCP)
        data['coverage']['paused'] = True
        with self.assertRaisesRegex(RuntimeError, 'paused'):
            validate(data, net.TCP)
        with self.assertRaisesRegex(RuntimeError, 'UDP outside scope'):
            validate(page(net.TCP, record(1, 'udp_send')), net.TCP)

    def test_page_continuation_and_history(self):
        data = page(net.TCP, record(5), record(4))
        data['next_before'] = '4'
        validate(data, net.TCP, before='6')
        for params in (dict(limit=1), dict(before='5')):
            with self.assertRaises(RuntimeError):
                validate(data, net.TCP, **params)
        data['gaps']['cursor_lost'] = True
        with self.assertRaisesRegex(RuntimeError, 'continuation'):
            validate(data, net.TCP)
        old = dict(record(6), boot_id='previous')
        with self.assertRaisesRegex(RuntimeError, 'wrong boot'):
            validate(page(net.TCP, old), net.TCP)
        scope = dict(net.TCP, history_ms=1)
        retained = dict(page(scope, old), next_before='999')
        validate(retained, scope)
        retained['wall'] = '1000099'
        with self.assertRaisesRegex(RuntimeError, 'expired history'):
            validate(retained, scope)

    def test_missing_gaps_never_pass(self):
        data = page(net.TCP)
        with redirect_stdout(io.StringIO()):
            net.clean(data)
            del data['gaps']['tracking']
            with self.assertRaisesRegex(net.Unavailable, 'unknown gap'):
                net.clean(data)
            data['gaps']['tracking'] = '1'
            with self.assertRaisesRegex(RuntimeError, 'nonzero gap'):
                net.clean(data)

    def test_startup_requires_continuous_measurement_within_deadline(self):
        ready = page(net.UDP)
        partial = dict(ready, gaps=dict(ready['gaps']))
        del partial['gaps']['history']
        del partial['gaps']['traffic']
        history_only = dict(partial, gaps=dict(partial['gaps'], history='0'))
        later = dict(ready, at=str(100 + net.base.SECOND))

        def startup(samples, *, complete=False):
            probe = Mock(side_effect=samples)
            clock = Mock()
            clock.monotonic.side_effect = [0] * (len(samples) + int(complete)) + [20]
            with patch.dict(net.wait_for_measurements.__globals__, source_sample=probe, time=clock), \
                    redirect_stdout(io.StringIO()):
                net.wait_for_measurements(None, None, net.UDP, 20)
            self.assertEqual(probe.call_count, len(samples))

        startup_clock = [(True, partial), (True, history_only), (True, ready), (True, later)]
        # The deadline check after the last probe must also succeed.
        startup(startup_clock, complete=True)
        with self.assertRaises(net.Unavailable):
            startup(startup_clock)
        with self.assertRaises(net.Unavailable):
            startup([(True, history_only)])
        with self.assertRaises(net.Unavailable):
            startup([(True, ready), (True, partial)])
        for sample in [dict(partial, gaps=dict(partial['gaps'], queue='1')),
                       dict(partial, gaps=dict(partial['gaps'], traffic='2'))]:
            with self.assertRaisesRegex(RuntimeError, 'nonzero gap'):
                startup([(False, sample), (True, ready), (True, later)])
        with self.assertRaisesRegex(RuntimeError, 'reported loss'):
            net.check_loss(dict(partial, coverage=dict(checks=[dict(name='udp_monitor', reason='loss_since_start')])))
        with self.assertRaisesRegex(RuntimeError, 'nonzero gap: ring'):
            net.check_loss(dict(ready, gaps=dict(ready['gaps'], dns='2', ring='1')), ambiguity=True)

    def test_running_totals_require_current_caller_not_buckets(self):
        sent = record(2, 'udp_send', traffic=dict(source='syscall', sent='20'))
        earlier = record(1, 'udp_send', at='60', traffic=dict(source='syscall', sent='17'))
        data = page(net.UDP, sent, earlier)
        args = data, 'udp', '42', CHILD
        with self.assertRaisesRegex(net.Unavailable, 'running totals unavailable'):
            net.check_caller_total(*args, sent=37)
        total = dict(netns='42', protocol='udp', source='syscall', process=CHILD, sent='37', since='20', last='70')
        data['totals'] = [total]
        validate(data, net.UDP)
        with redirect_stdout(io.StringIO()):
            net.check_caller_total(*args, sent=37)
        for change in (dict(sent='20'), dict(received='0'), dict(process=PARENT), dict(last='60'),
                       dict(netns='43'), dict(executable='1:2')):
            data['totals'] = [dict(total, **change)]
            with self.assertRaisesRegex(RuntimeError, 'differ from caller'):
                net.check_caller_total(*args, sent=37)
        data['totals'] = [total, total]
        with self.assertRaisesRegex(RuntimeError, 'duplicate running total'):
            validate(data, net.UDP)
        for change in (dict(source='socket_counter'), dict(incomplete=True), dict(last='101'), dict(since='80')):
            data['totals'] = [dict(total, **change)]
            with self.assertRaises(RuntimeError):
                validate(data, net.UDP)
        with self.assertRaisesRegex(RuntimeError, 'outside accounting scope'):
            validate(dict(page(net.OFF), totals=[]), net.OFF)

    def test_caller_key_not_pid_or_inferred_holder(self):
        data = page(net.UDP, record(1, 'udp_send'))
        validate(data, net.UDP)
        args = (data, 'udp_send', LOCAL, PEER, 'outbound', 'caller')
        net.operation(*args, CHILD, '42', 60)
        with self.assertRaisesRegex(RuntimeError, 'wrong actor'):
            net.operation(*args, dict(CHILD, start_ns='9'), '42', 60)
        with self.assertRaisesRegex(RuntimeError, 'socket scope'):
            net.operation(*args, CHILD, '43', 60)
        data['records'][0]['fact']['actor'] = 'unknown'
        with self.assertRaisesRegex(RuntimeError, 'invented identity'):
            validate(data, net.UDP)

    def test_deltas_are_not_socket_totals(self):
        data = page(net.UDP, record(3, 'transfer', PARENT, traffic=dict(source='syscall', sent='7')),
                    record(2, 'transfer', PARENT, traffic=dict(source='syscall', received='8')),
                    record(1, 'transfer', CHILD, actor='originator', traffic=dict(source='socket_counter', sent='7')))
        conn = data['records'][0]['fact']['connection']
        data['traffic'] = [dict(start='60', end='80', socket=SOCK, process=PARENT, connection=conn,
                                traffic=dict(source='syscall', sent='7', received='8')),
                           dict(start='60', end='80', socket=SOCK, connection=conn,
                                traffic=dict(source='socket_counter', sent='7', received='8'))]
        validate(data, net.UDP)
        args = (data, LOCAL, PEER, SOCK, PARENT, CHILD, 7, 8)
        self.assertTrue(net.caller_ready(data, LOCAL, PEER, SOCK))
        net.check_transfer(*args)
        data['traffic'][0]['process'] = CHILD
        with self.assertRaisesRegex(RuntimeError, 'transfer caller: bucket'):
            net.check_transfer(*args)
        data['traffic'][0]['process'] = PARENT
        data['traffic'][0]['traffic']['sent'] = '14'
        with self.assertRaisesRegex(RuntimeError, 'syscall bucket bytes'):
            net.check_transfer(*args)
        data['traffic'][0]['traffic']['sent'] = '7'
        data['records'][0]['fact']['process'] = CHILD
        with self.assertRaisesRegex(RuntimeError, 'transfer caller'):
            net.check_transfer(*args)
        with self.assertRaisesRegex(RuntimeError, 'zero packets'):
            net.check_traffic(dict(source='syscall', sent='5', sent_packets='0'))

    def test_socket_transfer_deltas_cover_establishment_to_close(self):
        def totals(sent, received):
            return dict(source='socket_counter', sent=str(sent), received=str(received))

        data = page(net.ACCOUNT,
                    record(3, 'closed', actor='originator', at='90', traffic=totals(7, 8)),
                    record(2, 'transfer', actor='originator', at='80', traffic=totals(7, 0)),
                    record(1, 'established', actor='originator', at='70', traffic=totals(0, 0)))
        conn = data['records'][0]['fact']['connection']
        data['traffic'] = [dict(socket=SOCK, connection=conn, start='80', end='90', traffic=totals(0, 8)),
                           dict(socket=SOCK, connection=conn, start='70', end='80', traffic=totals(7, 0))]
        args = (data, LOCAL, PEER, SOCK, CHILD, 7, 8)
        net.check_socket_counters(*args)
        self.assertFalse(net.caller_ready(data, LOCAL, PEER, SOCK))
        with self.assertRaisesRegex(RuntimeError, 'syscall call bytes'):
            net.check_transfer(data, LOCAL, PEER, SOCK, PARENT, CHILD, 7, 8)
        data['traffic'][0]['traffic'] = totals(7, 8)
        with self.assertRaisesRegex(RuntimeError, 'wrong TCP socket delta'):
            net.check_socket_counters(*args)

    def test_bucket_actor_and_exact_bytes(self):
        data = page(net.UDP, record(1, 'udp_send', traffic=dict(source='syscall', sent='90')))
        fact = data['records'][0]['fact']
        bucket = dict(start='10', end='90', socket=SOCK, process=CHILD,
                      connection=fact['connection'], peer_source='message', traffic=fact['traffic'])
        data['traffic'].append(bucket)
        validate(data, net.UDP)
        net.check_bucket(data, fact, 'sent', 90)
        with self.assertRaisesRegex(RuntimeError, 'wrong UDP accounting delta'):
            net.check_bucket(data, fact, 'sent', 89)
        bucket['traffic'] = dict(source='socket_counter', sent='90')
        with self.assertRaisesRegex(RuntimeError, 'socket delta attributed'):
            validate(data, net.UDP)

    def test_udp_open_and_bind_need_one_linked_lifetime(self):
        opened = record(1, 'udp_open', PARENT, at='60', connection=dict(protocol='udp'))
        bind = record(2, 'udp_bind', PARENT, at='65', connection=dict(protocol='udp', local=LOCAL))
        data = page(net.UDP, bind, opened)
        validate(data, net.UDP)
        args = (LOCAL, SOCK, PARENT, '42', 50, 70)
        net.check_lifecycle(data, *args)
        for missing in (page(net.UDP, bind), page(net.UDP, opened)):
            with self.assertRaisesRegex(net.Unavailable, 'missing udp_'):
                net.check_lifecycle(missing, *args)
        with self.assertRaisesRegex(net.Unavailable, 'missing udp_open'):
            net.check_lifecycle(data, LOCAL, dict(SOCK, lifetime='91'), *args[2:])
        with self.assertRaisesRegex(RuntimeError, 'wrong UDP open'):
            net.check_lifecycle(data, LOCAL, SOCK, CHILD, *args[3:])
        with self.assertRaisesRegex(RuntimeError, 'bind lifetime'):
            net.check_lifecycle(data, *args[:-1], 64)
        for change in (dict(remote=PEER), dict(direction='inbound')):
            bad = record(2, 'udp_bind', PARENT, connection=dict(protocol='udp', local=LOCAL, **change))
            with self.assertRaisesRegex(RuntimeError, 'invalid UDP bind'):
                validate(page(net.UDP, bad), net.UDP)

    def test_unknown_peer_is_absent_and_never_merged(self):
        unnamed = dict(protocol='udp', local=LOCAL, direction='outbound')
        traffic = dict(source='syscall', sent='90')
        data = page(net.UDP, record(1, 'udp_send', connection=unnamed, traffic=traffic))
        fact = data['records'][0]['fact']
        bucket = dict(start='10', end='90', socket=SOCK, process=CHILD, connection=unnamed, traffic=traffic)
        data['traffic'].append(bucket)
        validate(data, net.UDP)
        args = ('udp_send', LOCAL, SOCK, CHILD, '42', 60, 90)
        self.assertIs(net.check_peerless(data, *args), fact)
        net.check_bucket(data, fact, 'sent', 90)
        with self.assertRaisesRegex(RuntimeError, 'wrong operation delta'):
            net.check_peerless(data, *args[:-1], 89)
        guessed = dict(bucket, connection=dict(unnamed, remote=PEER), peer_source='connected_socket')
        data['traffic'].append(guessed)
        validate(data, net.UDP)
        with self.assertRaisesRegex(RuntimeError, 'credited to a known'):
            net.check_peerless(data, *args)
        data['traffic'].remove(guessed)
        del bucket['socket']
        with self.assertRaisesRegex(RuntimeError, 'bucket without a peer'):
            validate(data, net.UDP)
        data['traffic'].clear()
        del fact['socket']
        with self.assertRaisesRegex(RuntimeError, 'without direction, peer or socket'):
            validate(data, net.UDP)

    def test_peer_source_is_required_and_never_interchangeable(self):
        traffic = dict(source='syscall', sent='90')
        data = page(net.UDP, record(1, 'udp_send', peer_source='connected_socket', traffic=traffic))
        validate(data, net.UDP)
        fact = data['records'][0]['fact']
        args = (data, 'udp_send', LOCAL, PEER, 'outbound', 'caller', CHILD, '42', 60)
        net.operation(*args, 'connected_socket')
        with self.assertRaisesRegex(RuntimeError, 'wrong peer source'):
            net.operation(*args)
        bucket = dict(start='10', end='90', socket=SOCK, process=CHILD, connection=fact['connection'],
                      peer_source='message', traffic=traffic)
        data['traffic'].append(bucket)
        with self.assertRaisesRegex(net.Unavailable, 'missing caller accounting'):
            net.check_measured(data, fact, 90)
        bucket['peer_source'] = 'connected_socket'
        net.check_measured(data, fact, 90)
        for item in (bucket, fact):
            del item['peer_source']
            with self.assertRaisesRegex(RuntimeError, 'peer without its source'):
                validate(data, net.UDP)
            item['peer_source'] = 'connected_socket'
        tcp = page(net.TCP, record(1, peer_source='message'))
        with self.assertRaisesRegex(RuntimeError, 'source without a UDP peer'):
            validate(tcp, net.TCP)

    def test_dns_wires_and_expiry(self):
        for family, _ in net.FAMILIES:
            query, response, name, qtype, address = net.dns_payload(family)
            self.assertEqual(query[:2], response[:2])
            self.assertIn(query[12:], response)
            self.assertTrue(response.endswith(socket.inet_pton(family, address)))
            data = page(net.DNS)
            row = dict(at='80', local=LOCAL, remote=PEER, question=name, qtype=qtype, answer=address,
                       requester=PARENT, netns='42', ttl_s=5, expires='5000000080')
            data['dns'].append(row)
            validate(data, net.DNS)
            for expires in ('100', '5000000081'):
                row['expires'] = expires
                with self.assertRaisesRegex(RuntimeError, 'expired DNS'):
                    validate(data, net.DNS)

    def test_dns_only_preceding_send_can_support_requester(self):
        for at in ('10', '250000010'):
            self.assertTrue(requester(dns_page(at)))
        for at in ('9', '250000011'):
            with self.assertRaisesRegex(RuntimeError, 'preceding send'):
                requester(dns_page(at))
        with self.assertRaisesRegex(RuntimeError, 'wrong DNS requester'):
            requester(dns_page('10'), CHILD)
        data = dns_page('250000011')
        for item in data['dns']:
            del item['requester']
        self.assertFalse(requester(data))

    def test_dns_late_send_requires_an_independent_measured_reply(self):
        for stamp in ('250000011', '250000019', '250000021', '500000010'):
            data = dns_page('250000011', stamp)
            validate(data, net.DNS)
            self.assertTrue(requester(data))

    def test_dns_late_send_rejects_missing_or_conflicting_receipts(self):
        late = '250000011'
        with self.assertRaisesRegex(RuntimeError, 'preceding send'):
            requester(dns_page(late))
        inbound = dict(protocol='udp', direction='inbound', local=LOCAL, remote=PEER)
        for change in (dict(socket=dict(SOCK, lifetime='91')), dict(socket=dict(SOCK, netns='43')),
                       dict(process=dict(PARENT, start_ns='4')), dict(actor='unknown'), dict(peer_source='connected_socket'),
                       dict(connection=dict(inbound, remote=LOCAL)), dict(connection=dict(inbound, local=PEER)),
                       dict(traffic={}), dict(traffic=dict(source='syscall', received='1')),
                       dict(at='250000010'), dict(at='500000011')):
            data = dns_page(late, '250000021')
            data['records'][0]['fact'].update(change)
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                requester(data)
        with self.assertRaisesRegex(RuntimeError, 'drained window'):
            requester(dns_page('250000021', '250000022'))
        data = dns_page(late, '250000021')
        data['records'].insert(0, dict(data['records'][0], seq='5'))
        with self.assertRaisesRegex(RuntimeError, 'ambiguous DNS'):
            requester(data)
        data = dns_page(late, '250000021')
        data['dns'][0].update(at='500000011', expires='5500000011')
        with self.assertRaisesRegex(RuntimeError, 'drained window'):
            requester(data)

    def test_dns_neither_order_can_ignore_identity_loss_or_ambiguity(self):
        for sent in ('250000009', '250000011'):
            for change in (dict(process=dict(PARENT, start_ns='4')), dict(socket=dict(SOCK, lifetime='91')),
                           dict(socket=dict(SOCK, netns='43')), dict(peer_source='connected_socket'),
                           dict(traffic=dict(source='syscall', sent='1'))):
                data = dns_page(sent, '250000021')
                data['records'][1]['fact'].update(change)
                with self.subTest(sent=sent, change=change), self.assertRaises(RuntimeError):
                    requester(data)
            data = dns_page(sent, '250000021')
            competing = dict(data['records'][1]['fact'], actor='unknown')
            del competing['process']
            data['records'].insert(0, dict(boot_id='current', seq='5', fact=competing))
            with self.assertRaisesRegex(RuntimeError, 'duplicate udp_send'):
                requester(data)
            data = dns_page(sent, '250000021')
            for bad in (dict(data, at='2250000009'), dict(data, next_before='1'),
                        dict(data, gaps=dict(data['gaps'], ring='1')), dict(data, dns=data['dns'] * 2),
                        dict(data, coverage=dict(data['coverage'], accounting=False))):
                with self.assertRaises(RuntimeError):
                    requester(bad)
            data['coverage']['checks'][-1].update(state='unknown', reason='sends_incomplete')
            with self.assertRaisesRegex(RuntimeError, 'incomplete DNS observation'):
                requester(data)
            data = dns_page(sent, '250000021')
            data['dns'][0]['expires'] = data['at']
            with self.assertRaisesRegex(RuntimeError, 'TTL'):
                requester(data)

    def test_ambiguous_dns_requires_gap_and_no_false_requester(self):
        data = page(net.DNS, record(2, 'udp_send', CHILD, at='75'), record(1, 'udp_send', PARENT))
        args = (data, LOCAL, PEER, (PARENT, CHILD), '0', 80)
        data['at'] = str(2 * net.base.SECOND + 100)
        with self.assertRaisesRegex(RuntimeError, 'ambiguity gap'):
            net.check_ambiguity(*args)
        data['gaps']['dns'] = '1'
        data['dns'].append(dict(local=LOCAL, remote=PEER, at='95'))
        self.assertFalse(net.ambiguity_settled(data, LOCAL, PEER, '0', 80))
        data['dns'].append(dict(local=LOCAL, remote=PEER, at='100'))
        net.check_ambiguity(*args)
        with self.assertRaisesRegex(RuntimeError, 'caller order'):
            net.check_ambiguity(data, LOCAL, PEER, (CHILD, PARENT), '0', 80)
        data['at'] = str(2 * net.base.SECOND + 99)
        self.assertFalse(net.ambiguity_settled(data, LOCAL, PEER, '0', 80))
        data['at'] = str(2 * net.base.SECOND + 100)
        self.assertFalse(net.ambiguity_settled(data, LOCAL, PEER, None, 80))
        del data['gaps']['dns']
        self.assertFalse(net.ambiguity_settled(data, LOCAL, PEER, '0', 80))
        data['gaps']['dns'] = '1'
        data['dns'][0].update(answer='192.0.2.8', requester=CHILD)
        with self.assertRaisesRegex(RuntimeError, 'credited to a caller'):
            net.check_ambiguity(*args)


if __name__ == '__main__':
    unittest.main()
