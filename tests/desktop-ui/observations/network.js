// Test only: deterministic network.list replies, independent of the holder sample.
document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  if (scenario !== 'obs-network') return;
  const boot_id = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
  const earlier = '01234567-89ab-cdef-0123-456789abcdef';
  const generation = '9007199254740993';
  const now = 9007300000000000n;
  const at = seconds => String(now - BigInt(seconds) * 1000000000n);
  const wall = String(BigInt(Date.now()) * 1000000n);
  const socket = { netns: '32', lifetime: '18446744073709551615' };
  const process = { pid: 501, start_ns: '9007199254740993' };
  const executable = '8:9007199254740994';
  const connection = { protocol: 'tcp', local: '[2001:db8::1]:4321', remote: '[2001:db8::2]:443', direction: 'outbound' };
  const udp = { protocol: 'udp', local: '192.0.2.1:4300', remote: '192.0.2.2:53', direction: 'outbound' };
  const fact = { connection, socket, process, at: at(2), wall, phase: 'failed', actor: 'originator', errno: 111, started: at(4), cgroup: '7', ifindex: 5 };
  const sent = { start: at(4), end: at(2), process, executable, socket, connection: udp, traffic: { source: 'syscall', sent: '4096' } };
  // A connected socket names no peer. A bind has neither a peer nor a direction.
  const unnamed = { protocol: 'udp', local: udp.local, direction: 'outbound' };
  const operation = { at: at(2), wall, phase: 'udp_send', actor: 'caller', socket, process, connection: unnamed, traffic: { source: 'syscall', sent: '512' } };
  const bind = { at: at(3), wall, phase: 'udp_bind', actor: 'caller', socket, process, connection: { protocol: 'udp', local: '[::]:4300' } };
  const dns = { at: at(2), local: udp.local, remote: udp.remote, netns: socket.netns, question: 'example.com', qtype: 1, requester: process };
  const context = { peer: '2001:db8::2', prefix: '2001:db8::', prefix_len: 32, source: 'Example local snapshot', generation,
    country: 'Example', country_code: 'XX', asn: 64512, organization: '<Example> ASN', published: '1', expires: String(BigInt(wall) + 60000000000n) };
  const page = {
    boot_id, generation, wall, at: at(0), next_before: '9007199254740995',
    records: [
      { boot_id, seq: '53', fact, executable, event: { boot_id, event_id: '99' } },
      { boot_id, seq: '52', fact: { at: at(4), wall, phase: 'attempt', actor: 'caller', socket, process, connection } },
      { boot_id, seq: '51', fact: { at: at(5), wall, phase: 'listen', actor: 'caller', process, connection: { protocol: 'tcp', local: '[::]:443' } } },
      { boot_id, seq: '50', fact: { at: at(6), wall, phase: 'accept', actor: 'caller', process, connection: { ...connection, direction: 'inbound' } } }
    ],
    traffic: [sent, { ...sent, connection: { ...udp, direction: 'inbound' }, traffic: { source: 'syscall', received: '1024' } },
      { ...sent, start: at(20), end: at(16), traffic: { source: 'syscall', sent: '0', received: '2048' } },
      { ...sent, start: at(16), end: at(12), traffic: { source: 'syscall', sent: '4096' } },
      { start: at(6), end: at(1), socket, connection, traffic: { source: 'socket_counter', received: '18446744073709551615' } }],
    dns: [dns, { ...dns, answer: '192.0.2.9', ttl_s: 30, expires: at(-28) }], context: [context],
    coverage: { enabled: true, paused: false, udp: true, dns: true, detection: false, accounting: true, history_ms: 3600000,
      checks: [{ name: 'network_monitor', state: 'degraded', reason: 'queue_loss', last_success_age_s: 9, required: false }] },
    gaps: { cursor_lost: false, queue: '9007199254740998', ring: '0' }
  };
  const first = { kind: 'first_peer', at: at(3), wall, process, executable, netns: socket.netns, protocol: 'udp', peer: '192.0.2.2:53', peer_source: 'connected_socket', omitted: '24', incomplete: true };
  const periodic = { kind: 'periodic', at: at(2), wall, process: { pid: 77, start_ns: '12' }, netns: socket.netns, protocol: 'tcp', peer: '[2001:db8::7]:443',
    started: at(122), interval_ns: '20000000000', samples: 7 };
  const detected = p => {
    p.coverage.detection = true;
    p.activity = JSON.parse(JSON.stringify([periodic, first, { ...first, at: at(4), peer: '192.0.2.3:53', peer_source: undefined }]));
    p.gaps.activity = '0';
  };
  const older = { ...page, records: [{ boot_id: earlier, seq: '99', executable, fact, event: { boot_id: earlier, event_id: '99' } }] };
  delete older.next_before;
  const bridge = window.webkit.messageHandlers.agent;
  const post = bridge.postMessage;
  let change, error, requests = 0, last;
  const deliver = window.agentReply;
  window.agentReply = reply => {
    for (const row of reply.data ?? []) {
      if (row?.body?.alert?.event_id === '5') row.body.alert.payload.evidence.events = [{ boot_id, event_id: '99' }];
    }
    deliver(reply);
  };
  bridge.postMessage = message => {
    const { id, op, args } = JSON.parse(message);
    if (op !== 'network.list') return post.call(bridge, message);
    requests++;
    last = args;
    const data = JSON.parse(JSON.stringify(args.before ? older : page));
    data.records = data.records.slice(0, args.limit ?? 64);
    if (change) change(data);
    window.agentReply({ id, ok: !error, error, data: error ? [] : [data] });
  };

  // Start on the holder list. Every mutation must replace the old result.
  window.checkNetwork = async () => {
    const q = selector => document.querySelector(selector);
    const assert = (ok, why) => { if (!ok) throw new Error(why); };
    const find = label => [...document.querySelectorAll('button')].find(b => b.textContent === label);
    const click = label => {
      const b = find(label);
      assert(b && !b.hidden, `Missing ${label}`);
      b.click();
    };
    const changeValue = (label, value) => {
      const s = q(`select[aria-label="${label}"]`);
      s.value = value;
      s.dispatchEvent(new Event('change'));
    };
    const ready = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    const has = s => q('.net-evidence').textContent.includes(s);
    const clean = () => !has('example.com') && !has('192.0.2.') && !has('2001:db8') && !has(executable) && !q('.net-app');
    const checkWidth = () => {
      for (const node of [q('#topbar'), q('#main'), q('.net-evidence')]) assert(node.scrollWidth <= node.clientWidth + 1, `Overflow ${node.id || node.className}`);
    };
    assert(q('.obs-record') && requests === 0, 'Evidence read on the legacy screen');
    click('Traffic & history');
    await ready();
    checkWidth();
    assert(requests === 1 && has('Losses reported') && has('queue 9007199254740998') && has('ring 0') && has('traffic unknown') &&
      has('Last successful check: 9 s ago') && has('3,600,000 ms'), 'Missing gaps, coverage or retention');
    assert(q('.net-app').textContent.includes('Sent 8 KiB · Received 3 KiB') && has('Sent 2 KiB/s') && has('Received 512 B/s') &&
      has('Sent 0 B/s') && has('Unattributed') && has('18446744073709551615') && has('Sent unknown') &&
      document.querySelectorAll('.net-app').length === 2 && document.querySelectorAll('.net-band').length === 4, 'Invalid basis, totals or interval rates');
    changeValue('Traffic window', '10');
    assert(has('Sent 4 KiB · Received 1 KiB') && !has('Sent 0 B/s'), 'Incorrect interval filter');
    changeValue('Direction', 'inbound');
    assert(has('Sent unknown · Received 1 KiB') && !has('Unattributed'), 'Unknown became zero');
    changeValue('Direction', '');
    changeValue('Protocol', 'tcp');
    assert(has('Unattributed') && !has(executable) && !has('View process'), 'Attributed a socket counter to an application');
    changeValue('Protocol', '');
    const input = q('.net-evidence input');
    input.value = '501@9007199254740992';
    input.dispatchEvent(new Event('input'));
    assert(has('No matching evidence'), 'PID reuse');
    input.value = executable;
    input.dispatchEvent(new Event('input'));
    assert(has(executable) && !has('Unattributed'), 'Application filter');
    input.value = '';
    input.dispatchEvent(new Event('input'));
    click('DNS');
    checkWidth();
    assert(has('Question · A example.com') && has('Matched answer') && has('TTL 30 s') && has('Requester 501@9007199254740993'), 'Missing DNS evidence');
    click('History');
    q('.net-results details').open = true;
    checkWidth();
    assert(!has('example.com') && has('Errno 111') && has('Elapsed 2 s') && has('originator') && has('TCP Accepted') && has('TCP Listened') &&
      has('ASN: 64512') && has('<Example> ASN') && !q('.net-results example') && has('2001:db8::/32') &&
      has('Cited by TEST-5') && has('View process') && requests === 1, 'Missing outcomes, context or evidence links');
    const detached = find('View process');
    click('Older records');
    await ready();
    detached.click();
    assert(last.before === page.next_before && has(earlier) && !has('View process') && !has('Open alert') && !has('Older records available') &&
      document.activeElement.textContent === 'History', 'Opaque cursor, focus or earlier-run join');
    click('Newest');
    await ready();
    assert(!last.before && has('Cited by TEST-5'), 'Newest failed');

    for (const mutation of [
      p => { p.next_before = '00'; }, p => { p.records[0].fact.actor = 'caller'; p.records[0].fact.phase = 'closed'; },
      p => { p.records[0].fact.connection.remote = '[::]:80'; }, p => { p.records[0].seq = '52'; },
      p => { p.coverage.accounting = false; }, p => { p.coverage.paused = true; }, p => { p.coverage.dns = false; },
      p => { p.dns[0].question = '<bad>'; }, p => { p.dns[0].payload = 'extra'; }, p => { p.dns[1].expires = p.at; },
      p => { p.dns[1].ttl_s = 1; }, p => { p.traffic[0].start = p.traffic[0].end; }, p => { p.traffic[0].traffic.sent = 1; },
      p => { p.traffic.at(-1).process = process; }, p => { p.traffic = Array(65).fill(sent); }, p => { p.records = { items: [], truncated: true }; },
      p => { p.records[0].fact = { ...operation, connection: { ...unnamed, remote: '0.0.0.0:0' } }; },
      p => { p.records[0].fact = { ...operation, connection: { ...unnamed, direction: 'inbound' } }; },
      p => { p.records[0].fact = { ...operation, connection: { ...unnamed, direction: undefined } }; },
      p => { p.records[0].fact = { ...operation, socket: undefined }; },
      p => { p.records[0].fact = { ...bind, connection: { ...bind.connection, remote: '[2001:db8::2]:53' } }; },
      p => { p.records[0].fact = { ...bind, connection: { ...bind.connection, direction: 'inbound' } }; },
      p => { p.records[0].fact = { ...bind, connection: { protocol: 'udp' } }; },
      p => { p.records[0].fact = { ...bind, connection: { ...bind.connection, protocol: 'tcp' } }; },
      p => { p.records[0].fact = { ...bind, actor: 'unknown', process: undefined }; delete p.records[0].executable; },
      p => { p.records[0].fact = { ...bind, traffic: operation.traffic }; },
      p => { p.traffic[0].connection = { ...unnamed, remote: '0.0.0.0:0' }; }, p => { p.traffic[0].connection = { ...unnamed, protocol: 'tcp' }; },
      p => { p.traffic[0].connection = { protocol: 'udp', local: udp.local }; }, p => { p.traffic[0].connection = unnamed; delete p.traffic[0].socket; },
      p => { p.traffic.at(-1).connection = unnamed; },
      p => { p.records[0].fact = { ...operation, peer_source: 'message' }; }, p => { p.records[0].fact = { ...bind, peer_source: 'message' }; },
      p => { p.records[0].fact.peer_source = 'message'; }, p => { p.traffic[0].peer_source = 'resolver'; }, p => { p.traffic.at(-1).peer_source = 'message'; },
      p => { p.context[0].expires = p.wall; }, p => { p.context[0].prefix = '2001:db8:1::'; }, p => { p.context[0].peer = '192.0.2.7'; }
    ]) {
      // Drop undefined members, as a real JSON reply would.
      change = p => { mutation(p); for (const row of Array.isArray(p.records) ? p.records : []) row.fact = JSON.parse(JSON.stringify(row.fact)); };
      const rejected = await Agent.network({}, { boot_id }).then(() => false, e => e.title === 'Invalid response');
      assert(rejected, `Accepted malformed network reply: ${mutation}`);
    }
    for (const mutation of [
      p => { p.coverage.detection = false; }, p => { p.activity[0].kind = 'threat'; }, p => { p.activity[0].at = at(-1); }, p => { p.activity[0].at = at(1900); },
      p => { p.activity.reverse(); }, p => { p.activity[0].samples = undefined; }, p => { p.activity[1].samples = 3; }, p => { p.activity[0].started = p.activity[0].at; },
      p => { p.activity[0].peer = '0.0.0.0:443'; }, p => { p.activity[0].peer_source = 'message'; }, p => { p.activity[1].omitted = '23'; }, p => { p.activity[1].omitted = 24; },
      p => { p.activity[0].name = 'example.com'; }, p => { p.activity = Array(65).fill(first); }, p => { p.activity = { items: [], truncated: true }; }
    ]) {
      change = p => { detected(p); mutation(p); p.activity = JSON.parse(JSON.stringify(p.activity)); };
      assert(await Agent.network({}, { boot_id }).then(() => false, e => e.title === 'Invalid response'), `Accepted malformed activity: ${mutation}`);
    }
    change = detected;
    assert((await Agent.network({}, { boot_id })).activity.length === 3, 'Refused valid activity');
    change = null;
    const before = requests;
    for (const bad of [{ limit: 0 }, { limit: 65 }, { before: '01' }, { before: '1' }, { json: true }]) {
      assert(await Agent.network(bad, { boot_id }).then(() => false, e => e.title === 'Invalid request'), 'Invalid arguments sent');
    }
    assert(before === requests, 'Unvalidated request crossed the bridge');
    const empty = p => {
      p.records = []; p.dns = []; p.traffic = [];
      delete p.context;
      delete p.next_before;
    };
    for (const [message, mutate] of [
      ['History gap', p => { p.gaps.cursor_lost = true; }],
      ['Network scope changed', p => { p.generation = '2'; }],
      ['Invalid response', p => { p.records = page.records; }],
      ['Invalid response', p => { p.next_before = page.next_before; }]
    ]) {
      change = mutate;
      click('Older records');
      await ready();
      assert(has(message) && clean(), `Stale continuation: ${message}`);
      change = null;
      Desktop.go('network', 'evidence');
      await ready();
      click('History');
    }
    for (const [message, mutate, failed] of [
      ['Monitoring off', p => { empty(p); Object.assign(p.coverage, { enabled: false, dns: false, udp: false, accounting: false, history_ms: 0 }); }],
      ['Paused', p => { empty(p); p.coverage.paused = true; }],
      ['Invalid response', p => { p.dns[1].expires = p.at; }],
      ['Access denied', null, 'permission_denied'], ['Read unavailable', null, 'Agent refused the request or the data is unavailable'],
      ['Incompatible response', null, 'Installed syte-ctl does not support this request'],
      ['Incompatible response', null, 'unknown_request']
    ]) {
      click('DNS');
      assert(has('example.com'), 'Missing initial DNS');
      change = mutate;
      error = failed;
      click('Newest');
      await ready();
      assert(has(message) && clean(), `Stale fields: ${message}`);
      change = error = null;
      Desktop.go('network', 'evidence');
      await ready();
    }
    click('Activity');
    assert(has('Audit detection off.') && !has('Nothing seen') && !has('Activity unavailable') && find('Follow traffic').hidden &&
      q('select[aria-label="Direction"]').hidden, 'Detection off is not distinct');
    for (const [message, mutate] of [
      ['Activity unavailable. This agent does not report it.', p => { p.coverage.detection = true; }],
      ['Nothing seen yet in the detector memory.', p => { detected(p); p.activity = []; }]
    ]) {
      change = mutate;
      click('Newest');
      await ready();
      assert(has(message) && !has('Audit detection off.') && !q('.net-name'), `Unclear empty activity: ${message}`);
    }
    change = detected;
    click('Newest');
    await ready();
    checkWidth();
    const rows = () => [...document.querySelectorAll('.net-name')].map(n => n.textContent);
    assert(rows().length === 3 && rows()[0].includes('Similar intervals · TCP [2001:db8::7]:443') && rows()[0].includes('About every 20 s · 7 operations in 2m 0s') &&
      rows()[1].includes('First seen · UDP 192.0.2.2:53 (from connected socket)') && rows()[1].includes('At least 24 more of this kind for this process not listed') &&
      rows()[2].includes('(source not reported)') && !rows()[2].includes('not listed'), 'Wrong activity, interval, source or omitted count');
    assert(has('not alerts or threat verdicts') && has('Not the first contact ever on this host') && has('Polling and keepalives') && has('activity 0') &&
      !has('Open alert') && !has('example.com') && !has('severity'), 'Missing activity limits or unrelated claims');
    for (const s of ['Protocol', 'Activity kind']) {
      const control = q(`select[aria-label="${s}"]`);
      control.focus();
      assert(document.activeElement === control, `${s} cannot be focused`);
    }
    changeValue('Activity kind', 'periodic');
    assert(rows().length === 1 && rows()[0].includes('77@12'), 'Activity kind filter');
    changeValue('Protocol', 'udp');
    assert(!rows().length && has('No matching activity. Check filters.'), 'Filtered activity looks like no activity');
    changeValue('Activity kind', '');
    changeValue('Protocol', '');
    const filter = q('.net-evidence input');
    filter.value = '501@9007199254740993';
    filter.dispatchEvent(new Event('input'));
    assert(rows().length === 2, 'Activity process filter');
    filter.value = '';
    filter.dispatchEvent(new Event('input'));
    const action = q('.net-name button');
    action.focus();
    assert(document.activeElement === action && action.textContent === 'View process', 'Activity link is not keyboard reachable');
    change = p => { detected(p); p.coverage.paused = true; };
    assert(await Agent.network({}, { boot_id }).then(() => false, e => e.title === 'Invalid response'), 'Activity exposed while paused');
    click('Applications');
    change = p => {
      p.records = [
        { boot_id, seq: '55', executable, fact: { ...operation, phase: 'udp_receive', peer_source: 'connected_socket', connection: { ...udp, direction: 'inbound' }, traffic: { source: 'syscall', received: '64' } } },
        { boot_id, seq: '54', executable, fact: { ...operation, peer_source: 'message', connection: udp } },
        { boot_id, seq: '53', executable, fact: operation }, { boot_id, seq: '52', fact: bind },
        { boot_id, seq: '51', fact: { ...bind, at: at(4), phase: 'udp_open', connection: { protocol: 'udp' } } }
      ];
      p.traffic = [{ ...sent, peer_source: 'message' }, { ...sent, connection: unnamed, traffic: operation.traffic },
        { ...sent, peer_source: 'connected_socket', traffic: { source: 'syscall', sent: '256' } },
        { ...sent, peer_source: 'connected_socket', connection: { ...udp, direction: 'inbound' }, traffic: { source: 'syscall', received: '64' } }];
      delete p.context;
    };
    click('Newest');
    await ready();
    q('.net-app details').open = true;
    checkWidth();
    const peers = [...document.querySelectorAll('.net-app section')].map(s => s.textContent);
    assert(has('Sent 4.75 KiB') && document.querySelectorAll('.net-app').length === 1 && peers.length === 4 &&
      peers.some(s => s.includes('Peer 192.0.2.2:53 (named by message)') && s.includes('Bytes sent: 4096 ')) &&
      peers.some(s => s.includes('Peer 192.0.2.2:53 (from connected socket)') && s.includes('Bytes sent: 256 ')) &&
      peers.some(s => s.includes('Peer 192.0.2.2:53 (from connected socket, sender not verified)') && s.includes('Received: 64 ')) &&
      peers.some(s => s.includes('Unknown peer') && s.includes('Bytes sent: 512 ') && !s.includes('192.0.2.2')), 'Unknown or connected peer omitted or merged into a named one');
    click('History');
    const summaries = [...document.querySelectorAll('.net-results summary')].map(s => s.textContent);
    assert(summaries[0].includes('UDP Received · 192.0.2.2:53 (from connected socket, sender not verified)') && has('(named by message)') &&
      summaries[2].includes('UDP Sent · Unknown peer') && summaries[3].includes('UDP Bound · [::]:4300') && summaries[4].includes('UDP Opened') &&
      has('No peer reported') && has('neither a listener nor inbound traffic') && !has('0.0.0.0'), 'Misreported bind, open or unknown peer');
    click('Applications');
    change = p => {
      p.coverage.history_ms = 0;
      p.next_before = '50';
      delete p.context;
      p.traffic = [{ ...sent, start: at(202), traffic: { source: 'syscall', sent: '1' } }];
    };
    click('Newest');
    await ready();
    assert(has('Memory only') && has('Sent <0.01 B/s'), 'Rounded a nonzero rate to zero');
    click('History');
    assert(has('Peer country, ASN and organization unknown.') && !has('Example local snapshot'), 'Retained old address context');
    change = p => { p.boot_id = earlier; };
    assert(await Agent.network({}, { boot_id }).then(() => false, e => e.title === 'Stale snapshot'), 'New boot accepted');
    change = null;
    click('Newest');
    await ready();
    const clock = Date.now;
    try {
      Date.now = () => clock() + 29000;
      click('DNS');
      assert(has('Question') && !has('Matched answer'), 'Expired answer still visible');
      Date.now = () => clock() + 60001;
      click('History');
      assert(clean() && has('Snapshot expired'), 'Stale view retained');
    } finally { Date.now = clock; }
    click('View sampled holders');
    await ready();
    assert(q('.obs-record') && !q('.net-evidence'), 'Lost legacy holders');
    return true;
  };
});
