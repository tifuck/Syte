// Test only: deterministic network.list replies, independent of the holder sample.
document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  if (!['obs-network', 'obs-network-totals', 'obs-dashboard'].includes(scenario)) return;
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
  for (const [i, row] of page.records.entries()) row.fact.wall = String(BigInt(wall) - BigInt(i) * 1000000000n);
  const older = { ...page, records: [{ boot_id: earlier, seq: '99', executable, fact, event: { boot_id: earlier, event_id: '99' } }] };
  delete older.next_before;
  const bridge = window.webkit.messageHandlers.agent;
  const post = bridge.postMessage;
  let change, error, requests = 0, last, labels, abortRead, lookupError, seek, held;
  const citations = [], incidentReads = [], details = [], opened = [];
  let labelError;
  const large = '18446744073709551615';
  const total = { since: at(90), last: at(1), netns: socket.netns, protocol: 'tcp', source: 'syscall' };
  const measured = p => {
    p.totals = [
      { ...total, process, executable, sent: '0', received: large, incomplete: true },
      { ...total, process, executable, last: at(2), protocol: 'udp', sent: '16384' },
      { ...total, process, executable, last: at(3), netns: large, received: '3584' },
      { ...total, process: { ...process, start_ns: '9007199254740992' }, sent: '13' },
      { ...total, sent: '5' }, { ...total, source: 'socket_counter', sent: '9' }
    ];
  };
  if (scenario === 'obs-network-totals') change = measured;
  const key = event_id => ({ boot_id, event_id: String(event_id) });
  const alert = (id, event) => ({ type: 'alert', body: { cursor: `alert:${id}!`, alert: {
    ...key(id), host_id: earlier, kind: 'alert.raise', ts_wall: wall,
    payload: { rule_id: `CITE-${id}`, severity: 'medium', title: 'Synthetic alert', evidence: { events: [event] } }
  } } });
  const incident = n => ({ id: key(n), cursor: `incident:${n}!`, severity: 'medium', first_seen: wall, last_seen: wall,
    root: null, session: null, closed: null, alert_count: '2' });
  const deliver = window.agentReply;
  window.agentReply = reply => {
    for (const row of reply.data ?? []) {
      if (row?.body?.alert?.event_id === '5') row.body.alert.payload.evidence.events = [{ boot_id, event_id: '99' }];
      if (scenario === 'obs-dashboard' || scenario === 'obs-network') {
        if (row.pipeline) {
          const running = { udp_monitor: true, dns_queries: false, scan_downloads: false, watch_user_persistence: false };
          const checks = [['network_monitor', 'degraded'], ['network_detection', 'live'], ['udp_monitor', 'paused'],
            ['dns_queries', 'off'], ['network_indicators', 'unavailable'], ['network_packets', 'live'],
            ['network_baselines', 'off']].map(([name, state]) => ({ name, state, reason: 'fixture', required: false }));
          row.coverage = { generation, checks, running, requested: running };
        }
        const event = row.body?.alert;
        if (event && (scenario === 'obs-dashboard' || ['3', '4'].includes(event.event_id))) {
          event.payload.rule_id = ['', 'LNX-EXEC-0001', 'LNX-C2-0002', 'LNX-C2-0003', 'network:listed-peer', 'LNX-C2-0001'][event.event_id];
        }
      }
    }
    deliver(reply);
  };
  bridge.postMessage = message => {
    const { id, op, args } = JSON.parse(message);
    const reply = (...data) => window.agentReply({ id, ok: true, data });
    if (op === 'network.images' && labelError) return window.agentReply({ id, ok: false, error: labelError, data: [] });
    if (op === 'alerts.show') opened.push(args.id);
    if (op === 'network.images') return reply(labels ?? { boot_id, stale: false, images: [
      { key: process, id: executable, path: '/opt/example/bin/relay' }
    ] });
    if (op === 'alerts.list' && args.limit === 32) {
      citations.push(args.since);
      if (abortRead) { held = () => reply(alert(large, key(99))); return; }
      if (lookupError) return window.agentReply({ id, ok: false, error: lookupError, data: [] });
      if (args.since) return reply(alert(large, key(99)));
      return reply(...Array.from({ length: 32 }, (_, i) => alert(68 + i, i === 0 ? { boot_id: earlier, event_id: '99' } : key(i === 31 ? 99 : 98))));
    }
    if (op === 'incidents.list') {
      incidentReads.push(args.since);
      const incidents = (args.since ? [7] : [1, 2, 3, 5]).map(incident);
      return reply({ boot_id, incidents, more: incidents.length === 4, cursor: incidents.at(-1).cursor });
    }
    if (op === 'incidents.show') {
      details.push(args.id);
      const n = args.id.split('/')[1];
      const alerts = n === '7' ? [key(5), key(large)] : [key(99), { boot_id: earlier, event_id: '5' }];
      return reply({ boot_id, incident: incident(n), alerts });
    }
    if (op !== 'network.list') return post.call(bridge, message);
    requests++;
    last = args;
    if (seek && args.before) {
      seek.push(args.before);
      const hit = seek.length === 3;
      return reply({ ...page, records: [{ boot_id, seq: String(50 - seek.length), fact, executable: hit ? executable : `${executable}0` }],
        next_before: String(BigInt(args.before) - 1n) });
    }
    const data = JSON.parse(JSON.stringify(args.before ? older : page));
    if (change) change(data);
    if (args.limit !== undefined) data.records = data.records.slice(0, args.limit);
    window.agentReply({ id, ok: !error, error, data: error ? [] : [data] });
  };

  function checkMonitoring(q, assert) {
    assert([...q('.net-monitors').querySelectorAll('strong')].map(s => s.textContent).join() === 'degraded,live,paused,off,unavailable,live,off,ok', 'Coverage inferred from sample');
    q('.net-monitors').click();
    assert(q('#overlay').innerText.includes('Packets: live') && q('#overlay').innerText.includes('Baselines: off'), 'Missing monitoring checks');
    q('#close').click();
    const compact = matchMedia('(max-width: 960px), (max-height: 499px)').matches;
    assert(q('.net-findings').innerText.includes(compact ? 'Partial' : 'Unknown states excluded'), 'Alert scope hidden');
  }

  window.checkDashboard = async () => {
    const q = selector => document.querySelector(selector);
    const assert = (ok, why) => { if (!ok) throw new Error(why); };
    const ready = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    const action = name => [...document.querySelectorAll('.obs-reports button')].find(b => b.textContent === name);
    const sample = q('.net-sample').innerText;
    assert(sample.includes('41 sockets') && sample.includes('42 holder rows') && sample.includes('1.2 s') && sample.includes('matched'), 'Hidden or incorrect sample limits');
    checkMonitoring(q, assert);
    assert(q('.obs-recent').getClientRects().length && q('.obs-destination').getClientRects().length, 'Buried controls');
    const app = q('.obs-app');
    assert(app.title.includes('relay') && app.title.includes('6 sockets · 1 peer') && app.title.includes('4 listening') &&
      app.title.includes('2 established') && app.title.includes('7 holder rows'), 'Shared socket, peer or state counted incorrectly');
    assert(q('.obs-grouped').textContent.includes('UDP no peer') && !q('.obs-record:not([hidden])'), 'Ungrouped holders or lost UDP state');
    await window.checkPagination();
    app.click();
    const holder = q('.obs-record:not([hidden])');
    assert(app.getAttribute('aria-expanded') === 'true' && holder && holder.innerText.includes('501'), 'Holder expansion');
    holder.click();
    assert(q('.obs-detail h2') === document.activeElement && !q('.obs-detail').hidden, 'Detail focus');
    const escape = () => document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    escape();
    assert(document.activeElement === holder, 'Holder focus lost');
    escape();
    assert(document.activeElement === app && !q('.obs-record:not([hidden])'), 'Group focus lost');
    q('.obs-mode').click();
    assert(!q('.obs-app') && q('.obs-record:not([hidden])'), 'Raw list unavailable');
    await window.checkPagination();
    q('.obs-mode').click();
    assert(requests === 0, 'Implicit traffic read');
    for (const [name, tab] of [['Activity', 'Activity'], ['History', 'History'], ['DNS', 'DNS'], ['Rates', 'Applications']]) {
      const before = requests;
      action(name).click();
      await ready();
      assert(requests === before + 1 && q('.net-tabs [aria-pressed="true"]').textContent === tab, `Shortcut ${name}`);
      if (name === 'Rates') assert(q('.net-rate').innerText.includes('Sent 2 KiB/s') && q('.net-rate').innerText.includes('Received 512 B/s'), 'Hidden interval rate');
      q('.net-switch').click();
      await ready();
    }
    q('.net-findings button').click();
    const findings = [...document.querySelectorAll('.net-finding-list button')];
    assert(findings.length === 3 && findings[0].title.includes('reopened · network:listed-peer') &&
      findings.some(b => b.title.includes('LNX-EXEC-0001')) && findings.some(b => b.title.includes('LNX-C2-0001')), 'Incorrect open alert scope or priority');
    findings[0].click();
    await ready();
    assert(opened.at(-1) === `${boot_id}/4`, 'Wrong investigation link');
    Desktop.go('network');
    await ready();
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    try {
      document.dispatchEvent(new Event('visibilitychange'));
      assert(!q('.net-findings') && !q('.obs-record') && q('.obs-network').textContent.includes('expired'), 'Hidden dashboard retained');
    } finally { delete document.hidden; }
    return true;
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
    const clean = () => !q('.net-total') && !has('example.com') && !has('192.0.2.') && !has('2001:db8') && !has(executable) && !q('.net-app');
    const checkWidth = () => {
      for (const node of [q('#topbar'), q('#main'), q('.net-evidence')]) assert(node.scrollWidth <= node.clientWidth + 1, `Overflow ${node.id || node.className}`);
    };
    assert(q('.obs-record') && requests === 0, 'Evidence read on the legacy screen');
    checkMonitoring(q, assert);
    click('Traffic & history');
    await ready();
    checkWidth();
    assert(requests === 1 && has('Losses reported') && has('queue 9007199254740998') && has('ring 0') && has('traffic unknown') &&
      has('Last successful check: 9 s ago') && has('3,600,000 ms'), 'Missing gaps, coverage or retention');
    assert(has('This agent did not report running totals') && !q('.net-total'), 'Missing totals became zero');
    assert(q('.net-app').textContent.includes('Sent 8 KiB · Received 3 KiB') && has('Sent 2 KiB/s') && has('Received 512 B/s') &&
      has('Sent 0 B/s') && has('Unattributed') && has('18446744073709551615') && has('Sent unknown') &&
      document.querySelectorAll('.net-app').length === 2 && document.querySelectorAll('.net-band').length === 4, 'Invalid basis, totals or interval rates');
    assert(has('1024 records or 512 KiB') && has('Window subtotals only') && !has('Last 5 minutes') &&
      q('.net-app h3').textContent.includes('relay') && has('Caller 501@9007199254740993'), 'Retention, label, identity or interval limit');
    changeValue('Traffic window', '10');
    assert(has('Sent 4 KiB · Received 1 KiB') && !has('Sent 0 B/s'), 'Incorrect interval filter');
    changeValue('Direction', 'inbound');
    assert(has('Sent unknown · Received 1 KiB') && !has('Unattributed'), 'Unknown became zero');
    changeValue('Direction', '');
    changeValue('Protocol', 'tcp');
    assert(has('Unattributed') && !has(executable) && !has('View process'), 'Attributed a socket counter to an application');
    changeValue('Protocol', '');
    let input = q('.net-evidence input');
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
    assert(q('.net-history svg').getAttribute('aria-label').includes('1, 0, 0, 1') &&
      [...document.querySelectorAll('.net-history span')].reduce((n, span) => n + Number(span.textContent), 0) === 4,
      'Transition graph not labelled or miscounted');
    click('Check retained alerts');
    await ready();
    assert(has('Partial results') && !has('CITE-') && !has(`Alert ${boot_id}/99`), 'Used event ID or wrong boot as citation');
    click('Check more alerts');
    await ready();
    assert(citations.length === 2 && citations[1] === 'alert:99!' && has(`Cited by CITE-${large}`) &&
      has(`Alert ${boot_id}/${large}`), 'Missed exact paged alert or rounded ID');
    click('Check retained incidents');
    await ready();
    assert(has('4 incidents checked') && !q('.net-citation details') && !details.includes(`${boot_id}/99`), 'Incident inferred from event or opening alert ID');
    click('Check more incidents');
    await ready();
    const incident = q('.net-citation details');
    assert(incidentReads[1] === 'incident:5!' && details.length === 5 && incident?.textContent.includes(`Incident ${boot_id}/7`) &&
      incident.textContent.includes(`Open alert ${boot_id}/${large}`), 'Exact membership not followed across incident pages');
    incident.open = true;
    checkWidth();
    click(`Open alert ${boot_id}/${large}`);
    assert(opened.length === 1 && opened[0] === `${boot_id}/${large}` && !q('.net-evidence'), 'Opened a network or incident ID as an alert');
    Desktop.go('network', 'evidence');
    await ready();
    click('History');
    input = q('.net-evidence input');
    q('.net-results details').open = true;
    const detached = find('View process');
    click('Older records');
    await ready();
    detached.click();
    assert(last.before === page.next_before && has(earlier) && !has('View process') && !has('Open alert') && !has('Older records available') &&
      document.activeElement.textContent === 'History', 'Opaque cursor, focus or earlier-run join');
    assert(!has('relay'), 'Current image label assigned to an older boot');
    click('Newest');
    await ready();
    assert(!last.before && has('Cited by TEST-5'), 'Newest failed');
    click('Applications');
    click('Filter history');
    assert(input.value === executable && q('.net-history') && has('History: 1 shown'), 'Filter did not carry the exact image into history');
    seek = [];
    click('Find older matches');
    await ready();
    assert(seek.length === 3 && seek[0] === page.next_before && has('Checked 3 older pages') && has('Record 47') &&
      !has('Record 48') && input.value === executable && document.activeElement === find('History'), 'Did not skip nonmatching pages exactly');
    seek = null;
    click('Older records');
    await ready();
    assert(has('No matching records') && !has('Record 99'), 'Image reused across boots');
    input.value = '';
    input.dispatchEvent(new Event('input'));
    for (const [key, id, stale] of [[{ ...process, start_ns: '9007199254740992' }, executable, false],
      [process, '8:9007199254740993', false], [process, executable, true]]) {
      labels = { boot_id, stale, images: [{ key, id, path: '/opt/example/bin/other' }] };
      click('Newest');
      await ready();
      assert(!has('other') && !has('relay') && has(executable), 'Label from stale, reused or changed image');
    }
    labels = null;
    click('Newest');
    await ready();
    input.value = 'relay';
    input.dispatchEvent(new Event('input'));
    assert(has('History: 1 shown') && has('TCP Failed') && !has('TCP Attempted'), 'Name assigned without image evidence');
    input.value = '';
    input.dispatchEvent(new Event('input'));

    assert(has('Retention is an upper bound') && has('TCP transfer samples are transient') &&
      has('Repeated UDP operations may be sampled') && has('not a complete packet ledger'), 'History completeness overstated');
    click('Applications');
    change = measured;
    click('Newest');
    await ready();
    const totals = () => [...document.querySelectorAll('.net-total')].map(row => row.textContent);
    const all = totals();
    assert(all.length === 6 && has(`Across peers since ${at(90)} ns`) && all[0].includes('relay · PID 501@9007199254740993') &&
      all[0].includes('Sent 0 B') && all[0].includes(`${large} bytes`) && all[0].includes('Incomplete') && all[0].includes(`Last included ${at(1)} ns`) &&
      all[1].includes('UDP') && all[1].includes('Sent 16 KiB') && all[1].includes('Received unknown') && all[2].includes(`Namespace ${large}`) &&
      all[3].includes('Image ID unknown') && !all[3].includes('relay') && all[4].includes('Unassigned') && all[4].includes('Successful operations') &&
      all[5].includes('Unassigned') && all[5].includes('Socket counters'), 'Totals lost identity, source, namespace, precision or missing values');
    q('.net-totals details').open = true;
    checkWidth();
    changeValue('Traffic window', '10');
    assert(JSON.stringify(totals()) === JSON.stringify(all) && has('Sent 4 KiB · Received 1 KiB'), 'Traffic window changed scope totals');
    changeValue('Traffic window', '0');
    changeValue('Direction', 'inbound');
    assert(!totals().length && has('Omitted while filtering direction'), 'Direction assigned to scope totals');
    changeValue('Direction', '');
    changeValue('Protocol', 'udp');
    assert(totals().length === 1 && totals()[0] === all[1], 'Mixed protocol totals');
    changeValue('Protocol', '');
    for (const [query, expected] of [['501', 4], ['50', 0], ['501@9007199254740992', 1], ['501@9007199254740993', 3], [executable, 3], ['relay', 3], [udp.remote, 0]]) {
      input.value = query;
      input.dispatchEvent(new Event('input'));
      assert(totals().length === expected && (expected || has('No matching groups')), `Totals filter: ${query}`);
    }
    input.value = '';
    input.dispatchEvent(new Event('input'));
    click('History for caller');
    assert(input.value === '501@9007199254740993' && has('History: 4 shown'), 'Totals linked by name, not lifetime');
    input.value = '';
    input.dispatchEvent(new Event('input'));
    click('Older records');
    await ready();
    click('Applications');
    assert(JSON.stringify(totals()) === JSON.stringify(all), 'History paging accumulated totals');
    change = p => { measured(p); p.traffic = []; p.records = []; delete p.context; delete p.next_before; };
    click('Newest');
    await ready();
    assert(!q('.net-app') && totals()[0] === all[0], 'No buckets or current records incorrectly hid measurements');
    change = p => { p.totals = []; };
    click('Newest');
    await ready();
    assert(!totals().length && has('No byte measurements reported yet') && !has('did not report running totals'), 'Empty totals not distinguished');
    for (const mutation of [
      p => { p.totals[0].sent = 1; }, p => { p.totals[0].last = at(-1); }, p => { p.totals[1].since = at(100); },
      p => { p.totals[2].netns = socket.netns; }, p => { p.totals[5].process = process; }, p => { p.totals[4].direction = 'outbound'; },
      p => { p.totals[0].incomplete = 'false'; }, p => { p.totals = Array(65).fill(p.totals[0]); },
      p => { p.totals = []; p.coverage.accounting = false; p.traffic = []; },
      p => { p.totals = []; p.coverage.paused = true; p.traffic = []; p.records = []; p.dns = []; delete p.context; delete p.next_before; }
    ]) {
      change = p => { measured(p); mutation(p); };
      assert(await Agent.network({}, { boot_id }).then(() => false, e => e.title === 'Invalid response'), `Accepted malformed totals: ${mutation}`);
    }
    change = null;
    click('Newest');
    await ready();
    click('History');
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
    const filters = q('.net-filters [aria-controls="traffic-options"]');
    assert(filters?.getAttribute('aria-expanded') === 'false', 'Traffic filters must start collapsed');
    filters.click();
    assert(filters.getAttribute('aria-expanded') === 'true', 'Traffic filters did not open');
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
    const timeout = window.setTimeout;
    try {
      let next;
      window.setTimeout = (callback, ms, ...args) => {
        if (ms !== 5000) return timeout(callback, ms, ...args);
        next = callback;
      };
      click('Applications');
      find('Follow traffic').focus();
      click('Follow traffic');
      await ready();
      const tab = find('Applications');
      tab.focus();
      for (const age of [31000, 62000]) {
        const prior = requests;
        Date.now = () => clock() + age;
        next();
        assert(q('.net-app') && tab.getClientRects().length, 'Follow blanked results during renewal');
        const start = performance.now();
        while (requests === prior && performance.now() - start < 2000) await ready();
        assert(requests === prior + 1 && document.activeElement === tab && find('Stop following') && q('.net-app') &&
          has('Following every 5 s'), 'Follow stopped, lost the tab or did not renew access');
      }
      // The read has started, but its promise has not yet resumed. Tab into
      // the scope disclosure or select History and inspect a record meanwhile.
      for (const inspectHistory of [false, true]) {
        const prior = requests;
        next();
        assert(requests === prior + 1, 'Missing in-flight Follow read');
        const selected = find(inspectHistory ? 'History' : 'Applications');
        if (inspectHistory) {
          selected.focus();
          selected.click();
          assert(document.activeElement === selected, 'Selecting a tab to stop Follow lost focus');
        }
        const summary = q(inspectHistory ? '.net-results summary' : '.net-evidence summary');
        summary.focus();
        summary.click();
        await ready();
        assert(selected.getAttribute('aria-pressed') === 'true' && !find('Stop following') && summary.parentElement?.open &&
          document.activeElement === summary, 'Late Follow reply interrupted keyboard inspection');
        summary.click();
        tab.focus();
        tab.click();
        find('Follow traffic').focus();
        click('Follow traffic');
        await ready();
        tab.focus();
      }
      change = p => { p.generation = '42'; };
      next();
      q('.net-evidence summary').focus();
      await ready();
      assert(clean() && has('Network scope changed'), 'Following across a policy change');
    } finally {
      window.setTimeout = timeout;
      Date.now = clock;
      change = null;
    }
    await Desktop.refresh();
    await ready();
    click('History');
    q('.net-results details').open = true;
    abortRead = true;
    click('Check retained alerts');
    click('DNS');
    held();
    abortRead = false;
    await ready();
    assert(has('example.com') && !has('CITE-') && !q('.net-citation'), 'Late investigation repopulated replaced tab');
    click('History');
    q('.net-results details').open = true;
    lookupError = 'permission_denied';
    click('Check retained alerts');
    await ready();
    assert(clean() && has('Access denied') && !q('.net-citation'), 'Access loss retained evidence');
    lookupError = null;
    for (const [message, failed] of [['Access denied', 'permission_denied'], ['Image labels unavailable', 'unknown_request']]) {
      labelError = failed;
      Desktop.go('network', 'evidence');
      await ready();
      assert(has(message) && !has('relay') && (failed === 'permission_denied' ? clean() : has(executable)), 'Unsafe image fallback');
    }
    labelError = null;
    click('DNS');
    assert(has('example.com'), 'Missing question before hide');
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    try {
      document.dispatchEvent(new Event('visibilitychange'));
      assert(clean() && has('Evidence hidden'), 'Hidden document kept evidence');
    } finally { delete document.hidden; }
    change = p => {
      p.records[3].fact.wall = String(BigInt(wall) - 3590000000000n);
      p.context[0].expires = String(BigInt(wall) + 5000000000n);
    };
    Desktop.go('network', 'evidence');
    await ready();
    try {
      click('History');
      const kept = q('.net-results details');
      kept.open = true;
      const scan = find('Check retained alerts');
      scan.focus();
      Date.now = () => clock() + 11000;
      scan.click();
      await ready();
      assert(kept.isConnected && kept.open && document.activeElement === scan, 'Unrelated expiry lost inspection or focus');
      assert(has('History: 3 shown') && has('1 expired') && !has('TCP Accepted') && has('Errno 111') &&
        !has('Example local snapshot') && !has('<Example> ASN'), 'One expired history row or peer invalidated the page');
      click('Applications');
      assert(has('Sent 8 KiB') && has('relay'), 'History expiry discarded independent traffic');
      Date.now = () => clock() + 29000;
      click('DNS');
      assert(has('Question') && !has('Matched answer'), 'Expired answer still visible');
      Date.now = () => clock() + 59001;
      click('Applications');
      assert(!q('.net-app') && has('No matching evidence'), 'Traffic retained past the rolling minute');
      Date.now = () => clock() + 60001;
      click('History');
      assert(clean() && has('Snapshot expired'), 'Stale view retained');
    } finally { Date.now = clock; }
    change = null;
    networkEvidence.open('DNS');
    await ready();
    for (const name of ['DNS', 'History']) {
      if (name === 'History') click(name);
      const previous = q('.net-evidence');
      await Desktop.refresh();
      await ready();
      assert(!previous.isConnected && q('.net-tabs [aria-pressed="true"]').textContent === name, `Refresh lost ${name}`);
    }
    click('Network sample');
    await ready();
    click('Traffic & history');
    await ready();
    assert(q('.net-tabs [aria-pressed="true"]').textContent === 'Applications', 'Tab survived leaving evidence');
    const packets = (p, state) => {
      p.coverage.checks.push({ name: 'network_packets', state, reason: 'fixture', required: false });
      if (state === 'degraded') p.packets = {
        since: at(30), checked: at(1), kernel_dropped: '2', rejected: '3', omitted: '4', partial: true,
        peers: [{ peer: '192.0.2.88', direction: 'inbound', protocol: 1, icmp: [8, 0], ifindex: 7, count: '12' }]
      };
    };
    const withoutUdp = p => {
      empty(p);
      p.coverage.udp = p.coverage.dns = false;
      packets(p, 'degraded');
    };
    for (const populated of [false, true]) {
      change = p => { withoutUdp(p); if (!populated) p.packets.peers = []; };
      Desktop.go('network', 'evidence');
      await ready();
      assert(has('UDP packets are not measured (agent.udp_monitor is off)') &&
        has(populated ? '192.0.2.88' : 'No packet groups measured'), 'Missing packet UDP limit');
    }
    for (const mutate of [
      w => w.peers.push({ ...w.peers[0] }),
      w => { w.partial = false; w.kernel_dropped = w.rejected = w.omitted = '0'; },
      w => { w.peers[0].protocol = 17; delete w.peers[0].icmp; },
      w => { w.peers[0].protocol = 58; },
      w => { w.since = at(60); },
      w => { w.checked = at(5); }
    ]) {
      change = p => { withoutUdp(p); mutate(p.packets); };
      assert(await Agent.network({}, { boot_id }).then(() => false, e => e.title === 'Invalid response'), `Accepted malformed packets: ${mutate}`);
    }
    for (const state of ['expired', 'off', 'paused', 'scope']) {
      change = p => packets(p, 'degraded');
      Desktop.go('network', 'evidence');
      await ready();
      click('Applications');
      assert(has('Host packets') && has('192.0.2.88') && has('12 inbound · ICMP (1) · Type 8 · Code 0 · Interface 7') &&
        has('Kernel drops 2 · Rejected 3 · Omitted 4') && has('Partial coverage.'), 'Missing packet window');
      checkWidth();
      if (state === 'expired') {
        try {
          Date.now = () => clock() + 4100;
          click('History');
          click('Applications');
          assert(has('Packet window expired') && q('.net-app'), 'Packet expiry did not preserve application evidence');
        } finally { Date.now = clock; }
      } else {
        change = p => {
          if (state === 'scope') p.generation = '2';
          else packets(p, state);
        };
        click('Newest');
        await ready();
        if (state === 'scope') assert(has('Network scope changed') && clean(), 'Packet scope change retained evidence');
        else assert(q('.net-app') && (state === 'off' ? !has('Host packets') : has('Collection paused.')), `Packet state: ${state}`);
      }
      assert(!has('192.0.2.88') && !has('Kernel drops 2'), `Stale packet window: ${state}`);
    }
    click('View sampled holders');
    await ready();
    assert(q('.obs-record') && !q('.net-evidence'), 'Lost legacy holders');
    return true;
  };
});
