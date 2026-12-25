// Isolated extension of ../fixture.js; never part of the desktop application.
(() => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  if (!['chain', 'chain-long', 'chain-gap', 'chain-change', 'chain-refresh', 'chain-midnight'].includes(scenario)) return;
  const long = scenario === 'chain-long';
  const gap = scenario === 'chain-gap';
  const midnight = scenario === 'chain-midnight';
  const controls = '\u0000\u001b\u007f\u0085\u061c\u200e\u200f\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069';
  const path = long ? { str: '/tmp/<test> 東京 ' + controls + 'segment'.repeat(200), truncated: true } : '/tmp/report.csv';
  const remote = { protocol: 'tcp', direction: 'outbound', remote: '203.0.113.24:443' };
  const first = midnight ? Date.parse('2026-01-09T23:59:55Z') : Date.now() - 720000;
  const timestamp = ms => String(BigInt(first + ms) * 1000000n);
  let detailReads = 0;
  const actor = { id: '1000', name: 'operator' };
  const lineage = [];
  const names = long ? Array.from({ length: 16 }, (_, i) => `example-worker-${i}`) :
    ['init', 'service', 'runner', 'worker', 'report'];
  for (const [index, name] of names.entries()) {
    lineage.push({
      key: { pid: index + 501, start_ns: String(index + 1) },
      snapshot: { name, exe: `/opt/example/${name}`, parent: lineage.at(-1)?.key },
      argv: long ? { items: [name, path, { hex: 'ff00' }], truncated: true } : [name]
    });
  }

  function finding(body, detail) {
    const evt = body.alert;
    const { boot_id, host_id } = evt;
    const { key, snapshot } = lineage.at(-1);
    evt.proc = gap ? null : { key, snapshot };
    const citations = [['process.exec', { argv: [names.at(-1)] }], ['net.connect', remote], ['file.create', { path }]];
    const events = citations.map(([kind, payload], i) => ({
      boot_id, host_id, event_id: String(i + 10), ts_wall: timestamp(-1000 + i * 314),
      ts_mono_ns: String(400 + i), kind, proc: evt.proc, payload
    }));
    if (scenario === 'chain-refresh' && detail) {
      detailReads++;
      events[0].host_id = '11234567-89ab-cdef-0123-456789abcdef';
      if (detailReads >= 3) events[1].boot_id = '1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
      if (detailReads >= 2) events.reverse();
    }
    evt.event_id = '15';
    evt.ts_wall = timestamp(0);
    evt.payload = {
      rule_id: 'TEST-15', title: long ? `Report ${controls} worker` : 'Report worker created an export',
      category: 'behavior', severity: 'high',
      confidence: 'medium', attack: ['T1059'], count: 2,
      evidence: {
        first_seen: evt.ts_wall, last_seen: timestamp(14000), user: { id: '1001', name: 'example' },
        events: events.map(({ boot_id, event_id }) => ({ boot_id, event_id })),
        processes: gap ? [] : long ? { items: lineage, truncated: true } : lineage,
        connections: gap ? [] : [remote], target: gap ? undefined : { key: { pid: 780, start_ns: '48' } },
        files: gap ? [] : long ? Array.from({ length: 16 }, (_, i) => ({ path, id: `12:${i}` })) :
          [{ path, sha256: 'ab'.repeat(32) }, { path: '/tmp/index.csv' }]
      }
    };
    body.state = { reopened: true, history: [] };
    if (detail) {
      body.state.history = { truncated: true, items: [
        { at: timestamp(18000), action: 'alert.acknowledge', actor: 'operator', user: actor },
        { at: timestamp(14000), action: 'alert.reopen', actor: 'agent' }
      ] };
      if (scenario === 'chain-change') {
        body.cursor = 'updated';
        body.state = { acknowledged: { at: timestamp(19000), by: actor }, history: [] };
      }
    }
    if (scenario === 'chain-refresh') events.push({ ...events[1], event_id: '19' });
    return gap ? [] : events;
  }

  document.addEventListener('DOMContentLoaded', () => {
    const bridge = window.webkit.messageHandlers.agent;
    const send = bridge.postMessage;
    const deliver = window.agentReply;
    const details = new Set();
    bridge.postMessage = message => {
      const request = JSON.parse(message);
      if (request.op === 'alerts.show') {
        details.add(request.id);
        request.args.id = request.args.id.replace(/\/15$/, '/5');
      }
      send(JSON.stringify(request));
    };
    window.agentReply = reply => {
      const detail = details.delete(reply.id);
      const row = reply.data.find(line => line.type === 'alert' && line.body.alert.event_id === '5');
      if (row) {
        const events = finding(row.body, detail);
        if (detail) for (const body of events) reply.data.push({ v: 1, id: '1', type: 'event', body });
      }
      deliver(reply);
    };
  });
})();

// Run once from a fresh Overview with a shared activity case.
window.checkActivity = async () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  const get = selector => document.querySelector(selector);
  const all = selector => [...document.querySelectorAll(selector)];
  const assert = (ok, message) => { if (!ok) throw new Error(message); };
  const waitFor = selector => new Promise((resolve, reject) => {
    const observer = new MutationObserver(() => {
      if (!get(selector)) return;
      observer.disconnect();
      clearTimeout(timer);
      resolve();
    });
    const timer = setTimeout(() => { observer.disconnect(); reject(new Error(`Missing ${selector}`)); }, 3000);
    observer.observe(get('#screen'), { childList: true, subtree: true });
  });
  const retention = scenario === 'activity-retention';
  const mixed = scenario === 'activity-mixed';
  assert((scenario === 'activity' || mixed || retention) && get('.ov-review') && get('#range').value === '24',
    'Use a fresh activity case on Overview');
  const loaded = retention ? 2 : mixed ? 10 : 0;
  const open = retention ? 1 : mixed ? 9 : 0;
  const first = retention ? 98 : 31;
  const { allAlerts } = await Agent.alerts();
  assert(allAlerts.length === first + loaded, 'Lost stored records');
  const paths = new Set();
  for (const row of allAlerts) {
    const event = row.body.alert;
    assert(row.activity === (Number(event.event_id) >= 11), `Wrong classification for #${event.event_id}`);
    if (row.activity) paths.add(event.payload.evidence.processes[0].snapshot.exe);
  }
  assert(paths.size === first, 'Expected distinct executable paths');

  function attention(count) {
    const badge = get('#sections .badge');
    assert(count ? !badge.hidden && badge.textContent === String(count) : badge.hidden, 'Incorrect Alerts badge');
    assert(['#watcher', '#bell'].every(id => get(id).classList.contains('attention') === Boolean(count)), 'Attention indicators');
    assert(get('#bell').getAttribute('aria-label') === (count ? `Notifications, ${count} loaded open alerts` : 'Notifications'),
      'Incorrect accessible notification count');
  }
  attention(open);
  assert(get('.ov-review header small').textContent === `${open} open`, 'Wrong Overview open count');
  assert(all('.ov-review .ov-finding').length === Math.min(3, open) &&
    !get('.ov-review').textContent.includes('Program path not seen'), 'Activity leaked into review');
  assert(all('.ov-bars button').reduce((sum, bar) => sum + Number(bar.textContent), 0) === loaded, 'Wrong Overview total');
  get('#bell').click();
  const notifications = all('#overlay-body [data-result]');
  assert(notifications.length === open && notifications.every(row => /\/[1-9]$/.test(row.dataset.result)), 'Wrong notifications');

  Desktop.go('alerts');
  function filter(name, count) {
    const button = all('.alert-filters button').find(b => b.textContent === `${name} ${count}`);
    assert(button, `Missing ${name} ${count} filter`);
    return button;
  }
  function selected(name, count) {
    assert(filter(name, count).getAttribute('aria-pressed') === 'true' && all('.alert-row').length === count,
      `Wrong ${name} selection or rows`);
  }
  if (retention) {
    const newer = get('#newer');
    for (const count of [98, 198]) {
      filter('Activity', count);
      attention(1);
      assert(!newer.hidden && !get('#notice').hidden, 'Missing Load newer alerts');
      newer.click();
      await waitFor('#newer[aria-disabled="false"]');
    }
    assert(newer.hidden && !get('#notice').hidden && get('#notice-text').textContent.includes('History truncated'),
      'Missing retention warning after the final batch');
    attention(1);
  }
  selected('All', loaded);
  const rows = all('.alert-row');
  assert(allAlerts.filter(row => !row.activity).every(row => rows.some(node => node.textContent.includes(row.title))),
    'Missing non-activity alert');
  const openFilter = filter('Open', open);
  const reviewed = filter('Acknowledged', loaded - open);
  if (mixed) {
    openFilter.click();
    selected('Open', open);
    reviewed.click();
    selected('Acknowledged', 1);
    assert(get('.alert-row').textContent.includes('Reviewed low rule'), 'Wrong reviewed record');
    filter('All', loaded).click();
  }
  const range = get('#range');
  range.value = '1';
  range.dispatchEvent(new Event('change'));
  attention(0);
  selected('All', 0);
  filter('Activity', retention ? 60 : 30);
  range.value = '24';
  range.dispatchEvent(new Event('change'));
  attention(open);
  if (retention) {
    filter('Activity', 198).click();
    selected('Activity', 198);
    assert(all('.alert-row').every((node, i) => node.querySelector('strong')?.textContent === `/opt/example/worker-${215 - i}`),
      'Expected the newest 198 paths in change order');
    return;
  }
  const activity = filter('Activity', 31);
  activity.focus();
  assert(activity.tabIndex === 0 && document.activeElement === activity, 'Activity must be keyboard reachable');
  activity.click();
  selected('Activity', 31);
  assert(all('.alert-row small').every(row => row.textContent.startsWith('LNX-EXEC-0009 · ')), 'Unrelated activity row');
  const displayed = new Set(all('.alert-row strong').map(node => node.textContent));
  assert([...paths].every(path => displayed.has(path)), 'Activity rows must distinguish all 31 executable paths');
  assert(get('.alert-rows').getAttribute('aria-label').startsWith('Activity'), 'Unlabelled activity list');
  get('.alert-row:not([hidden])').click();
  await waitFor('#alert-content');
  assert(get('.alert-detail').getAttribute('aria-label') === 'Selected activity' &&
    get('.alert-detail .alert-state').textContent === 'Activity' && !get('.alert-ack'), 'Activity detail shown as alert');
  assert(all('#alert-content h3').some(h => h.textContent === 'Process lineage'), 'Missing process lineage');
  all('.alert-tabs [role=tab]').find(tab => tab.textContent === 'Raw event').click();
  const event = JSON.parse(get('#alert-content pre').textContent);
  assert(event.event_id === '41' && event.payload.rule_id === 'LNX-EXEC-0009' && event.payload.severity === (mixed ? 'info' : 'low') &&
    event.payload.evidence.processes[0].snapshot.exe === '/opt/example/worker-41', 'Changed activity evidence');
  get('.alert-back').click();
  selected('Activity', 31);
  assert(document.activeElement === get('.alert-row[tabindex="0"]'), 'Lost activity row focus');
};

// Stand-in for the native acknowledgement channel (ack-* cases only). It
// replays fixed state sequences; it authenticates nothing and writes nothing.
(() => {
  'use strict';
  const params = new URLSearchParams(location.search);
  const scenario = params.get('case');
  const flows = {
    ack: ['confirming', 'authorizing', 'committing', 'acknowledged'],
    'ack-cancelled': ['confirming', 'cancelled'],
    'ack-denied': ['confirming', 'authorizing', 'denied'],
    'ack-unavailable': [],
    'ack-stale': ['stale'],
    'ack-unknown': ['confirming', 'authorizing', 'committing', 'unknown'],
    'ack-pending': ['confirming', 'authorizing']
  };
  if (!Object.hasOwn(flows, scenario)) return;
  const pause = Number(params.get('step')) || 700;
  const log = window.ackLog = [];
  const reply = (gen, state) => setTimeout(() => window.ackReply(String(gen), state), 30);
  let active = null;
  let acked = null;

  function postMessage(message) {
    const request = JSON.parse(message);
    log.push(request);
    if (request.op === 'probe') return reply(0, scenario === 'ack-unavailable' ? 'missing' : 'available');
    if (request.op === 'cancel') {
      if (active?.gen === request.gen && active.state !== 'committing') {
        clearTimeout(active.timer);
        active = null;
        reply(request.gen, 'cancelled');
      }
      return;
    }
    if (request.op !== 'start' || active) return reply(request.gen, 'unavailable');
    const states = ['checking', ...flows[scenario]];
    const current = active = { gen: request.gen, state: null };
    (function next() {
      if (active !== current) return;
      current.state = states.shift();
      window.ackReply(String(current.gen), current.state);
      if (current.state === 'acknowledged') acked = request.id;
      if (states.length) current.timer = setTimeout(next, pause);
      else if (scenario !== 'ack-pending') active = null;
    })();
  }

  // After a mock acknowledgement, list and detail reads return the alert
  // acknowledged at a new cursor, as the agent would.
  const ackedCursor = 'ack:1';
  function acknowledged(line) {
    const at = String(BigInt(Date.now()) * 1000000n);
    line.body.cursor = ackedCursor;
    line.body.state = {
      acknowledged: { at, by: { id: '0', name: 'root' } },
      history: [{ at, action: 'alert.acknowledge', actor: 'operator', user: { id: '0', name: 'root' } }]
    };
    return line;
  }

  document.addEventListener('DOMContentLoaded', () => {
    window.webkit.messageHandlers.ack = { postMessage };
    const bridge = window.webkit.messageHandlers.agent;
    const forward = bridge.postMessage;
    const deliver = window.agentReply;
    const lists = new Map();
    const lines = new Map();
    let lastCursor;
    bridge.postMessage = message => {
      const request = JSON.parse(message);
      if (request.op === 'alerts.list') {
        lists.set(request.id, request.args.since === ackedCursor);
        if (request.args.since === ackedCursor) request.args.since = lastCursor;
      }
      forward(JSON.stringify(request));
    };
    window.agentReply = response => {
      const list = lists.get(response.id);
      lists.delete(response.id);
      for (const line of response.ok ? response.data : []) {
        if (line.type !== 'alert') continue;
        const id = `${line.body.alert.boot_id}/${line.body.alert.event_id}`;
        if (id === acked) acknowledged(line);
        else lines.set(id, line);
        if (list !== undefined && line.body.cursor !== ackedCursor) lastCursor = line.body.cursor;
      }
      if (list === false && acked && lines.has(acked)) {
        response.data.push(acknowledged(JSON.parse(JSON.stringify(lines.get(acked)))));
        lines.delete(acked);
      }
      deliver(response);
    };
  });
})();
