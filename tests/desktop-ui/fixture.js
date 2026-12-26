// Browser-only synthetic CLI replies. This file must never enter the native document.
(() => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case') || 'populated';
  const now = Date.parse('2026-01-10T14:00:00Z');
  Date.now = () => now;
  const timestamp = minutes => String(BigInt(now - minutes * 60000) * 1000000n);
  const generation = '9007199254740993';
  const status = {
    agent_version: '0.1.0', schema_version: 1, uptime_ns: '273600000000000',
    host_id: '01234567-89ab-cdef-0123-456789abcdef', boot_id: '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0',
    sensors: [{ name: 'process', seen: '25', filtered: '2', sent: '22', dropped: '1' }],
    pipeline: [{ name: 'queue.engine.dropped', value: '0' }, { name: 'config.reloads', value: generation }],
    capabilities: [{ name: 'kernel.btf', available: true }, { name: 'bpf.lsm', available: false }],
    // The native bridge adds these reasons after decoding the CLI status.
    health_problems: []
  };
  if (scenario === 'legacy') {
    status.health_problems = [
      'alert store unavailable (alerts.store_available not reported)',
      'process.exec not covered (sensor.process.attached not reported)'
    ];
  } else {
    const degraded = scenario === 'degraded';
    status.pipeline.push({ name: 'alerts.store_available', value: '1' },
      { name: 'sensor.process.attached', value: degraded ? '0' : '1' },
      { name: 'sensor.process.fork.attached', value: degraded ? '0' : '1' },
      { name: 'sensor.process.exit.attached', value: degraded ? '0' : '1' });
    status.capabilities[0].required = true;
    status.capabilities[1].detail = 'bpf is not in the list';
    if (degraded) {
      status.capabilities[0].available = false;
      status.capabilities[0].detail = 'no /sys/kernel/btf/vmlinux';
      status.health_problems = [
        'process.exec not covered (sensor.process.attached 0)',
        'required capability kernel.btf unavailable'
      ];
    }
  }
  if (scenario === 'no-health') delete status.health_problems;
  if (scenario === 'truncated') {
    status.sensors = { items: status.sensors, truncated: true };
    status.capabilities = { items: status.capabilities, truncated: true };
    while (status.pipeline.length < 256) status.pipeline.push({ name: `test.${status.pipeline.length}`, value: '0' });
  }
  if (scenario === 'long') {
    status.capabilities[1].detail = { str: '<tag> 東京\n\u202e' + 'longsegment'.repeat(30), truncated: true };
    status.capabilities.push({ name: 'fanotify', available: false, detail: { hex: 'fffe', truncated: true } });
  }
  if (scenario === 'empty') status.sensors = [];

  function row(id, title, age, state) {
    const alert = {
      event_id: String(id), boot_id: status.boot_id, host_id: status.host_id,
      ts_mono_ns: String(id * 100), ts_wall: timestamp(age), kind: 'alert.raise',
      proc: { key: { pid: 501, start_ns: '1' } },
      payload: {
        rule_id: `TEST-${id}`, title, category: 'behavior', severity: id % 2 ? 'medium' : 'high',
        confidence: 'medium', attack: [], count: 1,
        evidence: { events: [], processes: [], connections: [], files: [] }
      }
    };
    return { v: 1, id: '1', type: 'alert', body: { cursor: `c${id}`, alert, state } };
  }
  let rows = [
    row(1, 'Archived test finding', 60 * 24 * 9, { history: [] }),
    row(2, 'Earlier rule match', 60 * 48, { acknowledged: { at: timestamp(200), by: { id: '1000' } }, history: [] }),
    row(3, 'State not reported', 320),
    row(4, 'Repeated process observation', 130, { reopened: true, history: [] }),
    row(5, 'Review local activity', 12, { history: [] })
  ];
  if (scenario === 'empty') rows = [];
  const backlog = new Map([
    ['activity-backlog', 200], ['activity-cap', 400], ['activity-error', 100], ['activity-cycle', 300], ['activity-refresh', 2]
  ]).get(scenario);
  const retention = scenario === 'activity-retention';
  if (backlog || retention) window.activityReads = [];
  if (backlog || retention || ['activity', 'activity-mixed'].includes(scenario)) {
    const mixed = scenario === 'activity-mixed';
    const rule_id = 'LNX-EXEC-0009';
    const acknowledged = { acknowledged: { at: timestamp(45), by: { id: '1000' } }, history: [] };
    function finding(id, title, age, fields, state = { history: [] }) {
      const line = row(id, title, age, state);
      const event = line.body.alert;
      Object.assign(event.payload, { rule_id, category: 'anomaly', severity: 'low', confidence: 'low' }, fields);
      const name = `worker-${id}`;
      event.proc = { key: { pid: 500 + id, start_ns: String(id) }, snapshot: { name, exe: `/opt/example/${name}` } };
      event.payload.evidence.processes = [event.proc];
      return line;
    }
    rows = retention ? [row(1, 'Earlier open alert', 240, {}), row(2, 'Earlier reviewed alert', 230, acknowledged)] : mixed ? [
      finding(1, 'Raised severity', 100, { severity: 'high' }, { reopened: true, history: [] }),
      finding(2, 'Other low rule', 99, { rule_id: 'LNX-EXEC-00090' }),
      finding(3, 'Raised confidence', 98, { confidence: 'medium' }),
      finding(4, 'Other category', 97, { category: 'behavior' }),
      finding(5, 'Unknown severity', 96, { severity: 'unknown' }),
      finding(6, 'Incomplete rule', 95, { rule_id: { str: rule_id, truncated: true } }),
      finding(7, 'Incomplete category', 94, { category: { str: 'anomaly', truncated: true } }),
      finding(8, 'Incomplete confidence', 93, { confidence: { str: 'low', truncated: true } }),
      finding(9, 'Medium override', 92, { severity: 'medium' }),
      finding(10, 'Reviewed low rule', 91, { rule_id: 'TEST-10' }, acknowledged)
    ] : [];
    const last = backlog ? 10 + backlog : retention ? 215 : 41;
    for (let id = 11; id <= last; id++) {
      const age = retention || backlog ? last + 1 - id : id === 11 ? 70 : 42 - id;
      if (backlog && id % 2 === 0) {
        const change = row(id, 'File content changed', age, { history: [] });
        const payload = change.body.alert.payload;
        Object.assign(payload, { rule_id: 'fim:content-changed', category: 'integrity', severity: 'info' });
        payload.evidence.files = [{ path: `/etc/example/file-${id}` }];
        rows.push(change);
        continue;
      }
      rows.push(finding(id, 'Program path not seen on this host before', age,
        { severity: mixed && id === 41 ? 'info' : 'low' }, mixed && id === 11 ? acknowledged : undefined));
    }
  }
  let connection, nextAlert;
  const indicator = scenario === 'indicator-outbound' || scenario === 'indicator-mismatch';
  if (indicator) rows = [];
  if (backlog || indicator) {
    const urgent = row(502, 'Network connection with an IP address on an indicator list', 0, { history: [] });
    const { boot_id, host_id, ts_wall, proc, payload } = urgent.body.alert;
    const peer = { protocol: 'tcp', direction: 'outbound', remote: '203.0.113.24:443' };
    const ref = { boot_id, event_id: '501' };
    proc.snapshot = { name: 'example', exe: '/opt/example/worker' };
    connection = { ...ref, host_id, ts_wall, ts_mono_ns: '50100', kind: 'net.connect', proc, payload: peer };
    if (scenario === 'indicator-mismatch') connection.payload = { ...peer, remote: '203.0.113.25:443' };
    Object.assign(payload, { rule_id: 'LNX-C2-0001', category: 'malware', severity: 'high', attack: ['T1071'] });
    Object.assign(payload.evidence, { events: [ref], processes: [proc], connections: [peer] });
    if (scenario === 'activity-refresh') nextAlert = urgent;
    else rows.push(urgent);
  }
  if (scenario === 'partial') rows = Array.from({ length: 100 }, (_, i) => row(i + 1, `Test record ${i + 1}`, 100 - i, {}));
  if (scenario === 'paged') {
    rows = Array.from({ length: 205 }, (_, i) => row(i + 1, `Review record ${i + 1}`, 206 - i, {}));
    rows.push(row(95, 'Updated finding', 0, { acknowledged: {}, history: [] }));
    rows.forEach(({ body }, i) => { body.cursor = `page:${i + 1}!`; });
  }
  if (scenario === 'long') rows.push(row(6, { str: '<tag> 東京 / ' + 'longsegment'.repeat(18), truncated: true }, 1, {}));
  const processes = Array.from({ length: scenario === 'empty' ? 0 : 48 }, (_, i) => ({
    key: { pid: 501 + i, start_ns: String(i + 1) },
    parent: i ? { pid: 501, start_ns: '1' } : null,
    name: i ? `worker-${i}` : 'example',
    exe: scenario === 'long' ? { str: '/opt/' + 'example/'.repeat(22), truncated: true } : '/opt/example/worker',
    uid: '1000', tty: null, has_tty: false, observed_ns: String(100 + i)
  })).reverse();
  const errors = {
    disconnected: 'Agent is not running', denied: 'Permission denied on the agent socket',
    busy: 'Agent is busy', incompatible: 'Installed syte-ctl does not support this request',
    timeout: 'Agent timed out', incomplete: 'Agent ended the response early; records may be missing',
    oversized: 'Response too large; request fewer records', refused: 'Agent refused the request or the data is unavailable',
    invalid: 'Invalid response from syte-ctl', cli: 'Cannot start the installed syte-ctl'
  };
  let reads = 0;
  function postMessage(message) {
    const { id, op, args } = JSON.parse(message);
    let error = null;
    let data = [];
    switch (op) {
      case 'status':
        reads++;
        if (Object.hasOwn(errors, scenario)) error = errors[scenario];
        if (scenario === 'reconnect' && reads === 1) error = errors.disconnected;
        if (scenario === 'drop' && reads === 2) error = errors.disconnected;
        if (scenario === 'changing' && reads === 2) rows.push(row(6, 'New observation', 0, {}));
        if (nextAlert && reads === 2) rows.push(nextAlert);
        if (scenario === 'silent') return;
        data = [scenario === 'malformed' ? {} : status];
        break;
      case 'config.show':
        if (Object.keys(args).length) error = 'Invalid desktop request';
        if (scenario === 'config-denied') error = errors.denied;
        data = [{
          boot_id: status.boot_id, generation: scenario === 'config-stale' ? '9007199254740992' : generation,
          configured_mode: 'protect', effective_mode: 'audit', enforcement_supported: false, log_level: 'info',
          queue_capacity: 16384, queue_bytes: 25165824, client_buffer_bytes: 2097152, capabilities: status.capabilities
        }];
        break;
      case 'update.status':
        if (Object.keys(args).length) error = 'Invalid desktop request';
        data = [{
          current_version: '0.1.0', latest_version: '0.2.0', update_available: true, verified: true,
          channel: 'stable', checked_at: '2026-12-17T08:30:00Z', error: null
        }];
        break;
      case 'rules.list':
        if (Object.keys(args).length !== 1 || !Number.isInteger(args.offset) || args.offset < 0 || args.offset > 0xffffffff) {
          error = 'Invalid desktop request';
        }
        data = [{
          boot_id: status.boot_id, generation, configured_mode: 'protect', pack: null, pack_refused: false,
          local_skipped: 0, diagnostics: 0, overrides: 0, offset: args.offset, total: 0, next_offset: null, rules: []
        }];
        break;
      case 'alerts.list': {
        if (backlog || retention) {
          window.activityReads.push(args);
          if (['activity-error', 'activity-refresh'].includes(scenario) && window.activityReads.length === 2) error = errors.busy;
        }
        if (scenario === 'alerts-denied') error = errors.denied;
        if (scenario === 'alerts-drop') error = errors.disconnected;
        const start = args.since === undefined ? 0 : rows.findIndex(r => r.body.cursor === args.since) + 1;
        if (args.since !== undefined && !start) error = 'Invalid desktop request';
        data = rows.slice(start, start + args.limit);
        if (scenario === 'activity-cycle' && window.activityReads.length === 3 && data.length) {
          const last = data.at(-1);
          data[data.length - 1] = { ...last, body: { ...last.body, cursor: 'c110' } };
        }
        break;
      }
      case 'alerts.show':
        if (scenario === 'detail-drop') error = errors.disconnected;
        data = rows.filter(r => `${r.body.alert.boot_id}/${r.body.alert.event_id}` === args.id).slice(-1);
        if (!data.length || scenario === 'vanished') error = 'not_found';
        else if (connection && data[0].body.alert.payload.rule_id === 'LNX-C2-0001') {
          data.push({ v: 1, id: '1', type: 'event', body: connection });
        }
        break;
      case 'processes':
        if (scenario === 'unsupported') error = errors.incompatible;
        if (scenario === 'processes-drop') error = errors.disconnected;
        if (scenario === 'processes-timeout') error = 'Request timed out; data may be stale';
        data = [{
          boot_id: status.boot_id, seeding: scenario === 'seeding', incomplete: scenario === 'partial',
          truncated: scenario === 'truncated', processes
        }];
        break;
      default: error = 'invalid';
    }
    const reply = { id, ok: !error, data: error ? [] : data, error };
    setTimeout(() => window.agentReply(JSON.parse(JSON.stringify(reply))), scenario === 'slow' ? 1500 : 30);
  }
  window.webkit = { messageHandlers: { agent: { postMessage } } };
  const label = document.createElement('small');
  label.textContent = 'Fixture';
  document.getElementById('screen-title').after(label);
})();

// Run on a populated, unfiltered list before selecting a detail.
window.checkPagination = async () => {
  'use strict';
  const assert = (ok, why) => { if (!ok) throw new Error(why); };
  const footer = document.querySelector('.page-footer');
  const list = document.querySelector('.page-list');
  assert(footer && list, 'Open a paginated list first');
  const [prev, next] = footer.querySelectorAll('button');
  const jump = footer.querySelector('input');
  const visible = () => [...list.children].filter(row => !row.hidden);
  const settle = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  function check(page) {
    const rows = visible();
    const bounds = footer.getBoundingClientRect();
    const area = list.getBoundingClientRect();
    const available = Math.floor(list.clientHeight / parseFloat(getComputedStyle(list).getPropertyValue('--page-row')));
    const range = footer.querySelector('.page-range').textContent.match(/^(\d+)–(\d+) of (\d+)/);
    assert(range && rows.length && available >= 1, 'No complete row');
    const [, first, last, count] = range.map(Number);
    assert(last - first + 1 === rows.length && rows.length <= available, 'Range disagrees with visible rows');
    assert(prev.disabled === (first === 1) && next.disabled === (last === count), 'Incorrect page boundaries');
    assert(Number(jump.value) === page, 'Page indicator disagrees');
    assert(bounds.height > 0 && bounds.bottom <= innerHeight + 1 && bounds.top >= area.bottom - 1, 'Unreachable pager');
    assert(rows[0].getBoundingClientRect().top >= area.top - 1 &&
      rows.at(-1).getBoundingClientRect().bottom <= area.bottom + 1, 'Clipped row');
    assert(!list.scrollTop && list.scrollHeight <= list.clientHeight + 1, 'List requires vertical scrolling');
    const main = document.getElementById('main');
    assert(!main.scrollTop && main.scrollHeight <= main.clientHeight + 1 && main.scrollWidth <= main.clientWidth + 1,
      'Page requires scrolling');
    return { first, last, count };
  }
  function go(value) {
    jump.value = String(value);
    jump.dispatchEvent(new Event('change'));
  }
  await settle();
  go(1);
  const first = check(1);
  if (next.disabled) return;
  const pages = Math.ceil(first.count / first.last);
  next.click();
  await settle();
  assert(check(2).first === first.last + 1, 'Skipped or repeated rows');
  go(pages);
  assert(check(pages).last === first.count, 'Last row unreachable');
  go(pages + 1);
  check(pages);
  go(1);
  const row = visible().find(node => node.tabIndex === 0);
  assert(row, 'Missing keyboard entry point');
  row.focus();
  row.dispatchEvent(new KeyboardEvent('keydown', { key: 'PageDown', bubbles: true, cancelable: true }));
  check(2);
  assert(visible().includes(document.activeElement), 'Page Down lost row focus');
  document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'PageUp', bubbles: true, cancelable: true }));
  check(1);
  assert(visible().includes(document.activeElement), 'Page Up lost row focus');
};
