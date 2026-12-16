// Browser-only synthetic CLI replies. This file must never enter the native document.
(() => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case') || 'populated';
  const now = Date.parse('2026-01-10T14:00:00Z');
  Date.now = () => now;
  const timestamp = minutes => String(BigInt(now - minutes * 60000) * 1000000n);
  const status = {
    agent_version: '0.1.0', schema_version: 1, uptime_ns: '273600000000000',
    host_id: '01234567-89ab-cdef-0123-456789abcdef', boot_id: '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0',
    sensors: [{ name: 'process', seen: '25', filtered: '2', sent: '22', dropped: '1' }],
    pipeline: [{ name: 'queue.engine.dropped', value: '0' }],
    capabilities: [{ name: 'btf', available: true }, { name: 'bpf_lsm', available: false }]
  };
  if (scenario === 'truncated') status.sensors = { items: status.sensors, truncated: true };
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
  if (scenario === 'partial') rows = Array.from({ length: 100 }, (_, i) => row(i + 1, `Test record ${i + 1}`, 100 - i, {}));
  if (scenario === 'long') rows.push(row(6, { str: '<tag> 東京 / ' + 'longsegment'.repeat(18), truncated: true }, 1, {}));
  const processes = Array.from({ length: scenario === 'empty' ? 0 : 48 }, (_, i) => ({
    key: { pid: 501 + i, start_ns: String(i + 1) },
    parent: i ? { pid: 501, start_ns: '1' } : null,
    name: i ? `worker-${i}` : 'example',
    exe: scenario === 'long' ? { str: '/opt/' + 'example/'.repeat(22), truncated: true } : '/opt/example/worker',
    uid: '1000', tty: null, has_tty: false, observed_ns: String(100 + i)
  })).reverse();
  const errors = {
    disconnected: 'disconnected', denied: 'permission_denied', busy: 'busy', incompatible: 'incompatible', timeout: 'timeout'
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
        if (scenario === 'reconnect' && reads === 1) error = 'disconnected';
        if (scenario === 'drop' && reads === 2) error = 'disconnected';
        if (scenario === 'silent') return;
        data = [scenario === 'malformed' ? {} : status];
        break;
      case 'alerts.list':
        if (scenario === 'alerts-denied') error = 'permission_denied';
        data = rows.slice(0, args.limit);
        break;
      case 'alerts.show':
        data = rows.filter(r => `${r.body.alert.boot_id}/${r.body.alert.event_id}` === args.id);
        if (!data.length || scenario === 'vanished') error = 'not_found';
        break;
      case 'processes':
        if (scenario === 'unsupported') error = 'Installed antimalware-ctl does not support this request';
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
