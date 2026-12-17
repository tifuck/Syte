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
