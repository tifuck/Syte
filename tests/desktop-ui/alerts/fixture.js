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

document.addEventListener('DOMContentLoaded', () => {
  if (new URLSearchParams(location.search).get('case') !== 'activity-files') return;
  const deliver = window.agentReply;
  const rule_id = 'fim:content-changed';
  const variants = [
    { rule_id: 'ioc:example', category: 'malware', severity: 'high' },
    { rule_id: 'yara:example:sample', category: 'malware', severity: 'high' },
    { rule_id: { str: rule_id, truncated: true } }, { severity: 'low' }, {}
  ];
  const file = { path: '/etc/cron.d/example', id: '12:34', sha256: 'ab'.repeat(32) };
  const object = [{ field: 'file.path', value: file.path }, { field: 'file.id', value: file.id },
    { field: 'fim.previous_sha256', value: 'cd'.repeat(32) }, { field: 'fim.current_sha256', value: file.sha256 }];
  const ts_wall = String(BigInt(Date.now() - 60000) * 1000000n);
  window.agentReply = reply => {
    const rows = reply.data.filter(line => line.type === 'alert');
    for (const { body } of rows) {
      const evt = body.alert;
      const { boot_id, host_id, event_id } = evt;
      const key = { pid: 501, start_ns: '9007199254740993' };
      const proc = event_id === '5' ? { key } : null;
      const ref = { boot_id, event_id: String(10 + Number(event_id)) };
      body.state = { history: [] };
      Object.assign(evt, { ts_wall, proc });
      Object.assign(evt.payload, { rule_id, title: `File observation ${event_id}`, category: 'integrity', severity: 'info' },
        variants[Number(event_id) - 1]);
      Object.assign(evt.payload.evidence, { files: [file], events: [ref] });
      if (evt.payload.rule_id === rule_id) evt.payload.evidence.dedupe = { object };
      if (rows.length === 1) reply.data.push({ v: 1, id: '1', type: 'event', body: {
        ...ref, host_id, ts_wall, kind: 'file.write_close', proc: event_id === '4' ? { key: { pid: 501 } } : proc,
        payload: { path: file.path, id: file.id }
      } });
    }
    deliver(reply);
  };
});

document.addEventListener('DOMContentLoaded', () => {
  const scenario = new URLSearchParams(location.search).get('case');
  const identities = scenario === 'chain-identities';
  if (!identities && scenario !== 'chain-rules') return;
  const deliver = window.agentReply;
  const now = BigInt(Date.now() - 60000) * 1000000n;
  window.agentReply = reply => {
    const rows = reply.data.filter(line => line.type === 'alert');
    for (const { body } of rows) {
      const evt = body.alert;
      const { host_id, boot_id, event_id } = evt;
      evt.ts_wall = String(now);
      if (!identities && event_id === '1') continue;
      const network = !identities && (event_id === '5' || event_id === '2');
      const missing = !identities && event_id === '3';
      const exe = identities ? { hex: '2f746d702fff' } : network ? '/dev/shm/<worker>\u202e' : '/var/tmp/' + 'segment'.repeat(20);
      const key = { pid: 501, start_ns: '9007199254740993' };
      const proc = { key, snapshot: { exe, exe_id: '12:34' } };
      const other = { key: { ...key, start_ns: '9007199254740994' } };
      const actor = !identities && event_id === '2' ? other : { key };
      const remote = { protocol: 'tcp', direction: 'outbound', remote: '[2001:db8::1]:443' };
      const file = { path: missing ? '/etc/cron.d/example' : '/etc/systemd/system/example.service', id: '12:35' };
      const first = { host_id, boot_id, event_id: '10', ts_wall: String(now - 1000000000n), ts_mono_ns: '9007199254740995',
        kind: 'process.exec', proc, payload: { requested_path: '/not-the-executable', argv: ['not-the-executable'] } };
      const last = { host_id, boot_id, event_id: '11', ts_wall: evt.ts_wall, ts_mono_ns: '9007200504740995', proc: actor,
        kind: network ? 'net.connect' : missing ? 'file.write_close' : 'file.rename_to', payload: network ? remote : file };
      evt.proc = actor;
      if (identities) {
        file.path = { hex: '2f6574632f63726f6e2e642fff' };
        if (event_id === '4') evt.proc = other;
        if (event_id === '3') first.host_id = '11234567-89ab-cdef-0123-456789abcdef';
        if (event_id === '2') exe.truncated = true;
        if (event_id === '1') delete file.id;
      }
      evt.ts_mono_ns = last.ts_mono_ns;
      Object.assign(evt.payload, { rule_id: network ? 'LNX-C2-0002' : 'LNX-PERSIST-0005', severity: 'high',
        title: network ? 'Execution and connection attempt observed' : 'Execution and file event observed',
        evidence: { events: [first, last].map(({ boot_id, event_id }) => ({ boot_id, event_id })),
          processes: [actor], connections: network ? [remote] : [], files: network ? [] : [file] } });
      if (rows.length === 1) for (const body of missing ? [last] : [last, first]) {
        reply.data.push({ v: 1, id: '1', type: 'event', body });
      }
    }
    deliver(reply);
  };
});

document.addEventListener('DOMContentLoaded', () => {
  const scenario = new URLSearchParams(location.search).get('case');
  const gaps = scenario === 'chain-fileless-gaps';
  if (!gaps && scenario !== 'chain-fileless') return;
  const deliver = window.agentReply;
  const now = BigInt(Date.now() - 60000) * 1000000n;
  window.agentReply = reply => {
    const rows = reply.data.filter(line => line.type === 'alert');
    for (const { body } of rows) {
      const evt = body.alert;
      const { host_id, boot_id, event_id: id } = evt;
      const source = { host_id, boot_id, ts_wall: String(now), ts_mono_ns: '9007199254740993' };
      Object.assign(evt, source);
      const events = [];
      const evidence = { processes: [], files: [], connections: [] };
      if (!gaps && (id === '1' || id === '2')) {
        const home = id === '1';
        const file = { path: home ? '/home/<user>/.ssh/authorized_keys2' : '/etc/profile.d/example.sh', id: '12:35' };
        evt.proc = null;
        evidence.files.push(file);
        Object.assign(evt.payload, { evidence, rule_id: home ? 'LNX-PERSIST-0007' : 'LNX-PERSIST-0006',
          title: 'Startup or authorization file event', severity: 'medium', confidence: 'low' });
        events.push({ ...source, event_id: '10', kind: home ? 'file.create' : 'file.rename_to', payload: file });
      } else {
        const key = { pid: 501, start_ns: '9007199254740900' };
        const remote = { protocol: 'tcp', direction: 'outbound', remote: '203.0.113.24:443' };
        const snapshot = { exe_id: '12:34', exe: '/memfd:example (deleted)' };
        const first = { ...source, event_id: '10', kind: 'process.exec', proc: { key, snapshot }, payload: { argv: [], fileless: 'memfd' } };
        const last = { ...source, event_id: '11', kind: 'net.connect', proc: { key }, payload: { ...remote } };
        last.ts_mono_ns = String(BigInt(first.ts_mono_ns) + 60000000000n);
        if (gaps) {
          if (id === '5') delete snapshot.exe_id;
          if (id === '4') first.payload.fileless = { str: 'memfd', truncated: true };
          if (id === '3') last.payload.remote = '203.0.113.25:443';
          if (id === '2') first.proc.key = { ...key, start_ns: '9007199254740901' };
          if (id === '1') last.ts_mono_ns = String(BigInt(last.ts_mono_ns) + 1n);
        } else if (id === '4') {
          first.payload.fileless = 'deleted';
          delete snapshot.exe;
        } else if (id === '3') delete first.payload.fileless;
        evt.proc = last.proc;
        evt.ts_mono_ns = last.ts_mono_ns;
        evidence.connections.push(remote);
        Object.assign(evt.payload, { evidence, rule_id: 'LNX-C2-0003',
          title: 'Fileless execution followed by an outbound TCP attempt', severity: 'high' });
        events.push(first, last);
      }
      evidence.events = events.map(({ boot_id, event_id }) => ({ boot_id, event_id }));
      if (rows.length === 1) for (const body of events.reverse()) reply.data.push({ v: 1, id: '1', type: 'event', body });
    }
    deliver(reply);
  };
});

document.addEventListener('DOMContentLoaded', () => {
  const scenario = new URLSearchParams(location.search).get('case');
  const gaps = scenario === 'network-gaps';
  if (!gaps && scenario !== 'network-findings') return;
  const deliver = window.agentReply;
  const ts_wall = String(BigInt(Date.now() - 60000) * 1000000n);
  const key = { pid: 501, start_ns: '9007199254740993' };
  const peer = '203.0.113.24:443';
  const resolver = '[2001:db8::53]:53';
  const list = 'Local:local-example:7';
  const bridge = window.webkit.messageHandlers.agent;
  const send = bridge.postMessage;
  window.networkReads = 0;
  bridge.postMessage = message => {
    const { op, id } = JSON.parse(message);
    if (op !== 'network.list') return send(message);
    window.networkReads++;
    window.agentReply({ id, ok: true, data: [{
      boot_id: '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0', generation: '1', at: '9007200254740993', wall: ts_wall,
      records: [], traffic: [], dns: [], gaps: { cursor_lost: false },
      coverage: { enabled: true, paused: false, udp: true, dns: true, detection: true, accounting: false, history_ms: 0, checks: [] }
    }] });
  };
  window.agentReply = reply => {
    const rows = reply.data.filter(line => line.type === 'alert');
    for (const { body } of rows) {
      const evt = body.alert;
      const { host_id, boot_id, event_id: id } = evt;
      const proc = { key };
      const caller = id === '2' || id === '5' ? null : proc;
      Object.assign(evt, { ts_wall, ts_mono_ns: '9007200254740993', proc: caller });
      body.state = { history: [] };
      const object = [{ field: 'net.netns', value: '7' }];
      const evidence = { events: [], processes: caller ? [caller] : [], connections: [], files: [], dedupe: { object } };
      const add = (name, value) => object.push({ field: `net.${name}`, value });
      function finding(rule, title, severity = 'high') {
        Object.assign(evt.payload, { rule_id: `network:${rule}`, title, severity, category: 'anomaly', confidence: 'medium', evidence });
      }
      if (id === '5') {
        finding('listed-domain', 'DNS question matched an indicator', 'medium');
        add('resolver', gaps ? { str: resolver, truncated: true } : resolver);
        add('qtype', '28');
        add('list', list);
      } else if (id === '4') {
        finding('listed-peer', gaps ? 'UDP receive matched an indicator' : 'UDP send matched an indicator', 'medium');
        evidence.connections.push({ protocol: 'udp', direction: gaps ? 'inbound' : 'outbound', remote: peer });
        add('phase', gaps ? 'udp_receive' : 'udp_send');
        add('endpoint', `udp:${peer}${gaps ? '' : ' connected_socket'}`);
        add('list', `${list} 203.0.113.0/24`);
      } else if (id === '3') {
        finding('exfiltration', '67108864 syscall bytes sent in under 60s; sensitive open, memfd');
        evidence.connections.push({ protocol: 'tcp', direction: 'outbound', remote: peer });
        add('phase', 'transfer');
        add('endpoint', `tcp:${peer}`);
        add('support', 'sensitive open, memfd');
        const exec = { host_id, boot_id, event_id: '10', ts_wall, ts_mono_ns: '9007199254740994',
          kind: 'process.exec', proc: { key, snapshot: { exe: '/tmp/<worker>', exe_id: '12:34' } }, payload: { fileless: 'memfd' } };
        const file = { host_id, boot_id, event_id: '11', ts_wall, ts_mono_ns: '9007199254740995',
          kind: 'file.sensitive_read', proc, payload: { path: '/tmp/report', id: '12:35' } };
        evidence.events = [exec, file].map(({ boot_id, event_id }) => ({ boot_id, event_id }));
        if (gaps) exec.host_id = '11234567-89ab-cdef-0123-456789abcdef';
        if (rows.length === 1) for (const body of [file, exec]) reply.data.push({ v: 1, id: '1', type: 'event', body });
      } else if (id === '2') {
        finding('download', '67108864 observed bytes received; peak of four previous observation minutes: 100', 'low');
        if (!gaps) evidence.connections.push({ protocol: 'tcp', direction: 'outbound', remote: peer });
        add('phase', 'closed');
        add('endpoint', `tcp:${peer}`);
        add('byte_source', 'socket_counter');
      } else if (gaps) {
        finding('dns-tunnel', '10 long mixed DNS labels under one parent in under 60s; listed');
        add('resolver', resolver);
        add('qtype', '1');
        add('support', `listed: ${list}`);
      } else {
        finding('fan-out', '8 new outbound IPs in under 60s; listed');
        evidence.connections.push({ protocol: 'tcp', direction: 'outbound', remote: peer });
        add('phase', 'attempt');
        add('support', `listed: ${list} 203.0.113.0/24`);
      }
    }
    deliver(reply);
  };
});

// Run once from a fresh Overview with an activity or sequence case.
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
  function reads(...cursors) {
    const log = window.activityReads;
    assert(log.length === cursors.length && log.every(({ limit, since }, i) => limit === 100 && since === cursors[i]),
      `Unexpected alerts.list reads: ${JSON.stringify(log)}`);
  }
  if (scenario === 'alert-delivery') return checkAlertDelivery({ get, all, assert, waitFor });
  if (scenario === 'network-findings' || scenario === 'network-gaps') {
    const gaps = scenario === 'network-gaps';
    const { allAlerts } = await Agent.alerts();
    assert(allAlerts.length === 5 && allAlerts.every(row => !row.activity), 'Network findings lost to Activity');
    Desktop.go('alerts');
    const resolver = '[2001:db8::53]:53';
    const peer = '203.0.113.24:443';
    const targets = all('.alert-row').map(node => node.querySelector('.alert-target')?.textContent);
    assert(targets[0] === (gaps ? undefined : `DNS resolver: ${resolver}`) && targets[1] === (gaps ? peer : `Connected socket peer: ${peer}`) &&
      targets[3] === (gaps ? undefined : peer),
      'Queue confused resolver, match key, prefix or observed peer');
    for (const row of allAlerts) {
      Desktop.go('alerts', row.id);
      await waitFor('#alert-content');
      const content = get('#alert-content').textContent;
      const target = get('.alert-object')?.textContent;
      const review = get('.alert-guidance').textContent;
      assert(get('.alert-network button') && !window.networkReads, 'Missing link or implicit network read');
      if (row.rule === 'network:listed-domain') {
        assert(gaps ? !target && content.includes('DNS resolver unavailable') : target === `DNS resolver: ${resolver}`,
          'Assumed an incomplete resolver or labeled it as a listed host');
        assert(content.includes('Local:local-example:7') && content.includes('does not prove an answer or a visit') &&
          content.includes('RequesterUnavailable') && review.includes('not the resolver'), 'Missing DNS uncertainty');
      } else if (row.rule === 'network:listed-peer') {
        assert(target === `${gaps ? 'Observed' : 'Connected socket'} peer: ${peer}` &&
          content.includes(gaps ? 'udp receive' : 'udp send') && content.includes('not the message') !== gaps &&
          content.includes('does not confirm delivery') !== gaps, 'Wrong UDP source or operation');
      } else if (row.rule === 'network:exfiltration') {
        assert(content.includes('lower bound') && review.includes('prove data theft') && content.includes('sensitive open, memfd') &&
          content.includes('PID 501, start 9007199254740993 ns'), 'Missing transfer evidence or caveat');
        const steps = all('#alert-content li');
        assert(steps[0].textContent.includes('/10') && steps[1].textContent.includes('/11') && steps[1].textContent.includes('Sensitive file opened') &&
          steps[0].textContent.includes('Cited event unavailable') === gaps && content.includes('/tmp/<worker>') !== gaps && !get('worker'),
          'Wrong citation order, wrong host or injected markup');
      } else if (row.rule === 'network:download') {
        assert(content.includes('not attributed to a program') && content.includes('CallerUnavailable') &&
          (gaps ? !target && content.includes('No single endpoint confirmed') : target === `Observed peer: ${peer}`), 'Invented caller or peer');
      } else if (gaps) assert(content.includes('does not prove tunneling') && content.includes('may have expired'), 'Inferred DNS tunnel');
      else assert(target === `Observed peer: ${peer}` && content.includes('does not prove contact') && review.includes('not the whole group'), 'Inferred contact or whole group');
    }
    get('.alert-network button').click();
    await waitFor('.net-tabs button[aria-pressed="true"]');
    assert(get('#screen-title').textContent === 'Network' && window.networkReads === 1 &&
      get('.net-tabs button[aria-pressed="true"]').textContent === (gaps ? 'DNS' : 'History'), 'Did not open the right Network tab');
    return;
  }
  const retained = new Map([
    ['activity-backlog', 199], ['activity-cap', 199], ['activity-error', 100], ['activity-cycle', 199],
    ['activity-refresh', 2], ['indicator-outbound', 0], ['indicator-mismatch', 0]
  ]).get(scenario);
  if (retained !== undefined) {
    assert(get('.ov-review') && get('#range').value === '24', 'Use a fresh Overview');
    const capped = scenario === 'activity-cap';
    const failed = scenario === 'activity-error';
    const cycle = scenario === 'activity-cycle';
    const newer = get('#newer');
    const notice = get('#notice-text');
    const busy = 'Partial alert history: Agent busy. Use Load newer alerts to retry.';
    const open = capped || failed || cycle || scenario === 'activity-refresh' ? 0 : 1;
    const incomplete = capped || failed || cycle || scenario === 'activity-backlog';
    assert(get('.ov-review header small').textContent === `${open} open${incomplete ? ' in loaded records' : ''}`,
      'Wrong Overview count or history qualification');
    if (scenario === 'activity-refresh') {
      reads(undefined);
      attention(0);
      Desktop.go('alerts');
      filter('Activity', 2);
      assert(newer.hidden && !document.hidden, 'Use a visible page with a complete initial read');
      // Capture the next scheduled refresh on Alerts without waiting a minute.
      const schedule = window.setTimeout;
      let tick;
      window.setTimeout = (fn, delay, ...args) => {
        if (delay === 60000) tick = fn;
        return schedule(fn, delay, ...args);
      };
      try { await Desktop.refresh(); } finally { window.setTimeout = schedule; }
      reads(undefined, 'c12');
      attention(0);
      selected('All', 0);
      filter('Activity', 2);
      assert(!newer.hidden && !get('#notice').hidden && notice.textContent.includes(busy), 'Lost first-page refresh failure');
      get('#refresh').focus();
      tick();
      await waitFor('#newer[aria-disabled="false"]');
      reads(undefined, 'c12', 'c12');
    } else if (capped || failed || cycle) {
      if (capped) reads(undefined, 'c110', 'c210', 'c310');
      else if (cycle) reads(undefined, 'c110', 'c210');
      else reads(undefined, 'c110');
      attention(0);
      assert(!get('.ov-finding') && !newer.hidden && !get('#notice').hidden, 'Missing partial history or premature alert');
      const warning = cycle ? 'Partial alert history: Invalid response' : failed ? busy : 'History truncated';
      assert(notice.textContent.includes(warning), 'Missing partial read failure or history warning');
      Desktop.go('alerts');
      selected('All', 0);
      filter('Activity', failed ? 100 : 200).click();
      selected('Activity', failed ? 100 : 200);
      if (cycle) assert(get('.alert-row strong').textContent === '/etc/example/file-210', 'Accepted a cyclic page');
      filter('All', 0).click();
      newer.click();
      await waitFor('#newer[aria-disabled="false"]');
      if (capped) reads(undefined, 'c110', 'c210', 'c310', 'c410');
      else if (cycle) reads(undefined, 'c110', 'c210', 'c210', 'c310');
      else reads(undefined, 'c110', 'c110');
    } else {
      if (scenario === 'activity-backlog') reads(undefined, 'c110', 'c210');
      assert(get('.ov-finding')?.textContent.includes('LNX-C2-0001'), 'Missing urgent alert on first load');
      Desktop.go('alerts');
    }
    assert(newer.hidden && !notice.textContent.includes('Partial alert history:'), 'Partial read did not clear');
    attention(1);
    selected('All', 1);
    filter('Open', 1);
    filter('Activity', retained);
    const row = get('.alert-row:not([hidden])');
    const peer = '203.0.113.24:443';
    const title = 'Connection attempt to a listed IP';
    assert(row?.textContent.includes('LNX-C2-0001') && row.textContent.includes(peer) && row.querySelector('strong').textContent === title,
      'Missing outbound indicator attempt in the queue');
    row.click();
    await waitFor('#alert-content');
    if (scenario === 'indicator-mismatch') {
      const inferred = /Attempted destination|Connection attempted/;
      assert(get('.alert-detail h2').textContent === 'IP indicator match' && !inferred.test(get('.alert-detail').textContent),
        'Inferred an attempt from mismatched evidence');
      get('#alert-tab-2').click();
      assert(!inferred.test(get('#alert-content').textContent), 'Inferred an attempt in Timeline');
      return;
    }
    assert(get('.alert-detail h2').textContent === title && get('.alert-object')?.textContent === `Attempted destination: ${peer}`,
      'Missing attempted destination');
    const advice = get('.alert-guidance').textContent;
    const claimsSuccess = /connected to|connection (succeeded|established)|successfully connected/i;
    assert(advice.includes('does not prove contact') && advice.includes('list entry is current') &&
      !claimsSuccess.test(row.textContent + get('.alert-detail').textContent), 'Outbound attempt presented as successful contact');
    get('#alert-tab-2').click();
    const timeline = get('#alert-content').textContent;
    assert(timeline.includes('Connection attempted') && timeline.includes(peer) && !claimsSuccess.test(timeline),
      'Timeline lost the outbound attempt');
    return;
  }
  if (scenario === 'chain-fileless' || scenario === 'chain-fileless-gaps') {
    const gaps = scenario === 'chain-fileless-gaps';
    const { allAlerts } = await Agent.alerts();
    assert(allAlerts.length === 5 && allAlerts.every(row => !row.activity), 'Audit findings lost to Activity');
    Desktop.go('alerts');
    assert(get('.alert-row strong').textContent === 'Fileless execution rule match', 'Queue inferred a chain before reading citations');
    for (const row of allAlerts) {
      Desktop.go('alerts', row.id);
      await waitFor('#alert-content');
      const id = row.body.alert.event_id;
      const advice = get('.alert-guidance').textContent;
      const content = get('#alert-content').textContent;
      if (row.rule !== 'LNX-C2-0003') {
        const home = id === '1';
        assert(content.includes(home ? 'file.create' : 'file.rename_to') && content.includes('File actor unknown') &&
          advice.includes(home ? 'SSH authorization' : 'system shell startup') && advice.includes('does not identify the writer'),
          'Wrong startup guidance or inferred writer');
        continue;
      }
      const linked = !gaps && (id === '5' || id === '4');
      const sequence = get('.alert-sequence');
      assert(sequence.textContent.includes('same process key') === linked && Boolean(sequence.querySelector('.alert-warning')) !== linked &&
        content.includes('Attempted destination') === linked && content.includes('Connection attempted') === linked, `Wrong link for #${id}`);
      assert(!/connected to|connection (succeeded|established)|successfully connected/i.test(content), 'Inferred successful contact');
      if (linked) assert(sequence.textContent.includes(`fileless execution (${id === '5' ? 'memfd' : 'deleted'})`) &&
        sequence.textContent.includes('60000 ms') && advice.includes('does not prove contact'), 'Missing fileless evidence or caveat');
      get('#alert-tab-2').click();
      const steps = all('.alert-sequence li');
      assert(steps[0].textContent.includes('#10') && steps[1].textContent.includes('#11') &&
        steps[1].textContent.includes('Connection attempted') === linked, 'Timeline inferred or reordered events');
    }
    return;
  }
  if (scenario === 'chain-rules' || scenario === 'chain-identities') {
    const identities = scenario === 'chain-identities';
    const { allAlerts } = await Agent.alerts();
    assert(allAlerts.length === 5 && allAlerts.every(row => !row.activity), 'Unexpected Activity classification');
    for (const id of ['5', '4', '3', '2', '1']) {
      Desktop.go('alerts', allAlerts.find(row => row.id.endsWith(`/${id}`)).id);
      await waitFor('#alert-content');
      const summary = get('.alert-sequence');
      if (!identities && id === '1') {
        assert(!summary && get('#alert-content').textContent.includes('No source events cited.'), 'Legacy alert changed');
        continue;
      }
      const content = summary.textContent;
      const advice = get('.alert-guidance').textContent;
      const linked = id === '5' || (!identities && id === '4');
      assert(content.includes('same process key') === linked && content.includes('Time between observations: 1250 ms.') === linked,
        'Missing sequence, wrong clock or spurious PID-only link');
      assert(!content.includes('not-the-executable') && !summary.querySelector('worker'), 'Inferred path or injected markup');
      if (identities || id === '4' || id === '3') {
        assert(content.includes('do not identify the writer or the exact time') && advice.includes('maintenance'), 'Missing file caveat');
      }
      if (identities) {
        assert(content.includes('hex: 2f6574632f63726f6e2e642fff') && content.includes('hex: 2f746d702fff') === (id !== '3'),
          'Missing hex path or wrong-host evidence');
        if (!linked) assert(get('.alert-sequence .alert-warning'), 'Unmarked identity gap');
      } else {
        if (id === '5') assert(content.includes('/dev/shm/<worker>\\u202e') && content.includes('[2001:db8::1]:443') &&
          content.includes('Connection attempted') && advice.includes('may still be on this host') &&
          advice.includes('does not prove contact'), 'Missing attempted endpoint or caveat');
        if (id === '4') assert(content.includes('segment'.repeat(20)) && content.includes('Rename observed') &&
          content.includes('/etc/systemd/system/example.service'), 'Incomplete rename evidence');
        if (id === '3') assert(content.includes('Earlier execution unavailable') && content.includes('Write-close observed') &&
          content.includes('/etc/cron.d/example'), 'Lost final step or reconstructed missing exec');
        if (id === '2') assert(content.includes('cannot be confirmed'), 'Missing process mismatch warning');
      }
      get('#alert-tab-2').click();
      const steps = all('.alert-sequence li');
      const start = !identities && id === '2' ? '9007199254740994' : '9007199254740993';
      assert(steps[0].textContent.includes(id === '3' ? 'Cited event unavailable' : 'Program executed') &&
        steps[1].textContent.includes(`PID 501, start ${start} ns`) && steps[1].textContent.includes('#11'), 'Citation order or process key');
      get('#alert-tab-3').click();
      const picker = get('#alert-content select');
      assert(picker.options.length === (id === '3' ? 2 : 3), 'Invented or dropped raw evidence');
      for (const [index, event] of (id === '3' ? [id, '11'] : [id, '10', '11']).entries()) {
        picker.selectedIndex = index;
        picker.dispatchEvent(new Event('change'));
        const raw = JSON.parse(get('#alert-content pre').textContent);
        assert(raw.event_id === event && (event !== '10' || raw.payload.requested_path === '/not-the-executable'), 'Wrong raw document');
      }
    }
    return;
  }
  if (scenario === 'activity-files') {
    const { allAlerts } = await Agent.alerts();
    assert(allAlerts.length === 5 && allAlerts.every(row => row.activity === row.id.endsWith('/5')), 'Wrong integrity classification');
    attention(4);
    Desktop.go('alerts');
    selected('All', 4);
    filter('Activity', 1).click();
    assert(get('.alert-row .alert-state').textContent === 'Integrity', 'Missing integrity activity label');
    get('.alert-row').click();
    await waitFor('#alert-content');
    const fact = name => all('#alert-content dt').find(dt => dt.textContent === name)?.nextElementSibling.textContent;
    assert(!get('.alert-ack') && get('#alert-content').textContent.includes('Integrity activity'), 'Activity offered review');
    assert(fact('Previous SHA-256') === 'cd'.repeat(32) && fact('Current SHA-256') === 'ab'.repeat(32) &&
      fact('Current file ID') === '12:34', 'Mixed up file evidence');
    assert(get('#alert-content').textContent.includes('File actor: PID 501, start 9007199254740993 ns'), 'Lost file actor lifetime');
    for (const [id, advice] of [['4', 'Content changed'], ['2', 'YARA rule'], ['1', 'indicator list']]) {
      Desktop.go('alerts', allAlerts.find(row => row.id.endsWith(`/${id}`)).id);
      await waitFor('#alert-content');
      assert(get('.alert-guidance').textContent.includes(advice) && get('#alert-content').textContent.includes('File actor unknown'),
        `Missing guidance or inferred actor for #${id}`);
      get('.alert-branch').click();
      assert(fact('SHA-256') === 'ab'.repeat(32) && fact('File ID') === '12:34', 'Missing file inspector evidence');
    }
    return;
  }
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
  assert(get('.ov-review header small').textContent === `${open} open${retention ? ' in loaded records' : ''}`, 'Wrong Overview open count');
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
    // The Overview and the independent Agent.alerts() check both stop at the mixed page.
    reads(undefined, undefined);
    filter('Activity', 98);
    attention(1);
    assert(!newer.hidden && !get('#notice').hidden, 'Missing Load newer alerts');
    newer.click();
    await waitFor('#newer[aria-disabled="false"]');
    reads(undefined, undefined, 'c108', 'c208');
    filter('Activity', 198);
    attention(1);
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

// Run checkActivity() on a fresh ?case=alert-delivery. Only the channel is
// synthetic: navigation, paging, status validation and lookup are the real UI.
async function checkAlertDelivery(helpers) {
  'use strict';
  const { get, all, assert, waitFor } = helpers;
  const ts_wall = String(BigInt(Date.now() - 1000) * 1000000n);
  Desktop.go('alerts');
  const bridge = window.webkit.messageHandlers.agent;
  const send = bridge.postMessage;
  const host = '11234567-89ab-cdef-0123-456789abcdef';
  const boot = '2f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
  const prior = '1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
  const max = '18446744073709551615';
  const target = `${prior}/${max}`;
  const generation = '9007199254740993';
  const status = { boot_id: boot, host_id: host, uptime_ns: generation, agent_version: '0.1.0', schema_version: 1,
    pipeline: [{ name: 'config.reloads', value: generation }], sensors: [], capabilities: [],
    health_problems: ['coverage unknown (not reported)'] };
  const config = { boot_id: boot, generation, configured_mode: 'off', effective_mode: 'off', enforcement_supported: false,
    log_level: 'info', queue_capacity: 16384, queue_bytes: 25165824, client_buffer_bytes: 2097152, capabilities: [] };
  const cursor = n => n ? `page:${n}`.padEnd(128, '!') : undefined;
  const lists = [];
  const lookups = [];
  const count = () => all('.alert-row').length;
  const partial = () => !get('#newer').hidden;
  const notice = () => get('#notice-text').textContent;
  let end = 658; // 401 Activity records followed by 257 alerts.
  let fault, release, statusReads;
  function line(n) {
    const activity = fault !== 'long-cycle' && n <= 401;
    const alert = { host_id: status.host_id, boot_id: n === 402 ? prior : status.boot_id,
      event_id: n === 402 ? max : String(n), ts_wall,
      kind: 'alert.raise', proc: null, payload: { rule_id: activity ? 'fim:content-changed' : 'TEST-1',
        category: activity ? 'integrity' : 'behavior', severity: activity ? 'info' : 'high',
        confidence: 'medium', count: 1, title: `Record ${n}`, evidence: { events: [] } } };
    return { v: 1, id: '1', type: 'alert', body: { cursor: cursor(n), alert, state: {} } };
  }
  bridge.postMessage = message => {
    const { id, op, args } = JSON.parse(message);
    let error;
    let data;
    if (op === 'status') {
      const trailing = ++statusReads > 1;
      if (fault === 'disconnect' || (trailing && fault === 'config-offline')) error = 'Agent is not running';
      const restarted = fault === 'missing-restart' || (trailing && fault === 'config-restart');
      data = [restarted ? { ...status, boot_id: prior } : status];
    } else if (op === 'config.show') {
      if (fault?.startsWith('config-')) error = 'Permission denied on the agent socket';
      data = [config];
    } else if (op === 'alerts.list') {
      lists.push(args);
      const start = args.since ? parseInt(args.since.slice(5), 10) : 0;
      if (args.since !== cursor(start)) error = 'Invalid desktop request';
      data = fault === 'long-cycle' ? Array.from({ length: args.limit }, (_, i) => line((start + i) % 500 + 1)) :
        Array.from({ length: Math.min(args.limit, end - start) }, (_, i) => line(start + i + 1));
      if (fault === 'refused') error = 'Agent refused the request or the data is unavailable';
      if (fault === 'cycle') data.at(-1).body.cursor = cursor(1);
      if (fault === 'stall') data.at(-1).body.cursor = args.since;
      if (fault === 'foreign') data.at(-1).body.alert.host_id = prior;
      if (fault === 'interrupted') error = 'Agent ended the response early; records may be missing';
      if ((fault === 'large' && args.limit > 25) || fault === 'single') error = 'Response too large; request fewer records';
    } else if (op === 'alerts.show') {
      lookups.push(args.id);
      data = [line(402)];
      if (fault === 'pruned' || fault === 'missing-restart') error = 'Not found';
      if (fault === 'large-detail') error = 'Response too large; request fewer records';
      if (fault === 'refused') error = 'Agent refused the request or the data is unavailable';
      if (fault === 'foreign' || fault === 'late') data[0].body.alert.host_id = prior;
      if (fault === 'late') {
        release = () => window.agentReply({ id, ok: true, data });
        return;
      }
      if (fault === 'wrong') data[0].body.alert.event_id = '42';
      if (fault === 'restart') status.uptime_ns = '9007199254740992';
    } else return send(message);
    queueMicrotask(() => window.agentReply({ id, ok: !error, error, data: structuredClone(data) }));
  };
  async function refresh(problem, ...requests) {
    fault = problem;
    statusReads = 0;
    const before = lists.length;
    await Desktop.refresh();
    const sent = lists.slice(before);
    assert(sent.length === requests.length && requests.every(([n, size = 100], i) =>
      sent[i].limit === size && sent[i].since === cursor(n)), `Incorrect retry for ${problem}: ${JSON.stringify(sent)}`);
  }
  const key = (node, key, ctrlKey = false) => node.dispatchEvent(new KeyboardEvent('keydown',
    { key, ctrlKey, bubbles: true, cancelable: true }));
  const type = value => {
    const input = get('#commands');
    input.value = value;
    input.dispatchEvent(new Event('input'));
    return input;
  };
  async function lookup(problem, title) {
    fault = problem;
    key(document, 'k', true);
    const input = type(target);
    assert(get('[data-result]')?.dataset.result === target, 'Missing exact-ID lookup');
    key(input, 'Enter');
    await waitFor(title ? '.alert-body .alert-warning' : '#alert-content');
    assert(lookups.at(-1) === target && !get('.alert-ack'), 'Looked up another ID or offered review outside the list');
    if (title) {
      assert(get('.alert-warning').textContent === title && !get('#alert-content'), `Displayed a ${problem} lookup`);
    } else {
      assert(get('.alert-identity code').textContent === target && get('.alert-detail h2').textContent === 'Record 402' &&
        get('.alert-warning').textContent.includes('outside') && document.activeElement === get('.alert-back'), 'Wrong retained detail');
    }
    const message = get('.alert-body').textContent;
    key(document, 'Escape');
    assert(!get('.alert-detail') && document.activeElement.matches('.alert-row'), 'Lost keyboard return from detail');
    return message;
  }
  try {
    for (const invalid of [{ cursor: cursor(1) + '!' }, { cursor: 'two words' }, { pageSize: 101 }, { pageSize: 0 }]) {
      const error = await Agent.alerts(invalid).then(() => null, error => error);
      assert(error?.title === 'Invalid request' && !lists.length, 'Sent a bad cursor or page size');
    }
    await refresh(null, [0], [100], [200], [300]);
    assert(partial() && !count() && get('#sections .badge').hidden && get('#effective').textContent === 'Default: Off',
      'Activity created attention, completed early or off was misreported');
    await refresh('cycle', [400]);
    assert(partial() && !count() && notice().includes('cursor stalled'), 'Accepted an evicted cursor from the previous refresh');
    await refresh(null, [400]);
    assert(count() === 99 && partial(), 'Missing first alert batch');
    await refresh('interrupted', [500]);
    assert(count() === 99 && partial() && notice().includes('Incomplete read'), 'Committed a failed delivery');
    await refresh('disconnect');
    assert(!count() && get('#connection').textContent === 'Disconnected', 'Disconnected history still visible');
    await refresh(null, [500]);
    assert(count() === 199 && partial(), 'Reconnect lost the last accepted page');
    await refresh(null, [600]);
    assert(count() === 200 && !partial() && notice().includes('History truncated') &&
      !all('.alert-row strong').some(row => row.textContent === 'Record 402'), 'Did not evict the retained target');
    key(document, 'k', true);
    for (const bad of [target.toUpperCase(), `${prior}/07`, `${prior}/18446744073709551616`, `${target}/1`, ` ${target}`]) {
      key(type(bad), 'Enter');
      const error = await Agent.show(bad).then(() => null, error => error);
      assert(error?.title === 'Invalid request' && get('#overlay').open && !get('[data-result]') && !lookups.length,
        'Invalid ID triggered a lookup');
    }
    key(get('#commands'), 'Escape');
    await lookup(null);
    assert(count() === 200 && !partial() && get('#range').value === '24', 'Lookup moved the window or range');
    assert((await lookup('pruned', 'Not found')).includes('pruned'), 'Pruned alert not explained');
    const refused = await lookup('refused', 'Read unavailable');
    assert(refused.includes('refused') && !refused.includes('pruned'), 'Refusal was reported as confirmed pruning');
    const before = lookups.length;
    const oversized = await lookup('large-detail', 'Response too large');
    assert(oversized.includes('evidence exceed') && lookups.length === before + 1, 'Retried or hid an oversized alert detail');
    await lookup('wrong', 'Invalid response');
    fault = 'late';
    const pending = Desktop.show(target).then(() => null, error => error);
    Desktop.go('alerts');
    release();
    assert((await pending)?.title === 'Stale snapshot' && (await Desktop.config()).boot_id === boot,
      'Late lookup was accepted or invalidated the replacement view');
    await lookup('foreign', 'Stale snapshot');
    end = 688;
    await refresh('large', [658], [658, 25]);
    assert(partial() && get('.alert-row strong').textContent === 'Record 683', 'Reduced full page treated as complete');
    await refresh(null, [683, 25]);
    assert(!partial() && get('.alert-row strong').textContent === 'Record 688', 'Lost reduced-page continuation');
    end++;
    const schedule = window.setTimeout;
    let tick;
    window.setTimeout = (fn, delay, ...args) => {
      if (delay === 60000) tick = fn;
      return schedule(fn, delay, ...args);
    };
    try { await refresh('single', [688], [688, 25], [688, 6], [688, 1]); } finally { window.setTimeout = schedule; }
    assert(partial() && notice().includes('Unreadable alert') && notice().includes('single record'), 'Silently skipped an unreadable row');
    const attempts = lists.length;
    get('#refresh').focus();
    tick();
    await waitFor('#newer[aria-disabled="false"]');
    assert(lists.length === attempts && partial() && notice().includes('Unreadable alert'), 'Automatic retry loop on broken record');
    await refresh('stall', [688, 1]);
    assert(partial() && notice().includes('cursor stalled'), 'Accepted a non-advancing page');
    await refresh('foreign', [688, 1]);
    assert(partial() && notice().includes('Stale snapshot'), 'Accepted a different host');
    config.boot_id = prior;
    await refresh(null, [688, 1]);
    assert(partial() && get('.alert-row strong').textContent === 'Record 688', 'Committed a read across a restart');
    config.boot_id = boot;
    await refresh(null, [688, 1]);
    await refresh(null, [689, 1]);
    assert(!partial() && get('.alert-row strong').textContent === 'Record 689', 'Did not resume the blocked record');
    end++;
    for (const [problem, reason] of [['config-restart', 'Stale snapshot'], ['config-offline', 'Disconnected']]) {
      await refresh(problem, [689]);
      assert(statusReads === 2 && partial() && notice().includes(`Partial alert history: ${reason}`) &&
        get('.alert-row strong').textContent === 'Record 689', 'Accepted changes without confirming the trailing boot');
    }
    await refresh('config-denied', [689]);
    assert(statusReads === 2 && !partial() && get('.alert-row strong').textContent === 'Record 690',
      'A confirmed same-run page was lost when config was unavailable');
    await refresh(null, [690]);
    const missing = await lookup('missing-restart', 'Stale snapshot');
    assert(statusReads === 2 && !missing.includes('pruned'), 'Reported a missing alert across an agent restart');
    await refresh(null, [690]);
    await lookup('restart', 'Stale snapshot');
    end = 1;
    await refresh(null, [0]);
    assert(!count() && notice().includes('Host or agent changed'), 'Uptime rollback kept the old window');
    status.boot_id = config.boot_id = prior;
    await refresh(null, [0]);
    status.host_id = boot;
    await refresh('single', [0], [0, 25], [0, 6], [0, 1]);
    assert(notice().includes('Unreadable alert') && get('.alert-error'), 'Initial failure reported as an empty list');
    await refresh(null, [0, 1], [1, 1]);
    await refresh('refused', [1]);
    assert(partial() && notice().includes('saved alert cursor'), 'Refused cursor did not explain the potential gap');
    fault = null;
    key(document, 'k', true);
    key(type('Read alerts from start'), 'Enter');
    await waitFor('#newer[aria-disabled="false"]');
    assert(!partial() && notice().includes('Alert history reset') && lists.at(-1).since === undefined,
      'Explicit reset did not restart from the earliest retained record');
    // Five full pages per lap, one page per refresh. Every repeated cursor
    // has left both the last 400 positions and the 200-record window.
    status.boot_id = config.boot_id = host;
    let start = 0;
    for (let page = 0; page < 16; page++) {
      await refresh('long-cycle', [start]);
      if (notice().includes('cursor stalled')) {
        assert(page >= 5, 'Stopped before the first repeated page');
        break;
      }
      start = start % 500 + 100;
    }
    assert(partial() && notice().includes('cursor stalled') && start > 0 &&
      get('.alert-row strong').textContent === `Record ${start}`, 'Long cycle advanced through a repeated checkpoint');
    await refresh('long-cycle', [start]);
    assert(partial() && notice().includes('cursor stalled'), 'Manual retry forgot the cycle checkpoint');
    fault = null;
    const monitor = { udp_monitor: false, dns_queries: false, scan_downloads: false, watch_user_persistence: false };
    const evidence = { name: 'udp_monitor', state: 'restart_required', reason: 'still_off', required: false };
    const coverage = { generation, requested: { ...monitor, udp_monitor: true }, running: monitor,
      checks: { items: [evidence], truncated: true },
      delivery: { degraded: true, episodes: '1', losses: max, retries: '0', last_write_age_s: 0xffffffff, over_budget: false },
      last_scan: { boot_id: prior, generation, files: 1, matched: 1, clean: 0, skipped: 0, timed_out: 0,
        ioc_hashes: '1', yara_rules: '0', bytes: max, elapsed_ns: '1', stopped: null, complete: false,
        findings_queued: 0, findings_dropped: 1 } };
    status.coverage = coverage;
    status.health_problems = Array(133).fill('coverage unknown (truncated evidence)');
    const sample = await Agent.status();
    assert(sample.coverage.delivery.losses === max && sample.coverage.checks.truncated &&
      sample.coverage.last_scan.findings_dropped === 1, 'Lost coverage or delivery precision');
    const mismatch = { ...sample, coverage: { ...coverage, generation: '9007199254740992' } };
    const stale = await Agent.config(mismatch).then(() => null, error => error);
    assert(stale?.title === 'Stale snapshot', 'Accepted settings from another coverage generation');
    status.health_problems.push('extra');
    const excessive = await Agent.status().then(() => null, error => error);
    assert(excessive?.title === 'Invalid response', 'Accepted an overlong health summary');
    status.health_problems.pop();
    for (const bad of [{ generation: '01' }, { checks: Array(65).fill(evidence) },
      { checks: [{ ...evidence, state: 'healthy' }] }, { requested: { ...monitor, udp_monitor: 1 } },
      { checks: [{ ...evidence, last_success_age_s: null }] },
      { checks: [{ ...evidence, last_success_age_s: '1' }] }, { checks: [{ ...evidence, last_success_age_s: 4294967296 }] },
      { delivery: { ...coverage.delivery, retries: 1 } }, { delivery: { ...coverage.delivery, last_write_age_s: 4294967296 } },
      { last_scan: { ...coverage.last_scan, files: 2 } }, { last_scan: { ...coverage.last_scan, findings_dropped: -1 } }]) {
      status.coverage = { ...coverage, ...bad };
      const error = await Agent.status().then(() => null, error => error);
      assert(error?.title === 'Invalid response', 'Accepted malformed coverage');
    }
  } finally {
    bridge.postMessage = send;
  }
}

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
