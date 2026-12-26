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
