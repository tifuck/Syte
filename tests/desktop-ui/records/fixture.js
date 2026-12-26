// Browser-only typed actions.list and allowlist.list replies. Isolated only;
// never include in the product build. Load after ../fixture.js in the same
// script hash so the shared status and alert replies stay in use.
document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case') || '';
  if (scenario === 'records-missing') {
    const { actions, allowlist, ...shell } = window.Desktop;
    window.Desktop = Object.freeze(shell);
    return;
  }
  let boot_id = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
  const otherBoot = '12345678-1234-1234-1234-123456789abc';
  let reboot = false;
  const status = window.Agent.status;
  const baseConfig = window.Agent.config;
  window.Agent = Object.freeze({ ...window.Agent, status: async () => {
    const current = await status();
    if (scenario === 'records-reboot' && reboot) current.boot_id = boot_id = otherBoot;
    return current;
  }, config: async current => {
    if (!baseConfig) return undefined;
    const body = await baseConfig({ ...current, boot_id: '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0' });
    return { ...body, boot_id: current.boot_id };
  } });

  const base = Date.now();
  const at = minutes => String(BigInt(base - minutes * 60000) * 1000000n);
  let clock = base;
  if (scenario === 'records-clock') Date.now = () => clock;

  const alert = () => ({ boot_id: '12345678-1234-1234-1234-123456789abc', event_id: '5' });
  const actions = () => [
    { seq: '9007199254740995', at: at(5), action: scenario === 'records-gap' ? 'suspend' : 'quarantine',
      actor: 'operator', outcome: scenario === 'records-invalid' ? 'done' : 'refused',
      dry_run: true, alert: alert(), allowlist: null },
    { seq: '9007199254740994', at: at(3), action: 'alert.reopen', actor: 'agent', outcome: 'ok',
      dry_run: false, alert: alert(), allowlist: null },
    { seq: '9007199254740993', at: at(8), action: 'allowlist.add', actor: 'operator', outcome: 'ok',
      dry_run: false, alert: null, allowlist: { id: '24', scope: 'path' } },
    { seq: '9007199254740992', at: at(9), action: 'quarantine', actor: 'rule', outcome: 'simulated',
      dry_run: true, alert: null, allowlist: null },
    { seq: '77', at: at(10), action: 'quarantine', actor: 'rule', outcome: 'failed',
      dry_run: false, alert: null, allowlist: null },
    { seq: '72', at: at(12), action: 'block_ip', actor: 'operator', outcome: 'done',
      dry_run: false, alert: null, allowlist: null }
  ];
  const entries = () => [
    { id: '24', scope: 'path', value: '/opt/example/worker', rule: 'TEST-5', expires: at(-60),
      added: at(8), added_by: { id: '1000' }, reason: 'Scheduled fixture job' },
    { id: '21', scope: 'lineage', value: '/opt/example/parent\0/opt/example/child', rule: null,
      expires: at(-2), added: at(20), added_by: {}, reason: 'Review this chain' },
    { id: '15', scope: 'rule', value: 'TEST-9', rule: null, expires: null,
      added: at(60), added_by: { id: '0', name: 'root' }, reason: 'Fixture allow rule' },
    { id: '13', scope: 'hash', value: 'af'.repeat(32), rule: null, expires: at(-2),
      added: at(80), added_by: { id: '1000' }, reason: 'Known fixture installer' },
    { id: '12', scope: 'user', value: '1100', rule: null, expires: at(-3),
      added: at(100), added_by: { id: '1000' }, reason: 'Fixture service account' }
  ];
  let actionRows = actions();
  let entryRows = entries();
  if (scenario.startsWith('records-preexec')) {
    const row = actionRows[2];
    Object.assign(row, { action: 'block_exec', actor: 'rule', outcome: 'pending', allowlist: null });
    if (scenario === 'records-preexec-actor') row.actor = 'agent';
    if (scenario === 'records-preexec-preview') row.dry_run = true;
    if (scenario === 'records-preexec-alert') row.alert = alert();
    if (scenario === 'records-preexec-allowlist') row.allowlist = { id: '1', scope: 'hash' };
    if (scenario === 'records-preexec-action') row.action = 'block_ip';
  }
  if (scenario.startsWith('records-manual')) {
    actionRows = [
      ['quarantine', 'pending', false], ['restore', 'done', false], ['kill_tree', 'failed', true],
      ['suspend_tree', 'simulated', true], ['resume', 'refused', false], ['block_ip', 'failed', false],
      ['unblock', 'refused', true], ['suspend', 'done', false], ['kill', 'simulated', true]
    ].map(([name, outcome, dry_run], i) => ({
      seq: String(90 - i), at: at(i), action: `manual.${name}`, actor: 'operator', outcome, dry_run,
      alert: alert(), allowlist: null
    }));
    const row = actionRows[2];
    if (scenario === 'records-manual-name') row.action = 'manual.block_exec';
    if (scenario === 'records-manual-actor') row.actor = 'rule';
    if (scenario === 'records-manual-alert') row.alert = null;
    if (scenario === 'records-manual-allowlist') row.allowlist = { id: '1', scope: 'path' };
    if (scenario === 'records-manual-extra') row.target = 'private';
    if (scenario === 'records-manual-outcome') row.outcome = 'unknown';
    if (scenario === 'records-manual-preview') row.outcome = 'pending';
    if (scenario === 'records-manual-live') actionRows[0].outcome = 'simulated';
    if (scenario === 'records-manual-legacy') actionRows[0].action = 'quarantine';
  }
  if (scenario === 'records-long') {
    entryRows[0].value = { str: '/opt/<tag>/' + '東京'.repeat(200), truncated: true };
    entryRows[0].reason = '<b>Not markup</b> \u202e Example';
    entryRows[0].added_by = { id: '1000', name: { hex: 'fffe' } };
    entryRows[0].rule = { str: '<rule>\u00e9', truncated: true };
  }
  if (scenario === 'records-clock') {
    // Each read advances the visible clock by 61 s: older read at +122 s.
    entryRows[3].expires = String(BigInt(base + 90000) * 1000000n);
    entryRows[4].expires = String(BigInt(base + 150000) * 1000000n);
  }
  if (scenario === 'records-action-extra') actionRows[0].target = '/opt/example/worker';
  if (scenario === 'records-empty-value') entryRows[0].value = '';
  if (scenario === 'records-empty') { actionRows = []; entryRows = []; }

  const maxKey = '9223372036854775807';
  const overflow = '9223372036854775808';
  const maxUnsigned = '18446744073709551615';
  if (scenario === 'records-bounds') {
    actionRows = [{ ...actionRows[0], seq: maxKey, at: maxUnsigned,
      alert: { ...alert(), event_id: maxUnsigned } }, { ...actionRows[2], seq: '1' }];
    entryRows = [{ ...entryRows[0], id: maxKey, added: maxUnsigned, expires: null }, { ...entryRows[2], id: '1' }];
  }
  if (scenario === 'records-overflow') actionRows[0].seq = entryRows[0].id = overflow;
  if (scenario === 'records-zero') actionRows[0].seq = entryRows[0].id = '0';
  if (scenario === 'records-last') actionRows[2].seq = entryRows[2].id = '1';
  if (scenario === 'records-reference') actionRows[0].allowlist = { id: overflow, scope: 'path' };

  let clockReads = 0;
  function provider(field, key, original) {
    let calls = 0;
    return async ({ before }) => {
      calls++;
      if (scenario === 'records-slow') await new Promise(resolve => setTimeout(resolve, 1500));
      if (scenario === 'records-denied' || (scenario === 'records-drop' && before)) {
        throw new Error('Permission denied on the agent socket');
      }
      if (scenario === 'records-retry' && calls === 1) throw new Error('Agent timed out');
      if (scenario === 'records-clock') {
        clockReads++;
        clock = base + clockReads * 61000;
        if (field === 'entries' && clockReads === 3) {
          const target = original.find(row => row.id === '12');
          if (target) target.reason = 'Updated fixture reason';
        }
        if (clockReads === 4) {
          const index = original.findIndex(row => row[key] === (field === 'entries' ? '12' : '77'));
          if (index >= 0) original.splice(index, 1);
        }
      }
      let start = 0;
      if (before !== undefined) {
        const index = original.findIndex(r => r[key] === before);
        if (index < 0) throw new Error('Invalid desktop request');
        start = index + 1;
        if (scenario === 'records-reboot') reboot = true;
      }
      const single = ['records-bounds', 'records-overflow'].includes(scenario);
      const size = single ? 1 : 3;
      const rows = original.slice(start, start + size);
      let next = start + rows.length < original.length ? rows.at(-1)[key] : null;
      if (scenario === 'records-cursor' && !before) next = '1';
      if (scenario === 'records-last' && rows.at(-1)?.[key] === '1') next = '1';
      const body = {
        boot_id: scenario === 'records-stale' ? otherBoot : boot_id,
        next_before: next, [field]: rows
      };
      if (scenario === 'records-extra') body.total = rows.length;
      return body;
    };
  }
  const reads = {
    'actions.list': provider('actions', 'seq', actionRows),
    'allowlist.list': provider('entries', 'id', entryRows)
  };
  const bridge = window.webkit.messageHandlers.agent;
  const post = bridge.postMessage;
  bridge.postMessage = message => {
    const request = JSON.parse(message);
    if (!Object.hasOwn(reads, request.op)) return post.call(bridge, message);
    return reads[request.op](request.args).then(
      body => window.agentReply({ id: request.id, ok: true, data: [JSON.parse(JSON.stringify(body))], error: null }),
      error => window.agentReply({ id: request.id, ok: false, data: [], error: error.message }));
  };
});
