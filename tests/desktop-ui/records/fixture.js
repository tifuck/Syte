// Isolated only: load after 02-shell.js alongside the shared Fixture label and clock.
(() => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  if (scenario === 'records-missing') {
    const { actions, allowlist, ...shell } = window.Desktop;
    window.Desktop = Object.freeze(shell);
    return;
  }
  let boot_id = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
  const otherBoot = '12345678-1234-1234-1234-123456789abc';
  let reboot = false;
  if (scenario === 'records-reboot') {
    const { status } = window.Agent;
    window.Agent = Object.freeze({ ...window.Agent, status: async () => {
      const current = await status();
      if (reboot) boot_id = otherBoot;
      return { ...current, boot_id };
    } });
  }
  const at = minutes => String(BigInt(Date.now() - minutes * 60000) * 1000000n);
  const alert = { boot_id, event_id: '5' };
  const allowlist = { id: '24', scope: 'path' };
  const actions = [
    { seq: '9007199254740995', at: at(5), action: 'quarantine', actor_kind: 'operator', outcome: 'refused', dry_run: true, alert },
    { seq: '9007199254740994', at: at(3), action: 'alert.reopen', actor_kind: 'agent', outcome: 'ok', dry_run: false, alert },
    { seq: '9007199254740993', at: at(8), action: 'allowlist.add', actor_kind: 'operator', outcome: 'ok', dry_run: false, allowlist },
    { seq: '9007199254740992', at: at(9), action: 'quarantine', actor_kind: 'rule', outcome: 'simulated', dry_run: true },
    { seq: '77', at: at(10), action: 'quarantine', actor_kind: 'rule', outcome: 'failed', dry_run: false },
    { seq: '72', at: at(12), action: 'block_ip', actor_kind: 'operator', outcome: 'done', dry_run: false }
  ];
  const entries = [
    { ...allowlist, value: '/opt/example/worker', rule: 'TEST-5', reason: 'Scheduled fixture job',
      added_by: { id: '1000' }, added: at(8), expires: at(-60) },
    { id: '21', scope: 'lineage', value: '/opt/example/parent\0/opt/example/child', rule: null,
      reason: 'Review this chain', added_by: {}, added: at(20), expires: at(1) },
    { id: '15', scope: 'rule', value: 'TEST-9', rule: null, added: at(60), expires: null },
    { id: '13', scope: 'hash', value: 'af'.repeat(32), added: at(80) },
    { id: '12', scope: 'user', value: '1100', added: at(100), expires: null }
  ];
  if (scenario === 'records-long') {
    entries[0].value = { str: '/opt/<tag>/' + '東京'.repeat(200), truncated: true };
    entries[0].reason = '<b>Not markup</b> \u202e Example';
    entries[0].added_by.name = { hex: 'fffe' };
  }
  if (scenario === 'records-gap') {
    actions[0] = { ...actions[0], action: 'suspend' };
  }
  if (scenario === 'records-invalid') actions[0].outcome = 'done';

  const maxKey = '9223372036854775807';
  const overflow = '9223372036854775808';
  const maxUnsigned = '18446744073709551615';
  if (scenario === 'records-bounds') {
    actions[0].at = entries[0].added = alert.event_id = maxUnsigned;
    entries[0].expires = null;
    allowlist.id = maxKey;
  }
  if (scenario === 'records-reference') allowlist.id = overflow;
  let clock = Date.now();
  if (scenario === 'records-clock') {
    Date.now = () => clock;
    entries[3].expires = at(-1);
    entries[4].expires = at(-2);
  }

  function provider(field, key, rows) {
    let reads = 0;
    let olderReads = 0;
    if (scenario === 'records-bounds') rows = [{ ...rows[0], [key]: maxKey }, { ...rows[2], [key]: '1' }];
    if (scenario === 'records-overflow') rows[0][key] = overflow;
    if (scenario === 'records-zero') rows[2][key] = '0';
    if (scenario === 'records-last') rows[2][key] = '1';
    return async ({ before }) => {
      reads++;
      if (scenario === 'records-slow') await new Promise(resolve => setTimeout(resolve, 1500));
      if (scenario === 'records-denied' || (scenario === 'records-drop' && before)) {
        throw Object.assign(new Error('Ask an administrator for read access to the local agent.'), { title: 'Access denied' });
      }
      if (scenario === 'records-retry' && reads === 1) {
        throw Object.assign(new Error('The local read timed out.'), { title: 'Timed out' });
      }
      const start = before === undefined ? 0 : rows.findIndex(r => r[key] === before) + 1;
      if (before !== undefined && !start) throw new Error('Unexpected cursor');
      if (scenario === 'records-reboot' && before) reboot = true;
      if (scenario === 'records-clock' && before) {
        clock += 61000;
        olderReads++;
        if (field === 'entries' && olderReads === 2) entries[4].reason = 'Updated fixture reason';
        if (field === 'entries' && olderReads === 3) entries.pop();
      }
      const size = scenario === 'records-bounds' || scenario === 'records-overflow' ? 1 : 3;
      const page = scenario === 'records-empty' ? [] : rows.slice(start, start + size);
      const next = page.length && start + page.length < rows.length ? page.at(-1)[key] : null;
      return {
        boot_id: scenario === 'records-stale' ? otherBoot : boot_id,
        [field]: page, next_before: scenario === 'records-cursor' ? rows[0][key] : next,
        truncated: scenario === 'records-partial'
      };
    };
  }
  window.Desktop = Object.freeze({ ...window.Desktop,
    actions: provider('actions', 'seq', actions), allowlist: provider('entries', 'id', entries)
  });
})();
