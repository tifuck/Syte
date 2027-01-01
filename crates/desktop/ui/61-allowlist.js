(() => {
  'use strict';
  const { register, el } = window.Desktop;
  const text = value => Desktop.text(value).replace(/[\u061c\u200e\u200f\u2028\u2029]/g, '�');
  const filters = { query: '', choice: '' };

  function entry(row, now) {
    const { wall } = RecordViews;
    const expired = row.expires != null && BigInt(row.expires) <= BigInt(now) * 1000000n;
    const expiry = row.expires === null ? 'No expiry' : wall(row.expires);
    const by = row.added_by;
    const user = [by?.name && text(by.name), by?.id && `UID ${text(by.id)}`].filter(Boolean).join(' · ');
    const raw = typeof row.value === 'string' ? row.value : row.value?.str;
    const value = row.scope === 'lineage' && typeof raw === 'string' ?
      raw.split('\0').map(s => text(s)).join(' → ') + (row.value.truncated ? ' … (truncated)' : '') : text(row.value);
    return {
      choice: row.scope,
      symbol: { path: 'files', hash: 'shield', lineage: 'processes', user: 'host', rule: 'rules' }[row.scope], title: `${RecordViews.labels[row.scope]} exception`, value,
      expiry: row.expires === null ? expiry : RecordViews.timestamp(row.expires),
      technical: [['Entry', `#${row.id}`], ['Scope', row.scope]],
      badge: expired ? 'Expired at snapshot' : '',
      facts: [
        ['Value', value], ['Rule filter', row.rule === null ? 'None' : text(row.rule)],
        ['Added', wall(row.added)], ['Expires', expiry], ['Added by', user || 'Unavailable'],
        ['Reason', text(row.reason)]
      ]
    };
  }

  register('allowlist', (root, ctx) => RecordViews.browse(root, ctx, filters, {
    name: 'allowlist', read: Desktop.allowlist, collection: 'entries', source: 'Stored entries',
    filter: 'types', choices: Agent.recordScopes, project: entry,
    columns: ['Exception', 'Type', 'Expires (UTC)'],
    context: el('small', '', 'Saved exceptions may have expired or no longer apply.'),
    note: 'Entries can expire or be excluded by the engine. This client cannot add or remove entries. Read-only access hides operator names and notes.'
  }));
})();
