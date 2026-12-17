(() => {
  'use strict';
  const { register } = window.Desktop;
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
      choice: row.scope, title: `Entry #${row.id}`,
      subtitle: value,
      badge: expired ? 'Expired at snapshot' : '',
      facts: [
        ['Scope', row.scope], ['Value', value], ['Rule filter', row.rule === null ? 'None' : text(row.rule)],
        ['Added', wall(row.added)], ['Expires', expiry], ['Added by', user || 'Unavailable'],
        ['Reason', text(row.reason)]
      ]
    };
  }

  register('allowlist', (root, ctx) => RecordViews.browse(root, ctx, filters, {
    name: 'allowlist', read: Desktop.allowlist, collection: 'entries', source: 'Stored entries',
    filter: 'scopes', choices: Agent.recordScopes, project: entry,
    note: 'Stored entries may be expired or excluded by the engine and are not the effective set. This read-only client cannot add or remove entries; operator names and notes are redacted for read-only access.'
  }));
})();
