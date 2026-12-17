(() => {
  'use strict';
  const { register, el, icon } = window.Desktop;
  const filters = { query: '', choice: '' };

  register('quarantine', (root, ctx) => {
    const notice = el('section', 'records-vault-notice');
    const explanation = el('div');
    explanation.append(el('h2', '', 'Quarantine inventory unavailable'),
      el('p', 'muted', 'This client cannot list, restore or delete files in the vault. Recorded requests do not show which files are there now.'));
    notice.append(icon('quarantine', 20), explanation);
    root.append(notice);
    return RecordViews.audit(root, ctx, filters, true);
  });
})();
