(() => {
  'use strict';
  const { register, el } = window.Desktop;
  const filters = { query: '', choice: '' };

  register('quarantine', (root, ctx) => {
    const notice = el('small', 'records-vault-notice', 'Quarantine and restore history only.');
    notice.append(el('span', '', ' Files can’t be managed here.'));
    return RecordViews.audit(root, ctx, filters, notice);
  });
})();
