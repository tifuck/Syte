(() => {
  'use strict';
  const { register, el } = window.Desktop;
  const filters = { query: '', choice: '' };

  register('quarantine', (root, ctx) => {
    const notice = el('small', 'records-vault-notice', 'History only. Files in quarantine aren’t shown.');
    notice.append(el('span', '', ' You can’t restore or delete files here.'));
    return RecordViews.audit(root, ctx, filters, notice);
  });
})();
