(() => {
  'use strict';
  const { register, el } = window.Desktop;
  const filters = { query: '', choice: '' };

  register('quarantine', (root, ctx) => {
    const notice = el('small', 'records-vault-notice', 'Quarantine and restore history only. Vault contents unavailable.');
    notice.append(el('span', '', ' This client cannot list, restore or delete files in the vault.'));
    return RecordViews.audit(root, ctx, filters, notice);
  });
})();
