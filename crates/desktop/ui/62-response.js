// Shared by the three Respond routes. All scripts load before the first render.
const RecordViews = (() => {
  'use strict';
  const { register, el, icon, button, announce, go, refresh, text } = window.Desktop;
  const scopes = ['path', 'hash', 'lineage', 'user', 'rule'];
  const outcomes = ['ok', 'done', 'simulated', 'refused', 'failed'];
  const decimal = s => typeof s === 'string' && /^(0|[1-9]\d{0,19})$/.test(s) && BigInt(s) <= 18446744073709551615n;
  const key = s => decimal(s) && s !== '0' && BigInt(s) <= 9223372036854775807n;
  const wall = ns => new Date(Number(BigInt(ns) / 1000000n)).toISOString().slice(0, 23).replace('T', ' ') + ' UTC';
  const filters = { query: '', choice: '' };

  function action(row) {
    const { seq, at, action, actor_kind, dry_run, outcome, alert, allowlist } = row;
    if (!decimal(at) || !['agent', 'operator', 'rule'].includes(actor_kind) || typeof dry_run !== 'boolean') return null;
    const administrative = ['alert.acknowledge', 'alert.reopen', 'allowlist.add', 'allowlist.remove', 'allowlist.expire'];
    if (administrative.includes(action)) {
      const agent = action === 'alert.reopen' || action === 'allowlist.expire';
      if (outcome !== 'ok' || dry_run || actor_kind !== (agent ? 'agent' : 'operator')) return null;
      if (action.startsWith('alert.') ? !alert || allowlist != null : !allowlist || alert != null) return null;
    } else if (!['kill', 'suspend', 'quarantine', 'block_exec', 'block_ip'].includes(action) || allowlist != null ||
      !(dry_run ? ['simulated', 'refused'] : ['done', 'failed', 'refused']).includes(outcome)) return null;
    const facts = [['Sequence', seq], ['Recorded', wall(at)], ['Actor', actor_kind],
      ['Outcome', outcome], ['Dry run', dry_run ? 'Yes' : 'No']];
    let alertId;
    if (alert != null) {
      if (typeof alert.boot_id !== 'string' || !/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(alert.boot_id) ||
          !decimal(alert.event_id)) return null;
      alertId = `${alert.boot_id}/${alert.event_id}`;
      facts.push(['Alert ID', alertId]);
    }
    if (allowlist != null) {
      if (!key(allowlist.id) || !scopes.includes(allowlist.scope)) return null;
      facts.push(['Entry ID', allowlist.id], ['Scope', allowlist.scope]);
    }
    return {
      choice: outcome, title: action, alertId, facts,
      badge: dry_run ? 'Dry run' : '', subtitle: `#${seq} · ${actor_kind} · ${wall(at)}`
    };
  }

  function audit(root, ctx, state, quarantine) {
    return browse(root, ctx, state, {
      name: quarantine ? 'quarantine' : 'response', read: Desktop.actions, collection: 'actions',
      source: quarantine ? 'Quarantine actions' : 'Action history', project: action,
      filter: 'outcomes', choices: quarantine ? outcomes.slice(1) : outcomes,
      note: 'The local action log shows recorded outcomes, not current state. Names, raw targets and reasons are not included.'
    });
  }

  function validate(data, before, spec) {
    const now = Date.now();
    const rows = data?.[spec.collection];
    if (!Array.isArray(rows) || rows.length > 64) return null;
    let last = before;
    const records = [];
    for (const row of rows) {
      const id = spec.collection === 'actions' ? row?.seq : row?.id;
      if (!key(id) || (last && BigInt(id) >= BigInt(last))) return null;
      last = id;
      const record = spec.project(row, now);
      if (!record) return null;
      if (spec.name !== 'quarantine' || record.title === 'quarantine') records.push({ id, ...record });
    }
    // Cursor belongs to the entire source page, even when no quarantine rows matched.
    if (data.next_before !== null && (!rows.length || data.next_before !== last || last === '1')) return null;
    return records;
  }

  function browse(root, ctx, state, spec) {
    const page = el('div', `records-page records-${spec.name}`);
    root.append(page);
    const { source } = spec;
    const { host_id, boot_id } = ctx.status;
    if (state.host !== host_id || state.boot !== boot_id) {
      Object.assign(state, {
        host: host_id, boot: boot_id, before: undefined, selected: undefined, open: false, query: '', choice: ''
      });
    }
    function failure(title, message) {
      const box = el('section', 'panel records-message');
      box.append(icon('info', 20), el('h2', '', `${source} unavailable`), el('strong', '', title), el('p', 'muted', message));
      if (typeof spec.read === 'function') box.append(button('Refresh snapshot', refresh));
      const focus = page.contains(document.activeElement);
      page.replaceChildren(box);
      if (focus) box.querySelector('button')?.focus();
      announce(`${source} unavailable. ${title}. ${message}`);
    }
    if (typeof spec.read !== 'function') {
      failure('Read not supported', 'This desktop version cannot read these records from the local agent.');
      return;
    }

    async function load(before) {
      if (ctx.signal.aborted) return;
      const pending = el('p', 'records-pending muted', `Reading ${source.toLowerCase()}…`);
      pending.tabIndex = -1;
      const moveFocus = page.contains(document.activeElement);
      page.classList.remove('selected');
      page.replaceChildren(pending);
      if (moveFocus) pending.focus();
      announce(pending.textContent);
      let data;
      try {
        data = await spec.read(before ? { before } : {});
      } catch (error) {
        if (ctx.signal.aborted) return;
        failure(error?.title ? text(error.title) : 'Read failed', error?.title ? text(error.message) : 'The local records could not be read.');
        return;
      }
      if (ctx.signal.aborted) return;
      if (data?.boot_id && data.boot_id !== boot_id) {
        failure('Stale snapshot', 'Refresh before comparing records with the current agent.');
        return;
      }
      const rows = data?.boot_id === boot_id && validate(data, before, spec);
      if (!rows) {
        failure('Invalid response', 'The page or its cursor did not match the expected format.');
        return;
      }
      if (before !== state.before) state.selected = undefined;
      state.before = before;
      const focus = document.activeElement === pending;
      render(rows, data, before);
      if (focus) page.querySelector('input').focus();
    }

    function render(rows, data, before) {
      const rail = el('section', 'records-rail');
      rail.setAttribute('aria-label', source);
      const search = el('input');
      search.type = 'search';
      search.placeholder = 'Search this page';
      search.setAttribute('aria-label', `Search ${source.toLowerCase()} on this page`);
      search.maxLength = 128;
      search.value = state.query;
      const select = el('select');
      select.setAttribute('aria-label', `Filter by ${spec.filter} on this page`);
      for (const choice of ['', ...spec.choices]) {
        const option = el('option', '', choice || `All ${spec.filter}`);
        option.value = choice;
        select.append(option);
      }
      select.value = state.choice;
      const count = el('small');
      count.setAttribute('role', 'status');
      const list = el('div', 'records-list');
      list.setAttribute('role', 'group');
      list.setAttribute('aria-label', 'Use Up and Down to browse, Enter for details.');
      const paging = el('div', 'records-paging');
      if (before) paging.append(button('Newest', () => load()));
      if (data.next_before) paging.append(button('Older', () => load(data.next_before)));
      const n = data[spec.collection].length;
      const partial = data.truncated || data.incomplete;
      const tail = data.next_before ? 'Older page available' : partial ? 'Partial results' : 'End of results';
      const unit = spec.collection === 'actions' ? 'action' : 'entry';
      const coverage = `${before ? 'Older' : 'Newest'} page · ${n} ${n === 1 ? unit : spec.collection} read · ${tail}`;
      rail.append(el('h3', '', source), el('small', '', coverage));
      if (partial) {
        const warning = el('p', 'records-warning', 'Partial read. Some records may be missing.');
        warning.setAttribute('role', 'alert');
        rail.append(warning);
      }
      rail.append(search, select, count, list, paging);
      const detail = el('article', 'records-detail');
      page.replaceChildren(rail, detail);
      let selected;

      function backToList() {
        state.open = false;
        page.classList.remove('selected');
        selected.focus();
      }
      detail.addEventListener('keydown', event => {
        if (event.key === 'Escape' && selected) backToList();
      });

      function inspect(record, item, open, focus = open) {
        state.selected = record?.id;
        state.open = open;
        page.classList.toggle('selected', open);
        selected?.removeAttribute('aria-current');
        if (selected) selected.tabIndex = -1;
        selected = item;
        detail.replaceChildren();
        if (record) {
          item.setAttribute('aria-current', 'true');
          item.tabIndex = 0;
          const back = button('Back to list', backToList, 'records-back');
          back.prepend(icon('right', 14));
          const heading = el('h2', '', record.title);
          heading.tabIndex = -1;
          const tags = el('div', 'records-tags');
          tags.append(tag(record));
          if (record.badge) tags.append(el('span', 'records-tag warm', record.badge));
          const panel = el('section', 'panel');
          const facts = el('dl');
          for (const [name, value] of record.facts) facts.append(el('dt', '', name), el('dd', 'mono', value));
          panel.append(el('h3', '', 'Record details'), facts);
          if (record.alertId) panel.append(button('Open alert', () => go('alerts', record.alertId)));
          detail.append(tags, heading, panel, back);
          if (focus) heading.focus();
        } else detail.append(el('h2', '', 'No record selected'));
        detail.append(el('p', 'muted', spec.note));
      }

      function filter(event) {
        state.query = search.value;
        state.choice = select.value;
        const query = state.query.trim().toLowerCase();
        const matches = rows.filter(r => (!state.choice || r.choice === state.choice) && (!query ||
          [r.title, r.badge, ...r.facts.map(pair => pair[1])].some(s => s.toLowerCase().includes(query))));
        list.replaceChildren();
        for (const r of matches) {
          const item = button('', () => inspect(r, item, true), 'records-row');
          item.addEventListener('focus', () => {
            if (selected !== item) inspect(r, item, false);
          });
          item.tabIndex = -1;
          item.append(tag(r), el('strong', '', r.title), el('small', '', r.subtitle));
          list.append(item);
        }
        count.textContent = !rows.length ? `No ${source.toLowerCase()} on this page.` : !matches.length ?
          'No matches on this page. Clear the search or filter.' : `${matches.length} of ${rows.length} on this page`;
        const previous = matches.findIndex(r => r.id === state.selected);
        const index = Math.max(0, previous);
        inspect(matches[index], list.children[index], !event && previous >= 0 && state.open, false);
      }
      search.addEventListener('input', filter);
      select.addEventListener('change', filter);
      list.addEventListener('keydown', event => {
        const item = event.target;
        let next;
        if (event.key === 'Home') next = list.firstElementChild;
        else if (event.key === 'End') next = list.lastElementChild;
        else if (event.key === 'ArrowDown') next = item.nextElementSibling || list.firstElementChild;
        else if (event.key === 'ArrowUp') next = item.previousElementSibling || list.lastElementChild;
        else return;
        event.preventDefault();
        next.focus();
      });
      filter();
      announce(`${source}. ${coverage}. ${count.textContent}`);
    }
    return load(state.before);
  }

  function tag(record) {
    const tone = record.choice === 'failed' ? 'hot' : ['simulated', 'refused'].includes(record.choice) ? 'warm' : '';
    return el('span', `records-tag ${tone}`, record.choice);
  }

  register('response', (root, ctx) => audit(root, ctx, filters, false));
  return { audit, browse, decimal, scopes, wall };
})();
