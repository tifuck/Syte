// Shared by the three Respond routes. All scripts load before the first render.
const RecordViews = (() => {
  'use strict';
  const { register, el, icon, button, announce, go, refresh, text } = window.Desktop;
  const outcomes = ['ok', 'pending', 'done', 'simulated', 'refused', 'failed'];
  const wall = ns => new Date(Number(BigInt(ns) / 1000000n)).toISOString().slice(0, 23).replace('T', ' ') + ' UTC';
  const filters = { query: '', choice: '' };

  const actions = {
    'alert.acknowledge': 'Acknowledge alert', 'alert.reopen': 'Reopen alert',
    'allowlist.add': 'Add exception', 'allowlist.remove': 'Remove exception', 'allowlist.expire': 'Expire exception',
    kill: 'Stop process', kill_tree: 'Stop process and children', suspend: 'Pause process',
    suspend_tree: 'Pause process and children', resume: 'Resume process', quarantine: 'Quarantine file',
    restore: 'Restore file', block_ip: 'Block IP address', unblock: 'Remove block', block_exec: 'Prevent program launch'
  };
  const labels = {
    ok: 'Successful', pending: 'Pending', done: 'Completed', simulated: 'Simulated', refused: 'Refused', failed: 'Failed',
    path: 'File path', hash: 'File hash', lineage: 'Process chain', user: 'User', rule: 'Rule'
  };
  const actors = { agent: 'Syte', operator: 'Operator', rule: 'Rule' };
  const date = new Intl.DateTimeFormat(undefined, {
    month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone: 'UTC'
  });
  const timestamp = ns => date.format(Number(BigInt(ns) / 1000000n));

  function action(row) {
    const { seq, at, action, actor, dry_run, outcome, alert, allowlist } = row;
    const recorded = wall(at);
    const title = actions[action.replace(/^manual\./, '')] ?? action;
    const facts = [['Recorded', recorded], ['Requested by', actors[actor]], ['Dry run', dry_run ? 'Yes' : 'No']];
    if (outcome === 'pending') facts.push(['Intent', action === 'block_exec' ?
      'Experimental pre-exec denial requested. No final result recorded. Execution may have been allowed.' :
      'No final result recorded. The effect is unknown.']);
    let alertId;
    if (alert != null) {
      alertId = `${alert.boot_id}/${alert.event_id}`;
      facts.push(['Alert ID', alertId]);
    }
    if (allowlist != null) {
      facts.push(['Entry ID', allowlist.id], ['Scope', allowlist.scope]);
    }
    const technical = [['Action', action], ['Sequence', seq], ['Actor', actor], ['Outcome', outcome]];
    const symbol = action.startsWith('alert.') ? 'alerts' : action.startsWith('allowlist.') ? 'allowlist' :
      /quarantine|restore/.test(action) ? 'quarantine' : 'shield';
    return { choice: outcome, symbol, title, alertId, facts, technical, recorded: timestamp(at), badge: dry_run ? 'Dry run' : '' };
  }

  function audit(root, ctx, state, quarantine) {
    return browse(root, ctx, state, {
      name: quarantine ? 'quarantine' : 'response', read: Desktop.actions, collection: 'actions',
      source: quarantine ? 'Quarantine actions' : 'Action history', project: action,
      filter: 'outcomes', choices: quarantine ? outcomes.slice(1) : outcomes,
      columns: [quarantine ? 'Request' : 'Action', 'Result', 'Recorded (UTC)'],
      context: quarantine || el('small', '', 'Past requests, not current device status.'),
      note: 'This record describes a past request, not the current state. The log omits names, targets and reasons.'
    });
  }

  function browse(root, ctx, state, spec) {
    const page = el('div', `records-page records-${spec.name}`);
    root.append(page);
    const { source, context } = spec;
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
      page.replaceChildren(context, box);
      if (focus) box.querySelector('button')?.focus();
      announce(`${source} unavailable. ${title}. ${message}`);
    }
    if (typeof spec.read !== 'function') {
      failure('Read not supported', 'This desktop version cannot read these records from the local agent.');
      return;
    }

    const toolbar = el('div', 'records-tools');
    const field = el('label', 'records-search');
    const search = el('input');
    search.type = 'search';
    search.placeholder = spec.name === 'allowlist' ? 'Search exceptions' : 'Search actions';
    search.setAttribute('aria-label', `Search ${source.toLowerCase()} in this batch`);
    search.maxLength = 128;
    search.value = state.query;
    field.append(icon('search'), search);
    const select = el('select');
    select.setAttribute('aria-label', `Filter by ${spec.filter} in this batch`);
    for (const choice of ['', ...spec.choices]) {
      const option = el('option', '', labels[choice] || `All ${spec.filter}`);
      option.value = choice;
      select.append(option);
    }
    select.value = state.choice;
    const paging = el('div', 'records-paging');
    paging.setAttribute('role', 'group');
    paging.setAttribute('aria-label', 'Load another batch from the agent');
    const coverage = el('small', 'records-coverage');
    toolbar.append(field, select, paging, coverage);

    const rail = el('section', 'panel records-rail');
    rail.setAttribute('aria-label', source);
    const columns = el('div', 'records-columns');
    for (const name of spec.columns) columns.append(el('span', '', name));
    const list = el('div', 'records-list');
    list.setAttribute('role', 'group');
    list.setAttribute('aria-label', 'Use Up and Down to browse, Enter for details, Escape to return.');
    const detail = el('article', 'panel records-detail');
    rail.append(columns, list);
    let pages, rows, matches, active;

    async function load(before) {
      if (ctx.signal.aborted) return;
      const pending = el('p', 'records-pending muted', `Reading ${source.toLowerCase()}…`);
      pending.tabIndex = -1;
      const moveFocus = page.contains(document.activeElement);
      page.classList.remove('selected', 'paged-route');
      page.replaceChildren(context, pending);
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
      // The continuation belongs to the whole batch, even if no quarantine actions matched.
      const now = Date.now();
      rows = data[spec.collection]
        .filter(row => spec.name !== 'quarantine' || ['quarantine', 'manual.quarantine', 'manual.restore'].includes(row.action))
        .map(row => ({ id: row.seq ?? row.id, ...spec.project(row, now) }));
      if (before !== state.before) state.selected = undefined;
      state.before = before;
      coverage.textContent = before ? 'Older records' : '';
      paging.replaceChildren();
      if (before) paging.append(button('Newest', () => load()));
      if (data.next_before) paging.append(button('Older', () => load(data.next_before)));
      const focus = document.activeElement === pending;
      detail.hidden = true;
      toolbar.append(context);
      page.classList.add('paged-route');
      page.replaceChildren(toolbar, rail, detail);
      if (!pages) {
        pages = Desktop.pager(list, ctx.signal, { label: source, onTurn: start => choose(start, state.open) });
        rail.append(pages.footer);
      }
      filter();
      if (focus) search.focus();
      const tail = data.next_before ? 'Older batch available' : 'End of results';
      announce(`${source}. ${coverage.textContent}. ${tail}. ${matches.length} matching records.`);
    }

    function backToList() {
      choose(active, false);
      list.children[active].focus({ preventScroll: true });
    }

    function choose(index, open, focus = false) {
      const item = list.children[index];
      const record = matches[index];
      const previous = list.children[active];
      if (record && previous) {
        previous.removeAttribute('aria-current');
        previous.tabIndex = -1;
      }
      active = index;
      state.selected = record?.id;
      state.open = open && !!record;
      page.classList.toggle('selected', state.open);
      detail.hidden = !state.open;
      detail.replaceChildren();
      if (!record) return;
      pages.reveal(index);
      item.tabIndex = 0;
      item.setAttribute('aria-current', 'true');
      if (!state.open) return;
      const header = el('header');
      const back = button('Back to list', backToList, 'records-back');
      header.append(back, tag(record));
      if (record.badge) header.append(el('span', 'records-tag warm', record.badge));
      const body = el('section', 'records-scroll');
      body.setAttribute('aria-label', 'Record details');
      body.tabIndex = 0;
      const heading = el('h2', '', record.title);
      heading.tabIndex = -1;
      function fields(pairs, style = '') {
        const facts = el('dl');
        for (const [name, value] of pairs) facts.append(el('dt', '', name), el('dd', style, value));
        return facts;
      }
      body.append(heading, fields(record.facts));
      if (record.alertId) body.append(button('Open alert', () => go('alerts', record.alertId), 'shell-link'));
      const details = el('details');
      details.append(el('summary', '', 'Record details'), fields(record.technical, 'mono'));
      body.append(details);
      body.append(el('p', 'muted', spec.note));
      detail.append(header, body);
      if (focus) heading.focus({ preventScroll: true });
    }

    function filter(event) {
      state.query = search.value;
      state.choice = select.value;
      const query = state.query.trim().toLowerCase();
      matches = rows.filter(r => (!state.choice || r.choice === state.choice) && (!query ||
        [r.title, r.badge, labels[r.choice], ...r.facts.concat(r.technical).map(pair => pair[1])].some(s => s.toLowerCase().includes(query))));
      list.replaceChildren();
      columns.hidden = !matches.length;
      if (!matches.length) {
        const empty = el('div', 'records-empty muted');
        empty.append(icon(spec.name, 28), el('strong', '', rows.length ? 'No matching records' : `No ${source.toLowerCase()} here`),
          el('span', '', rows.length ? 'Try a different search or filter.' : paging.childElementCount ? 'Check another set of records.' : 'There’s nothing to show yet.'));
        empty.setAttribute('role', 'status');
        list.append(empty);
      }
      matches.forEach((record, index) => {
        const item = button('', () => choose(index, true, true), 'records-row');
        item.tabIndex = -1;
        if (spec.collection === 'actions') {
          const main = el('span', 'records-main');
          main.append(Desktop.glyph(record.symbol), el('strong', '', record.title), el('small', 'records-compact', `${record.recorded} UTC`));
          const outcome = el('span', 'records-outcome');
          outcome.append(tag(record));
          if (record.badge) outcome.append(el('small', '', record.badge));
          item.append(main, outcome,
            el('span', 'records-time', record.recorded));
        } else {
          const main = el('span', 'records-main');
          const expiry = record.badge ? 'Expired' : record.expiry;
          main.append(Desktop.glyph(record.symbol), el('strong', 'records-value', record.value),
            el('small', 'records-compact', expiry));
          item.append(main, tag(record), el('span', `records-expiry${record.badge ? ' warm' : ''}`, expiry));
        }
        list.append(item);
      });
      const previous = matches.findIndex(r => r.id === state.selected);
      const index = Math.max(0, previous);
      pages.reset(matches.length, index);
      choose(index, !event && previous >= 0 && state.open);
    }
    search.addEventListener('input', filter);
    select.addEventListener('change', filter);
    list.addEventListener('keydown', event => {
      if (!matches.length) return;
      let next;
      if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = matches.length - 1;
      else if (event.key === 'ArrowDown') next = (active + 1) % matches.length;
      else if (event.key === 'ArrowUp') next = (active + matches.length - 1) % matches.length;
      else return;
      event.preventDefault();
      choose(next, state.open);
      list.children[next].focus({ preventScroll: true });
    });
    page.addEventListener('keydown', event => {
      if (event.key === 'Escape' && state.open && (detail.contains(event.target) || list.contains(event.target))) {
        event.preventDefault();
        backToList();
      }
    });
    return load(state.before);
  }

  function tag(record) {
    const tone = record.choice === 'failed' ? 'hot' : ['pending', 'simulated', 'refused'].includes(record.choice) ? 'warm' : '';
    return el('span', `records-tag pill ${tone}`, labels[record.choice]);
  }

  register('response', (root, ctx) => audit(root, ctx, filters));
  return { audit, browse, wall, timestamp, labels };
})();
