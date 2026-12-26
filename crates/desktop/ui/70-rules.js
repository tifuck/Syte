// Shared with 71-settings.js for this window only. Never part of an agent request.
const rulePreferences = { order: 'Load order', pageSize: 'Auto' };

function checkRuleSnapshot(status, snapshot, first) {
  const generation = snapshot?.generation;
  if (!snapshot?.boot_id || typeof generation !== 'string' || !/^(0|[1-9]\d{0,19})$/.test(generation) ||
      BigInt(generation) > 18446744073709551615n) {
    throw new Error('The agent snapshot has a missing or invalid boot ID or generation.');
  }
  const counters = Desktop.items(status.pipeline);
  if (snapshot.boot_id !== status.boot_id ||
      counters.some(row => row.name === 'config.reloads' && row.value !== generation) ||
      (first && (snapshot.boot_id !== first.boot_id || generation !== first.generation))) {
    throw Object.assign(new Error('The agent restarted or reloaded. Refresh to read a consistent snapshot.'),
      { title: 'Stale snapshot' });
  }
}

(() => {
  'use strict';
  const { el, button, icon, text, items, register, refresh, announce } = window.Desktop;
  const filters = { search: '', status: '', mode: '' };
  const severities = ['critical', 'high', 'medium', 'low', 'info'];
  const count = n => Number.isSafeInteger(n) && n >= 0;
  const counter = s => typeof s === 'string' && /^\d{1,20}$/.test(s) && BigInt(s) <= 18446744073709551615n;

  function facts(pairs) {
    const list = el('dl');
    for (const [name, value] of pairs) list.append(el('dt', '', name), el('dd', 'mono', value));
    return list;
  }

  function generation(page, status) {
    const line = el('div', 'rules-line rules-pack');
    const expand = button('Pack & counters', () => Desktop.modal('Pack & counters', body));
    expand.append(icon('right', 14));
    line.append(expand);
    if (page.pack_refused) line.append(el('span', 'rules-warning', 'Pack refused'));
    if (page.local_skipped) line.append(el('span', 'rules-warning', `${page.local_skipped} local entries skipped`));
    if (page.diagnostics) line.append(el('span', 'rules-warning', `Diagnostics: ${page.diagnostics}`));
    const body = el('div', 'rules-generation');
    const { pack } = page;
    const quality = items(status.rule_health?.ip_quality);
    const ip = key => quality.find(row => row?.name === `ioc.ip.local.${key}`)?.value;
    const lists = ip('lists');
    const skipped = items(status.rule_health?.content).find(row => row?.name === 'ioc.local_skipped')?.value;
    const reported = value => counter(value) ? value : 'Not reported';
    const load = facts([
      ['Generation', page.generation], ['Configured mode', page.configured_mode],
      ['Boot ID', page.boot_id], ['Active pack', pack ? `${text(pack.id)} · v${text(pack.version)}` : 'None · local only'],
      ...(pack ? [['Manifest SHA-256', text(pack.manifest_sha256)]] : []),
      ['Pack refused', page.pack_refused ? 'Yes' : 'No'], ['Local rule entries skipped', page.local_skipped],
      ['Diagnostics', page.diagnostics], ['Loaded overrides', page.overrides],
      ['Local IP lists loaded', reported(lists)], ['Local IOC skips (all types)', reported(skipped)]
    ]);
    body.append(load);
    const undated = ip('undated'), future = ip('future'), stale = ip('stale');
    if ([lists, undated, future, stale].some(value => counter(value) && BigInt(value) > 0n)) {
      const info = el('div');
      info.append(el('h3', '', 'Generation dates of loaded local IP lists'),
        facts([['Missing or unusable date', reported(undated)], ['Future date', reported(future)], ['Older than 30 UTC days', reported(stale)]]),
        el('p', 'muted', 'Dates are advisory. They do not establish trust or expire lists.'));
      body.append(info);
    }
    if (status.rule_health?.ip_quality?.truncated) body.append(el('p', 'rules-warning', 'Local IP list counters truncated.'));
    const health = el('div');
    health.append(el('h3', '', 'Agent counters since startup'));
    health.append(facts([
      ['Home inputs dropped', 'homes_dropped'], ['Homes unresolved', 'homes_unresolved'],
      ['Home read failures', 'home_read_failures'], ['Evaluations exhausted', 'evaluations_exhausted']
    ].map(([label, key]) => {
      const value = status.rule_health?.[key];
      return [label, reported(value)];
    })));
    health.append(el('p', 'muted', 'Override counts include entries without a matching rule. Diagnostic messages are not published here.'));
    body.append(health);
    return line;
  }

  function inspect(panel, rule, back) {
    const tags = el('div', 'rules-line');
    tags.append(el('span', 'rules-tag', rule.source), el('span', 'rules-tag', rule.status));
    const title = el('h2', '', text(rule.title));
    title.tabIndex = -1;
    const heading = el('header');
    heading.append(tags, title, el('p', 'mono muted', text(rule.id)));
    const policy = el('div');
    const audit = rule.effective_mode === 'audit';
    policy.append(facts([
      ['Policy mode', rule.policy_mode], ['Effective mode', rule.effective_mode],
      ['Base severity', rule.base_severity], ['Alert severity', rule.severity]
    ]), el('p', audit ? 'rules-warning' : 'muted', audit ?
      'Audit only. Matches are reported, not stopped automatically.' : 'Off. This rule is not evaluated.'));
    const description = el('div');
    const techniques = items(rule.techniques).map(text).join(', ');
    // YAML block scalars end with a line break; escape only what remains.
    const trim = s => s.replace(/(?:\r?\n)+$/, '');
    const about = typeof rule.description === 'string' ? trim(rule.description) :
      typeof rule.description?.str === 'string' ? { ...rule.description, str: trim(rule.description.str) } : rule.description;
    description.append(el('h3', '', 'Description'), el('p', '', text(about) || 'No description provided.'),
      facts([['ATT&CK', (techniques || 'None listed') + (rule.techniques.truncated ? ' … (truncated)' : '')]]));
    const override = el('div');
    const local = rule.overrides;
    override.append(el('h3', '', 'Local override'), local ? facts([
      ['Mode', text(local.mode ?? 'Not set')], ['Severity', text(local.severity ?? 'Not set')],
      ['Min. confidence', text(local.min_confidence ?? 'Not set')], ['Response replaced', local.response_replaced ? 'Yes' : 'No']
    ]) : el('p', 'muted', 'No matching override.'));
    const backButton = button('Back to list', back);
    backButton.prepend(icon('right', 14));
    const nav = el('div', 'rules-line rules-back');
    nav.append(backButton, el('span', 'muted', 'Read only'));
    panel.replaceChildren(heading, nav, policy, description, override);
    panel.scrollTop = 0;
  }

  function filter(key, label, values, update) {
    const select = el('select');
    select.setAttribute('aria-label', label);
    select.append(new Option(label, ''));
    for (const value of values) select.append(new Option(value, value));
    select.value = filters[key];
    select.addEventListener('change', () => {
      filters[key] = select.value;
      update();
    });
    return select;
  }

  function row(rule, select) {
    const item = button('', select, 'rules-row');
    const name = el('span');
    name.append(el('strong', '', text(rule.title)), el('small', 'mono', text(rule.id)));
    const severity = el('span', 'rules-tag', rule.severity);
    if (['high', 'critical'].includes(rule.severity)) severity.classList.add('rules-high');
    if (rule.severity === 'medium') severity.classList.add('rules-medium');
    const mode = el('span', rule.effective_mode === 'audit' ? 'rules-warning' : 'muted', rule.effective_mode);
    mode.prepend(el('span', 'sr-only', 'Effective mode: '));
    item.append(name, severity, el('span', 'rules-status muted', rule.status), mode, icon('right', 15));
    return item;
  }

  // Navigation uses next_offset, never a generation coerced to a JS number.
  async function readPage(ctx, offset, first) {
    if (typeof Desktop.rules !== 'function') {
      throw new Error('This client cannot list rules. Check the desktop, CLI and agent versions.');
    }
    const page = await Desktop.rules({ offset });
    if (ctx.signal.aborted) return;
    checkRuleSnapshot(ctx.status, page, first);
    const rows = items(page.rules);
    const end = offset + rows.length;
    // RULE_PAGE_SIZE and LOADED_RULES_MAX bound one read and the searchable window.
    if (page.offset !== offset || !count(page.total) || page.total > 8192 ||
        (first && page.total !== first.total) || !['off', 'audit', 'protect'].includes(page.configured_mode) ||
        ![page.diagnostics, page.overrides, page.local_skipped].every(count) || typeof page.pack_refused !== 'boolean' ||
        !Array.isArray(page.rules) || rows.length > 64 || end > page.total ||
        (end < page.total ? !rows.length || page.next_offset !== end : page.next_offset !== null) ||
        rows.some(r => typeof r?.id !== 'string' || !r.id || !['audit', 'off'].includes(r.effective_mode) ||
          !severities.includes(r.severity) ||
          !['off', 'audit', 'protect'].includes(r.policy_mode) || !severities.includes(r.base_severity) ||
          !['stable', 'experimental', 'disabled', 'deprecated'].includes(r.status) ||
          !['local', 'packaged', 'updated'].includes(r.source) ||
          (r.overrides !== null && typeof r.overrides?.response_replaced !== 'boolean') ||
          !(Array.isArray(r.techniques) || Array.isArray(r.techniques?.items)) || items(r.techniques).length > 16)) {
      throw new Error('The agent returned an incomplete or incompatible rule page. Refresh to start again.');
    }
    return page;
  }

  register('rules', async (root, ctx) => {
    const view = el('div', 'rules-view');
    const progress = el('p', 'muted', 'Reading published rules…');
    progress.setAttribute('role', 'status');
    view.append(progress);
    root.append(view);

    function failed(error) {
      const notice = el('section', 'panel rules-notice');
      notice.setAttribute('role', 'alert');
      const retry = button('Refresh and retry', refresh);
      const hadFocus = view.contains(document.activeElement);
      notice.append(el('h2', '', error.title || 'Rules unavailable'), el('p', 'muted', error.message), retry);
      view.classList.remove('paged-route');
      view.replaceChildren(notice);
      if (hadFocus) retry.focus();
    }

    let first;
    try {
      first = await readPage(ctx, 0);
    } catch (error) {
      if (!ctx.signal.aborted) failed(error);
      return;
    }
    if (ctx.signal.aborted) return;
    const pack = generation(first, ctx.status);
    view.replaceChildren(pack);
    if (!first.total) {
      const empty = el('section', 'panel rules-notice');
      empty.append(el('h2', '', 'No rules loaded'), el('p', 'muted', 'Check the pack and counters for this generation.'));
      view.append(empty);
      announce('No rules loaded');
      return;
    }

    const loaded = [];
    let next;
    let matches = [];
    let active;
    let selected;
    const { pageSize, order } = rulePreferences;
    const columns = el('div', 'rules-columns');
    const browser = el('section', 'panel rules-browser');
    const detail = el('section', 'panel rules-inspector');
    detail.setAttribute('aria-label', 'Selected rule');
    const header = el('header', 'rules-line');
    const more = button('Load more', loadMore);
    const coverage = el('span', 'muted');
    header.append(coverage, more, pack);
    const controls = el('div', 'rules-filters');
    const label = el('label');
    const search = el('input');
    search.type = 'search';
    search.maxLength = 128;
    search.value = filters.search;
    search.placeholder = 'Search loaded rules';
    search.setAttribute('aria-label', 'Search loaded rules by title, ID, source or ATT&CK technique');
    search.addEventListener('input', () => {
      filters.search = search.value;
      update();
    });
    label.append(icon('search'), search);
    function filterOptions() {
      const box = el('div', 'rules-options');
      box.append(filter('status', 'All statuses', ['stable', 'experimental', 'disabled', 'deprecated'], update),
        filter('mode', 'Effective mode', ['audit', 'off'], update));
      return box;
    }
    const options = filterOptions();
    const refine = button('Filters', () => Desktop.modal('Filter rules', filterOptions()), 'rules-refine');
    controls.append(label, options, refine);
    const list = el('div', 'rules-list');
    list.setAttribute('role', 'group');
    list.setAttribute('aria-label', 'Matching rules. Use arrow keys to select and Enter to inspect.');
    const pages = Desktop.pager(list, ctx.signal, {
      label: 'Rules', limit: pageSize === 'Auto' ? Infinity : pageSize, render
    });
    browser.append(list, pages.footer);
    detail.hidden = true;
    columns.append(browser, detail);
    view.classList.add('paged-route');
    view.replaceChildren(controls, header, columns);

    function appendPage(page) {
      loaded.push(...page.rules);
      if (order === 'Severity') loaded.sort((a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity));
      if (order === 'Title') loaded.sort((a, b) => text(a.title).localeCompare(text(b.title)));
      next = page.next_offset;
      update();
    }

    function back() {
      detail.hidden = true;
      active?.focus();
    }

    async function loadMore() {
      if (next == null || more.hasAttribute('aria-disabled')) return;
      more.setAttribute('aria-disabled', 'true');
      more.textContent = 'Loading…';
      try {
        const page = await readPage(ctx, next, first);
        if (ctx.signal.aborted) return;
        const focused = document.activeElement === more;
        more.removeAttribute('aria-disabled');
        more.textContent = 'Load more';
        appendPage(page);
        if (more.hidden && focused) search.focus();
        announce(coverage.textContent);
      } catch (error) {
        if (!ctx.signal.aborted) failed(error);
      }
    }

    function choose(item, rule) {
      if (active === item) return;
      if (active) {
        active.removeAttribute('aria-current');
        active.tabIndex = -1;
      }
      active = item;
      active.tabIndex = 0;
      active.setAttribute('aria-current', 'true');
      pages.reveal(matches.indexOf(rule));
      // Appending a sorted page can move the row without changing its inspector.
      if (!detail.hidden && selected !== rule) inspect(detail, rule, back);
      selected = rule;
    }

    function update() {
      const inList = list.contains(document.activeElement);
      const needle = filters.search.trim().toLowerCase();
      matches = loaded.filter(r => (!filters.status || filters.status === r.status) &&
        (!filters.mode || filters.mode === r.effective_mode) && (!needle ||
          [r.title, r.id, r.source, ...items(r.techniques)].some(s => text(s).toLowerCase().includes(needle))));
      const index = matches.indexOf(selected);
      if (index < 0) detail.hidden = true;
      options.children[0].value = filters.status;
      options.children[1].value = filters.mode;
      refine.textContent = filters.status || filters.mode ? 'Filtered' : 'Filters';
      coverage.textContent = `${loaded.length} of ${first.total} loaded`;
      more.hidden = next === null;
      pages.reset(matches.length, Math.max(0, index));
      if (!matches.length) {
        active = selected = undefined;
        const reset = button('Clear filters', () => {
          filters.search = search.value = '';
          filters.status = filters.mode = '';
          update();
          search.focus();
        });
        list.replaceChildren(el('p', 'muted', next === null ? 'No rules match these filters.' : 'No matches yet. Load more rules or clear filters.'), reset);
        if (inList) reset.focus();
      }
    }

    function render(start, end) {
      const inList = list.contains(document.activeElement);
      const index = matches.indexOf(selected);
      list.replaceChildren();
      for (const rule of matches.slice(start, end)) {
        const item = row(rule, () => {
          choose(item, rule);
          detail.hidden = false;
          inspect(detail, rule, back);
          detail.querySelector('h2').focus({ preventScroll: true });
        });
        item.tabIndex = -1;
        item.addEventListener('focus', () => choose(item, rule));
        list.append(item);
      }
      const current = index >= start && index < end ? index : start;
      choose(list.children[current - start], matches[current]);
      if (inList) active.focus({ preventScroll: true });
    }

    search.addEventListener('keydown', event => {
      if (!event.isComposing && ['ArrowDown', 'Enter'].includes(event.key)) {
        event.preventDefault();
        list.querySelector('button')?.focus();
      }
    });
    list.addEventListener('keydown', event => {
      const item = event.target;
      if (!item.classList.contains('rules-row')) return;
      const index = matches.indexOf(selected);
      const to = { ArrowDown: index + 1, ArrowUp: index - 1, Home: pages.start, End: pages.end - 1 }[event.key];
      if (typeof to === 'number') pages.reveal(to);
      const target = event.key === 'Escape' ? search : list.children[to - pages.start];
      if (target?.focus) {
        event.preventDefault();
        target.focus();
      }
    });
    detail.addEventListener('keydown', event => {
      if (event.key === 'Escape') back();
    });
    appendPage(first);
  });
})();
