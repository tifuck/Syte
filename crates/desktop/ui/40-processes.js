(() => {
  'use strict';
  const { register, el, button, icon, text, items, announce } = Desktop;
  const state = { query: '', filter: 'All', view: 'List', group: '', choice: null, inspecting: false };
  let session, request, saved;

  // Boot-local correlation only: Linux rounds starts to ticks. Keep wire strings beyond 2^53.
  function key(k) {
    return Number.isSafeInteger(k?.pid) && k.pid >= 0 && k.pid <= 4294967295 &&
      typeof k.start_ns === 'string' && /^\d{1,20}$/.test(k.start_ns) ? `${k.pid}@${k.start_ns}` : null;
  }

  // A new image can also be an exec. Require reselection rather than guessing continuity.
  function observation(p) {
    return JSON.stringify([p.observed_ns, p.name, p.exe, p.uid, key(p.parent), p.tty, p.has_tty, p.unit]);
  }

  function remember(row) {
    state.choice = { id: row.id, observation: observation(row.p) };
  }

  function clearChoice(reason) {
    saved = null;
    state.inspecting = false;
    if (state.choice) state.choice = { previous: state.choice.id ?? state.choice.previous, reason };
  }

  function inventory(data, ctx) {
    const rows = new Map();
    let chainTruncated = false;
    for (const p of data.processes) {
      const id = key(p.key);
      if (!id || rows.has(id)) throw Object.assign(new Error('Invalid or duplicate process key.'), { title: 'Invalid snapshot' });
      const name = text(p.name ?? p.exe ?? 'Unnamed process') || 'Unnamed process';
      const binary = text(p.exe);
      const uid = text(p.uid);
      const unit = text(p.unit);
      const tty = p.tty != null || p.has_tty === true;
      const search = [id, name, binary, uid, unit, text(p.tty)].join(' ').toLowerCase();
      rows.set(id, { id, p, name, binary, unit, uid, tty, search, children: [], links: [] });
    }
    for (const row of rows.values()) {
      const parent = rows.get(key(row.p.parent));
      if (parent && parent !== row) {
        row.parent = parent;
        parent.children.push(row);
      }
    }
    for (const alert of ctx.allAlerts) {
      if (alert.activity) continue;
      const event = alert.body.alert;
      if (event.boot_id !== data.boot_id || event.host_id !== ctx.status.host_id) continue;
      const evidence = event.payload.evidence;
      if (evidence.processes?.truncated) chainTruncated = true;
      const detected = BigInt(evidence.last_seen ?? event.ts_wall);
      const roles = new Map();
      for (const proc of items(evidence.processes)) roles.set(key(proc?.key), 'In chain');
      roles.set(key(evidence.target?.key), 'Target');
      roles.set(key(evidence.dedupe?.process), 'Actor');
      roles.set(key(event.proc?.key), 'Subject');
      for (const [id, role] of roles) rows.get(id)?.links.push({ alert, role, evidence, detected });
    }
    // Shade by reported observation order, not inferred CPU activity or age.
    const times = [...new Set([...rows.values()].map(row => row.p.observed_ns)
      .filter(ns => typeof ns === 'string' && /^\d{1,20}$/.test(ns)))];
    times.sort((a, b) => Number(BigInt(a) - BigInt(b)));
    const tones = new Map(times.map((ns, i) => [ns, Math.round(4 * i / Math.max(1, times.length - 1))]));
    for (const row of rows.values()) {
      row.tone = tones.get(row.p.observed_ns);
      // The shell supplies change order, which includes acknowledgements.
      row.links.sort((a, b) => Number(b.detected - a.detected));
    }
    return { rows, chainTruncated };
  }

  function groupsFor(rows) {
    const groups = new Map();
    for (const row of rows) {
      // Two parent processes with the same name must still have separate groups.
      const id = {
        Service: row.p.unit == null ? null : row.unit, Binary: row.p.exe == null ? null : row.binary,
        'User ID': row.uid, Parent: key(row.p.parent)
      }[state.group];
      if (!groups.has(id)) groups.set(id, []);
      groups.get(id).push(row);
    }
    return [...groups.values()].sort((a, b) => b.length - a.length);
  }

  function groupLabel(row) {
    if (state.group === 'User ID') return `User ID ${row.uid}`;
    if (state.group === 'Parent') {
      if (row.parent) return `Parent: ${row.parent.name}`;
      return key(row.p.parent) ? 'Parent not listed' : 'Parent not reported';
    }
    if (state.group === 'Service') return row.p.unit != null ? row.unit : 'Service not reported';
    return row.p.exe != null ? row.binary : 'Program not reported';
  }

  function context(row) {
    if (state.group === 'User ID') return groupLabel(row);
    if (row.p.unit != null && (state.group !== 'Binary' || row.p.exe == null)) return row.unit;
    return row.p.exe != null ? row.binary : '';
  }

  function svg(name, attrs = {}) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', name);
    for (const [attr, value] of Object.entries(attrs)) node.setAttribute(attr, value);
    return node;
  }

  // Take the nearest lattice points to the centre. Each point is one observation.
  function hive(rows, radius, bind) {
    const edge = Math.ceil(Math.sqrt(rows.length));
    const points = [];
    for (let y = -edge; y <= edge; y++) {
      for (let x = -edge; x <= edge; x++) {
        const cx = (x + (y % 2) / 2) * Math.sqrt(3);
        points.push({ x: cx, y: y * 1.5, distance: cx * cx + y * y * 2.25 });
      }
    }
    points.sort((a, b) => a.distance - b.distance);
    points.length = rows.length;
    points.sort((a, b) => a.y - b.y || a.x - b.x);
    const width = Math.max(...points.map(p => Math.abs(p.x))) + 1.65;
    const height = Math.max(...points.map(p => Math.abs(p.y))) + 1.65;
    const map = svg('svg', { viewBox: `${-width} ${-height} ${2 * width} ${2 * height}`, width: 2 * radius * width });
    points.forEach(({ x, y }, i) => {
      const row = rows[i];
      const g = svg('g', { transform: `translate(${x} ${y})`, role: 'button' });
      const hex = svg('path', { d: 'M0,-.89 .77,-.445 .77,.445 0,.89 -.77,.445 -.77,-.445Z' });
      g.append(hex, svg('path', { d: hex.getAttribute('d'), class: 'proc-ring', transform: 'scale(1.45)' }));
      if (row.links.length) g.append(svg('path', { d: 'M0,-.5V.12 M0,.39V.51', class: 'proc-mark' }));
      bind(g, row);
      map.append(g);
    });
    return map;
  }

  function matchLabel(row) {
    return row.links.length === 1 ? '1 possible alert' : `${row.links.length} possible alerts`;
  }

  function listRow(row) {
    const cell = el('button', 'proc-row');
    const name = el('span', 'proc-name');
    name.append(el('strong', '', row.name));
    const byParent = state.group === 'Parent';
    const source = byParent ? groupLabel(row) : context(row);
    if (source && source !== row.name) {
      const subtitle = el('small');
      const value = el('bdi', '', source);
      value.dir = 'ltr';
      subtitle.append(value);
      name.append(subtitle);
    }
    const family = el('span', 'proc-family muted');
    const related = byParent ? context(row) : row.parent && `Parent: ${row.parent.name}`;
    if (related) family.append(el('span', '', related));
    const children = row.children.length;
    if (children) family.append(el('span', '', children === 1 ? '1 child process' : `${children} child processes`));
    cell.append(name, family);
    if (row.links.length) cell.append(el('span', 'proc-matches', matchLabel(row)));
    return cell;
  }

  function badge(row) {
    if (!row.links.length) return row.tone == null ? 'proc-undated' : `proc-tone-${row.tone}`;
    const severity = row.links.map(link => link.alert.severity);
    if (severity.some(s => s === 'high' || s === 'critical')) return 'proc-high';
    return severity.includes('medium') ? 'proc-medium' : 'proc-neutral';
  }

  function alertSection(row, ctx) {
    const section = el('section');
    section.append(el('h3', '', 'Possible alert matches'));
    if (!ctx.alertError && (ctx.partial || ctx.truncated)) section.append(el('p', 'muted', 'Only part of the alert history is loaded.'));
    if (ctx.alertError || !row.links.length) {
      section.append(el('p', 'muted', ctx.alertError ? 'Could not check alerts for this process.' : 'No matches in the loaded alerts.'));
      return section;
    }
    for (const { alert, role, evidence } of row.links) {
      const open = button('', () => Desktop.go('alerts', alert.id), 'proc-link');
      open.dataset.focus = `alert-${alert.id}`;
      open.append(el('span', '', alert.title), el('small', '', `${role} · ${alert.severity} severity · ${alert.state}`));
      section.append(open);
      if (evidence.processes?.truncated) section.append(el('p', 'proc-warning', 'This alert shows only part of the process chain.'));
      const files = items(evidence.files);
      const connections = items(evidence.connections);
      const truncated = evidence.files?.truncated || evidence.connections?.truncated;
      if (!files.length && !connections.length && !truncated) continue;
      const details = el('details');
      details.dataset.disclosure = alert.id;
      details.append(el('summary', '', 'Files and connections'),
        el('p', 'muted', 'Recorded in the alert. This does not show live activity or confirm file writes.'));
      for (const f of files) details.append(el('p', 'mono', text(f?.path)));
      for (const c of connections) {
        details.append(el('p', 'mono', `${text(c?.protocol)} · Local ${text(c?.local)} · Remote ${text(c?.remote)}`));
      }
      if (truncated) details.append(el('p', 'muted', 'Only part of the evidence is shown.'));
      section.append(details);
    }
    return section;
  }

  function inspector(panel, row, rows, ctx, follow, locate, close) {
    panel.parentNode.querySelector('footer')?.remove();
    panel.replaceChildren();
    panel.scrollTop = 0;
    const header = el('header');
    const back = button('', close, 'icon-button proc-close');
    back.append(icon('close'));
    back.title = 'Close process details';
    back.setAttribute('aria-label', back.title);
    back.dataset.focus = 'close';
    header.append(back);
    panel.append(header);
    if (!row) {
      const choice = state.choice;
      if (choice?.reason) {
        const returned = choice.reason === 'Process not in snapshot' && rows.has(choice.previous);
        header.append(el('h2', '', returned ? 'Process key reappeared' : choice.reason),
          el('p', 'muted', 'Select a process again to see its details.'));
      } else if (choice) {
        header.append(el('h2', '', 'Selection hidden by filters'),
          el('p', 'muted', 'Clear the filters to see your selection or choose another process.'));
      } else header.append(el('h2', '', 'No selection'));
      return;
    }
    const { p, links, parent, children } = row;
    header.append(el('h2', '', row.name));
    if (p.unit != null) header.append(el('p', 'muted', row.unit));
    if (p.exe != null && row.binary !== row.name) header.append(el('p', 'muted', row.binary));
    if (links.length || parent || children.length) {
      header.append(el('p', 'proc-note muted', 'Links may point to a different process if Linux reused its ID.'));
    }
    const identifiers = el('dl');
    function fact(label, value) {
      identifiers.append(el('dt', '', label), el('dd', 'mono', value));
    }
    fact('Process ID', p.key.pid);
    fact('User ID', row.uid);
    fact('Service', row.unit);
    fact('Executable', row.binary);
    fact('Terminal', p.tty != null ? text(p.tty) : p.has_tty === true ? 'Present' : p.has_tty === false ? 'None' : 'Unavailable');
    fact('Process key', row.id);
    fact('Parent key', key(p.parent) || 'Not reported');
    fact('Boot ID', ctx.status.boot_id);
    fact('Observed', typeof p.observed_ns === 'string' && /^\d{1,20}$/.test(p.observed_ns) ? `${p.observed_ns} ns` : 'Unavailable');
    const identity = el('details');
    identity.dataset.disclosure = 'identity';
    identity.append(el('summary', '', 'Technical details'), identifiers,
      el('p', 'proc-key-note muted', 'Links use the boot ID, process ID and start tick. Same-tick PID reuse can match another process. Verify identity before acting.'),
      el('p', 'muted', 'This snapshot does not include CPU, memory, live connections or file writes.'));
    const family = el('section');
    family.append(el('h3', '', 'Related processes'));
    const target = (other, label) => {
      const b = button('', () => follow(other), 'proc-relative');
      b.dataset.focus = `relative-${other.id}`;
      b.title = `${other.name} · ${other.id}`;
      b.setAttribute('aria-label', `${label}: ${b.title}`);
      b.append(el('small', '', label), el('span', '', other.name));
      return b;
    };
    if (parent) family.append(target(parent, 'Parent'));
    else if (key(p.parent)) family.append(el('p', 'muted', 'No matching parent was found in this snapshot.'));
    else if (!children.length) family.append(el('p', 'muted', 'No parent or child processes were reported.'));
    const extra = el('details');
    extra.dataset.disclosure = 'children';
    children.forEach((child, i) => (i < 3 ? family : extra).append(target(child, 'Child')));
    if (children.length > 3) {
      extra.prepend(el('summary', '', `${children.length - 3} more ${children.length === 4 ? 'child' : 'children'}`));
      family.append(extra);
    }
    const footer = el('footer');
    if (links.length) footer.append(button(links.length === 1 ? 'Open alert' : 'Open latest alert',
      () => Desktop.go('alerts', links[0].alert.id), 'shell-link'));
    footer.append(button(`Find in ${state.view.toLowerCase()}`, locate));
    panel.append(alertSection(row, ctx), family, identity);
    for (const item of panel.querySelectorAll('details')) item.firstElementChild.dataset.focus = `toggle-${item.dataset.disclosure}`;
    footer.lastElementChild.dataset.focus = 'locate';
    if (links.length) footer.firstElementChild.dataset.focus = `open-${links[0].alert.id}`;
    panel.parentNode.append(footer);
  }

  register('processes', async (root, ctx) => {
    const page = el('div', 'processes-route');
    const message = el('div', 'proc-message');
    message.append(el('p', 'muted', 'Reading observed processes…'));
    page.append(message);
    root.append(page);
    // The shell retains the selection on refresh, even if this read fails or is aborted.
    const next = `${ctx.status.host_id}/${ctx.status.boot_id}`;
    if (request?.selection !== ctx.selected) request = { selection: ctx.selected, session: next };
    const [data] = await Desktop.processes();
    if (ctx.signal.aborted) return;
    if (data.boot_id !== ctx.status.boot_id) {
      Desktop.markStale?.();
      clearChoice('Boot changed');
      message.replaceChildren(el('p', 'proc-warning', 'Boot changed between reads. Refresh before comparing processes.'),
        button('Refresh', Desktop.refresh));
      return;
    }
    if (ctx.selected && (!key(ctx.selected) || request.session !== next ||
      (Object.hasOwn(ctx.selected, 'boot_id') && ctx.selected.boot_id !== data.boot_id))) {
      message.replaceChildren(el('p', 'proc-warning', 'This process key is incomplete or from another boot.'),
        button('Show processes', () => Desktop.go('processes')));
      return;
    }
    // Keep retained alerts browsable elsewhere, but don't join them to a fresh process snapshot after a failed read.
    if (ctx.newerError) ctx = { ...ctx, alertError: ctx.newerError, allAlerts: [] };
    const { rows, chainTruncated } = inventory(data, ctx);
    const all = [...rows.values()];
    const initial = !session;
    const changed = session && session !== next;
    if (changed) clearChoice('Host or boot changed');
    session = next;
    if (ctx.selected && !request.applied) {
      request.applied = true;
      state.choice = { id: key(ctx.selected) };
      state.inspecting = true;
      state.query = '';
      state.filter = 'All';
      saved = null;
    }
    if (initial && !state.choice) {
      const match = all.find(row => row.links.length);
      if (match) remember(match);
    }
    if (state.choice?.id) {
      const row = rows.get(state.choice.id);
      if (!row) clearChoice('Process not in snapshot');
      else if (!state.choice.observation) remember(row);
      else if (state.choice.observation !== observation(row.p)) clearChoice('Process observation changed');
    }
    const warnings = [];
    if (changed) warnings.push('The host or boot changed. Your previous selection was cleared.');
    if (data.seeding) warnings.push('Syte is still collecting processes at startup.');
    if (data.incomplete) warnings.push('Some processes may be missing.');
    if (data.truncated) warnings.push('Only part of the list was returned.');
    if (chainTruncated) warnings.push('Some alerts have incomplete process chains. Matches may be missing.');
    if (ctx.newerError) warnings.push('Alert matches are unavailable until the alert list refreshes.');

    const tools = el('div', 'proc-tools');
    const field = el('label');
    const search = el('input');
    search.type = 'search';
    search.maxLength = 128;
    search.value = state.query;
    search.placeholder = 'Find a process';
    search.title = 'Filter by name, program, user ID, process ID, key, service or terminal';
    search.setAttribute('aria-label', search.title);
    field.append(icon('search', 14), search);
    const group = el('select');
    group.setAttribute('aria-label', 'Group processes by');
    const available = ['Binary', 'User ID', 'Parent'];
    if (all.some(row => row.p.unit != null)) available.unshift('Service');
    if (!available.includes(state.group)) state.group = available[0];
    const groupNames = { Service: 'service', Binary: 'program', 'User ID': 'user ID', Parent: 'parent' };
    for (const name of available) group.add(new Option(`Group by ${groupNames[name]}`, name));
    group.value = state.group;
    const filters = el('div', 'proc-filters');
    filters.setAttribute('role', 'group');
    filters.setAttribute('aria-label', 'Filter processes');
    const options = el('div', 'proc-options');
    options.id = 'proc-options';
    options.append(group, filters);
    const toggle = button('', () => expand(toggle.getAttribute('aria-expanded') !== 'true'), 'proc-toggle');
    toggle.setAttribute('aria-controls', options.id);
    toggle.setAttribute('aria-expanded', 'false');
    toggle.dataset.focus = 'filters';
    const modes = el('div', 'proc-modes');
    modes.setAttribute('role', 'group');
    modes.setAttribute('aria-label', 'Process view');
    for (const name of ['List', 'Map']) {
      const mode = button('', () => {
        if (state.view === name) return;
        state.view = name;
        draw();
      });
      mode.dataset.focus = name === 'List' ? 'view' : 'map';
      mode.setAttribute('aria-label', name);
      mode.title = name;
      mode.append(icon(name === 'List' ? 'rules' : 'processes'), el('span', '', name));
      modes.append(mode);
    }
    tools.append(field, toggle, options, modes);
    function expand(open) {
      toggle.setAttribute('aria-expanded', String(open));
      if (open) group.focus();
    }
    function dismiss(e) {
      if (!options.contains(e.target) && !toggle.contains(e.target)) expand(false);
    }
    page.addEventListener('click', dismiss);
    page.addEventListener('focusin', dismiss);

    const chart = el('section', 'panel proc-chart');
    const aside = el('aside', 'panel proc-inspector');
    aside.setAttribute('aria-label', 'Process inspector');
    const detail = el('div', 'proc-detail');
    detail.tabIndex = 0;
    detail.setAttribute('role', 'region');
    detail.setAttribute('aria-label', 'Selected process details');
    aside.append(detail);
    page.classList.add('paged-route');
    page.replaceChildren(tools, chart, aside);
    const status = el('div', 'proc-status');
    const body = el('div', 'proc-body');
    const mapInfo = el('div', 'proc-map-info');
    const caption = el('strong');
    const legend = el('small');
    mapInfo.append(caption, legend);
    const cells = new Map();
    let selected, cursor, ids;
    chart.append(status, body);
    const pages = Desktop.pager(body, ctx.signal, {
      label: 'Processes', onTurn(start) { tabStop(ids[start]); }
    });
    chart.append(pages.footer, mapInfo);
    const tests = {
      All: () => true, 'With TTY': row => row.tty, 'Has children': row => row.children.length,
      Alerts: row => row.links.length
    };
    const filterNames = {
      All: 'All', 'With TTY': 'With terminal', 'Has children': 'With children',
      Alerts: ctx.alertError ? 'Alerts unavailable' : 'Alert matches'
    };
    for (const name of Object.keys(tests)) {
      const b = button(filterNames[name], () => {
        state.filter = name;
        draw();
        if (toggle.offsetWidth) {
          expand(false);
          toggle.focus();
        }
      });
      if (name === 'Alerts') {
        b.disabled = Boolean(ctx.alertError);
        b.title = b.disabled ? 'Alerts unavailable' :
          `Processes with possible matches in all loaded alerts, including the chain and target: ${all.filter(tests.Alerts).length}`;
      }
      b.dataset.focus = name;
      filters.append(b);
    }
    search.addEventListener('input', () => { state.query = search.value; draw(); });
    group.addEventListener('change', () => { state.group = group.value; draw(); });

    const describe = row => `${row.name} · PID ${row.p.key.pid}`;
    function preview(row) {
      caption.textContent = row ? row.name : 'Select a cell to see process details';
      if (!row) return;
      const hint = row.links.length ? matchLabel(row) : context(row);
      if (hint && hint !== row.name) caption.append(` · ${hint}`);
    }
    function tabStop(id) {
      cells.get(cursor)?.setAttribute('tabindex', '-1');
      cursor = id;
      cells.get(cursor)?.setAttribute('tabindex', '0');
    }
    function locate() {
      if (!chart.offsetWidth) {
        state.inspecting = false;
        page.classList.remove('proc-inspecting');
        aside.hidden = true;
      }
      const id = selected?.id || cursor;
      pages.reveal(ids.indexOf(id));
      (cells.get(id) || search).focus();
    }
    function close() {
      state.inspecting = false;
      page.classList.remove('proc-inspecting');
      aside.hidden = true;
      locate();
    }
    page.addEventListener('keydown', e => {
      if (e.key !== 'Escape' || e.defaultPrevented || e.isComposing) return;
      if (toggle.getAttribute('aria-expanded') === 'true') {
        expand(false);
        toggle.focus();
      } else if (aside.offsetWidth && !e.target.matches('input, select')) close();
      else return;
      e.preventDefault();
    });
    function select(row) {
      cells.get(selected?.id)?.setAttribute('aria-pressed', 'false');
      selected = row;
      cells.get(row?.id)?.setAttribute('aria-pressed', 'true');
      if (row) tabStop(row.id);
      preview(row);
      if (row && state.view === 'Map') {
        const g = cells.get(row.id);
        g.parentNode.append(g);
      }
      aside.hidden = !state.inspecting || !state.choice;
      page.classList.toggle('proc-inspecting', !aside.hidden);
      inspector(detail, row, rows, ctx, follow, locate, close);
      status.replaceChildren();
      if (warnings.length) status.append(el('span', 'proc-warning', warnings.join(' ')));
      if (!row && state.choice && (cells.size || state.choice.reason)) {
        const reason = el('span', 'proc-reason', detail.querySelector('h2').textContent);
        reason.title = state.choice.previous ?? state.choice.id;
        status.append(reason);
      }
      if (!row && (state.query.trim() || state.filter !== 'All') && (!cells.size || state.choice?.id)) {
        const clear = button('Clear filters', () => {
          resetFilters();
          search.focus();
        });
        clear.dataset.focus = 'clear';
        (cells.size ? status : body.querySelector('.proc-empty')).append(clear);
      }
    }
    function resetFilters() {
      state.filter = 'All';
      search.value = state.query = '';
      draw();
    }
    function follow(row) {
      remember(row);
      if (!cells.has(row.id)) resetFilters();
      else select(row);
      pages.reveal(ids.indexOf(row.id));
      cells.get(row.id)?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      detail.focus();
      announce(`Selected ${describe(row)}`);
    }
    function bind(cell, row, groupLabel) {
      cell.classList.add('proc-cell', badge(row));
      cell.dataset.focus = `row-${row.id}`;
      cell.setAttribute('aria-label', `${row.name}, ${groupLabel}` +
        (row.parent && state.group !== 'Parent' ? `, parent ${row.parent.name}` : '') +
        (row.children.length ? `, children: ${row.children.length}` : '') +
        (ctx.alertError ? ', alerts unavailable' : `, ${matchLabel(row)}`) + `, ${row.id}, user ID ${row.uid}`);
      if (state.view === 'List') cell.title = `${describe(row)} · ${groupLabel}`;
      cell.setAttribute('aria-pressed', 'false');
      cell.setAttribute('tabindex', '-1');
      const index = cells.size;
      cells.set(row.id, cell);
      cell.addEventListener('focus', () => { pages.reveal(index); tabStop(row.id); preview(row); });
      cell.addEventListener('mouseenter', () => preview(row));
      cell.addEventListener('mouseleave', () => preview(selected));
      cell.addEventListener('blur', () => preview(selected));
      function choose() {
        remember(row);
        state.inspecting = true;
        select(row);
        pages.reveal(index);
        if (chart.offsetWidth) {
          if (state.view === 'Map') cell.scrollIntoView({ block: 'nearest', inline: 'nearest' });
          cell.focus({ preventScroll: true });
        } else detail.focus();
        announce(`Selected ${describe(row)}`);
      }
      cell.addEventListener('click', choose);
      cell.addEventListener('keydown', e => {
        if (e.altKey || e.ctrlKey || e.metaKey) return;
        if (state.view === 'Map' && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          choose();
          return;
        }
        const to = { Home: 0, End: cells.size - 1, ArrowLeft: index - 1, ArrowUp: index - 1,
          ArrowRight: index + 1, ArrowDown: index + 1 }[e.key];
        if (typeof to !== 'number') return;
        e.preventDefault();
        pages.reveal(to);
        cells.get(ids[to])?.focus();
      });
    }
    function draw(anchor) {
      const needle = state.query.trim().toLowerCase();
      const result = all.filter(row => tests[state.filter](row) && row.search.includes(needle));
      const map = state.view === 'Map';
      const unavailable = ctx.alertError && state.filter === 'Alerts';
      const count = `${unavailable || result.length === all.length ? '' : `${result.length} of `}${all.length} observed`;
      mapInfo.hidden = !map || !result.length;
      legend.textContent = `${count}. Brighter blue cells were seen later.` +
        (ctx.alertError ? ' Alerts unavailable.' : ' A mark means a possible alert.');
      toggle.textContent = state.filter === 'All' ? 'Filters' : filterNames[state.filter];
      toggle.setAttribute('aria-label', `Filters: ${filterNames[state.filter]}. Group by ${groupNames[state.group]}`);
      for (const mode of modes.children) mode.setAttribute('aria-pressed', String(mode.title === state.view));
      for (const b of filters.children) b.setAttribute('aria-pressed', String(b.dataset.focus === state.filter));
      body.classList.toggle('proc-list', !map);
      body.setAttribute('aria-label', `Observed processes, ${state.view.toLowerCase()} view. Arrow keys to browse.`);
      body.setAttribute('role', 'group');
      body.replaceChildren();
      cells.clear();
      const cluster = map ? el('div', 'proc-hive') : document.createDocumentFragment();
      const radius = Math.min(25, Math.max(13, 176 / Math.sqrt(result.length)));
      for (const groupRows of groupsFor(result)) {
        const label = groupLabel(groupRows[0]);
        const parentKey = state.group === 'Parent' && key(groupRows[0].p.parent);
        const description = parentKey ? `${label} · ${parentKey}` : label;
        const bindRow = (cell, row) => bind(cell, row, `${description} group, ${groupRows.length} observed`);
        if (!map) {
          for (const row of groupRows) {
            const cell = listRow(row);
            bindRow(cell, row);
            cluster.append(cell);
          }
          continue;
        }
        const section = el('section');
        const h = el('h3');
        const name = el('span');
        const value = el('bdi', '', label);
        value.dir = 'ltr';
        name.append(value);
        name.title = description;
        h.append(name, el('span', '', groupRows.length));
        section.append(h, hive(groupRows, radius, bindRow));
        cluster.append(section);
      }
      if (result.length) body.append(cluster);
      else {
        const empty = el('div', 'proc-empty');
        if (unavailable) {
          empty.append(el('h3', '', 'Cannot check for alerts'),
            el('p', 'muted', 'Refresh to try again or clear the filters to see all processes.'));
        } else if (all.length) {
          empty.append(el('h3', '', 'No matching processes'), el('p', 'muted',
            state.choice?.id ? 'Your selection is hidden by the filters.' : 'Try another name or clear the filters.'));
        } else {
          empty.append(el('h3', '', 'No processes reported'), el('p', 'muted', 'Refresh to check again.'));
        }
        body.append(empty);
      }
      ids = [...cells.keys()];
      const shown = cells.has(state.choice?.id) ? rows.get(state.choice.id) : null;
      select(shown);
      tabStop(cells.has(anchor) ? anchor : shown?.id || ids[0]);
      pages.reset(map ? 0 : ids.length, ids.indexOf(cursor));
      body.scrollTop = body.scrollLeft = 0;
      if (map) cells.get(cursor)?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      const notice = shown || !state.choice ? '' : detail.querySelector('h2').textContent;
      announce(`Process ${state.view.toLowerCase()}, ${count}. ${notice} ${warnings.join(' ')}`);
    }
    draw(saved?.cursor);
    search.dataset.focus = 'query';
    group.dataset.focus = 'group';
    detail.dataset.focus = 'inspector';
    [...pages.footer.querySelectorAll('button, input')].forEach((control, i) => { control.dataset.focus = `page-${i}`; });
    if (saved) {
      // Keep a visible selection in place even when the list has been reordered.
      if (state.view === 'Map' && saved.selected === selected?.id) {
        if (saved.offset && selected) {
          const rect = cells.get(selected.id).getBoundingClientRect();
          const bounds = body.getBoundingClientRect();
          body.scrollTop += rect.top - bounds.top - saved.offset.y;
          body.scrollLeft += rect.left - bounds.left - saved.offset.x;
        } else {
          body.scrollTop = saved.map;
          body.scrollLeft = saved.left;
        }
      }
      if (saved.selected === selected?.id) {
        for (const item of detail.querySelectorAll('details')) item.open = saved.open.includes(item.dataset.disclosure);
        detail.scrollTop = saved.detail;
      }
      if (saved.focus && document.activeElement.id === 'refresh') {
        const targets = [...page.querySelectorAll('[data-focus]')];
        const target = targets.find(node => node.dataset.focus === saved.focus);
        if (toggle.offsetWidth && options.contains(target)) expand(true);
        target?.focus({ preventScroll: !target.classList.contains('proc-cell') });
        if (target === search) search.setSelectionRange(...saved.range);
      }
    }
    // The shell focuses Refresh immediately before aborting a focused screen.
    // A separate Tab or click on Refresh should leave focus there instead.
    let focus;
    function leaving(e) {
      if (e.relatedTarget?.id !== 'refresh') return;
      focus = e.target.dataset.focus;
      queueMicrotask(() => { focus = null; });
    }
    page.addEventListener('focusout', leaving);
    ctx.signal.addEventListener('abort', () => {
      const open = [...detail.querySelectorAll('details[open]')].map(item => item.dataset.disclosure);
      const rect = state.view === 'Map' && cells.get(selected?.id)?.getBoundingClientRect();
      const bounds = body.getBoundingClientRect();
      const offset = rect && rect.top >= bounds.top && rect.bottom <= bounds.bottom &&
        rect.left >= bounds.left && rect.right <= bounds.right ? { x: rect.left - bounds.left, y: rect.top - bounds.top } : null;
      saved = { map: body.scrollTop, left: body.scrollLeft, offset, detail: detail.scrollTop, selected: selected?.id, cursor, open,
        focus, range: [search.selectionStart, search.selectionEnd, search.selectionDirection] };
    }, { once: true });
  });
})();
