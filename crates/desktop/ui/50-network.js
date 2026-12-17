// Network and Files are two projections of the same bounded local sample.
const observationScreen = (() => {
  'use strict';
  const { el, button, icon, text, announce } = Desktop;
  const causes = {
    missing: 'Missing', denied: 'Access denied', failed: 'Read failed', stale: 'Changed or ambiguous',
    limited: 'Limit reached', malformed: 'Malformed', unmatched: 'Unmatched', other_namespace: 'Other namespace'
  };

  function check(ok) {
    if (!ok) throw Object.assign(new Error('The agent returned an invalid observation sample.'), { title: 'Invalid response' });
  }

  const decimal = value => typeof value === 'string' && /^\d{1,20}$/.test(value) && BigInt(value) <= 18446744073709551615n;

  function key(k) {
    check(Number.isSafeInteger(k?.pid) && k.pid >= 0 && k.pid <= 4294967295 && decimal(k.start_ns));
    return `${k.pid}@${k.start_ns}`;
  }

  function gaps(counters) {
    const labels = [];
    for (const [name, label] of Object.entries(causes)) {
      const count = counters[name];
      check(Number.isSafeInteger(count) && count >= 0 && count <= 4294967295);
      if (count) labels.push(`${label}: ${count}`);
    }
    return labels.join(' · ');
  }

  function coverage(page, sample, screen, processes, rows, stale) {
    const processGaps = gaps(sample.gaps);
    const socketGaps = gaps(sample.socket_gaps);
    const network = [];
    const files = [];
    if (socketGaps) network.push(`Socket gaps — ${socketGaps}`);
    if (rows.some(row => !row.process)) network.push('Some holders lack process details');
    const missing = processes.filter(p => !p.executable).length;
    if (missing) files.push(`Without executable metadata: ${missing}`);
    if (processes.some(p => p.executable?.path?.truncated)) files.push('File text truncated');
    // Process counters cover lost processes as well as optional fields; they can affect both routes.
    const [here, other, label] = screen.route === 'network' ? [network, files, 'socket'] : [files, network, 'executable'];
    const fewer = sample.offered < sample.eligible;
    const unread = processes.length < sample.offered;
    // Socket rows depend on offered process details; fewer or unread keys can omit holders on Network.
    const partial = here.length || processGaps || unread || fewer ||
      (screen.route === 'network' && socketGaps) || (sample.incomplete && !other.length);
    const state = [stale && 'Stale sample', partial && `Partial ${label} coverage`].filter(Boolean).join(' · ');
    const info = el('details', 'obs-coverage');
    const heading = el('summary', state ? 'obs-warning' : '');
    heading.append(icon('right', 14), state || (other.length ? 'Other sample limitations' : 'Sample details'),
      el('span', 'muted', `${sample.offered} offered of ${sample.eligible} eligible`));
    info.append(heading, el('p', '', screen.scope),
      el('p', 'mono', `Observed (ns): ${sample.observed_ns} · age (ns): ${sample.age_ns}`),
      el('p', '', `Offered ${sample.offered} of ${sample.eligible} eligible process keys · ${processes.length} with details · ${sample.sockets.length} socket holders`));
    if (sample.incomplete) info.append(el('p', '', 'The agent marked the overall sample incomplete.'));
    if (fewer) info.append(el('p', '', 'Fewer process keys were offered than were eligible; others are not in this window.'));
    if (unread) info.append(el('p', '', `${sample.offered - processes.length} offered process keys could not be read.`));
    if (processGaps) info.append(el('p', '', `Process or field gaps — ${processGaps}`));
    if (socketGaps) info.append(el('p', '', `Socket gaps — ${socketGaps}`));
    if (here.length) info.append(el('p', '', here.join(' · ')));
    if (other.length) info.append(el('p', '', `Other sample limitations: ${other.join(' · ')}`));
    if (processGaps || socketGaps) info.append(el('p', '', 'Counts are gaps, not missing rows. Unmatched sockets may include non-IP sockets.'));
    info.append(el('p', '', 'Reads are not simultaneous. A process can change or reuse a PID within one clock tick.'));
    info.append(el('p', '', stale ? 'This sample is stale. Refresh for a current sample.' : 'Sampled on the agent boot clock.'));
    page.append(info);
    return state;
  }
  function inspect(panel, row, screen, origin, back) {
    const stale = origin.stale();
    const head = el('header');
    const heading = el('h2', 'mono', row.title);
    heading.tabIndex = -1;
    const label = el('div', 'obs-caption', stale ? 'Stale sample' : screen.detail);
    label.prepend(icon(screen.route));
    head.append(label, heading);
    function facts(pairs) {
      const dl = el('dl');
      for (const [name, value] of pairs) dl.append(el('dt', '', name), el('dd', 'mono', value));
      return dl;
    }
    const process = row.process;
    const owner = el('section');
    owner.append(el('h3', '', `Process ${row.key.pid}`));
    const identity = [['Start (ns)', row.key.start_ns]];
    if (process) identity.push(['Service', row.service || 'Not reported'],
      ['CPU ticks', process.cpu_ticks], ['RSS (bytes)', process.rss_bytes]);
    owner.append(facts(identity));
    if (!process) owner.append(el('p', 'muted', 'No process details for this exact start time.'));
    const actions = el('footer');
    if (!stale) {
      const open = button('View process', () => {
        if (origin.signal.aborted || !open.isConnected) return;
        if (origin.stale()) {
          inspect(panel, row, screen, origin, back).focus();
          announce('Stale sample. Refresh before viewing the process.');
          return;
        }
        const { pid, start_ns } = row.key;
        Desktop.go('processes', { pid, start_ns, boot_id: origin.boot_id });
      }, 'shell-link');
      open.prepend(icon('processes'));
      actions.append(open);
    } else {
      owner.append(el('p', 'obs-warning', 'Refresh before comparing this stale sample with Processes.'));
      actions.append(button('Refresh', Desktop.refresh));
    }
    actions.append(button('Back to list', back));
    panel.replaceChildren(head, facts(row.fields), el('p', 'muted', screen.note), owner, actions);
    panel.scrollTop = 0;
    return heading;
  }

  function browse(page, detail, screen, rows, filters, origin, state) {
    const bar = el('div', 'obs-bar');
    const search = el('input');
    search.type = 'search';
    search.placeholder = screen.search;
    search.setAttribute('aria-label', screen.search);
    search.maxLength = 160;
    search.value = filters.query;
    const sort = el('select');
    sort.setAttribute('aria-label', 'Sort records by');
    const orders = { ...screen.orders, PID: (a, b) => a.key.pid - b.key.pid };
    for (const name of Object.keys(orders)) sort.append(new Option(`Sort: ${name}`, name));
    sort.value = filters.order;
    const group = button('Group by service', () => { filters.group = !filters.group; draw(); });
    bar.append(search, sort, group);
    const chips = el('div', 'obs-chips');
    const tests = { All: () => true, ...screen.tests };
    for (const name of Object.keys(tests)) chips.append(button(name, () => { filters.test = name; draw(); }));
    const count = el('span', 'muted');
    chips.append(count);
    const list = el('div', 'obs-list');
    list.setAttribute('role', 'group');
    list.setAttribute('aria-label', `${screen.title}. Use Up and Down to browse, Enter for details, Escape to return.`);
    const cells = new Map();
    let selected, current;
    page.append(bar, chips, list);

    function select(row, open) {
      const cell = cells.get(row);
      if (selected) {
        selected.tabIndex = -1;
        selected.setAttribute('aria-pressed', 'false');
      }
      current = row;
      selected = cell;
      cell.tabIndex = 0;
      cell.setAttribute('aria-pressed', 'true');
      const heading = inspect(detail, row, screen, origin, () => cell.focus());
      if (open) heading.focus();
    }
    detail.addEventListener('keydown', e => { if (e.key === 'Escape') selected?.focus(); });
    list.addEventListener('keydown', e => {
      if (e.altKey || e.ctrlKey || e.metaKey) return;
      const records = [...cells.keys()];
      const i = [...cells.values()].indexOf(e.target);
      const index = { ArrowUp: i - 1, ArrowDown: i + 1, Home: 0, End: records.length - 1 }[e.key];
      if (index === undefined || i < 0) return;
      e.preventDefault();
      if (records[index]) {
        select(records[index], false);
        selected.focus();
      }
    });

    function draw() {
      const query = filters.query.trim().toLowerCase();
      const exact = /^\d+@\d+$/.test(query);
      const hits = rows.filter(r => tests[filters.test](r) && (exact ? r.identity === query : r.search.includes(query)));
      hits.sort((a, b) => (filters.group && a.service.localeCompare(b.service)) || orders[filters.order](a, b));
      group.setAttribute('aria-pressed', String(filters.group));
      for (const chip of chips.querySelectorAll('button')) chip.setAttribute('aria-pressed', String(chip.textContent === filters.test));
      count.textContent = `${hits.length} of ${rows.length}`;
      announce(`${state} ${screen.title}: ${count.textContent}`);
      list.replaceChildren();
      list.scrollTop = 0;
      cells.clear();
      selected = null;
      detail.hidden = !hits.length;
      if (!hits.length) {
        detail.replaceChildren();
        list.append(el('p', 'muted', 'No matches in this sample.'), button('Clear filters', () => {
          filters.query = search.value = '';
          filters.test = 'All';
          draw();
          search.focus();
        }));
        return;
      }
      let service;
      for (const row of hits) {
        if (filters.group && service !== row.service) {
          service = row.service;
          list.append(el('h3', 'obs-group mono', service || 'No service reported'));
        }
        const cell = button('', () => select(row, true), 'obs-record');
        const main = el('span', 'obs-main');
        main.append(el('strong', 'mono', row.title), el('small', 'mono', row.subtitle));
        const owner = el('span', 'obs-owner');
        owner.append(el('span', 'mono', `PID ${row.key.pid}`), el('small', 'mono', row.service || 'Not reported'));
        cell.append(el('span', 'obs-tag mono', row.tag), main, owner, icon('right', 14));
        cell.tabIndex = -1;
        cell.setAttribute('aria-pressed', 'false');
        list.append(cell);
        cells.set(row, cell);
      }
      select(cells.has(current) ? current : hits[0], false);
      const bounds = list.getBoundingClientRect();
      const row = selected.getBoundingClientRect();
      if (row.bottom > bounds.bottom) list.scrollTop = row.top - bounds.top;
    }
    search.addEventListener('input', () => { filters.query = search.value; draw(); });
    sort.addEventListener('change', () => { filters.order = sort.value; draw(); });
    draw();
  }

  return screen => {
    const filters = { query: '', test: 'All', order: Object.keys(screen.orders)[0], group: false };
    Desktop.register(screen.route, async (root, ctx) => {
      const frame = el('div', `obs-view obs-${screen.route}`);
      const page = el('section', 'panel obs-page');
      const title = el('header');
      title.append(el('h2', '', screen.title), el('p', 'muted', screen.source));
      const loading = el('p', 'muted', 'Reading the local sample…');
      page.append(title, loading);
      frame.append(page);
      root.append(frame);
      if (typeof Desktop.observations !== 'function') {
        loading.textContent = 'Observations unavailable. This desktop version cannot read local samples.';
        announce(loading.textContent);
        return;
      }
      const sample = await Desktop.observations();
      if (ctx.signal.aborted) return;
      check(typeof sample?.boot_id === 'string' && decimal(sample.observed_ns) && decimal(sample.age_ns) &&
        typeof sample.stale === 'boolean' && typeof sample.incomplete === 'boolean' &&
        Number.isSafeInteger(sample.eligible) && sample.eligible >= 0 && sample.eligible <= 4294967295 &&
        Number.isSafeInteger(sample.offered) && sample.offered >= 0 && sample.offered <= sample.eligible);
      gaps(sample.gaps);
      gaps(sample.socket_gaps);
      check(Array.isArray(sample.processes) && Array.isArray(sample.sockets) &&
        sample.processes.length <= 128 && sample.sockets.length <= 1024);
      loading.remove();
      if (sample.boot_id !== ctx.status.boot_id) {
        Desktop.markStale?.();
        page.append(el('p', 'obs-warning', 'Boot changed. Refresh before comparing observations.'), button('Refresh', Desktop.refresh));
        announce('Boot changed. Sample unavailable.');
        return;
      }
      const processes = sample.processes;
      const sockets = sample.sockets;
      const address = /^(?:\[[0-9a-fA-F:.]+\]:\d{1,5}|\d{1,3}(?:\.\d{1,3}){3}:\d{1,5})$/;
      const socketAddress = value => typeof value === 'string' && address.test(value) &&
        Number(value.slice(value.lastIndexOf(':') + 1)) <= 65535;
      for (const p of processes) {
        check(decimal(p?.cpu_ticks) && decimal(p.rss_bytes));
        const file = p.executable;
        check(file === null || (Number.isSafeInteger(file?.mode) && file.mode >= 0 && file.mode <= 4294967295 &&
          decimal(file.size_bytes) && typeof file.mtime_secs === 'string' &&
          /^(?:0|-?[1-9]\d{0,18})$/.test(file.mtime_secs) &&
          BigInt(file.mtime_secs) >= -9223372036854775808n && BigInt(file.mtime_secs) <= 9223372036854775807n));
      }
      const owners = new Map(processes.map(p => [key(p.key), p]));
      check(owners.size === processes.length);
      const known = new Set(['tcp', 'udp']);
      for (const s of sockets) {
        check(known.has(s?.connection?.protocol) && typeof s.listening === 'boolean' &&
          socketAddress(s.connection.local) && decimal(s.inode) && (s.inode === '0' || !s.inode.startsWith('0')) &&
          (s.connection.remote === undefined || socketAddress(s.connection.remote)));
      }
      const rows = screen.rows(processes, sockets, owner => owners.get(key(owner)));
      for (const row of rows) {
        row.service = row.process?.service ? text(row.process.service) : '';
        row.identity = key(row.key);
        row.search = [row.identity, row.service, row.tag, row.title, row.subtitle, ...row.fields.map(pair => pair[1])].join(' ').toLowerCase();
      }
      const origin = {
        boot_id: sample.boot_id, signal: ctx.signal,
        stale() {
          // The shell defers its one-minute refresh while a control has focus.
          const age = Date.now() - ctx.now;
          return sample.stale || sample.boot_id !== ctx.status.boot_id || !(age >= 0 && age < 60000);
        }
      };
      const state = coverage(page, sample, screen, processes, rows, origin.stale());
      if (!rows.length) {
        const message = state ? 'No records returned. Coverage is uncertain; refresh for another sample.' : screen.empty;
        page.append(el('p', 'muted', message), button('Refresh', Desktop.refresh));
        announce(`${state} ${screen.title}. ${message}`);
        return;
      }
      const detail = el('aside', 'panel obs-detail');
      detail.setAttribute('aria-label', screen.detail);
      frame.append(detail);
      browse(page, detail, screen, rows, filters, origin, state);
    });
  };
})();

(() => {
  'use strict';
  const portOf = address => { const i = address.lastIndexOf(':'); return i < 0 ? 65536 : Number(address.slice(i + 1)); };
  const remotePort = address => address === undefined ? 65536 : portOf(address);
  const endpoint = address => Desktop.text(address);
  observationScreen({
    route: 'network', title: 'Socket holders', detail: 'Local endpoint',
    source: 'Local TCP and UDP sample · Agent network namespace',
    scope: 'Each row starts with a local address and port. One record per sampled socket holder. A shared socket can appear more than once.',
    note: 'A peer does not indicate traffic direction or activity. Only TCP listeners are marked as listening.',
    empty: 'No socket holders in this sample. Short-lived sockets and other namespaces may not appear.',
    search: 'Address, port, PID, service or path',
    orders: {
      'Local port': (a, b) => portOf(a.socket.connection.local) - portOf(b.socket.connection.local),
      'Peer port': (a, b) => remotePort(a.socket.connection.remote) - remotePort(b.socket.connection.remote)
    },
    tests: {
      TCP: r => r.socket.connection.protocol === 'tcp', UDP: r => r.socket.connection.protocol === 'udp',
      'TCP listeners': r => r.socket.connection.protocol === 'tcp' && r.socket.listening,
      'With peer': r => r.socket.connection.remote !== undefined
    },
    rows: (_, sockets, owner) => sockets.map(socket => {
      const process = owner(socket.owner);
      const c = socket.connection;
      const local = endpoint(c.local);
      const peer = c.remote === undefined ? 'None reported' : endpoint(c.remote);
      const tag = c.protocol.toUpperCase();
      const status = tag === 'TCP' && socket.listening ? 'Listening' : c.remote === undefined ? 'No peer' : 'Peer listed';
      return {
        socket, process, tag, key: socket.owner, title: local,
        subtitle: c.remote === undefined ? status : `Peer ${peer}`,
        fields: [['Protocol', tag], ['State', status], ['Local', local], ['Peer', peer],
          ['Inode', socket.inode], ['Executable', Desktop.text(process?.executable?.path)]]
      };
    })
  });
})();
