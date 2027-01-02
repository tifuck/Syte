// Socket evidence is independent of the sampled holders and legacy packet lists.
const networkEvidence = (() => {
  'use strict';
  const { el, button, text, go } = Desktop;
  const second = 1000000000n;
  const stamp = ns => new Date(Number(BigInt(ns) / 1000000n)).toLocaleString();
  const phases = {
    listen: 'Listened', accept: 'Accepted', attempt: 'Attempted', established: 'Established', failed: 'Failed',
    closed: 'Closed', udp_open: 'Opened', udp_bind: 'Bound', udp_send: 'Sent', udp_receive: 'Received', udp_close: 'Closed', transfer: 'Transfer'
  };
  const source = t => t.source === 'syscall' ? 'Successful operations' : 'Socket counters';
  // A direction without a peer is an unknown peer. Binds and listeners have none.
  const peer = c => c.remote ? `Peer ${c.remote}` : c.direction ? 'Unknown peer' : 'No peer reported';
  // The connected socket's destination does not establish who sent a datagram.
  const origin = (c, source) => source === 'connected_socket' ? ` (from connected socket${c.direction === 'inbound' ? ', sender not verified' : ''})` :
    source === 'message' ? ' (named by message)' : c.protocol === 'udp' && c.direction && c.remote ? ' (source not reported)' : '';
  const endpoints = (c, source) => `Local ${c.local ?? 'unknown'} · ${peer(c)}${origin(c, source)}`;
  const transport = c => `${c.protocol.toUpperCase()} · ${c.direction ?? 'no direction reported'}`;
  const counters = t => `Bytes sent: ${t.sent ?? 'unknown'} · Received: ${t.received ?? 'unknown'} · ` +
    `Packets sent: ${t.sent_packets ?? 'unknown'} · Received: ${t.received_packets ?? 'unknown'}`;
  function retention(c) {
    const ms = c.history_ms;
    if (!ms) return 'Memory only · Up to 1024 records';
    const [scale, unit] = [[86400000, 'd'], [3600000, 'h'], [60000, 'min'], [1000, 's'], [1, 'ms']].find(([n]) => ms % n === 0);
    return `Local retention up to ${ms / scale} ${unit}, 1024 records or 512 KiB, whichever comes first`;
  }
  const status = c => c.paused ? 'Paused' : c.enabled ? 'Monitoring enabled' : 'Monitoring off';
  const detail = (label, ...children) => {
    const box = el('details', 'shell-details');
    const summary = el('summary');
    summary.append(label);
    box.append(summary, ...children);
    return box;
  };

  function scope({ coverage: c, generation, gaps, wall }) {
    const box = el('div', 'net-scope');
    const flag = v => v ? 'on' : 'off';
    box.append(el('p', '', `${status(c)} · UDP ${flag(c.udp)} · DNS ${flag(c.dns)} · Accounting ${flag(c.accounting)} · Audit detection ${flag(c.detection)}`),
      el('p', 'muted', `${stamp(wall)} · Policy ${generation} · ${retention(c)}. store.network_history_ms: ${c.history_ms.toLocaleString()} ms. No DNS names or address context in history.`),
      el('p', 'muted', 'Opt-ins do not prove coverage. A pause hides evidence; retained records may remain. New collection requires an administrator and a restart.'
        + ' Sampled names require matching run, PID@start and image ID.'));
    if (!c.checks.length) box.append(el('p', 'shell-warning', 'Source checks and reasons unknown.'));
    for (const check of c.checks) {
      const age = check.last_success_age_s;
      box.append(el('p', check.state === 'live' || check.state === 'off' ? '' : 'shell-warning',
        `${check.name}: ${check.state.replaceAll('_', ' ')} (${check.reason.replaceAll('_', ' ')}) · Last successful check: ${age === undefined ? 'unknown' : `${age} s ago`}`));
    }
    const losses = ['tracking', 'ring', 'invalid', 'queue', 'history', 'traffic', 'dns', 'store', 'activity'];
    box.append(el('p', 'muted', 'Losses in this scope: ' + losses.map(k => `${k} ${gaps[k] ?? 'unknown'}`).join(' · ')));
    return box;
  }

  function context(page, remote) {
    const matches = page.context?.filter(item => item.peer === Desktop.peerAddress(remote));
    if (matches?.length !== 1) return el('p', 'muted', 'Peer country, ASN and organization unknown.');
    const m = matches[0];
    return el('p', '', `Country: ${text(m.country ?? 'unknown')} · Code: ${m.country_code ?? 'unknown'} · ASN: ${m.asn ?? 'unknown'} · ` +
      `ASN organization: ${text(m.organization ?? 'unknown')} (not the service operator). ${m.prefix}/${m.prefix_len} · ` +
      `${text(m.source)} · Generation ${m.generation} · Published ${stamp(m.published)} · Expires ${stamp(m.expires)}. Display only.`);
  }

  // Follow only explicit links: network event -> alert evidence -> incident members.
  // Reads advance independently of both the shell and network history cursors.
  function investigation(record, event, { ctx, link, verify, usable, fail }) {
    const seen = new Set();
    const active = () => record.open && usable(record);
    function lookup(parent, name, read, display) {
      const note = el('small', 'muted');
      note.setAttribute('role', 'status');
      let since, count = 0, pending = false;
      const cursors = new Set();
      const action = button(`Check retained ${name}`, async () => {
        if (pending || !active()) return;
        pending = true;
        action.setAttribute('aria-disabled', 'true');
        note.textContent = `Checking ${name}…`;
        try {
          const batch = await read(since);
          if (!active() || !batch) return;
          if (batch.next && cursors.has(batch.next)) throw new Error();
          await verify();
          if (!active()) return;
          count += batch.count;
          since = batch.next;
          if (since) cursors.add(since);
          for (const item of batch.found) display(item);
          const capped = name === 'alerts' && seen.size >= 16;
          const more = since && !capped && !(name === 'incidents' && batch.found.length) && cursors.size < 64;
          note.textContent = `${count} ${name} checked. ` + (capped ? 'Showing the first 16 citations only.' :
            more ? 'Partial results. More changes may follow.' : since ? 'Partial results. Search stopped.' :
              'No continuation reported. Missing links may have been pruned.');
          action.textContent = `Check more ${name}`;
          if (!more) {
            if (document.activeElement === action) {
              note.tabIndex = -1;
              note.focus();
            }
            action.hidden = true;
          }
        } catch (error) {
          fail(error);
        } finally {
          pending = false;
          action.removeAttribute('aria-disabled');
          if (note.textContent === `Checking ${name}…`) note.textContent = 'Check interrupted.';
        }
      }, 'shell-link');
      const bar = el('div', 'net-line');
      bar.append(action, note);
      parent.append(bar);
    }
    function alert({ id, rule }) {
      if (seen.has(id) || seen.size >= 16) return;
      seen.add(id);
      const box = el('div', 'net-citation');
      box.append(link(`Cited by ${rule} · Open alert`, 'alerts', id), el('p', 'mono', `Alert ${id}`));
      lookup(box, 'incidents', since => Desktop.incidents(id, since, active), ({ id, incident, members }) => {
        const state = incident.closed ? `Closed: ${incident.closed.reason}` : 'Open';
        const panel = detail(`Incident ${id} · ${state} · ${incident.severity}`,
          el('p', '', `First seen ${stamp(incident.first_seen)} · Last seen ${stamp(incident.last_seen)} · ${members.length} retained alerts`));
        for (const key of members) panel.append(link(`Open alert ${key}`, 'alerts', key));
        box.append(panel);
      });
      record.append(box);
    }
    if (!ctx.alertError && !ctx.newerError) {
      for (const row of ctx.allAlerts) if (Desktop.cites(row, event, ctx.status)) alert(row);
    }
    if (!seen.size) record.append(el('small', '', 'No confirmed citation in loaded alerts.'));
    if (seen.size < 16) lookup(record, 'alerts', since => Desktop.citations(event, since, active), alert);
    else record.append(el('small', '', 'Showing the first 16 citations only.'));
  }

  function historyPlot(rows) {
    const points = rows.map(r => BigInt(r.fact.wall)).sort((a, b) => Number(a - b));
    const first = points[0], last = points.at(-1);
    const span = last - first + 1n;
    const counts = Array(span < 12n ? Number(span) : 12).fill(0);
    for (const time of points) counts[Number((time - first) * BigInt(counts.length) / span)]++;
    const peak = Math.max(...counts);
    const figure = el('figure', 'net-history');
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', `Transition counts in equal time intervals, oldest first: ${counts.join(', ')}`);
    svg.setAttribute('viewBox', `0 0 ${counts.length * 10} 32`);
    svg.setAttribute('preserveAspectRatio', 'none');
    for (const [i, n] of counts.entries()) {
      const rect = document.createElementNS(svg.namespaceURI, 'rect');
      const height = 32 * n / peak;
      rect.setAttribute('x', i * 10 + 0.5);
      rect.setAttribute('y', 32 - height);
      rect.setAttribute('width', 9);
      rect.setAttribute('height', height);
      svg.append(rect);
    }
    const labels = el('div');
    for (const count of counts) labels.append(el('span', '', count));
    figure.append(el('figcaption', '', `Transitions on this page · ${stamp(first)}${first === last ? '' : ` – ${stamp(last)}`}`), svg, labels);
    return figure;
  }

  function history(row, view) {
    const { page, key, elapsed, link, imageName } = view;
    const { fact: f, event, boot_id } = row;
    const c = f.connection;
    const name = imageName(f.process, row.executable, boot_id);
    const actor = f.process ? `${f.actor} ${key(f.process)}` : 'unknown process';
    const endpoint = c.remote ?? (c.direction ? 'Unknown peer' : c.local ?? 'Unknown endpoint');
    const hint = f.peer_source === 'connected_socket' ? origin(c, f.peer_source) : '';
    const label = el('span', 'net-event');
    const phase = `${c.protocol.toUpperCase()} ${phases[f.phase]}`;
    if (name) label.append(el('strong', '', name), el('span', '', f.actor === 'originator' ? ' (original caller) · ' : ' · '));
    const action = c.protocol === 'tcp' ? {
      listen: 'Listening for connections', accept: 'Accepted a connection', attempt: 'Connection attempted',
      established: 'Connection established', failed: 'Connection failed', closed: 'Socket closed', transfer: 'Traffic measured'
    }[f.phase] : phase;
    label.append(el('span', '', `${action} · ${endpoint}${hint}`), el('small', '', stamp(f.wall)));
    const record = detail(label,
      el('p', '', `${phase} · ${actor} · ${transport(c)} · ${endpoints(c, f.peer_source)}`),
      el('p', '', `Image ID ${row.executable ?? 'unknown'} · Cgroup ${f.cgroup ?? 'unknown'} · Interface index ${f.ifindex ?? 'unknown'}`),
      el('p', '', `Socket namespace ${f.socket?.netns ?? 'unknown'} · Lifetime ${f.socket?.lifetime ?? 'unknown'} · Errno ${f.errno ?? 'not reported'}`),
      el('p', 'mono', `Run ${boot_id} · Record ${row.seq} · Boot time ${f.at} ns`));
    if (f.started) record.append(el('p', '', `Linked start ${f.started} ns · Elapsed ${elapsed(BigInt(f.at) - BigInt(f.started))}`));
    if (f.traffic) record.append(el('p', '', `${source(f.traffic)} · ${counters(f.traffic)}`));
    if (c.remote) {
      const peerInfo = el('div', 'net-context');
      peerInfo.append(context(page, c.remote));
      record.append(peerInfo);
    }
    if (event) {
      record.append(el('p', 'mono', `Related event ${event.boot_id}/${event.event_id}`));
      investigation(record, event, view);
    }
    if (boot_id === page.boot_id && f.process) record.append(link('View process', 'processes', { ...f.process, boot_id }));
    return record;
  }

  function dnsRow(d, { key, elapsed, page, link }) {
    const type = d.qtype === 1 ? 'A' : d.qtype === 28 ? 'AAAA' : `Type ${d.qtype}`;
    const box = el('article', 'net-name');
    const heading = el('header', 'net-line');
    heading.append(el('strong', '', d.question));
    if (d.requester) heading.append(link('View requester', 'processes', { ...d.requester, boot_id: page.boot_id }));
    const info = detail('Lookup details', el('p', '', `${d.answer ? 'Matched answer' : 'Question'} · ${type} ${d.question}`),
      el('p', '', `${endpoints(d)} · Namespace ${d.netns ?? 'unknown'}`),
      el('p', '', `Requester ${d.requester ? key(d.requester) : 'unknown'}`));
    if (d.answer) info.append(el('p', 'mono', `${d.answer} · TTL ${d.ttl_s} s · Link expires ${d.expires} ns after boot`));
    const result = d.answer ? `Matched answer: ${d.answer}` : 'DNS lookup requested';
    box.append(heading, el('p', '', `${result} · ${elapsed(BigInt(page.at) - BigInt(d.at))} before snapshot`), info);
    return box;
  }

  // Informational only: no severity, alert or incident link.
  function activityRow(a, more, { key, elapsed, page, link, imageName }) {
    const box = el('article', 'net-name');
    const name = imageName(a.process, a.executable);
    const periodic = a.kind === 'periodic';
    const heading = el('header', 'net-line');
    heading.append(el('strong', '', name || 'Unnamed application'), link('View process', 'processes', { ...a.process, boot_id: page.boot_id }));
    const hint = origin({ protocol: a.protocol, direction: 'outbound', remote: a.peer }, a.peer_source);
    box.append(heading, el('p', '', `${periodic ? 'Similar intervals' : 'First seen'} · ${a.protocol.toUpperCase()} ${a.peer}${hint}`),
      el('p', 'muted', stamp(a.wall) + (periodic ?
        ` · About every ${elapsed(BigInt(a.interval_ns))} · ${a.samples} operations in ${elapsed(BigInt(a.at) - BigInt(a.started))}` : '')));
    if (more) box.append(el('p', 'muted', more));
    box.append(detail('Activity details',
      el('p', 'mono', `Process ${key(a.process)} · Image ${a.executable ?? 'unknown'} · Namespace ${a.netns}`),
      el('p', '', `${elapsed(BigInt(page.at) - BigInt(a.at))} before snapshot`)));
    return box;
  }

  // Combine only the same measurement basis and verified identity. A missing
  // direction contributes nothing to a measured subtotal, not a zero sample.
  function sum(rows, field) {
    const values = rows.map(b => b.traffic[field]).filter(v => v !== undefined);
    if (values.length) return values.reduce((n, v) => n + BigInt(v), 0n);
  }

  function application(rows, label, { page, elapsed, byteSize, key, link, imageName, inspect }) {
    const card = el('article', 'net-app');
    const intervals = new Map();
    for (const row of rows) {
      const id = `${row.start}:${row.end}`;
      if (!intervals.has(id)) intervals.set(id, []);
      intervals.get(id).push(row);
    }
    const groups = [...intervals.values()].sort(([a], [b]) => Number(BigInt(a.end) - BigInt(b.end)));
    const rates = groups.map(group => ['sent', 'received'].map(field => {
      const bytes = sum(group, field);
      const ns = BigInt(group[0].end) - BigInt(group[0].start);
      // Only bar geometry uses floating point. Labels preserve decimal counts.
      return { label: byteSize(bytes, ns), height: bytes === undefined ? null : Number(bytes) / Number(ns) };
    }));
    const peak = Math.max(0, ...rates.flat().map(rate => rate.height));
    const graph = el('div', 'net-plot');
    const total = field => byteSize(sum(rows, field));
    const heading = el('header');
    const { process, executable, traffic } = rows[0];
    const names = new Set(rows.map(b => imageName(b.process, b.executable)));
    const name = names.size === 1 && names.values().next().value;
    heading.append(name ? Desktop.tile(name) : Desktop.glyph('processes'), el('h3', '', name || (process ? 'Unnamed application' : 'Unattributed')), el('small', '', source(traffic)));
    if (process) {
      const history = button('Filter history', () => inspect(history, executable ?? key(process)), 'shell-link');
      heading.append(history);
    }
    const latest = groups.at(-1)[0];
    const [sent, received] = rates.at(-1);
    card.append(heading, el('p', '', `Sent ${total('sent')} · Received ${total('received')}`),
      el('p', 'muted net-rate', `Sent ${sent.label} · Received ${received.label} · ${elapsed(BigInt(latest.end) - BigInt(latest.start))} interval ending ${elapsed(BigInt(page.at) - BigInt(latest.end))} before snapshot`));
    const list = detail(`Intervals and peers (${rows.length})`, graph, el('small', 'mono', label));
    if (executable) {
      const keys = [...new Set(rows.map(b => key(b.process)))];
      list.append(el('small', 'mono', `PID ${keys.join(', ')}`));
    }
    for (const [i, group] of groups.entries()) {
      const { start, end } = group[0];
      const age = elapsed(BigInt(page.at) - BigInt(end));
      const duration = elapsed(BigInt(end) - BigInt(start));
      const band = el('div', 'net-band');
      band.append(el('small', '', `${age} before snapshot · ${duration} interval`));
      for (const [j, rate] of rates[i].entries()) {
        const meter = el('meter');
        meter.setAttribute('aria-hidden', 'true');
        meter.value = rate.height && peak ? rate.height / peak : 0;
        meter.hidden = rate.height === null;
        const lane = el('div', j ? 'net-received' : 'net-sent');
        lane.append(el('span', '', `${j ? 'Received' : 'Sent'} ${rate.label}`), meter);
        band.append(lane);
      }
      graph.append(band);
      for (const b of group) {
        const peer = el('section');
        const caller = imageName(b.process, b.executable);
        peer.append(el('p', 'mono', `Boot ns ${start}–${end} · ${transport(b.connection)} · ${endpoints(b.connection, b.peer_source)}`),
          el('p', '', `Caller ${b.process ? key(b.process) : 'unknown'}${caller ? ` · ${caller}` : ''} · Namespace ${b.socket?.netns ?? 'unknown'} · Lifetime ${b.socket?.lifetime ?? 'unknown'}`),
          el('p', '', counters(b.traffic)));
        if (b.process) peer.append(link('View process', 'processes', { ...b.process, boot_id: page.boot_id }));
        list.append(peer);
      }
    }
    card.append(list);
    return card;
  }

  // Each row is already a subtotal across peers. Never fold rows into each
  // other, the rate window or a previous page.
  function runningTotals({ page, key, elapsed, byteSize, imageName, inspect }, match, direction, protocol) {
    const box = el('section', 'net-totals');
    const title = el('h3', '', 'Running totals');
    box.append(title);
    const totals = page.totals;
    let reason;
    if (!totals) reason = 'Unavailable. This agent did not report running totals.';
    else if (direction) reason = 'Omitted while filtering direction. Totals have no connection or operation direction.';
    else if (protocol === 'udp' && !page.coverage.udp) reason = 'UDP is off. An administrator can enable agent.udp_monitor.';
    else if (!totals.length) reason = 'No byte measurements reported yet in this accounting scope.';
    const rows = reason ? [] : totals.filter(t => match(t, t.process, t.executable));
    if (!rows.length) {
      box.append(el('p', 'muted', reason ?? 'No matching groups. Filter by application or protocol, not peer.'));
      return box;
    }
    const at = BigInt(page.at), since = BigInt(rows[0].since);
    box.append(el('p', 'muted', `Measured over ${elapsed(at - since)} across remote addresses. The time filter applies only to recent traffic.`));
    const more = rows.length > 3 && detail(`Show ${rows.length - 3} more groups`);
    for (const [i, t] of rows.entries()) {
      const label = el('span', 'net-volume');
      const caller = el('span');
      const name = imageName(t.process, t.executable);
      caller.append(el('strong', '', t.process ? name || 'Unnamed application' : 'Unassigned'),
        el('small', '', `${t.protocol.toUpperCase()} · ${source(t)}${t.incomplete ? ' · Incomplete' : ''}`));
      label.append(caller);
      const row = detail(label);
      row.classList.add('net-total');
      if (t.incomplete) row.append(el('p', '', 'Some earlier counts may be missing because a storage or counting limit was reached.'));
      const last = BigInt(t.last);
      row.append(el('p', '', t.process ? `${name ? `${name} · ` : ''}PID ${key(t.process)} · Image ID ${t.executable ?? 'unknown'}` : 'No verified caller'),
        el('p', '', `Namespace ${t.netns} · Last included ${last} ns after boot · ${elapsed(at - last)} before snapshot`));
      for (const [field, direction] of [['sent', 'Sent'], ['received', 'Received']]) {
        const bytes = t[field];
        label.append(el('span', `net-${field}`, `${direction} ${byteSize(bytes)}`));
        if (bytes !== undefined) row.append(el('p', 'mono', `${direction} ${BigInt(bytes)} bytes`));
      }
      if (t.process) {
        const history = button('History for caller', () => inspect(history, key(t.process)), 'shell-link');
        row.append(history);
      }
      (i < 3 ? box : more).append(row);
    }
    if (more) box.append(more);
    box.append(detail('How totals are counted', el('p', '', `${rows.length} of ${totals.length} groups. Across peers since ${since} ns after boot. ` +
      'Measured bytes only, not wire totals. Do not add sources, intervals or pages. Check coverage and gaps.')));
    return box;
  }

  // Keep the shell's evidence selection for access renewal during Follow.
  let tab = 'Applications';
  function open(name) {
    tab = name;
    go('network', 'evidence', { keepFilter: true });
  }

  function render(root, ctx, helpers) {
    const { signal } = ctx;
    const panel = el('section', 'shell-page net-evidence');
    const top = el('header', 'net-line');
    const heading = el('h2', '', 'Traffic & history');
    const state = el('p', 'muted net-state');
    state.setAttribute('role', 'status');
    const follow = button('Follow traffic', () => {
      following = !following;
      if (following) load();
      else if (busy) updateFollow();
      else draw();
    });
    const reload = button('Newest', () => load());
    top.append(heading, state, follow, reload);
    const report = el('div', 'net-report');
    const controls = el('div', 'net-line net-tabs');
    controls.setAttribute('role', 'group');
    controls.setAttribute('aria-label', 'Network views');
    const filters = el('div', 'net-line net-filters');
    const options = el('div', 'net-line');
    options.id = 'traffic-options';
    options.hidden = true;
    const refine = button('Filters', () => {
      options.hidden = !options.hidden;
      refine.setAttribute('aria-expanded', String(!options.hidden));
    });
    refine.setAttribute('aria-expanded', 'false');
    refine.setAttribute('aria-controls', options.id);
    filters.append(refine, options);
    const results = el('div', 'panel net-results');
    const paging = el('div', 'net-line');
    const older = button('Older records', () => load(true));
    const seek = button('Find older matches', () => load(true, true));
    paging.append(older, seek);
    panel.append(top, controls, report, filters, results, paging);
    root.append(panel);
    let page, started, tick, timer, expiry, onOlder = false, following = false, busy = false, stopped = false;
    if (ctx.entering) tab = 'Applications';
    let names = new Map(), ageLimit, scanned = 0, expired = 0;
    let lastKeys = [], unavailable = false;
    let snapshotTick = performance.now() - Math.max(0, Date.now() - ctx.now);
    const age = () => Math.max(Date.now() - ctx.now, performance.now() - snapshotTick);
    const records = new Map();
    const tabs = ['Applications', 'Activity', 'History', 'DNS'].map(name => button(name, () => {
      tab = name;
      following = false;
      draw();
    }));
    controls.append(...tabs);
    function select(label, choices) {
      const s = el('select');
      s.setAttribute('aria-label', label);
      for (const [value, name] of choices) s.append(new Option(name, value));
      s.addEventListener('change', draw);
      options.append(s);
      return s;
    }
    const protocol = select('Protocol', [['', 'All protocols'], ['tcp', 'TCP'], ['udp', 'UDP']]);
    const direction = select('Direction', [['', 'All directions'], ['inbound', 'Inbound'], ['outbound', 'Outbound'], ['none', 'Not reported']]);
    const kind = select('Activity kind', [['', 'All activity'], ['first_peer', 'First seen'], ['periodic', 'Similar intervals']]);
    const span = select('Traffic window', [['0', 'All intervals'], ['10', 'Last 10 seconds'], ['60', 'Last minute']]);
    const search = el('input');
    search.type = 'search';
    search.maxLength = 100;
    search.addEventListener('input', draw);
    filters.prepend(search);

    function updateFollow() {
      clearTimeout(timer);
      follow.setAttribute('aria-pressed', String(following));
      follow.textContent = following ? 'Stop following' : 'Follow traffic';
      follow.hidden = !following && (tab !== 'Applications' || !page?.coverage.accounting || page.coverage.paused);
      if (following && !busy && !follow.hidden) timer = setTimeout(() => {
        if (fresh() && continueFollow()) load();
      }, 5000);
    }

    function continueFollow() {
      const focused = document.activeElement;
      if (following && !report.contains(focused) && !filters.contains(focused) && !results.contains(focused) &&
          !panel.querySelector('details[open]') && !document.querySelector('dialog[open]')) return true;
      following = false;
      updateFollow();
      state.textContent = state.textContent.replace(' · Following every 5 s', ' · Follow stopped');
      return false;
    }

    function clear() {
      clearTimeout(expiry);
      page = null;
      names.clear();
      lastKeys = [];
      records.clear();
      results.replaceChildren();
      report.replaceChildren();
      controls.hidden = filters.hidden = results.hidden = paging.hidden = true;
    }

    function stop(title, message) {
      if (stopped || signal.aborted) return;
      const focused = panel.contains(document.activeElement);
      clearTimeout(ageLimit);
      stopped = true;
      following = false;
      clear();
      search.value = '';
      updateFollow();
      reload.hidden = true;
      state.textContent = `${title}. ${message}`;
      const retry = button('Refresh and retry', Desktop.refresh);
      report.append(retry, button('View sampled holders', () => go('network')));
      if (focused) retry.focus();
    }

    function fresh() {
      if (signal.aborted || stopped) return false;
      if (Date.now() >= ctx.now && age() < 60000 && ctx.configError?.title !== 'Stale snapshot' && !document.hidden) return true;
      stop('Snapshot expired', 'Refresh to check access and scope.');
      return false;
    }

    function usable(node) {
      // Timers can be delayed by suspend. Prune before following a link too.
      if (!node.isConnected || !fresh()) return false;
      draw(true);
      return node.isConnected;
    }

    function link(label, route, selection) {
      const action = button(label, () => {
        if (usable(action)) go(route, selection);
      }, 'shell-link');
      return action;
    }

    function inspect(action, query) {
      if (!usable(action)) return;
      search.value = query;
      following = false;
      tab = 'History';
      draw();
    }

    function imageName(process, image, boot = ctx.status.boot_id) {
      if (process && image && boot === ctx.status.boot_id) return names.get(`${helpers.key(process)}/${image}`);
    }

    function match(c, process, image, boot = ctx.status.boot_id) {
      const query = search.value.trim().toLowerCase();
      if (tab !== 'DNS' && ((protocol.value && protocol.value !== c.protocol) ||
          (tab !== 'Activity' && direction.value && direction.value !== (c.direction ?? 'none')))) return false;
      const id = process && helpers.key(process);
      if (c.source && /^\d+$/.test(query)) return String(process?.pid) === query;
      if (/^\d+@\d+$/.test(query)) return id === query && boot === ctx.status.boot_id;
      if (/^\d+:\d+$/.test(query)) return image === query && boot === ctx.status.boot_id;
      return [id, image, c.remote, c.local, imageName(process, image, boot)].join(' ').toLowerCase().includes(query);
    }
    const matches = row => match(row.fact.connection, row.fact.process, row.executable, row.boot_id);

    function draw(expiring = false) {
      if (!page || !fresh()) return;
      clearTimeout(expiry);
      // Include time in transit. Expire even if keyboard focus defers shell refresh.
      const spent = BigInt(Math.ceil(Math.max(Date.now() - started, performance.now() - tick))) * 1000000n;
      let next = 60000000000n;
      const keep = left => {
        if (left <= spent) return false;
        if (left - spent < next) next = left - spent;
        return true;
      };
      const at = BigInt(page.at), wall = BigInt(page.wall);
      const c = page.coverage;
      const changed = new Set();
      function trim(field, name, test) {
        if (!page[field]) return;
        const before = page[field].length;
        page[field] = page[field].filter(test);
        if (before !== page[field].length) changed.add(name);
        if (field === 'records') expired += before - page[field].length;
      }
      trim('dns', 'DNS', d => keep(BigInt(d.at) + 300n * second - at) && (!d.expires || keep(BigInt(d.expires) - at)));
      trim('traffic', 'Applications', b => keep(BigInt(b.end) + 60n * second - at));
      trim('activity', 'Activity', a => keep(BigInt(a.at) + 1800n * second - at));
      if (c.history_ms) trim('records', 'History', r => keep(BigInt(r.fact.wall) + BigInt(c.history_ms) * 1000000n - wall));
      trim('context', 'History', m => keep(BigInt(m.expires) - wall) &&
        page.records.some(r => r.fact.connection.remote && Desktop.peerAddress(r.fact.connection.remote) === m.peer));
      expiry = setTimeout(() => draw(true), Math.max(1, Number(next / 1000000n)));
      if (expiring === true && !changed.has(tab)) return;
      if (expiring !== true) {
        records.clear();
        updateFollow();
      } else {
        for (const row of records.keys()) if (!page.records.includes(row)) records.delete(row);
      }
      const app = tab === 'Applications', dns = tab === 'DNS', activity = tab === 'Activity';
      for (const t of tabs) t.setAttribute('aria-pressed', String(t.textContent === tab));
      protocol.hidden = dns;
      direction.hidden = dns || activity;
      kind.hidden = !activity;
      span.hidden = !app;
      refine.hidden = dns;
      const active = [protocol, direction, kind, span].filter(s => !s.hidden && s.selectedIndex > 0).length;
      refine.textContent = active ? `Filters (${active})` : 'Filters';
      paging.hidden = tab !== 'History' || !page.next_before;
      seek.hidden = !search.value.trim() && !protocol.value && !direction.value;
      search.placeholder = dns ? 'Requester PID or resolver' : 'App or address';
      search.setAttribute('aria-label', dns ? 'Filter by requester PID or resolver' : 'Filter by application name, image ID, PID, PID@start or peer');
      const view = { ...helpers, page, ctx, link, inspect, imageName, usable, verify, fail };
      const body = [], charts = [];
      let note, none, totals;
      let message = '';
      if (app) {
        const groups = new Map();
        const since = span.value === '0' ? 0n : at - BigInt(span.value) * second;
        for (const b of page.traffic) {
          if (BigInt(b.start) < since || !match(b.connection, b.process, b.executable)) continue;
          const label = b.executable ? `Image ${b.executable}` : b.process ? `PID ${helpers.key(b.process)} · Image unknown` : 'Unattributed';
          const id = `${label}/${b.traffic.source}`;
          if (!groups.has(id)) groups.set(id, { label, rows: [] });
          groups.get(id).rows.push(b);
        }
        for (const group of groups.values()) body.push(application(group.rows, group.label, view));
        if (c.accounting) {
          const current = expiring === true && results.querySelector('.net-totals');
          totals = current || runningTotals(view, match, direction.value, protocol.value);
          charts.push(el('h3', '', 'Recent traffic'));
        }
        none = c.accounting ? 'No matching evidence in this time range. Check the filters or choose Newest to refresh.' :
          'Traffic measurement is off. An administrator can enable it.';
        note = c.accounting ? 'Window subtotals only, not wire totals. Up to 64 intervals ending in the last 60 s. Rates use whole reported intervals only. Bars share a scale within each group. Direction is the connection or operation direction.' :
          'Accounting off. An administrator can enable agent.network_accounting.';
      } else if (dns) {
        for (const d of page.dns) if (match(d, d.requester)) body.push(dnsRow(d, view));
        if (c.dns) charts.push(el('p', 'muted', 'DNS lookups show names requested, not websites visited.'));
        none = c.dns ? 'No matching lookups in this snapshot. Check the filter or choose Newest to refresh.' : 'DNS collection is off. An administrator can enable it.';
        note = c.dns ? 'Transient questions and matched answers, not visits. A resolver may represent many clients. Encrypted DNS names are not visible.' :
          'DNS off. Requires separate UDP and DNS opt-ins.';
      } else if (activity) {
        const counted = new Set();
        for (const a of page.activity ?? []) {
          if ((kind.value && kind.value !== a.kind) || !match({ protocol: a.protocol, remote: a.peer }, a.process, a.executable)) continue;
          const group = `${helpers.key(a.process)}/${a.kind}`;
          const omitted = a.omitted && a.omitted !== '0';
          body.push(activityRow(a, !counted.has(group) && (omitted || a.incomplete) &&
            `${a.incomplete ? 'At least ' : ''}${a.omitted ?? '0'} more of this kind for this process not listed`, view));
          counted.add(group);
        }
        note = 'Informational patterns, not alerts or threat verdicts. First seen means first by this process, in this namespace, while the detector remembers it: ' +
          'since the agent started, up to 30 minutes. Not the first contact ever on this host. Polling and keepalives also produce similar intervals.';
        if (!c.detection) note += ' Audit detection off. An administrator can enable agent.network_detection.';
        if (body.length) charts.push(el('p', 'muted', 'These patterns are for reference, not alerts. First seen covers up to 30 minutes for each process.'));
        none = !c.detection ? 'Activity tracking is off. An administrator can enable it to show new and repeating contacts.' :
          !page.activity ? 'Activity unavailable. This agent does not report it.' :
          page.activity.length ? 'No matching activity. Check filters.' : 'Nothing seen yet in the detector memory. Check coverage and gaps.';
      } else {
        const rows = page.records.filter(matches);
        for (const row of rows) {
          // Expiring a different row must not close an investigation in progress.
          let node = expiring === true && records.get(row);
          if (!node) {
            node = history(row, view);
            records.set(row, node);
          } else if (row.fact.connection.remote) {
            node.querySelector('.net-context').replaceChildren(context(page, row.fact.connection.remote));
          }
          body.push(node);
        }
        if (rows.length) charts.push(detail('Activity over time', historyPlot(rows)));
        note = `${onOlder ? 'Older page' : 'Newest page'} by admission. Attempts do not establish success. An originator is not a current owner. A UDP bind is neither a listener nor inbound traffic. Missing outcomes are unknown.`;
        note += ' Retention is an upper bound. TCP transfer samples are transient. Repeated UDP operations may be sampled. History is not a complete packet ledger.';
        if (onOlder) message = 'Older records. ';
        if (scanned) message = `Checked ${scanned} older pages. Showing the last page only. `;
        if (expired) message += `${expired} expired since this read.`;
        if (!seek.hidden) note += ' Exact image IDs and PID@start match this run only. Find older matches checks up to four more pages.';
        none = 'No matching records on this page. Check filters, retention and gaps.';
      }
      if (!dns && unavailable) message += ' Image labels unavailable on this CLI.';
      const focused = document.activeElement;
      const inside = results.contains(focused);
      report.querySelector('.net-limits').textContent = note;
      if (tab === 'History') results.replaceChildren(...body, ...charts);
      else results.replaceChildren(...charts, ...body);
      if (message) results.prepend(el('p', 'muted', message));
      if (!body.length) results.append(el('p', 'net-empty', none));
      if (totals) results.append(totals);
      if (app && typeof window.networkPacketView === 'function') {
        const packets = window.networkPacketView(page);
        if (packets instanceof Node) results.append(packets);
      }
      if (inside && focused.isConnected) focused.focus({ preventScroll: true });
      else if (inside) tabs.find(t => t.textContent === tab).focus();
      if (tab === 'History' && !page.next_before) results.append(el('small', '', 'No older continuation reported.'));
      state.textContent = `${app ? 'Recent traffic' : tab}: ${body.length} shown${following ? ' · Following every 5 s' : ''}`;
    }

    function fail(error) {
      if (!fresh()) return;
      // Older agents can report unknown_request through the CLI's generic refusal exit.
      const legacy = ['Incompatible response', 'Read unavailable'].includes(error.title);
      const message = error.title ? error.message : 'Network evidence unavailable.';
      stop(error.title || 'Invalid response', legacy ? `${message} Older versions may only support sampled holders.` : message);
    }

    function limitAge() {
      clearTimeout(ageLimit);
      ageLimit = setTimeout(() => stop('Snapshot expired', 'Refresh to check access and scope.'), Math.max(0, 60000 - age()));
    }

    function checkpoint(p, olderPage) {
      const { boot_id, generation, at, coverage } = p;
      return { boot_id, generation, at, coverage, next_before: olderPage ? p.next_before : undefined, records: olderPage ? lastKeys : [] };
    }

    async function verify() {
      // Recheck collection and access after a potentially slow set of store reads.
      await Desktop.network({ limit: 1 }, checkpoint(page, false));
    }

    async function load(olderPage = false, find = false) {
      if (busy || !fresh() || (olderPage && !page?.next_before)) return;
      const followRead = following;
      let previous = page && (olderPage || following) ? checkpoint(page, olderPage) : undefined;
      const prior = page?.generation;
      busy = true;
      if (!following) {
        clear();
        state.textContent = 'Reading network evidence…';
      }
      updateFollow();
      try {
        if (following && age() >= 30000) {
          const renewing = performance.now();
          if (!await Desktop.renewNetwork(ctx)) return stop('Snapshot changed', 'Refresh to check access and scope.');
          snapshotTick = renewing;
          if (!fresh()) return;
        }
        scanned = 0;
        let result;
        do {
          const start = Date.now(), clock = performance.now();
          result = await Desktop.network(olderPage ? { before: previous.next_before } : {}, previous);
          if (!fresh()) return;
          if (prior !== undefined && prior !== result.generation) return stop('Network scope changed', 'Refresh to read the new policy.');
          const c = result.coverage;
          if (!c.enabled || c.paused) {
            stop(status(c), c.paused ? 'Evidence is unavailable while paused.' : 'An administrator can enable agent.network_monitor.');
            report.prepend(detail('Network coverage and limits', scope(result)));
            return;
          }
          let labels = new Map();
          const actors = [...result.traffic, ...result.records, ...(result.activity ?? []), ...(result.totals ?? [])];
          if (!unavailable && actors.some(row => row.executable && (!row.boot_id || row.boot_id === result.boot_id))) {
            try {
              labels = await Desktop.networkImages();
            } catch (error) {
              if (error.title !== 'Incompatible response') throw error;
              unavailable = true;
            }
            if (!fresh()) return;
          }
          // A user can stop Follow or begin inspecting while either read is in
          // flight. Check access and scope first, then leave the focused DOM intact.
          if (followRead && !continueFollow()) {
            busy = false;
            return;
          }
          names = labels;
          started = start;
          tick = clock;
          lastKeys = result.records.map(({ boot_id, seq }) => ({ boot_id, seq }));
          if (!find || ++scanned >= 4 || !result.next_before || result.records.some(matches)) break;
          previous = checkpoint(result, true);
        } while (fresh());
        if (!fresh()) return;
        page = result;
        expired = 0;
        limitAge();
        const c = page.coverage;
        if (!c.accounting) following = false;
        onOlder = olderPage;
        const losses = Object.values(page.gaps).some(v => typeof v === 'string' && v !== '0');
        const review = losses || !c.checks.length || c.checks.some(r => !['live', 'off'].includes(r.state));
        const summary = detail(review ? 'Coverage · Some activity may be missing' : 'Coverage and limits',
          el('p', 'net-limits'), scope(page));
        if (losses) summary.append(el('p', '', 'Losses reported in this snapshot.'));
        report.replaceChildren(summary);
        controls.hidden = filters.hidden = results.hidden = false;
        busy = false;
        draw();
        if (olderPage) tabs.find(t => t.textContent === tab).focus();
      } catch (error) {
        fail(error);
      }
    }

    limitAge();
    document.addEventListener('visibilitychange', () => { if (document.hidden) stop('Evidence hidden', 'Refresh to check access and scope.'); }, { signal });
    signal.addEventListener('abort', () => {
      clearTimeout(ageLimit);
      clearTimeout(timer);
      clear();
      search.value = '';
    }, { once: true });
    return load();
  }

  return { render, scope, open };
})();
