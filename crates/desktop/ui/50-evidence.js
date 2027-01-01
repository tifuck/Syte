// Socket evidence is independent of the sampled holders and legacy packet lists.
const networkEvidence = (() => {
  'use strict';
  const { el, button, text, items, go, announce } = Desktop;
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
    if (!ms) return 'Memory only';
    const [scale, unit] = [[86400000, 'd'], [3600000, 'h'], [60000, 'min'], [1000, 's'], [1, 'ms']].find(([n]) => ms % n === 0);
    return `Local retention up to ${ms / scale} ${unit}`;
  }
  const status = c => c.paused ? 'Paused' : c.enabled ? 'Monitoring enabled' : 'Monitoring off';
  const detail = (label, ...children) => {
    const box = el('details', 'shell-details');
    box.append(el('summary', '', label), ...children);
    return box;
  };

  function scope({ coverage: c, generation, gaps, wall }) {
    const box = el('div', 'net-scope');
    const flag = v => v ? 'on' : 'off';
    box.append(el('p', '', `${status(c)} · UDP ${flag(c.udp)} · DNS ${flag(c.dns)} · Accounting ${flag(c.accounting)} · Audit detection ${flag(c.detection)}`),
      el('p', 'muted', `${stamp(wall)} · Policy ${generation} · ${retention(c)}. store.network_history_ms: ${c.history_ms.toLocaleString()} ms. No DNS names or address context in history.`),
      el('p', 'muted', 'Opt-ins do not prove coverage. A pause hides evidence; retained records may remain. New collection requires an administrator and a restart.'));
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

  function history(row, view) {
    const { page, ctx, key, elapsed, link } = view;
    const { fact: f, event, boot_id } = row;
    const c = f.connection;
    const actor = f.process ? `${f.actor} ${key(f.process)}` : 'unknown process';
    const record = detail(`${stamp(f.wall)} · ${c.protocol.toUpperCase()} ${phases[f.phase]} · ${c.remote ?? (c.direction ? 'Unknown peer' : c.local ?? 'Unknown endpoint')}${f.peer_source === 'connected_socket' ? origin(c, f.peer_source) : ''} · ${actor}`,
      el('p', 'mono', `${transport(c)} · ${endpoints(c, f.peer_source)}`),
      el('p', '', `Image ID ${row.executable ?? 'unknown'} · Cgroup ${f.cgroup ?? 'unknown'} · Interface index ${f.ifindex ?? 'unknown'}`),
      el('p', '', `Socket namespace ${f.socket?.netns ?? 'unknown'} · Lifetime ${f.socket?.lifetime ?? 'unknown'} · Errno ${f.errno ?? 'not reported'}`),
      el('p', 'mono', `Run ${boot_id} · Record ${row.seq} · Boot time ${f.at} ns`));
    if (f.started) record.append(el('p', '', `Linked start ${f.started} ns · Elapsed ${elapsed(BigInt(f.at) - BigInt(f.started))}`));
    if (f.traffic) record.append(el('p', '', `${source(f.traffic)} · ${counters(f.traffic)}`));
    if (c.remote) record.append(context(page, c.remote));
    if (event) {
      record.append(el('p', 'mono', `Related event ${event.boot_id}/${event.event_id}`));
      // An event key is not an alert ID. Follow only an actual citation on this host.
      const alert = !ctx.alertError && !ctx.newerError && ctx.allAlerts.find(a => {
        const e = a.body.alert;
        const refs = e.payload.evidence.events;
        return e.host_id === ctx.status.host_id && e.boot_id === event.boot_id && !refs?.truncated &&
          items(refs).slice(0, 32).some(r => r?.boot_id === event.boot_id && r.event_id === event.event_id);
      });
      if (alert) record.append(link(`Cited by ${alert.rule} · Open alert`, 'alerts', alert.id));
      else record.append(el('small', '', 'No confirmed citation in loaded alerts.'));
    }
    if (boot_id === page.boot_id && f.process) record.append(link('View process', 'processes', { ...f.process, boot_id }));
    return record;
  }

  function dnsRow(d, { key, elapsed, page, link }) {
    const type = d.qtype === 1 ? 'A' : d.qtype === 28 ? 'AAAA' : `Type ${d.qtype}`;
    const box = el('article', 'net-name');
    box.append(el('strong', 'mono', `${d.answer ? 'Matched answer' : 'Question'} · ${type} ${d.question}`),
      el('p', '', `${endpoints(d)} · Namespace ${d.netns ?? 'unknown'}`),
      el('p', '', `Requester ${d.requester ? key(d.requester) : 'unknown'} · ${elapsed(BigInt(page.at) - BigInt(d.at))} before snapshot`));
    if (d.answer) box.append(el('p', 'mono', `${d.answer} · TTL ${d.ttl_s} s · Link expires ${d.expires} ns after boot`));
    if (d.requester) box.append(link('View requester', 'processes', { ...d.requester, boot_id: page.boot_id }));
    return box;
  }

  // Informational only: no severity, alert or incident link.
  function activityRow(a, more, { key, elapsed, page, link }) {
    const box = el('article', 'net-name');
    const periodic = a.kind === 'periodic';
    box.append(el('strong', 'mono', `${periodic ? 'Similar intervals' : 'First seen'} · ${a.protocol.toUpperCase()} ${a.peer}${origin({ protocol: a.protocol, direction: 'outbound', remote: a.peer }, a.peer_source)}`),
      el('p', '', `Process ${key(a.process)} · Image ${a.executable ?? 'unknown'} · Namespace ${a.netns}`),
      el('p', '', `${stamp(a.wall)} · ${elapsed(BigInt(page.at) - BigInt(a.at))} before snapshot` + (periodic ?
        ` · About every ${elapsed(BigInt(a.interval_ns))} · ${a.samples} operations in ${elapsed(BigInt(a.at) - BigInt(a.started))}` : '')));
    if (more) box.append(el('p', 'muted', more));
    box.append(link('View process', 'processes', { ...a.process, boot_id: page.boot_id }));
    return box;
  }

  // Combine only the same measurement basis and verified identity. A missing
  // direction contributes nothing to a measured subtotal, not a zero sample.
  function sum(rows, field) {
    const values = rows.map(b => b.traffic[field]).filter(v => v !== undefined);
    if (values.length) return values.reduce((n, v) => n + BigInt(v), 0n);
  }

  function application(rows, label, { page, elapsed, byteSize, key, link }) {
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
    heading.append(el('h3', '', label), el('span', 'muted', source(rows[0].traffic)));
    card.append(heading, el('p', '', `Sent ${total('sent')} · Received ${total('received')}`));
    const list = detail(`Intervals and peers (${rows.length}) · Exact counts`);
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
        peer.append(el('p', 'mono', `Boot ns ${start}–${end} · ${transport(b.connection)} · ${endpoints(b.connection, b.peer_source)}`),
          el('p', '', `Caller ${b.process ? key(b.process) : 'unknown'} · Namespace ${b.socket?.netns ?? 'unknown'} · Lifetime ${b.socket?.lifetime ?? 'unknown'}`),
          el('p', '', counters(b.traffic)));
        if (b.process) peer.append(link('View process', 'processes', { ...b.process, boot_id: page.boot_id }));
        list.append(peer);
      }
    }
    card.append(graph, list);
    return card;
  }

  function render(root, ctx, helpers) {
    const { signal } = ctx;
    const panel = el('section', 'shell-page net-evidence');
    const top = el('header', 'net-line');
    const heading = el('h2', '', 'Traffic & history');
    const state = el('p', 'muted');
    state.setAttribute('role', 'status');
    const follow = button('Follow traffic', () => {
      following = !following;
      if (following) load();
      else if (busy) updateFollow();
      else draw();
    });
    const reload = button('Newest', () => load());
    top.append(heading, follow, reload);
    const report = el('div');
    const controls = el('div', 'net-line');
    const filters = el('div', 'net-line');
    const results = el('div', 'panel net-results');
    const older = button('Older records', () => load(true));
    panel.append(top, state, report, controls, filters, results, older);
    root.append(panel);
    let page, started, tick, timer, expiry, onOlder = false, following = false, busy = false, stopped = false;
    let tab = 'Applications';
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
      filters.append(s);
      return s;
    }
    const protocol = select('Protocol', [['', 'All protocols'], ['tcp', 'TCP'], ['udp', 'UDP']]);
    const direction = select('Direction', [['', 'All directions'], ['inbound', 'Inbound'], ['outbound', 'Outbound'], ['none', 'Not reported']]);
    const kind = select('Activity kind', [['', 'All activity'], ['first_peer', 'First seen'], ['periodic', 'Similar intervals']]);
    const span = select('Traffic window', [['0', 'All intervals'], ['10', 'Last 10 seconds'], ['60', 'Last minute'], ['300', 'Last 5 minutes']]);
    const search = el('input');
    search.type = 'search';
    search.placeholder = 'Image ID, PID or peer';
    search.maxLength = 100;
    search.setAttribute('aria-label', 'Filter by application image ID, PID, PID@start or peer');
    search.addEventListener('input', draw);
    filters.append(search);

    function updateFollow() {
      clearTimeout(timer);
      follow.setAttribute('aria-pressed', String(following));
      follow.textContent = following ? 'Stop following' : 'Follow traffic';
      follow.hidden = !following && (tab !== 'Applications' || !page?.coverage.accounting || page.coverage.paused);
      if (following && !busy && !follow.hidden) timer = setTimeout(() => {
        if (document.hidden || filters.contains(document.activeElement) || results.contains(document.activeElement) ||
            panel.querySelector('details[open]') || document.querySelector('dialog[open]')) {
          following = false;
          updateFollow();
          state.textContent = state.textContent.replace(' · Following every 5 s', ' · Follow stopped');
        } else load();
      }, 5000);
    }

    function clear() {
      clearTimeout(expiry);
      page = null;
      results.replaceChildren();
      report.replaceChildren();
      controls.hidden = filters.hidden = results.hidden = older.hidden = true;
    }

    function stop(title, message) {
      const focused = panel.contains(document.activeElement);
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
      const age = Date.now() - ctx.now;
      if (age >= 0 && age < 60000 && ctx.configError?.title !== 'Stale snapshot' && !document.hidden) return true;
      stop('Snapshot expired', 'Refresh to check access and scope.');
      return false;
    }

    function link(label, route, selection) {
      const action = button(label, () => {
        if (action.isConnected && fresh()) go(route, selection);
      }, 'shell-link');
      return action;
    }

    function draw() {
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
      page.dns = page.dns.filter(d => keep(BigInt(d.at) + 300n * second - at) && (!d.expires || keep(BigInt(d.expires) - at)));
      if (page.context) page.context = page.context.filter(m => keep(BigInt(m.expires) - wall));
      if (page.activity) page.activity = page.activity.filter(a => keep(BigInt(a.at) + 1800n * second - at));
      const c = page.coverage;
      if (c.history_ms && page.records.some(r => !keep(BigInt(r.fact.wall) + BigInt(c.history_ms) * 1000000n - wall))) {
        return stop('History expired', 'Refresh to read retained records.');
      }
      expiry = setTimeout(draw, Math.max(1, Number(next / 1000000n)));
      updateFollow();
      const app = tab === 'Applications', dns = tab === 'DNS', activity = tab === 'Activity';
      for (const t of tabs) t.setAttribute('aria-pressed', String(t.textContent === tab));
      protocol.hidden = dns;
      direction.hidden = dns || activity;
      kind.hidden = !activity;
      span.hidden = !app;
      older.hidden = tab !== 'History' || !page.next_before;
      search.placeholder = dns ? 'Requester PID or resolver' : 'Image ID, PID or peer';
      const query = search.value.trim().toLowerCase();
      function match(c, process, image) {
        if (!dns && ((protocol.value && protocol.value !== c.protocol) || (!activity && direction.value && direction.value !== (c.direction ?? 'none')))) return false;
        const id = process && helpers.key(process);
        if (/^\d+@\d+$/.test(query)) return id === query;
        return [id, image, c.remote, c.local].join(' ').includes(query);
      }
      const view = { ...helpers, page, ctx, link };
      const body = [];
      let note, none = 'No matching evidence in this window. Check filters and coverage.';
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
        note = c.accounting ? 'Measured subtotals, not wire totals. Rates use whole reported intervals only. Bars share a scale within each group. Direction is the connection or operation direction.' :
          'Accounting off. An administrator can enable agent.network_accounting.';
      } else if (dns) {
        for (const d of page.dns) if (match(d, d.requester)) body.push(dnsRow(d, view));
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
        none = !c.detection ? 'Audit detection off. An administrator can enable agent.network_detection.' :
          !page.activity ? 'Activity unavailable. This agent does not report it.' :
          page.activity.length ? 'No matching activity. Check filters.' : 'Nothing seen yet in the detector memory. Check coverage and gaps.';
      } else {
        for (const row of page.records) if (match(row.fact.connection, row.fact.process, row.executable)) body.push(history(row, view));
        note = `${onOlder ? 'Older page' : 'Newest page'} by admission. Attempts do not establish success. An originator is not a current owner. A UDP bind is neither a listener nor inbound traffic. Missing outcomes are unknown.`;
      }
      const focused = results.contains(document.activeElement);
      results.replaceChildren(el('p', 'muted', note), ...body);
      if (focused) tabs.find(t => t.textContent === tab).focus();
      if (!body.length && !(app && !c.accounting) && !(dns && !c.dns)) {
        results.append(el('p', '', none));
      }
      if (tab === 'History' && !page.next_before) results.append(el('small', '', 'No older continuation reported.'));
      state.textContent = `${stamp(page.wall)} · ${retention(c)} · ${app ? 'Traffic groups' : tab}: ${body.length} shown${following ? ' · Following every 5 s' : ''}`;
    }

    async function load(olderPage = false) {
      if (busy || !fresh()) return;
      const previous = olderPage ? {
        boot_id: page.boot_id, generation: page.generation, at: page.at, next_before: page.next_before,
        coverage: page.coverage, records: page.records.map(({ boot_id, seq }) => ({ boot_id, seq }))
      } : undefined;
      const prior = page?.generation;
      busy = true;
      clear();
      updateFollow();
      state.textContent = 'Reading network evidence…';
      started = Date.now();
      tick = performance.now();
      try {
        const result = await Desktop.network(olderPage ? { before: previous.next_before } : {}, previous);
        if (!fresh()) return;
        if (prior !== undefined && prior !== result.generation) return stop('Network scope changed', 'Refresh to read the new policy.');
        const c = result.coverage;
        if (!c.enabled || c.paused) {
          stop(status(c), c.paused ? 'Evidence is unavailable while paused.' : 'An administrator can enable agent.network_monitor.');
          report.prepend(scope(result));
          return;
        }
        page = result;
        if (!c.accounting) following = false;
        onOlder = olderPage;
        const losses = Object.values(page.gaps).some(v => typeof v === 'string' && v !== '0');
        const review = losses || !c.checks.length || c.checks.some(r => !['live', 'off'].includes(r.state));
        const summary = detail(`Scope & gaps${losses ? ' · Losses reported' : review ? ' · Check coverage' : ''}`, scope(page));
        if (review) summary.classList.add('shell-warning');
        report.append(summary);
        controls.hidden = filters.hidden = results.hidden = false;
        busy = false;
        draw();
        if (olderPage) tabs.find(t => t.textContent === tab).focus();
      } catch (error) {
        if (!fresh()) return;
        // Older agents can report unknown_request through the CLI's generic refusal exit.
        const legacy = ['Incompatible response', 'Read unavailable'].includes(error.title);
        const message = error.title ? error.message : 'Network evidence unavailable.';
        stop(error.title || 'Invalid response', legacy ? `${message} Older versions may only support sampled holders.` : message);
      }
    }

    const ageLimit = setTimeout(() => stop('Snapshot expired', 'Refresh to check access and scope.'), Math.max(0, ctx.now + 60000 - Date.now()));
    document.addEventListener('visibilitychange', () => { if (document.hidden) stop('Evidence hidden', 'Refresh to check access and scope.'); }, { signal });
    signal.addEventListener('abort', () => {
      clearTimeout(ageLimit);
      clearTimeout(timer);
      clear();
      search.value = '';
    }, { once: true });
    return load();
  }

  return { render, scope };
})();
