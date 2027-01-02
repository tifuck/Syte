// Status, loaded alerts and sampled holders have independent coverage.
const networkDashboard = (() => {
  'use strict';
  const { el, button, icon, tile } = Desktop;
  const count = (n, noun) => `${n} ${noun}${n === 1 ? '' : 's'}`;

  function findings(ctx, stale, active) {
    const box = el('section', 'net-findings');
    if (stale || ctx.alertError || ctx.newerError) {
      box.append(el('small', 'shell-warning', 'Open network alerts unavailable. Refresh to check again.'));
      return box;
    }
    const network = ctx.allAlerts.filter(row => {
      const rule = row.body.alert.payload.rule_id;
      return !row.activity && typeof rule === 'string' && /^(LNX-C2-.+|network:.+|LNX-EXEC-0001)$/.test(rule);
    });
    const rank = ['critical', 'high', 'medium', 'low', 'info'];
    const priority = row => rank.indexOf(row.severity) < 0 ? rank.length : rank.indexOf(row.severity);
    const alerts = network.filter(a => a.state === 'open' || a.state === 'reopened')
      .sort((a, b) => priority(a) - priority(b) || b.lastSeen - a.lastSeen);
    const unknown = network.some(a => a.state === 'unknown');
    const scope = [ctx.partial || ctx.truncated ? 'Partial alert history' : 'Loaded alerts only',
      unknown && 'Unknown states excluded'].filter(Boolean).join(' · ');
    function link(row) {
      const open = button('', () => {
        if (active() && open.isConnected) Desktop.go('alerts', row.id);
      }, 'net-finding');
      open.title = `${row.state} · ${row.rule} · ${row.title} · Open alert ${row.id}`;
      open.append(el('strong', priority(row) < 2 ? 'net-urgent' : 'shell-warning', row.severity),
        el('span', '', row.title), el('small', '', row.rule), icon('right'));
      open.setAttribute('aria-label', open.title);
      return open;
    }
    if (alerts.length) {
      const all = button(`Open network alerts (${alerts.length})`, () => {
        if (!active()) return;
        const list = el('div', 'net-finding-list');
        list.append(...alerts.map(link));
        Desktop.modal('Open network alerts', el('small', '', scope + '. Open an alert for its recorded evidence. No link to sampled holders is implied.'), list);
      });
      all.setAttribute('aria-haspopup', 'dialog');
      box.append(all, link(alerts[0]));
    } else box.append(el('small', '', 'No open network alerts in loaded records'));
    box.append(el('small', 'net-alert-scope', scope));
    if (ctx.partial || ctx.truncated || unknown) {
      const marker = el('small', 'net-alert-partial', 'Partial');
      marker.title = scope;
      box.append(marker);
    }
    return box;
  }

  function monitoring(ctx, { stale, checks, cut, values }, active) {
    const strip = button('', () => {
      if (!active()) return;
      Desktop.modal('Monitoring at last status read', ...notes);
    }, 'net-monitors panel');
    strip.setAttribute('aria-haspopup', 'dialog');
    strip.disabled = stale;
    const notes = [el('p', 'net-checks', `${new Date(ctx.now).toLocaleTimeString()} · Monitoring checks are separate from socket sampling. Live does not establish complete coverage or safety.`)];
    if (cut) notes.push(el('p', 'shell-warning', 'Coverage checks truncated.'));
    function item(name, state) {
      const cell = el('span');
      const warn = ['paused', 'restart_required', 'degraded', 'stale', 'unavailable'].includes(state);
      cell.append(el('small', '', name), el('strong', warn ? 'shell-warning' : '', state.replaceAll('_', ' ')));
      strip.append(cell);
    }
    for (const [name, label] of [['network_monitor', 'Monitoring'], ['network_detection', 'Detection'],
      ['udp_monitor', 'UDP'], ['dns_queries', 'DNS'], ['network_indicators', 'Indicators'],
      ['network_packets', 'Packets'], ['network_baselines', 'Baselines']]) {
      const row = checks.get(name);
      let state = row?.state ?? 'unknown';
      if (!stale && !ctx.status.coverage) {
        const udp = values.get('network.udp.active');
        const dns = values.get('network.dns.enabled');
        if (name === 'udp_monitor') state = udp === 1n ? 'active' : udp === 0n ? 'inactive' : 'unknown';
        if (name === 'dns_queries' && udp === 1n) state = dns === 1n ? 'enabled' : dns === 0n ? 'disabled' : 'unknown';
      }
      item(label, state);
      const age = row?.last_success_age_s;
      notes.push(el('p', '', `${label}: ${state.replaceAll('_', ' ')} · ${row?.reason.replaceAll('_', ' ') ?? 'No unique check reported'} · Last success: ${age === undefined ? 'unknown' : `${age} s ago`}`));
    }
    const problems = ctx.status.health_problems;
    item('Agent health', stale || !problems ? 'unknown' : problems.length ? 'degraded' : 'ok');
    strip.append(icon('right'));
    notes.push(el('p', '', 'Indicators refers to approved network lists. Use IP checks for ordinary IP lists and the TCP hook.'), Desktop.health(ctx.status));
    return strip;
  }

  function overview(frame, ctx, ip) {
    const lifetime = new AbortController();
    const { signal } = lifetime;
    const header = el('header', 'net-overview');
    const snapshot = agentCoverage.snapshot(ctx);
    const tools = el('div', 'obs-reports');
    const active = () => {
      if (signal.aborted || !header.isConnected) return false;
      if (!document.hidden && Date.now() >= ctx.now && Date.now() - ctx.now < 60000) return true;
      expire();
      return false;
    };
    function expire() {
      if (signal.aborted || !header.isConnected) return;
      lifetime.abort();
      const retry = button('Refresh', Desktop.refresh);
      const focused = frame.contains(document.activeElement);
      frame.classList.remove('paged-route');
      frame.replaceChildren(el('p', 'shell-warning', 'Network snapshot expired. Refresh for current coverage and holders.'), retry);
      if (focused) retry.focus();
    }
    for (const [name, tab] of [['Rates', 'Applications'], ['Activity', 'Activity'], ['History', 'History'], ['DNS', 'DNS']]) {
      const action = button(name, () => { if (active()) networkEvidence.open(tab); });
      action.title = `Traffic & history · ${tab}`;
      tools.append(action);
    }
    tools.append(ip);
    header.append(findings(ctx, snapshot.stale, active), monitoring(ctx, snapshot, active), tools);
    frame.prepend(header);
    const timer = setTimeout(expire, Math.max(0, 60000 - snapshot.age));
    document.addEventListener('visibilitychange', () => { if (document.hidden) expire(); }, { signal });
    ctx.signal.addEventListener('abort', () => lifetime.abort(), { once: true });
    signal.addEventListener('abort', () => {
      clearTimeout(timer);
      const modal = document.querySelector('.net-finding-list, .net-checks, .net-ip')?.closest('dialog');
      if (modal) {
        modal.close();
        modal.querySelector('#overlay-body').replaceChildren();
      }
    }, { once: true });
    if (document.hidden || snapshot.age < 0 || snapshot.age >= 60000) expire();
    return { header, tools, signal, stop: () => lifetime.abort() };
  }

  function leadingGap(sample, rows) {
    const reasons = {
      unmatched: 'Some socket references could not be matched', other_namespace: 'Some sockets were in other namespaces',
      limited: 'A read limit was reached', malformed: 'Some records could not be parsed', denied: 'Access was denied',
      failed: 'Some reads failed', stale: 'Some records changed during the read', missing: 'Some data was missing'
    };
    for (const [name, gaps] of [['Socket', sample.socket_gaps], ['Process or field', sample.gaps]]) {
      const [cause, n] = Object.entries(gaps).sort((a, b) => b[1] - a[1])[0];
      if (n) return `${name} checks: ${reasons[cause]} (${n})`;
    }
    if (sample.offered < sample.eligible) return 'Only part of the process list was sampled';
    if (sample.processes.length < sample.offered || rows.some(row => !row.process)) return 'Some process details were unavailable';
    if (sample.incomplete) return 'Sample incomplete; this may affect other records';
    return '';
  }

  // Count socket keys, not holder rows. A peer is an endpoint, not a host.
  function totals(rows) {
    const sockets = new Map(), peers = new Set();
    for (const { socket: s, peer } of rows) {
      if (peer) peers.add(peer);
      const id = [s.inode, s.connection.protocol, s.connection.local, peer].join('/');
      const state = s.connection.protocol === 'udp' ? peer ? 'UDP with peer' : 'UDP no peer' :
        s.listening ? 'listening' : s.tcp_state === 'established' ? 'established' : s.tcp_state ? 'other TCP' : 'TCP state unknown';
      sockets.set(id, sockets.has(id) && sockets.get(id) !== state ? 'state unknown' : state);
    }
    const states = new Map();
    for (const state of sockets.values()) states.set(state, (states.get(state) ?? 0) + 1);
    const unknown = rows.some(row => row.socket.inode === '0');
    return { sockets: unknown ? 'Socket count unknown' : count(sockets.size, 'socket'), peers: peers.size,
      established: states.get('established') ?? 0,
      states: unknown ? 'Socket identity incomplete' : [...states].map(([name, n]) => `${n} ${name}`).join(' · ') };
  }

  function sampleLine(sample, rows, age) {
    const line = el('div', 'net-sample');
    const total = totals(rows);
    line.append(el('small', sample.stale ? 'shell-warning' : '', `${sample.stale ? 'Stale sample' : 'Sample'} · ${age} old at read · ${total.sockets} · ${count(rows.length, 'holder row')}`));
    const gap = leadingGap(sample, rows);
    if (gap) line.append(el('small', 'shell-warning', gap));
    return line;
  }

  function applications(rows, toggle) {
    const groups = new Map();
    for (const row of rows) {
      const image = row.process?.executable?.id;
      const id = image ? `Image ${image}` : `PID ${row.identity}`;
      if (!groups.has(id)) groups.set(id, []);
      groups.get(id).push(row);
    }
    const apps = [];
    for (const [id, members] of groups) {
      const title = members.every(row => row.title === members[0].title) ? members[0].title : id;
      const total = totals(members);
      const label = el('span', 'obs-main');
      label.append(icon('right'), tile(title), el('strong', '', title));
      const size = `${total.sockets} · ${count(total.peers, 'peer')}`;
      const heading = button('', () => toggle(heading), 'obs-app');
      heading.title = `${title} · ${id} · ${size} · ${total.states} · ${count(members.length, 'holder row')}`;
      heading.append(label, el('span', 'obs-app-count', size), el('span', 'obs-app-states', total.states), el('small', '', count(members.length, 'row')));
      heading.setAttribute('aria-expanded', 'false');
      apps.push({ heading, members, title, ...total });
    }
    return apps.sort((a, b) => b.established - a.established || b.peers - a.peers || a.title.localeCompare(b.title));
  }

  return { overview, sampleLine, applications };
})();
