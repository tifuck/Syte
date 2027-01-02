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

  function staleStatus(now) {
    // The shell defers its one-minute refresh while a control has focus.
    const age = Date.now() - now;
    return !(age >= 0 && age < 60000);
  }

  function counter(list, name) {
    if (list?.truncated) return null;
    const matches = Desktop.items(list).filter(row => row?.name === name);
    const value = matches.length === 1 ? matches[0].value : null;
    return decimal(value) ? BigInt(value) : null;
  }

  function destinationCoverage({ status, config, configError, now }) {
    const { content, ip_quality: quality } = status.rule_health || {};
    const { pipeline } = status;
    const truncated = [content, quality, pipeline].some(list => list?.truncated);
    const count = counter(content, 'ioc.ip');
    const skipped = counter(content, 'ioc.local_skipped');
    // A missing build flag is compatible with older agents; an invalid one is not.
    const flag = name => Desktop.items(pipeline).some(row => row.name === name) ? counter(pipeline, name) : undefined;
    const built = flag('sensor.process.built_in');
    const hook = flag('sensor.process.connect.attached');
    const absent = built === 0n && (hook === undefined || hook === 0n);
    const available = built === undefined || built === 1n;
    const detached = available && hook === 0n;
    const sensor = absent ? 'not built in' : detached ? 'not attached' : available && hook === 1n ? 'attached' : 'not reported';
    const lists = counter(quality, 'ioc.ip.local.lists');
    const dates = [
      ['Older than 30 UTC days', counter(quality, 'ioc.ip.local.stale')],
      ['Future date', counter(quality, 'ioc.ip.local.future')],
      ['Missing or unusable date', counter(quality, 'ioc.ip.local.undated')]
    ];
    const validDates = lists !== null && dates.every(([, n]) => n !== null) &&
      dates.reduce((total, [, n]) => total + n, 0n) <= lists;
    const attempts = [
      ['Ring loss', counter(pipeline, 'sensor.process.connect.lost.ring')],
      ['Unreadable', counter(pipeline, 'sensor.process.connect.lost.unreadable')],
      ['Malformed', counter(pipeline, 'sensor.process.connect.records.malformed')]
    ];
    const queue = [['Evicted', counter(pipeline, 'queue.evicted')], ['Refused', counter(pipeline, 'queue.refused')]];
    function concerns(rows) {
      return rows.filter(([, n]) => n !== 0n).map(([label, n]) => `${label}: ${n ?? 'not reported'}`).join(' · ') || '0 recorded';
    }
    const details = truncated || skipped > 0n || (quality != null && !validDates) ||
      [...dates, ...attempts, ...queue].some(([, n]) => n > 0n);
    const off = config?.effective_mode === 'off';
    const indicators = count === null ? 'not reported' : `${count} loaded`;
    const summary = `Destination IP indicators: ${indicators} · TCP hook: ${sensor}${off ? ' · Global mode: off' : ''}`;
    const attention = details ? 'Check details' : off ? 'Global mode off' : absent || detached || count === 0n ? 'Limited' : '';
    const control = button(`IP checks${attention ? ` · ${attention}` : ''}`, () => {
      const stale = staleStatus(now) || configError?.title === 'Stale snapshot';
      const limits = el('details', 'shell-details');
      limits.append(el('summary', '', 'List dates and monitoring gaps'));
      const notes = [el('p', 'net-ip', 'Syte can compare addresses with lists of known indicators. Loading a list does not turn on a rule.'),
        el('strong', '', stale ? 'Current destination coverage unknown' : summary), el('small', stale ? 'shell-warning' : '',
        `${stale ? 'Stale status snapshot' : 'Last status snapshot'} · ${new Date(now).toLocaleTimeString()}. Refresh to check for changes.`),
        el('p', '', 'These are sampled socket holders, not connection history. IP matching uses outbound connection attempts, ' +
          'including refused attempts, and inbound TCP accepts when the agent reports them. A listener alone is not a match. ' +
          'The outbound hook does not establish inbound coverage. Check Traffic & history for scope and gaps. ' +
          'A match does not establish data transfer. UDP and Recent activity are separate from this rule.')];
      if (truncated) notes.push(el('small', 'shell-warning', 'Status counters truncated. Affected counts are unknown.'));
      if (!stale) limits.append(
        el('p', '', validDates ? `Local IP lists loaded: ${lists}. Date concerns: ${concerns(dates)}. ` +
          'These generation dates do not establish trust or expire lists. Approved network lists have separate validity checks.' :
          'Local IP list dates: not reported. Counts are missing, incomplete or inconsistent.'),
        el('p', '', `TCP attempt gaps since agent startup — ${concerns(attempts)}. ` +
          'Zero gaps do not mean that attempts were observed.'),
        el('p', '', `Shared queue losses since agent startup (all event types) — ${concerns(queue)}`));
      if (!stale && count === 0n) notes.push(el('p', '', 'No ordinary IP indicators are loaded. This count does not cover separately approved network lists. ' +
        'Ask an administrator to add a trusted *.ioc.txt list of type ip to the local rules directory ' +
        '(default /etc/syte/rules.d), reload the agent and verify ioc.ip in syte-ctl status.'));
      if (skipped > 0n) notes.push(el('p', '', `Local indicator lists skipped: ${skipped}. This includes all list types, ` +
        'not just IP lists. Check the agent log for details.'));
      if (absent) notes.push(el('p', '', 'This agent build lacks the process sensor needed to observe outbound TCP attempts.'));
      else if (detached) notes.push(el('p', '', 'Without the TCP hook, the agent cannot observe outbound TCP attempts. ' +
        'Check the process sensor in the agent logs.'));
      if (!stale) notes.push(limits);
      const policy = config ? 'Overrides can change the global default.' : 'Configuration unavailable; global mode unknown.';
      notes.push(el('p', '', `${policy} ` +
        'In Rules, check the effective mode of LNX-C2-0001. ' +
        'Off skips evaluation. Audit only reports matches; it does not block connections.'),
        button('View rules', () => Desktop.go('rules')));
      Desktop.modal('Destination IP matching', ...notes);
    }, 'obs-destination');
    control.setAttribute('aria-haspopup', 'dialog');
    control.classList.toggle('obs-warning', Boolean(attention));
    control.append(el('span', 'sr-only', `. Last snapshot · ${summary}`));
    control.title = `Last snapshot · ${summary}`;
    return control;
  }

  function scaled(value, unit, label) {
    const hundredths = (value * 100n + unit / 2n) / unit;
    const fraction = String(hundredths % 100n).padStart(2, '0').replace(/0+$/, '');
    const prefix = hundredths * unit === value * 100n ? '' : '≈';
    return `${prefix}${hundredths / 100n}${fraction ? '.' + fraction : ''} ${label}`;
  }

  function byteSize(value, intervalNs) {
    if (value === undefined) return 'unknown';
    const bytes = BigInt(value) * (intervalNs ? 1000000000n : 1n);
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
    let scale = intervalNs ?? 1n, index = 0;
    if (bytes > 0n && bytes * 100n < scale) return '<0.01 B/s';
    while (index < units.length - 1 && bytes >= scale * 1024n) {
      scale *= 1024n;
      index++;
    }
    return scaled(bytes, scale, units[index] + (intervalNs ? '/s' : ''));
  }

  function elapsed(ns) {
    if (ns < 1000n) return `${ns} ns`;
    if (ns < 1000000n) return scaled(ns, 1000n, 'µs');
    if (ns < 1000000000n) return scaled(ns, 1000000n, 'ms');
    if (ns < 60000000000n) return scaled(ns, 1000000000n, 's');
    const seconds = ns / 1000000000n;
    const hours = seconds / 3600n;
    return [hours >= 24n && `${hours / 24n}d`, hours > 0n && `${hours % 24n}h`,
      `${seconds / 60n % 60n}m`, `${seconds % 60n}s`].filter(Boolean).join(' ');
  }

  function exactValues(label, index, ...lines) {
    const details = el('details');
    const summary = el('summary', '', label);
    summary.append(el('span', 'sr-only', ` for record ${index + 1}`));
    details.append(summary, el('small', '', 'Times in ns since boot'), ...lines.map(line => el('div', 'mono', line)));
    return details;
  }

  function flowRow(flow, index) {
    const item = el('li');
    const outcome = flow.failed ? 'Failed (SYN sent to close)' : flow.closed === undefined ? 'Establishment observed · no close observed' :
      flow.established === undefined ? 'Closed · establishment unknown' : 'Established then closed';
    const start = BigInt(flow.started);
    const times = [`Started ${elapsed(start)} after boot`];
    if (flow.established !== undefined) times.push(`Setup ${elapsed(BigInt(flow.established) - start)}`);
    if (flow.closed !== undefined) times.push(`Start to close ${elapsed(BigInt(flow.closed) - start)}`);
    item.append(el('strong', '', outcome), el('span', '', `Remote ${flow.remote}`),
      el('small', '', times.join(' · ')), el('span', '', `Sent: ${byteSize(flow.sent)} · Received: ${byteSize(flow.received)}`),
      exactValues('Connection details', index, `Connector (PID@start) ${key(flow.process)}`,
        `Started ${flow.started} · Established ${flow.established ?? 'unknown'} · Closed ${flow.closed ?? 'unknown'}`,
        `Bytes sent: ${flow.sent ?? 'unknown'} · Received: ${flow.received ?? 'unknown'}`));
    return item;
  }

  function packetRow(packet, index) {
    const item = el('li');
    item.append(el('strong', '', packet.outbound ? 'Observed outgoing' : 'Observed incoming'),
      el('span', '', `Remote ${packet.remote}`),
      el('small', '', `${elapsed(BigInt(packet.at))} after boot · Payload: ${byteSize(packet.bytes)}`));
    if (packet.query !== undefined) item.append(el('span', '', `DNS question: ${packet.query}`));
    item.append(exactValues('Packet details', index, `Local ${packet.local}`, `At ${packet.at} · Payload: ${packet.bytes} B`));
    return item;
  }

  function recentActivity(ctx, sample, datagrams) {
    const open = button('Recent activity', () => {
      if (ctx.signal.aborted) return;
      show(tcp);
      Desktop.modal('Recent activity', filters, panel);
    }, 'obs-recent');
    open.setAttribute('aria-haspopup', 'dialog');
    const filters = el('div', 'shell-row obs-activity-filters');
    filters.setAttribute('role', 'group');
    filters.setAttribute('aria-label', 'Activity type');
    const flows = button('TCP outcomes', () => show(true));
    const packets = button('UDP / DNS', () => show(false));
    filters.append(flows, packets);
    const panel = el('section', 'obs-activity');
    panel.tabIndex = 0;
    const report = el('div');
    report.setAttribute('role', 'status');
    const note = el('p');
    const list = el('ol');
    panel.append(report, list);
    let tcp = true;

    function describe() {
      const { pipeline } = ctx.status;
      const { stale, checks, cut, values } = agentCoverage.snapshot(ctx);
      const count = name => stale ? null : values.get(name);
      function flag(name, yes, no) {
        const value = count(name);
        return value === 1n ? yes : value === 0n ? no : 'unknown';
      }
      function monitor(name, live, off, legacy) {
        if (!ctx.status.coverage) return legacy;
        const state = checks.get(name)?.state ?? 'unknown';
        return state === 'live' ? live : state === 'off' ? off : state.replaceAll('_', ' ');
      }
      // A pause clears both legacy gauges, even when DNS was requested.
      const udp = monitor('udp_monitor', 'active', 'inactive', flag('network.udp.active', 'active', 'inactive'));
      const dns = monitor('dns_queries', 'enabled', 'disabled', count('network.udp.active') === 1n ?
        flag('network.dns.enabled', 'enabled', 'disabled') : 'unknown');
      const tracking = monitor('tcp_flows', 'available', 'off', flag('sensor.process.tcp.available', 'available', 'unavailable'));
      const availability = tcp ? `TCP tracking: ${tracking}` : `UDP: ${udp} · DNS questions: ${dns}`;
      const losses = tcp ? ['missed', 'lost', 'invalid'] : ['dropped', 'invalid'];
      if (!tcp && Desktop.items(pipeline).some(row => row.name === 'network.udp.pauses')) losses.push('pauses');
      const counts = losses.map(name => [name, count((tcp ? 'sensor.process.tcp.' : 'network.udp.') + name)]);
      if (stale || ['inactive', 'paused'].includes(udp)) datagrams = undefined;
      if (['disabled', 'paused'].includes(dns)) datagrams = datagrams?.map(({ query, ...packet }) => packet);
      const rows = tcp ? sample.tcp_flows : datagrams;
      const summary = rows === undefined ? 'List not reported. Recent activity is unknown.' :
        rows.length ? `${rows.length} shown · newest first` : 'No entries in this snapshot. Refresh to check again.';
      const details = el('details');
      details.append(el('summary', '', 'What this sample covers'),
        el('p', '', 'Separate from socket holders. Up to 64 recent records per protocol.'), note);
      report.replaceChildren(el('div', '', summary), el('small', '', availability), details);
      const warnings = [sample.stale && 'Stale sample', stale && 'Stale status', pipeline?.truncated && 'Status counters truncated',
        cut && 'Coverage checks truncated', sample.incomplete && 'Partial sample; older activity may be omitted'];
      if (warnings.some(Boolean)) report.insertBefore(el('div', 'shell-warning', warnings.filter(Boolean).join(' · ')), details);
      const failed = count('sensor.process.tcp.failed');
      if (tcp && failed != null) details.append(el('small', '', `Failed connections observed since startup: ${failed} (not sensor loss)`));
      if (!tcp && ctx.status.coverage && !stale) {
        for (const [key, label] of [['udp_monitor', 'UDP'], ['dns_queries', 'DNS']]) {
          details.append(el('small', '', `${label} · ${agentCoverage.monitorSettings(ctx.status.coverage, key)}`));
        }
      }
      details.append(el('small', counts.some(([, n]) => n > 0n) ? 'shell-warning' : '',
        `Gaps since startup — ${counts.map(([name, n]) => `${name}: ${n ?? 'unknown'}`).join(' · ')}`));
      if (tcp) return;
      const fields = ['kernel_dropped', 'recheck_discarded', 'other_discarded', 'stats_failed'].map(key => `network.udp.${key}`);
      if (!Desktop.items(pipeline).some(row => fields.includes(row.name))) return;
      const current = !ctx.status.coverage || values.get('config.reloads') === BigInt(ctx.status.coverage.generation);
      const [kernel, recheck, other, statsFailed] = fields.map(key => current ? count(key) : null);
      const sum = kernel == null || recheck == null || other == null ? null : kernel + recheck + other;
      const max = 18446744073709551615n;
      const sources = sum != null && count('network.udp.dropped') === (sum > max ? max : sum) ?
        `kernel: ${kernel} · address recheck discards: ${recheck} · other discards: ${other}` : 'unknown';
      details.append(el('small', '', `Drop sources — ${sources}`),
        el('small', statsFailed > 0n ? 'shell-warning' : '', `Failed stats reads: ${statsFailed ?? 'unknown'} (not packets)`));
    }

    function show(isTcp) {
      tcp = isTcp;
      flows.setAttribute('aria-pressed', String(tcp));
      packets.setAttribute('aria-pressed', String(!tcp));
      panel.setAttribute('aria-label', tcp ? 'TCP outcomes' : 'UDP and DNS observations');
      describe();
      note.textContent = tcp ? 'A close can be missed. The original connector may not own every byte. Per-socket counters at close are not wire totals.' :
        'UDP monitoring and DNS questions are opt-in. Local observations only; no process attribution, proof of delivery or response.';
      const rows = tcp ? sample.tcp_flows : datagrams;
      list.replaceChildren(...(rows ?? []).map(tcp ? flowRow : packetRow));
      panel.scrollTop = 0;
    }

    const expiry = setTimeout(() => {
      datagrams = undefined;
      if (panel.isConnected) show(tcp);
    }, Math.max(0, ctx.now + 60000 - Date.now()));
    ctx.signal.addEventListener('abort', () => {
      clearTimeout(expiry);
      panel.closest('dialog')?.close();
      filters.remove();
      panel.remove();
    }, { once: true });
    return open;
  }

  function coverage(sample, screen, processes, rows, stale) {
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
    const routeGaps = here.length || processGaps || unread || fewer;
    const unspecified = sample.incomplete && !routeGaps && !other.length;
    const partial = routeGaps ? `Partial ${label} coverage` : unspecified ? 'Partial sample' : '';
    const state = [stale && 'Stale sample', partial].filter(Boolean).join(' · ');
    const disclosure = el('details', 'obs-coverage');
    const heading = el('summary', state ? 'obs-warning' : '');
    const title = state || (other.length ? 'Other sample limitations' : 'Sample details');
    heading.setAttribute('aria-label', title);
    heading.append(el('span', 'obs-full', title),
      el('span', 'obs-brief', stale ? 'Stale' : partial ? 'Partial' : other.length ? 'Limits' : 'Sample'));
    const info = el('div', 'obs-notes');
    info.tabIndex = 0;
    info.append(el('h3', '', screen.title), el('p', '', screen.source), el('p', '', screen.scope),
      el('p', '', `Sample age at last read: ${elapsed(BigInt(sample.age_ns))}.`),
      el('p', 'mono', `Observed (ns): ${sample.observed_ns} · age (ns): ${sample.age_ns}`),
      el('p', '', `Process keys: ${sample.offered} offered of ${sample.eligible} eligible · ${processes.length} with details · ${sample.sockets.length} socket holders`));
    if (sample.incomplete) info.append(el('p', '', 'The agent marked the overall sample incomplete.'));
    if (unspecified) info.append(el('p', '', 'The cause is unknown. Trimming recent network activity alone can mark a sample incomplete.'));
    if (rows.some(row => row.process?.executable?.package?.truncated)) info.append(el('p', '', 'Package name truncated.'));
    if (fewer) info.append(el('p', '', 'Fewer process keys were offered than were eligible; others are not in this window.'));
    if (unread) info.append(el('p', '', `${sample.offered - processes.length} offered process keys could not be read.`));
    if (processGaps) info.append(el('p', '', `Process or field gaps — ${processGaps}`));
    if (here.length) info.append(el('p', '', here.join(' · ')));
    if (other.length) info.append(el('p', '', `Other sample limitations: ${other.join(' · ')}`));
    if (processGaps || socketGaps) info.append(el('p', '', 'Counts are gaps, not missing rows. Unmatched sockets are raw, packet or other unlisted sockets, or ones that closed.'));
    info.append(el('p', '', 'Reads are not simultaneous. A process can change or reuse a PID within one clock tick.'));
    info.append(el('p', '', stale ? 'This sample is stale. Refresh for a current sample.' : 'Sampled on the agent boot clock.'));
    disclosure.append(heading, info);
    return { disclosure, state };
  }

  function inspect(panel, row, screen, origin, back, expire) {
    const stale = origin.stale();
    const head = el('header');
    const heading = el('h2', '', row.title);
    heading.tabIndex = -1;
    const close = button('', back, 'icon-button');
    close.setAttribute('aria-label', 'Back to list');
    close.title = 'Back to list';
    close.append(icon('close'));
    head.append(el('span', stale ? 'obs-warning' : 'muted', stale ? 'Stale sample' : screen.detail), close);
    function facts(pairs) {
      const dl = el('dl');
      for (const [name, value] of pairs) dl.append(el('dt', '', name), el('dd', '', value));
      return dl;
    }
    const process = row.process;
    const pkg = process?.executable?.package;
    const owner = el('section');
    owner.append(el('h3', '', `Process ${row.key.pid}`));
    const identity = [['Start (ns)', row.key.start_ns]];
    if (process) identity.push(['Session leader', process.session_leader ? key(process.session_leader) : 'Not reported'],
      ['Network namespace', process.net_namespace || 'Not reported'],
      ['CPU ticks', process.cpu_ticks], ['RSS (bytes)', process.rss_bytes]);
    owner.append(facts(identity));
    if (process?.session_leader) owner.append(el('p', 'muted', 'The session leader is a process key (PID@start in ns), not a login identity.'));
    if (!process) owner.append(el('p', 'muted', 'No process details for this exact start time.'));
    const actions = el('footer');
    if (!stale) {
      const open = button('View process', () => {
        if (origin.signal.aborted || !open.isConnected) return;
        if (origin.stale()) {
          expire();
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
    const body = el('div', 'obs-facts');
    body.tabIndex = 0;
    const checksum = process?.executable?.package_checksum;
    const technical = el('details', 'shell-details');
    technical.append(el('summary', '', 'Technical details'), facts([...row.fields, ['Package', pkg ? text(pkg) : 'Not reported'],
      ['dpkg checksum', checksum === true ? 'Matches' : checksum === false ? 'Differs' : 'Unknown']]));
    if (pkg) technical.append(el('p', 'muted', 'Package: host dpkg path owner, not proof of integrity or trust. ' +
      'This path match does not establish ownership of the running executable or files inside a container. ' +
      'The comparison uses the checksum recorded by dpkg. A match does not establish trust, and a difference alone does not show malware.'));
    technical.append(el('p', 'muted', screen.note), owner);
    body.append(Desktop.tile(row.title), heading, el('p', 'muted', row.description),
      facts([...row.overview, ['Service', row.service || 'Not reported']]), technical);
    panel.replaceChildren(head, body, actions);
    return heading;
  }

  function record(row, { group, order }, choose) {
    const cell = button('', choose, 'obs-grid obs-record');
    const main = el('span', 'obs-main');
    const service = row.service || 'No service reported';
    const primary = group ? service : row.title;
    main.append(Desktop.tile(primary), el('strong', '', primary));
    if (group && row.title !== primary) main.append(el('small', '', row.title));
    const extra = el('span', 'obs-extra', row.file ? row.usage || '' : row.subtitle);
    if (row.peer) extra.append(el('small', '', ` ${row.peer}`));
    const tag = el('span', 'obs-tag', row.size || `${row.tag} · ${row.port}`);
    if (order === 'PID') tag.append(el('small', '', `PID ${row.key.pid}`));
    cell.title = row.file ? row.subtitle : [row.service, row.peer].filter(Boolean).join(' · ');
    cell.append(main, extra, tag);
    cell.tabIndex = -1;
    cell.setAttribute('aria-pressed', 'false');
    return cell;
  }

  function browse(page, screen, rows, filters, origin, { disclosure, state }) {
    const bar = el('div', 'obs-bar');
    const search = el('input');
    search.type = 'search';
    search.placeholder = screen.placeholder ?? screen.search;
    search.setAttribute('aria-label', screen.search);
    search.maxLength = 160;
    search.value = filters.query;
    const sort = el('select');
    sort.setAttribute('aria-label', 'Sort records by');
    const orders = { ...screen.orders, PID: (a, b) => a.key.pid - b.key.pid };
    for (const name of Object.keys(orders)) sort.append(new Option(`Sort: ${name}`, name));
    sort.value = filters.order;
    const group = button('Group by service', () => { filters.group = !filters.group; draw(); });
    const field = el('div', 'obs-field');
    field.append(icon('search'), search);
    const actions = el('div', 'obs-actions');
    actions.append(sort, group);
    const chips = el('div', 'obs-chips');
    chips.setAttribute('role', 'group');
    chips.setAttribute('aria-label', `Filter ${screen.title.toLowerCase()}`);
    const tests = { All: () => true, ...screen.tests };
    for (const name of Object.keys(tests)) chips.append(button(name, () => { filters.test = name; draw(); }));
    const status = el('div', 'obs-status');
    status.append(disclosure);
    const options = el('div', 'obs-options');
    const toggle = button('Filters', () => expand(toggle.getAttribute('aria-expanded') !== 'true'), 'obs-toggle');
    function expand(open) {
      toggle.setAttribute('aria-expanded', String(open));
    }
    expand(false);
    options.append(actions, chips, button('Show results', () => {
      expand(false);
      (selected || list.querySelector('button')).focus();
    }, 'obs-show shell-link'));
    bar.append(field, toggle, options, status);
    const mode = button('All holders', () => {
      filters.apps = !filters.apps;
      filters.open = false;
      draw();
    }, 'obs-mode');
    if (screen.route === 'network') bar.insertBefore(mode, toggle);

    const browser = el('div', 'obs-browser');
    const table = el('div', 'panel obs-table');
    const columns = el('div', 'obs-grid obs-columns');
    columns.setAttribute('aria-hidden', 'true');
    const primary = el('span', 'obs-main');
    const extra = el('span', 'obs-extra');
    columns.append(primary, extra, el('span', 'obs-tag', screen.columns[2]));
    const list = el('div', 'obs-list');
    list.setAttribute('role', 'group');
    list.setAttribute('aria-label', `${screen.title}. Use Up and Down to browse, Enter for details, Escape to return.`);
    const detail = el('aside', 'panel obs-detail');
    detail.setAttribute('aria-label', screen.detail);
    detail.hidden = true;
    table.append(columns, list);
    browser.append(table, detail);
    page.replaceChildren(bar, browser);
    const pages = Desktop.pager(list, origin.signal, {
      label: screen.title, onTurn: start => select(visible[start]),
      render(start, end) {
        const shown = new Set(visible.slice(start, end));
        for (const cell of list.children) cell.hidden = !shown.has(cell);
      }
    });
    table.append(pages.footer);
    let hits, selected, visible;
    const records = new Map(), parents = new Map();

    function back() {
      filters.open = false;
      detail.hidden = true;
      selected.focus();
    }

    function select(cell, open = false) {
      if (selected) {
        selected.tabIndex = -1;
        if (records.has(selected)) selected.setAttribute('aria-pressed', 'false');
      }
      pages.reveal(visible.indexOf(cell));
      selected = cell;
      cell.tabIndex = 0;
      const row = records.get(cell);
      if (!row) {
        filters.open = false;
        detail.hidden = true;
        return;
      }
      cell.setAttribute('aria-pressed', 'true');
      filters.id = row.id;
      if (open) filters.open = true;
      detail.hidden = !filters.open;
      const heading = inspect(detail, row, screen, origin, back, () => select(cell, true));
      if (open) heading.focus();
    }

    function layout(anchor) {
      visible = [...list.children].filter(cell => !parents.has(cell) || parents.get(cell).getAttribute('aria-expanded') === 'true');
      const index = Math.max(0, visible.indexOf(anchor));
      pages.reset(visible.length, index);
      select(visible[index]);
    }

    function toggleApp(heading) {
      const open = heading.getAttribute('aria-expanded') !== 'true';
      heading.setAttribute('aria-expanded', String(open));
      layout(heading);
      if (open && heading.nextElementSibling.hidden) select(heading.nextElementSibling);
      selected.focus();
    }

    function dismiss(e) {
      if (!disclosure.contains(e.target) && !e.target.closest('dialog')) disclosure.open = false;
      if (e.target !== toggle && !options.contains(e.target)) expand(false);
    }
    for (const type of ['pointerdown', 'focusin']) document.addEventListener(type, dismiss, { signal: origin.signal });
    page.addEventListener('keydown', e => {
      if (e.key !== 'Escape' || e.defaultPrevented) return;
      if (disclosure.open) {
        disclosure.open = false;
        disclosure.querySelector('summary').focus();
      } else if (toggle.getAttribute('aria-expanded') === 'true') {
        expand(false);
        toggle.focus();
      } else if (!detail.hidden && browser.contains(e.target)) back();
      else if (parents.has(e.target)) toggleApp(parents.get(e.target));
      else if (list.contains(e.target) && e.target.getAttribute('aria-expanded') === 'true') toggleApp(e.target);
      else return;
      e.preventDefault();
    });
    list.addEventListener('keydown', e => {
      if (e.altKey || e.ctrlKey || e.metaKey || !hits.length) return;
      const i = visible.indexOf(e.target);
      const index = { ArrowUp: i - 1, ArrowDown: i + 1, Home: 0, End: visible.length - 1 }[e.key];
      if (index === undefined || i < 0) return;
      e.preventDefault();
      if (visible[index]) {
        select(visible[index]);
        selected.focus();
      }
    });

    function draw() {
      const query = filters.query.trim().toLowerCase();
      const exact = /^\d+@\d+$/.test(query);
      hits = rows.filter(r => tests[filters.test](r) && (exact ? r.identity === query : r.search.includes(query)));
      const apps = filters.apps;
      mode.textContent = apps ? 'All holders' : 'By application';
      actions.hidden = apps;
      hits.sort((a, b) => (!apps && filters.group && a.service.localeCompare(b.service)) || orders[filters.order](a, b));
      group.setAttribute('aria-pressed', String(filters.group));
      for (const chip of chips.querySelectorAll('button')) chip.setAttribute('aria-pressed', String(chip.textContent === filters.test));
      const active = Number(filters.test !== 'All') + (apps ? 0 : Number(filters.group) + Number(sort.selectedIndex !== 0));
      toggle.textContent = active ? `Filters (${active})` : 'Filters';
      announce(`${state} ${hits.length} of ${rows.length} ${screen.title.toLowerCase()}`);
      primary.textContent = filters.group ? 'Service' : screen.columns[0];
      extra.textContent = screen.columns[1];
      columns.hidden = !hits.length || apps;
      list.classList.toggle('obs-grouped', apps);
      selected = null;
      records.clear();
      parents.clear();
      list.replaceChildren();
      if (!hits.length) {
        filters.open = false;
        pages.reset(0);
        detail.hidden = true;
        detail.replaceChildren();
        list.append(el('p', 'muted', `No ${screen.title.toLowerCase()} match these filters in this sample.`), button('Clear filters', () => {
          filters.query = search.value = '';
          filters.test = 'All';
          draw();
          search.focus();
        }));
        return;
      }
      let anchor, first;
      function add(row, parent) {
        const cell = record(row, apps ? { group: false, order: 'PID' } : filters, () => select(cell, true));
        records.set(cell, row);
        if (parent) parents.set(cell, parent);
        if (row === hits[0]) first = cell;
        if (row.id === filters.id) anchor = cell;
        list.append(cell);
      }
      if (apps) {
        const groups = networkDashboard.applications(hits, toggleApp);
        for (const { heading, members } of groups) {
          heading.tabIndex = -1;
          list.append(heading);
          for (const row of members) add(row, heading);
        }
        announce(`${state} ${groups.length} application groups · ${hits.length} holder rows. Expand a group for individual holders.`);
      } else for (const row of hits) add(row);
      if (!anchor) filters.open = false;
      if (apps && filters.open) parents.get(anchor).setAttribute('aria-expanded', 'true');
      if (apps && !filters.open) {
        inspect(detail, hits[0], screen, origin, back, () => select(first, true));
        anchor = null;
      }
      layout(anchor);
    }
    search.addEventListener('input', () => { filters.query = search.value; draw(); });
    sort.addEventListener('change', () => { filters.order = sort.value; draw(); });
    draw();
  }

  return screen => {
    const filters = { query: '', test: 'All', order: Object.keys(screen.orders)[0], group: false, open: false, apps: screen.route === 'network' };
    Desktop.register(screen.route, async (root, ctx) => {
      const network = screen.route === 'network';
      if (network) {
        const evidence = ctx.selected === 'evidence';
        ctx.tools.append(button(evidence ? 'Network sample' : 'Traffic & history', () => {
          if (!ctx.signal.aborted) Desktop.go('network', evidence ? null : 'evidence');
        }, 'net-switch'));
        if (evidence) return networkEvidence.render(root, ctx, { key, byteSize, elapsed });
      }
      const frame = el('div', `obs-view obs-${screen.route}`);
      const page = el('section', 'panel obs-page obs-message');
      const title = el('header');
      title.append(el('h2', '', screen.title), el('p', 'muted', screen.source));
      const loading = el('p', 'muted', 'Reading the local sample…');
      page.append(title, loading);
      frame.append(page);
      root.append(frame);
      const dashboard = network && networkDashboard.overview(frame, ctx, destinationCoverage(ctx));
      const signal = network ? dashboard.signal : ctx.signal;
      if (signal.aborted) return;
      if (typeof Desktop.observations !== 'function') {
        loading.textContent = 'Observations unavailable. This desktop version cannot read local samples.';
        announce(loading.textContent);
        return;
      }
      let sample, datagrams;
      try {
        ({ udp_activity: datagrams, ...sample } = await Desktop.observations());
      } catch (error) {
        if (signal.aborted) return;
        if (!network) throw error;
        loading.textContent = `${error.title}. ${error.message} Traffic and history use a separate read.`;
        page.append(button('Retry', Desktop.refresh));
        announce(loading.textContent);
        return;
      }
      if (signal.aborted) return;
      check(typeof sample?.boot_id === 'string' && decimal(sample.observed_ns) && decimal(sample.age_ns) &&
        typeof sample.stale === 'boolean' && typeof sample.incomplete === 'boolean' &&
        Number.isSafeInteger(sample.eligible) && sample.eligible >= 0 && sample.eligible <= 4294967295 &&
        Number.isSafeInteger(sample.offered) && sample.offered >= 0 && sample.offered <= sample.eligible);
      gaps(sample.gaps);
      gaps(sample.socket_gaps);
      check(Array.isArray(sample.processes) && Array.isArray(sample.sockets) &&
        sample.processes.length <= 512 && sample.sockets.length <= 4096);
      loading.remove();
      if (sample.boot_id !== ctx.status.boot_id) {
        if (network) {
          dashboard.stop();
          dashboard.header.remove();
        }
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
        const socket = row.socket;
        const resource = socket ? [socket.inode, socket.connection.protocol, socket.connection.local, socket.connection.remote] : row.file.id;
        row.id = JSON.stringify([ctx.status.host_id, sample.boot_id, row.identity, resource]);
        row.search = [row.identity, row.service, row.tag, row.title, row.subtitle, socket?.tcp_state,
          ...row.overview.map(pair => pair[1]), ...row.fields.map(pair => pair[1])].join(' ').toLowerCase();
      }
      const origin = {
        boot_id: sample.boot_id, signal,
        stale() {
          return sample.stale || sample.boot_id !== ctx.status.boot_id || staleStatus(ctx.now);
        }
      };
      const { disclosure, state } = coverage(sample, screen, processes, rows, origin.stale());
      if (network) {
        dashboard.tools.insertBefore(recentActivity({ ...ctx, signal }, sample, datagrams), dashboard.tools.lastElementChild);
        dashboard.header.append(networkDashboard.sampleLine(sample, rows, elapsed(BigInt(sample.age_ns))));
        disclosure.querySelector('.obs-notes').append(el('p', '', 'Groups use the sampled image ID, or PID and start time if unavailable. Socket counts use inode and endpoints. Peers are distinct remote endpoints. Shared sockets can appear in multiple groups. Rates require a separate traffic measurement.'));
      }
      if (!rows.length) {
        const message = state ? 'No records returned. Coverage is uncertain; refresh for another sample.' : screen.empty;
        page.append(el('p', '', message), disclosure, button('Refresh', Desktop.refresh));
        announce(`${state} ${screen.title}. ${message}`);
        return;
      }
      frame.classList.add('paged-route');
      page.className = 'obs-page';
      browse(page, screen, rows, filters, origin, { disclosure, state });
    });
  };
})();

(() => {
  'use strict';
  const portOf = address => { const i = address.lastIndexOf(':'); return i < 0 ? 65536 : Number(address.slice(i + 1)); };
  const remotePort = address => address === undefined ? 65536 : portOf(address);
  const endpoint = address => Desktop.text(address);
  const states = {
    established: 'Established', syn_sent: 'SYN sent', syn_recv: 'SYN received', fin_wait1: 'FIN wait 1',
    fin_wait2: 'FIN wait 2', time_wait: 'Time wait', close: 'Closed', close_wait: 'Close wait',
    last_ack: 'Last ACK', listen: 'Listening', closing: 'Closing', new_syn_recv: 'New SYN received',
    bound_inactive: 'Bound inactive'
  };
  observationScreen({
    route: 'network', title: 'Network sockets', detail: 'Network details',
    columns: ['Application', 'Status and remote address', 'Local port'],
    source: 'A snapshot of TCP and UDP sockets. Each row shows one process holding a socket, not a history of connections.',
    scope: 'A shared socket can appear more than once. Short-lived sockets and sockets in unreadable or unsampled network namespaces can be missed.',
    note: 'The network namespace belongs to the holder and does not prove where the socket was created. A sampled socket cannot tell you traffic direction, bytes transferred, connection history or whether an attempt succeeded.',
    empty: 'No programs with network sockets were reported. Refresh to check another sample.',
    placeholder: 'App or address',
    search: 'Application, state, address, port, PID, service or path',
    orders: {
      'Local port': (a, b) => portOf(a.socket.connection.local) - portOf(b.socket.connection.local),
      'Peer port': (a, b) => remotePort(a.socket.connection.remote) - remotePort(b.socket.connection.remote)
    },
    tests: {
      TCP: r => r.socket.connection.protocol === 'tcp', UDP: r => r.socket.connection.protocol === 'udp',
      'TCP listeners': r => r.socket.connection.protocol === 'tcp' && r.socket.listening,
      Established: r => r.socket.tcp_state === 'established',
      'Pending (SYN)': r => ['syn_sent', 'syn_recv', 'new_syn_recv'].includes(r.socket.tcp_state),
      'With peer': r => r.socket.connection.remote !== undefined,
      'UDP without peer': r => r.socket.connection.protocol === 'udp' && r.socket.connection.remote === undefined
    },
    rows: (_, sockets, owner) => sockets.map(socket => {
      const process = owner(socket.owner);
      const c = socket.connection;
      const local = endpoint(c.local);
      const peer = c.remote === undefined ? null : endpoint(c.remote);
      const tag = c.protocol.toUpperCase();
      const status = tag === 'UDP' ? 'Not applicable (UDP)' : socket.listening ? 'Listening' : states[socket.tcp_state] ?? 'Unknown';
      const path = process?.executable?.path;
      const name = typeof path === 'string' && Desktop.text(path).split('/').pop();
      const title = name || (process?.service && Desktop.text(process.service)) || 'Unnamed application';
      const port = portOf(local);
      const subtitle = tag === 'UDP' ? (peer ? 'Remote address' : 'No remote address') : status === 'Unknown' ? 'Unknown status' : status;
      const description = socket.listening && tag === 'TCP' ? `Listening for TCP connections on port ${port}.` :
        tag === 'UDP' ? `UDP on port ${port}. This sample does not show whether data was sent or received.` :
          `TCP on port ${port} · ${subtitle}`;
      return {
        socket, process, tag, peer, port, title, subtitle, description, key: socket.owner,
        overview: [['Local', local], ['Peer', peer || 'None reported'], ['Executable', Desktop.text(path)]],
        fields: [['Protocol', tag], ['State', status], ['Inode', socket.inode]]
      };
    })
  });
})();
