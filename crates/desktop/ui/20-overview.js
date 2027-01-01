// Shared by Overview, Network and Settings. The bridge supplies the health verdict;
// a check, a running setting and a cumulative counter answer different questions.
const agentCoverage = (() => {
  'use strict';
  const { el, text, items } = Desktop;
  const monitors = ['udp_monitor', 'dns_queries', 'scan_downloads', 'watch_user_persistence'];
  function monitorSettings(coverage, name) {
    const setting = value => value === true ? 'on' : value === false ? 'off' : 'unknown';
    return `Requested: ${setting(coverage.requested[name])} · Running: ${setting(coverage.running[name])}`;
  }

  function preexec(pipeline, values, mode) {
    if (!pipeline || pipeline.truncated) return 'Status unknown: incomplete counters.';
    if (!items(pipeline).some(row => row.name.startsWith('preexec.'))) return 'Not supported by this agent build.';
    const configured = values.get('preexec.configured');
    const armed = values.get('preexec.armed');
    if (configured === 0n && armed === 0n) return 'Disabled: no list selected';
    if (configured === 1n && armed === 0n) return 'Configured but not armed';
    if (configured === 1n && armed === 1n && mode === 'protect') return 'Armed';
    return 'Unknown: incomplete or inconsistent counters';
  }

  // Only the agent can attest to completed checks. Reject a contradictory
  // summary even when a single live row survived the read.
  function consistentScan({ coverage, boot_id }, values) {
    const s = coverage.last_scan;
    if (!s || s.boot_id !== boot_id || s.generation !== coverage.generation || s.complete !== true ||
        s.stopped || s.skipped || s.timed_out || !s.files || s.findings_dropped !== 0) return false;
    const queued = s.findings_queued;
    // SCAN_MATCHES_MAX: one IOC and at most sixteen YARA hits per matched file.
    if (queued == null || queued < s.matched || queued > 17 * s.matched) return false;
    const publicRules = values.get('yara.public_rules');
    return s.ioc_hashes !== '0' || (publicRules > 0n && publicRules <= BigInt(s.yara_rules));
  }

  function snapshot(ctx) {
    const { pipeline, coverage } = ctx.status;
    const values = new Map();
    if (!pipeline?.truncated) {
      for (const { name, value } of items(pipeline)) values.set(name, values.has(name) ? null : BigInt(value));
      // Empty behavior sets omit rules.active; missing evidence otherwise stays unknown.
      const loaded = values.get('rules.loaded');
      const active = values.get('rules.active');
      if (loaded === 0n && active === undefined) values.set('rules.active', 0n);
      else if (loaded == null || active > loaded) values.set('rules.active', null);
    }
    const age = Date.now() - ctx.now;
    const stale = !(age >= 0 && age < 60000) || [ctx.configError, ctx.alertError, ctx.newerError].some(e =>
      e?.title === 'Stale snapshot' || e?.title === 'Disconnected') ||
      Boolean(coverage && items(pipeline).some(row => row.name === 'config.reloads' && row.value !== coverage.generation));
    const checks = new Map();
    const cut = coverage?.checks.truncated;
    if (!cut && !stale) {
      for (const row of items(coverage?.checks)) checks.set(row.name, checks.has(row.name) ? null : row);
      if (checks.get('last_scan')?.state === 'live' && !consistentScan(ctx.status, values)) checks.set('last_scan', null);
    }
    return { values, checks, cut, stale, age, arming: preexec(pipeline, values, ctx.config?.configured_mode) };
  }

  function successScope(name) {
    switch (name) {
      case 'probes': return 'startup probes; uptime bound';
      case 'delivery': case 'store': return 'verified write';
      case 'last_scan': case 'scan_worker': return 'complete manual scan in this generation';
      case 'observations': return 'complete published process sample';
      case 'configuration': return 'configuration published';
      case 'rule_pack': return 'verified rule pack published';
      case 'ip_list_dates': return 'loaded local IP list dates current at load';
      case 'detectors': return 'one applicable detector ran this generation';
      case 'ioc_sha256': return 'SHA-256 lookup this generation';
      case 'ioc_ip': return 'IP lookup this generation';
      case 'yara': return 'public YARA check this generation';
      case 'behavior_rules': return 'behavior rule pass this generation';
      case 'first_seen': return 'path lookup or write confirmed';
      case 'consumer': return 'event processing completed';
      case 'process_tree': return 'tree update confirmed';
      case 'process_exec': case 'process_fork': case 'process_exit': return 'event admitted to queue';
      case 'tcp_connect': return 'connect attempt queued; not network delivery';
      case 'tcp_flows': return 'validated TCP transition';
      case 'udp_monitor': return 'local addresses revalidated';
      case 'dns_queries': return 'parsed local DNS query';
      case 'ld_so_preload': case 'shell_startup': return '/etc watch root rechecked';
      case 'cron_d': case 'profile_d': case 'systemd_system': return 'watch root rechecked';
      case 'scan_downloads': return 'Downloads watch root rechecked; not a scan';
      case 'watch_user_persistence': return 'persistence watch root rechecked';
      case 'exec_ioc_checks': case 'live_file_checks': return 'content check completed in this generation';
      case 'event_stream': case 'alert_stream': return 'stream line written; not client receipt';
    }
  }

  function checkList(coverage, { checks, cut }, open) {
    const details = el('details', 'shell-checks');
    const required = [...checks.values()].filter(row => row?.required).length;
    const optional = [...checks.values()].filter(row => row?.required === false).length;
    const names = new Set([...checks.keys(), ...monitors]);
    const scope = cut ? 'unknown · list truncated' : !checks.size ? 'unknown · not reported' :
      `${required} required · ${optional} optional${required + optional < names.size ? ' · incomplete' : ''}`;
    const summary = el('summary', '', `Coverage checks: ${scope}`);
    details.open = open;
    const list = el('ul');
    let attention = 0;
    for (const name of names) {
      const row = checks.get(name);
      const item = el('li');
      const label = row ? row.required ? 'Required' : 'Optional' : 'Requirement unknown';
      const state = row ? row.state.replaceAll('_', ' ') : 'unknown';
      const warn = !row || (row.required ? state !== 'live' :
        ['paused', 'restart_required', 'degraded', 'stale'].includes(row.state) ||
        (monitors.includes(name) && state !== 'live' && (coverage.requested[name] || coverage.running[name])));
      if (warn) attention++;
      const result = el('span');
      result.append(el('strong', warn ? 'shell-warning' : '', `Observed: ${state}`),
        ` · ${row ? row.reason.replaceAll('_', ' ') : 'missing or inconsistent check'}`);
      const age = row?.last_success_age_s;
      const last = Number.isInteger(age) && age >= 0 && age <= 0xffffffff ? `${age} s ago` : 'unknown';
      const detail = last !== 'unknown' && successScope(name);
      result.append(el('small', '', `Last successful check: ${last}${detail ? ` (${detail})` : ''}`));
      item.append(el('span', 'mono', name), el('span', 'muted', label), result);
      if (monitors.includes(name)) item.append(el('small', '', monitorSettings(coverage, name)));
      list.append(item);
    }
    if (attention) {
      summary.classList.add('shell-warning');
      if (!cut && checks.size) summary.append(` · Review: ${attention}`);
    }
    details.append(summary, el('small', '', 'Check ages are measured at the snapshot, not times of observed events.'), list);
    return details;
  }

  function delivery(d, { values, checks }) {
    const details = el('details', 'shell-delivery');
    const wrote = d?.last_write_age_s != null;
    const observed = checks.get('delivery')?.state;
    const state = observed === 'unavailable' ? 'unavailable' :
      d?.degraded || d?.over_budget || observed === 'degraded' ? 'degraded' :
        wrote && observed === 'live' ? 'write verified' : 'unknown';
    const summary = el('summary', state === 'degraded' || state === 'unavailable' ? 'shell-warning' : '', `Alert delivery: ${state}`);
    details.append(summary);
    if (d) details.append(el('p', '', `Delivery losses: ${d.losses} · retries: ${d.retries} · episodes: ${d.episodes}` +
      (d.over_budget ? ' · over budget' : '') + ` · Last verified write: ${wrote ? `${d.last_write_age_s} s ago` : 'unknown'}`));
    const count = key => values.get(`alerts.${key}`) ?? 'unknown';
    details.append(el('p', '', `Committed alerts: ${count('stored')} · updates: ${count('updated')}`),
      el('p', '', `Writes refused: ${count('store_refused')} · failed: ${count('store_failed')}`),
      el('p', '', `Updates refused: ${count('update_refused')} · failed: ${count('update_failed')}`),
      el('p', '', `Lost feedback: ${count('forget_lost')} · Incident writes failed: ${count('incidents_record_failed')} · lost: ${count('incidents_record_lost')}`),
      el('small', '', 'Since agent start. Counters can overlap. Gaps before restart are unknown.'));
    return details;
  }

  function scan({ coverage, boot_id }, checks) {
    const s = coverage?.last_scan;
    const box = el('div', 'shell-scan');
    if (!s) {
      box.append(el('small', '', 'Last manual scan: not reported'));
      return box;
    }
    if (s.boot_id !== boot_id) {
      box.append(el('small', 'shell-warning', 'Last manual scan: stale · different agent boot. Current result unknown.'));
      return box;
    }
    const { findings_queued: queued, findings_dropped: dropped } = s;
    const observed = checks.get('last_scan')?.state;
    const stale = s.generation !== coverage.generation || observed === 'stale';
    const partial = observed === 'degraded' || s.complete === false || s.stopped || s.skipped || s.timed_out || dropped > 0;
    const state = stale ? 'stale' : partial ? 'partial' : observed === 'live' ? 'complete' : 'unknown';
    const title = el('strong', state === 'complete' ? '' : 'shell-warning', `Last manual scan: ${state}`);
    box.append(title, ` · generation ${s.generation}${s.generation === coverage.generation ? '' : ' (stale)'}`,
      ` · entries: ${s.files} · matched: ${s.matched} · skipped: ${s.skipped} · timed out: ${s.timed_out}`,
      s.stopped ? ` · stopped: ${text(s.stopped).replaceAll('_', ' ')}` : '',
      el('small', '', `Loaded: ${s.ioc_hashes} IOC hashes, ${s.yara_rules} YARA rules · Findings queued: ${queued ?? 'unknown'} · dropped: ${dropped ?? 'unknown'}. ` +
        'Queued findings are not proof of committed alerts.'));
    return box;
  }

  function report(ctx, snapshot, expanded = false) {
    const box = el('div', 'shell-coverage');
    const { coverage, uptime_ns } = ctx.status;
    if (!expanded) {
      const mode = ctx.config?.effective_mode;
      const policy = mode === 'off' ? 'off (not a pause; collection can continue)' : mode === 'audit' ? 'audit (report only)' : 'unknown';
      box.append(el('small', '', `Rule default: ${policy} · Configured: ${ctx.config?.configured_mode ?? 'unknown'} · ` +
        `Active rules: ${snapshot.values.get('rules.active') ?? 'unknown'} · Loaded overrides: ${snapshot.values.get('rules.overrides') ?? 'unknown'} · ` +
        `Pre-exec: ${snapshot.arming}`));
    }
    box.append(el('small', '', coverage ? `Generation ${coverage.generation} · Observed at ${uptime_ns} ns of agent uptime` :
      'Coverage checks unknown · not reported by this agent.'));
    box.append(delivery(coverage?.delivery, snapshot), scan(ctx.status, snapshot.checks));
    if (coverage) box.append(checkList(coverage, snapshot, expanded));
    return box;
  }

  return { snapshot, report, monitorSettings };
})();

(() => {
  'use strict';
  const { el, button, icon, text, items, uptime, go, refresh } = window.Desktop;
  const isOpen = a => a.state === 'open' || a.state === 'reopened';
  const focusAlert = a => go('alerts', a.id);
  const clock = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const compact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
  const count = n => n < 1000000n ? n.toLocaleString() : compact.format(n);

  function svg(tag, attrs) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
    return node;
  }

  function panel(name, className, ...tools) {
    const box = el('section', className);
    const head = el('header');
    head.append(el('h2', '', name), ...tools);
    box.append(head);
    return box;
  }

  const sensorFields = [['seen', 'Records seen'], ['sent', 'Accepted'], ['filtered', 'Filtered'], ['dropped', 'Dropped']];
  const totalOf = (sensors, key) => sensors.reduce((sum, s) => sum + BigInt(s[key]), 0n);

  function emblem() {
    const image = svg('svg', { class: 'ov-emblem', viewBox: '-150 -105 300 210', 'aria-hidden': true });
    for (const r of [58, 83, 111, 140]) image.append(svg('circle', { r, opacity: 28 / r }));
    image.append(svg('circle', { r: 71, 'stroke-dasharray': '1 7', 'stroke-width': 2, opacity: 0.5 }));
    for (let i = 0; i < 6; i++) {
      const orbit = svg('g', { transform: `rotate(${60 * i - 15}) translate(83 0)` });
      orbit.append(svg('circle', { r: 8, fill: 'var(--tint)', 'stroke-opacity': 0.45 }),
        svg('circle', { r: 3, fill: 'currentColor' }));
      image.append(orbit);
    }
    image.append(svg('path', { d: 'M0 -39Q16 -28 33 -26V-5Q33 25 0 41Q-33 25 -33 -5V-26Q-16 -28 0 -39Z',
      fill: 'var(--tint)', 'stroke-width': 2.5 }), svg('circle', { r: 13, 'stroke-width': 3 }),
      svg('circle', { r: 5, fill: 'currentColor' }));
    return image;
  }

  function intro(ctx, open, status, diagnostics) {
    const head = el('header', 'ov-intro');
    const count = open.length;
    const limited = ctx.partial || ctx.truncated;
    const unknown = ctx.findings.some(a => a.state === 'unknown');
    const title = ctx.alertError ? 'Alerts unavailable' : count ? `${count} alert${count === 1 ? '' : 's'} to review` :
      unknown ? 'Some alerts have no status' : limited ? 'No open alerts in this view' : 'No open alerts in this range';
    const description = ctx.alertError ? 'Syte couldn’t read your alerts. Try refreshing.' : limited ?
      'Only loaded records are shown. There may be more alerts.' : unknown ?
        'Alerts with an unknown status aren’t counted as open.' : count ?
          'Open an alert to see what happened and which programs were involved.' :
          'You can still review past alerts and routine activity.';
    const action = ctx.alertError ? button('Retry', refresh, 'shell-link') :
      button(count ? 'Review alerts' : 'View alerts', () => go('alerts'), 'shell-link');
    const actions = el('div', 'ov-actions');
    actions.append(action);
    const read = el('div', 'ov-summary');
    read.append(status, el('h2', '', title), el('p', '', description), actions);
    if (ctx.status.health_problems?.length !== 0) {
      actions.append(button('Check monitoring', () => {
        diagnostics.open = true;
        diagnostics.firstElementChild.focus();
      }));
    }
    head.append(read, emblem());
    return head;
  }

  const expandedSections = new Set();

  function section(label, symbol, note) {
    const details = el('details', 'ov-section panel');
    const summary = el('summary');
    summary.append(icon(symbol, 20), el('strong', '', label), note);
    details.append(summary);
    details.open = expandedSections.has(label);
    details.addEventListener('toggle', () => {
      if (!details.isConnected) return;
      if (details.open) {
        if (!expandedSections.has(label)) summary.scrollIntoView({ block: 'start' });
        expandedSections.add(label);
      } else expandedSections.delete(label);
    });
    return details;
  }

  let showSensors = false;

  function coverage(ctx, health, status) {
    const box = el('div', 'ov-pipeline');
    const report = el('div');
    const links = el('div', 'ov-investigate');
    const network = button('Network', () => go('network'), 'ov-more');
    const host = button('Host details', () => document.getElementById('host').click(), 'ov-more');
    links.append(network, host);
    box.append(report, links);
    function stale() {
      health.remove();
      status.className = 'ov-status';
      status.textContent = 'Monitoring status unavailable';
      if (report.contains(document.activeElement)) network.focus();
      report.replaceChildren(el('small', '', 'Coverage and loss totals unknown. Refresh the stale snapshot.'));
    }
    const snapshot = agentCoverage.snapshot(ctx);
    const { age, values } = snapshot;
    const pipeline = ctx.status.pipeline;
    if (snapshot.stale) {
      stale();
      return { box, stale };
    }
    report.append(agentCoverage.report(ctx, snapshot));
    if (pipeline?.truncated) {
      report.append(el('small', '', 'Hook flags and loss totals unknown. Pipeline counters truncated.'));
    } else {
      const built = values.get('sensor.process.built_in');
      const hook = values.get('sensor.process.connect.attached');
      function flag(label, value) {
        const state = value === 1n ? 'on' : value === 0n ? 'off' : 'unknown';
        return el('span', value === 0n ? 'ov-warn' : '', `${label}: ${state}`);
      }
      const tcp = built === 0n && (hook === undefined || hook === 0n) ? el('span', 'ov-warn', 'TCP attempts: not built in') :
        flag('TCP attempts', built === undefined || built === 1n ? hook : null);
      const current = el('small', 'ov-current');
      current.append(el('strong', '', 'Hook and watch flags'), ' · ', tcp, ' · Watches: ',
        flag('preload', values.get('sensor.file.ld_so_preload.watched')), ', ',
        flag('cron.d', values.get('sensor.file.cron_d.watched')), ', ',
        flag('systemd', values.get('sensor.file.systemd_system.watched')));
      const watches = el('small', 'ov-watches');
      const homeReported = items(pipeline).some(row => row.name.startsWith('sensor.home.'));
      const roots = name => values.get(`sensor.home.${name}.watched`)?.toLocaleString() ?? 'unknown';
      watches.append(flag('profile.d', values.get('sensor.file.profile_d.watched')), ', ',
        flag('profile, bash.bashrc & crontab', values.get('sensor.file.shell_startup.watched')),
        ' · Optional home watches: ', homeReported ?
          `Downloads ${roots('downloads')}, user persistence ${roots('persistence')} directories` : 'not reported (off by default)');
      const history = el('div', 'ov-history');
      history.append(el('div', 'sr-only', 'Since startup: '));
      const groups = [
        [['TCP ring drops', 'sensor.process.connect.lost.ring'], ['TCP unreadable', 'sensor.process.connect.lost.unreadable']],
        [['Queue evicted', 'queue.evicted'], ['Queue refused', 'queue.refused']],
        [['Missed automatic live checks', 'alerts.live_missed'], ['Live checks refused (at capacity)', 'alerts.live_saturated']]
      ];
      for (const group of groups) {
        const row = el('small');
        for (const [label, key] of group) {
          const value = values.get(key);
          if (value != null) row.append(el(value ? 'strong' : 'span', '', `${label}: ${value.toLocaleString()}`));
        }
        if (row.childElementCount) history.append(row);
      }
      const totals = groups.flat();
      const missing = totals.filter(([, key]) => values.get(key) == null).length;
      if (missing) history.append(el('small', '', missing === totals.length ? 'Loss totals not reported' : 'Some loss totals unknown'));
      const downloads = el('small', 'ov-downloads', 'Downloads since startup (digests, not scan verdicts) · ');
      for (const [name, label] of [['checked', 'hashes verified'], ['missed', 'missed'], ['saturated', 'refused at capacity']]) {
        const value = values.get(`alerts.download_${name}`);
        if (downloads.childElementCount) downloads.append(' · ');
        downloads.append(el(value && name !== 'checked' ? 'strong' : 'span', '', `${label}: ${value?.toLocaleString() ?? 'unknown'}`));
      }
      report.append(current, watches, history, downloads);
    }
    // A focused control can defer the shell's refresh.
    const timer = setTimeout(stale, 60000 - age);
    ctx.signal.addEventListener('abort', () => clearTimeout(timer), { once: true });
    return { box, stale };
  }

  function strip(ctx, health, monitoring) {
    const { status } = ctx;
    const sensors = items(status.sensors);
    const details = sensorPanel(status, sensors);
    const toggle = button('Sensor details', () => {
      showSensors = !showSensors;
      details.hidden = !showSensors;
      toggle.setAttribute('aria-expanded', String(showSensors));
    }, 'ov-more');
    toggle.setAttribute('aria-controls', details.id);
    toggle.setAttribute('aria-expanded', String(showSensors));
    details.hidden = !showSensors;
    const bar = panel('Since startup', 'ov-strip', toggle);
    const stats = el('dl');
    stats.setAttribute('aria-label', 'Reported sensor totals since agent start');
    for (const [key, label] of sensorFields) {
      const total = totalOf(sensors, key);
      const stat = el('div');
      const value = el('dd', key === 'dropped' && total ? 'ov-threat' : '', sensors.length ? count(total) : '—');
      const note = sensors.length ? `${total.toLocaleString()} across reported sensors since start` : 'Not reported';
      value.title = note;
      value.setAttribute('aria-label', note);
      stat.append(el('dt', '', label), value);
      stats.append(stat);
    }
    bar.append(stats);
    if (status.sensors?.truncated) bar.append(el('p', 'ov-note ov-warn', 'Sensor list truncated. Totals cover reported sensors only.'));
    const { box, stale } = coverage(ctx, health, monitoring);
    bar.append(box, details);
    return { bar, stale };
  }

  function age(now, lastSeen) {
    const m = Math.floor((now - lastSeen) / 60000);
    if (m < 0) return 'Future';
    if (m < 1) return 'Just now';
    if (m < 60) return `${m} min ago`;
    return m < 1440 ? `${Math.floor(m / 60)} hr ago` : `${Math.floor(m / 1440)}d ago`;
  }

  function finding(a, now) {
    const row = button('', () => focusAlert(a), 'ov-finding');
    const tone = ['high', 'critical'].includes(a.severity) ? 'ov-threat' : a.severity === 'medium' ? 'ov-warn' : '';
    const when = el('small', '', age(now, a.lastSeen));
    when.title = new Date(a.lastSeen).toLocaleString();
    const meta = el('small', 'ov-meta');
    const process = a.body.alert.proc?.snapshot;
    const severity = a.severity.charAt(0).toUpperCase() + a.severity.slice(1);
    meta.append(el('span', tone, `${severity} priority`));
    if (process?.name || process?.exe) meta.append(` · ${processName(process)}`);
    if (a.state === 'reopened') meta.append(' · Reopened');
    meta.append(el('span', 'sr-only', ` · ${a.rule}`));
    row.title = `${a.title}\n${meta.textContent}`;
    row.append(el('span', `ov-dot ${tone}`), el('strong', '', a.title), when, meta);
    return row;
  }

  function alertLink(a) {
    const row = button('', () => focusAlert(a), 'ov-link');
    row.append(el('span', '', a.title), el('small', '', `${a.severity} · ${a.state}`));
    return row;
  }

  let showOther;

  function review(ctx, open) {
    const incomplete = ctx.partial || ctx.truncated;
    const count = `${open.length} open${incomplete ? ' in loaded records' : ''}`;
    const box = panel('Recent alerts', 'ov-review panel', el('small', '', ctx.alertError ? 'Unavailable' : count));
    if (ctx.alertError) {
      box.append(el('p', 'ov-note', 'You can still explore the processes observed on this device.'),
        button('Explore processes', () => go('processes'), 'ov-retry'));
      return box;
    }
    if (!ctx.alerts.length && !incomplete) {
      const message = ctx.allAlerts.length ? 'Try a longer time range to see earlier alerts.' : 'Syte hasn’t received any alerts yet.';
      box.append(el('p', 'ov-note', message), button('Explore processes', () => go('processes'), 'ov-retry'));
    }
    for (const a of open.slice(0, 3)) box.append(finding(a, ctx.now));
    const others = ctx.findings.filter(a => !isOpen(a));
    if (others.length) {
      const other = el('details');
      other.open = showOther ?? !open.length;
      other.addEventListener('toggle', () => { showOther = other.open; });
      other.append(el('summary', '', 'Other alerts'), ...others.slice(0, 3).map(alertLink));
      box.append(other);
    }
    if (ctx.alerts.length > ctx.findings.length) {
      box.append(el('small', 'ov-note', 'First-seen program paths and routine file changes appear under Activity in Alerts.'));
    }
    return box;
  }

  function processName(p) {
    if (p?.name) return text(p.name);
    if (p?.exe) return text(p.exe).split('/').pop() || text(p.exe);
    return p?.unit ? text(p.unit) : 'Unnamed process';
  }

  // A parent or finding only identifies a process within the same boot, by both fields.
  function keyOf(key) {
    return Number.isSafeInteger(key?.pid) && typeof key.start_ns === 'string' && /^\d{1,20}$/.test(key.start_ns) ?
      `${key.pid}/${key.start_ns}` : null;
  }

  function families(rows) {
    const byKey = new Map(rows.map(p => [keyOf(p.key), p]));
    const byParent = new Map();
    for (const p of rows) {
      const id = keyOf(p.parent);
      if (!byParent.has(id)) {
        const parent = byKey.get(id);
        const name = parent ? processName(parent) : id ? `Unknown parent (${p.parent.pid})` : 'Parent unknown';
        byParent.set(id, { name, rows: [] });
      }
      byParent.get(id).rows.push(p);
    }
    const groups = [...byParent.values()].sort((a, b) => b.rows.length - a.rows.length);
    if (groups.length > 6) {
      const other = groups.splice(5);
      groups.push({ name: 'Other parents', rows: other.flatMap(group => group.rows) });
    }
    return groups;
  }

  // Fill the nearest points of a staggered grid first; every cell represents exactly one row.
  function cluster(n, wide) {
    const r = Math.ceil(Math.sqrt(n));
    const points = [];
    for (let j = -r; j <= r; j++) {
      for (let i = -r; i <= r; i++) {
        const x = (i + (j % 2) / 2) * 18;
        const y = j * 15.6;
        points.push({ x, y, distance: x * x + y * y * (wide ? 4 : 1) });
      }
    }
    return points.sort((a, b) => a.distance - b.distance).slice(0, n);
  }

  let selection = null;

  function hive(rows, links, status, previous, missing) {
    const groups = families(rows);
    const map = el('div', `ov-hive ov-groups-${groups.length}`);
    map.setAttribute('aria-hidden', 'true');
    const picker = el('select');
    picker.setAttribute('aria-label', 'Select an observed process by parent');
    const parents = new Set(rows.map(row => keyOf(row.parent)));
    const cells = [];
    function remember({ key: { pid, start_ns } }) {
      selection = { host: status.host_id, boot: status.boot_id, pid, start_ns };
    }
    function inspect(p) {
      remember(p);
      go('processes', { pid: p.key.pid, start_ns: p.key.start_ns });
    }
    for (const group of groups) {
      const region = el('div', 'ov-family');
      const label = el('small', 'ov-caption');
      label.append(el('strong', '', group.name), el('span', '', ` (${group.rows.length})`));
      label.title = `${group.name} · ${group.rows.length} observed`;
      const options = el('optgroup');
      options.label = label.title;
      picker.append(options);
      const points = cluster(group.rows.length, groups.length === 1);
      const w = Math.max(45, ...points.map(p => Math.abs(p.x) + 11));
      const h = Math.max(45, ...points.map(p => Math.abs(p.y) + 12));
      const image = svg('svg', { viewBox: `${-w} ${-h} ${2 * w} ${2 * h}` });
      group.rows.forEach((p, i) => {
        const { x, y } = points[i];
        const linked = links.has(keyOf(p.key));
        const parent = parents.has(keyOf(p.key));
        const name = `${processName(p)} · PID ${p.key.pid}${linked ? ' · Open alert' : ''}${parent ? ' · Parent' : ''}`;
        const cell = svg('g', { transform: `translate(${x} ${y})`, class: linked ? 'ov-linked' : parent ? 'ov-parent' : 'ov-cell' });
        const title = svg('title', {});
        title.textContent = name;
        cell.append(title, svg('path', { d: 'M0 -9 7.8 -4.5V4.5L0 9 -7.8 4.5V-4.5Z' }));
        if (linked) cell.append(svg('circle', { r: 2.5 }));
        cell.addEventListener('click', () => inspect(p));
        image.append(cell);
        const option = el('option', '', name);
        option.title = `${name} · start ${p.key.start_ns} ns`;
        options.append(option);
        cells.push({ cell, p, linked });
      });
      region.append(image, label);
      map.append(region);
    }
    let selected = null;
    if (missing) {
      const placeholder = el('option', '', 'Choose another process');
      placeholder.disabled = true;
      picker.prepend(placeholder);
      cells.unshift(null);
    } else {
      selected = previous ? cells.find(c => c.p === previous) : cells.find(c => c.linked) || cells[0];
    }
    const action = button('Inspect', () => inspect(selected.p));
    picker.selectedIndex = cells.indexOf(selected);
    function updateSelection() {
      selected?.cell.classList.remove('ov-selected');
      selected = cells[picker.selectedIndex];
      action.disabled = !selected;
      if (!selected) return;
      missing?.remove();
      remember(selected.p);
      selected.cell.classList.add('ov-selected');
      picker.title = picker.selectedOptions[0].title;
    }
    picker.addEventListener('change', updateSelection);
    updateSelection();
    const footer = el('div', 'ov-inspect');
    footer.append(el('small', '', 'One hex per process'), picker, action);
    return [map, footer];
  }

  async function processMap(box, title, ctx, open, stale) {
    let snapshot;
    try {
      [snapshot] = await Desktop.processes();
    } catch (error) {
      if (ctx.signal.aborted) return;
      if (error.title === 'Disconnected' || error.title === 'Stale snapshot') stale();
      title.textContent = 'Processes unavailable';
      box.lastElementChild.replaceWith(el('p', 'ov-note', `${error.title}. ${error.message}`), button('Retry', refresh, 'ov-retry'));
      return;
    }
    if (ctx.signal.aborted) return;
    box.lastElementChild.remove();
    if (snapshot.boot_id !== ctx.status.boot_id) {
      Desktop.markStale();
      stale();
      title.textContent = 'Processes unavailable';
      box.append(el('p', 'ov-note ov-warn', 'Boot ID changed. Refresh before comparing processes.'), button('Refresh', refresh, 'ov-retry'));
      return;
    }
    const rows = snapshot.processes;
    title.textContent = `${rows.length} observed process${rows.length === 1 ? '' : 'es'}`;
    const flags = [];
    if (snapshot.seeding) flags.push('Startup pending');
    if (snapshot.incomplete) flags.push('Incomplete coverage');
    if (snapshot.truncated) flags.push('Snapshot truncated');
    if (flags.length) {
      title.append(' (partial)');
      box.append(el('small', 'ov-coverage ov-warn', flags.join(' · ')));
    }
    const sameBoot = selection && selection.host === ctx.status.host_id && selection.boot === snapshot.boot_id;
    const previous = sameBoot && rows.find(p => p.key.pid === selection.pid && p.key.start_ns === selection.start_ns);
    let missing;
    if (selection && !previous) {
      const reason = sameBoot ? 'not in this snapshot' : 'from a different host or boot';
      missing = el('small', 'ov-coverage ov-warn', `Selected PID ${selection.pid} · start ${selection.start_ns} ns is ${reason}.`);
      missing.setAttribute('role', 'status');
      box.append(missing);
    }
    if (!rows.length) {
      box.append(el('p', 'ov-note', 'No observed processes returned.'));
      return;
    }
    const links = new Set(open.map(a => a.body.alert).filter(a =>
      a.boot_id === snapshot.boot_id && a.host_id === ctx.status.host_id).map(a => keyOf(a.proc?.key)));
    const matches = rows.filter(p => links.has(keyOf(p.key))).length;
    const head = box.firstElementChild;
    head.append(el('small', 'ov-legend ov-parent-key', 'Parent'));
    if (ctx.alertError) head.append(el('small', '', 'Matches unavailable'));
    else {
      const scope = ctx.partial || ctx.truncated ? ' in loaded alerts' : '';
      head.append(el('small', matches ? 'ov-legend' : 'ov-legend ov-none', `${matches} open match${matches === 1 ? '' : 'es'}${scope}`));
    }
    box.append(...hive(rows, links, ctx.status, previous, missing));
  }

  function activity(ctx) {
    const title = el('small', '', `${ctx.findings.length} loaded`);
    const box = panel('Alerts over time', 'ov-activity panel', title);
    const heading = box.querySelector('h2');
    heading.id = 'ov-activity-title';
    box.setAttribute('aria-labelledby', heading.id);
    const times = ctx.findings.map(a => a.lastSeen);
    const end = ctx.hours ? ctx.now : Math.max(...times);
    const start = ctx.from ?? Math.min(...times);
    const bins = Array.from({ length: end === start ? 1 : 24 }, () => []);
    const width = (end - start) / bins.length;
    for (const a of ctx.findings) {
      const index = width ? Math.floor((a.lastSeen - start) / width) : 0;
      bins[Math.min(index, bins.length - 1)].push(a);
    }
    const peak = Math.max(...bins.map(bin => bin.length));
    const plot = el('div', 'ov-plot');
    const bars = el('div', 'ov-bars');
    const axis = el('div', 'ov-axis');
    const label = t => end - start > 86400000 ? new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : clock.format(t);
    const detail = el('div', 'ov-scroll');
    detail.hidden = true;
    function showBin(bin, time, trigger) {
      const back = button('Back to chart', () => {
        detail.hidden = true;
        plot.hidden = false;
        trigger.focus();
      });
      detail.replaceChildren(back, el('small', '', time), ...bin.map(alertLink));
      plot.hidden = true;
      detail.hidden = false;
      back.focus();
    }
    bins.forEach((bin, i) => {
      if (!bin.length) {
        bars.append(el('span'));
        return;
      }
      const time = new Date(start + i * width).toLocaleString() + (width ? ` – ${new Date(start + (i + 1) * width).toLocaleString()}` : '');
      const open = bin.filter(isOpen).length;
      const bar = button('', () => showBin(bin, time, bar));
      bar.title = `${time}: ${bin.length} loaded, ${open} open`;
      bar.setAttribute('aria-label', bar.title);
      const height = 100 * bin.length / peak;
      const art = svg('svg', { viewBox: '0 0 20 100', preserveAspectRatio: 'none', 'aria-hidden': true });
      art.append(svg('rect', { x: 0, y: 100 - height, width: 20, height, rx: 1.5 }));
      const marker = el('span', open ? 'ov-marker' : '', bin.length);
      if (open) art.append(svg('circle', { cx: 10, cy: 100 - height + 5, r: 3, fill: 'var(--bg)' }));
      bar.append(marker, art);
      bars.append(bar);
    });
    for (const t of (width ? [start, start + (end - start) / 2, end] : [start])) axis.append(el('small', '', label(t)));
    plot.append(bars, axis);
    if (ctx.findings.some(isOpen)) plot.append(el('small', 'ov-legend', 'Includes open alerts'));
    box.append(plot, detail);
    return box;
  }

  let expanded = new Map();

  function sensorPanel(status, sensors) {
    const box = el('div', 'ov-sensors');
    box.id = 'ov-sensors';
    const states = new Map();
    function disclosure(key, initial = false) {
      const details = el('details');
      details.open = expanded.get(key) ?? initial;
      states.set(key, details.open);
      details.addEventListener('toggle', () => states.set(key, details.open));
      return details;
    }
    const list = el('div', 'ov-scroll');
    list.tabIndex = 0;
    list.setAttribute('role', 'region');
    list.setAttribute('aria-label', 'Sensor details and loss counters');
    list.addEventListener('toggle', ({ target }) => {
      if (target.open && target.contains(document.activeElement)) target.scrollIntoView({ block: 'nearest' });
    }, true);
    box.append(list);
    if (!sensors.length) list.append(el('p', 'ov-note', 'No sensor counters reported.'));
    const totalSeen = totalOf(sensors, 'seen');
    for (const s of sensors) {
      const details = disclosure(s.name, sensors.length <= 2);
      const line = el('summary', 'ov-gauge');
      const seen = BigInt(s.seen);
      const dropped = BigInt(s.dropped);
      const gauge = svg('svg', { viewBox: '0 0 100 4', preserveAspectRatio: 'none', 'aria-hidden': true });
      if (totalSeen) gauge.append(svg('rect', { width: Number(seen * 10000n / totalSeen) / 100, height: 4 }));
      const summary = `${count(seen)} seen` + (dropped ? ` · ${count(dropped)} dropped` : '');
      line.append(el('span', '', text(s.name)), gauge, el('small', dropped ? 'ov-warn' : '', summary));
      const raw = el('dl');
      for (const [field, label] of sensorFields) raw.append(el('dt', '', label), el('dd', 'mono', BigInt(s[field]).toLocaleString()));
      details.append(line, raw);
      list.append(details);
    }
    if (sensors.length) list.append(el('small', 'ov-note',
      'Bars show the share of all records seen by reported sensors. Drops include refusals and evictions. Evicted events also count as accepted.'));
    const pipeline = items(status.pipeline);
    const seeds = pipeline.filter(row => row.name === 'tree.seeds_rejected');
    if (seeds.length) {
      const count = !status.pipeline.truncated && seeds.length === 1 ? seeds[0].value : 'unknown';
      list.append(el('small', 'ov-note', `tree.seeds_rejected: ${count}. Rejected startup records can include zombies and processes already observed live, not just gaps.`));
    }
    // A failed TCP connection is an observed outcome, not a sensor failure.
    const losses = pipeline.filter(({ name }) => name !== 'sensor.process.tcp.failed' && (
      /^alerts\.(live_(missed|saturated|abandoned)|download_(missed|saturated))$/.test(name) ||
      /^sensor\.home\.(roots\.(expired|late|unsupported)|records\.rejected|homes\.limited)$/.test(name) ||
      /^sensor\.process\.((fork\.|exit\.)?records\.no_key|records\.unknown_kind|exit\.last_thread_unknown|tcp\.(missed|invalid))$/.test(name) ||
      /^(network\.udp\.invalid|sensor\.file\.(marks\.unsupported_filesystem|roots\.late))$/.test(name) ||
      /^(queue\.losing|(consumer|alerts)\.unstamped|tree\.(guard_overflow|seed_incomplete))$/.test(name) ||
      /(?:^|[._])(?:lost|dropped|refused|evicted|failed|malformed)(?:[._]|$)/.test(name)));
    const warnings = losses.filter(row => BigInt(row.value) > 0n).length;
    const coverage = disclosure(null);
    coverage.append(el('summary', warnings ? 'ov-warn' : '', `Loss and failure counters${warnings ? ` · ${warnings} nonzero` : ''}`));
    const counters = el('dl');
    for (const row of losses) counters.append(el('dt', 'mono', text(row.name)), el('dd', 'mono', row.value));
    coverage.append(losses.length ? counters : el('small', 'ov-note', 'Not reported.'));
    if (status.pipeline?.truncated) coverage.append(el('small', 'ov-note ov-warn', 'Pipeline counters truncated.'));
    list.append(coverage);
    expanded = states;
    return box;
  }

  Desktop.register('overview', async (root, ctx) => {
    const open = ctx.findings.filter(isOpen);
    const page = el('div', 'overview');
    const title = el('small', '', 'Reading processes…');
    title.setAttribute('aria-live', 'polite');
    const map = panel('Grouped by parent', 'ov-map', button('Process list', () => go('processes'), 'ov-browse'));
    map.append(el('p', 'ov-note', 'Reading observed processes…'));
    const programs = section('Process map', 'processes', title);
    programs.append(map);
    const problems = ctx.status.health_problems;
    const state = !problems ? 'Status unavailable' : problems.length ? 'Monitoring limited' : 'Monitoring active';
    const status = el('div', `ov-status${problems?.length ? ' ov-warn' : problems ? ' ov-active' : ''}`, state);
    status.append(el('small', '', `Updated ${clock.format(ctx.now)}`));
    const diagnostic = section('Monitoring details', 'settings', el('small', '', `Running for ${uptime(ctx.status.uptime_ns)}`));
    const health = Desktop.health(ctx.status);
    const read = el('div', 'ov-read');
    read.append(health);
    const { bar, stale } = strip(ctx, health, status);
    const probes = el('details');
    probes.append(el('summary', '', 'Startup capabilities'), Desktop.capabilityRows(ctx.status.capabilities));
    read.append(bar, probes);
    diagnostic.append(read);
    const atlas = el('div', 'ov-atlas');
    atlas.append(review(ctx, open));
    if (!ctx.alertError && ctx.findings.length) atlas.append(activity(ctx));
    page.append(intro(ctx, open, status, diagnostic), atlas, programs, diagnostic);
    root.append(page);
    // Wheeling over the toolbar does not give the scroll region keyboard focus.
    const main = document.getElementById('main');
    document.addEventListener('keydown', e => {
      if (e.defaultPrevented || e.isComposing || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey ||
          !['Home', 'End'].includes(e.key) || !(e.target instanceof Element) ||
          e.target.closest('select, input, textarea, dialog, #sidebar')) return;
      const nested = e.target.closest('.ov-scroll');
      if (nested && nested.scrollHeight > nested.clientHeight) return;
      e.preventDefault();
      main.focus({ preventScroll: true });
      main.scrollTop = e.key === 'Home' ? 0 : main.scrollHeight;
    }, { signal: ctx.signal });
    await processMap(map, title, ctx, open, stale);
  });
})();
