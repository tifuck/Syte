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
    const box = el('section', `panel ${className}`);
    const head = el('header');
    head.append(el('h3', '', name), ...tools);
    box.append(head);
    return box;
  }

  const sensorFields = [['seen', 'Records seen'], ['sent', 'Accepted'], ['filtered', 'Filtered'], ['dropped', 'Dropped']];
  const totalOf = (sensors, key) => sensors.reduce((sum, s) => sum + BigInt(s[key]), 0n);

  function strip(ctx, open, sensors) {
    const bar = el('section', 'ov-strip');
    const read = el('div', 'ov-read');
    const summary = el('p', 'muted');
    const prefix = ctx.alertError ? 'Alerts unavailable' : `${open.length} open alert${open.length === 1 ? '' : 's'} loaded`;
    summary.append(el('strong', open.length ? 'ov-threat' : '', prefix), ` · Up ${uptime(ctx.status.uptime_ns)}`);
    read.append(el('h2', '', `Agent snapshot · ${clock.format(ctx.now)}`), summary);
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
    bar.append(read, stats);
    return bar;
  }

  function age(now, lastSeen) {
    const m = Math.floor((now - lastSeen) / 60000);
    if (m < 0) return 'Future';
    if (m < 1) return '<1m';
    if (m < 60) return `${m}m`;
    return m < 1440 ? `${Math.floor(m / 60)}h` : `${Math.floor(m / 1440)}d`;
  }

  function finding(a, now, primary) {
    const row = button('', () => focusAlert(a), 'ov-finding');
    const tone = ['high', 'critical'].includes(a.severity) ? 'ov-threat' : a.severity === 'medium' ? 'ov-warn' : '';
    const ring = el('span', `ov-ring ${tone}`);
    ring.append(icon('alerts', 18));
    const when = el('small', '', age(now, a.lastSeen));
    when.title = new Date(a.lastSeen).toLocaleString();
    const meta = el('span', 'ov-meta');
    meta.append(el('strong', tone, a.severity), el('small', '', a.state), el('code', '', a.rule));
    const proc = a.body.alert.proc;
    if (Number.isSafeInteger(proc?.key?.pid)) meta.append(el('code', '', `PID ${proc.key.pid}`));
    row.append(ring, el('strong', '', a.title), when, meta);
    if (primary) row.append(el('span', 'ov-cta', 'Review'));
    return row;
  }

  function alertLink(a) {
    const row = button('', () => focusAlert(a), 'ov-link');
    row.append(el('span', '', a.title), el('small', '', `${a.severity} · ${a.state}`), icon('right', 14));
    return row;
  }

  function review(ctx, open) {
    const box = panel('Needs review', 'ov-review', el('small', '', ctx.alertError ? 'Unavailable' : `${open.length} open`));
    const list = el('div', 'ov-scroll');
    box.append(list);
    if (ctx.alertError) {
      list.append(el('p', 'ov-note', `${ctx.alertError.title}. ${ctx.alertError.message}`), button('Retry', refresh, 'ov-retry'));
      return box;
    }
    if (!open.length) {
      const message = !ctx.allAlerts.length ? 'The agent returned no alerts.' : !ctx.alerts.length ?
        'No loaded alerts in this range. Change the time range to see other records.' : 'No known open alerts in this range.';
      list.append(el('p', 'ov-note', message));
      if (!ctx.alerts.length) list.append(button('Explore processes', () => go('processes'), 'ov-retry'));
    }
    open.slice(0, 2).forEach((a, i) => list.append(finding(a, ctx.now, i === 0)));
    if (open.length > 2) list.append(button(`Browse alerts · ${open.length - 2} more open`, () => go('alerts'), 'ov-link'));
    const others = ctx.alerts.filter(a => !isOpen(a));
    if (others.length) {
      list.append(el('small', 'ov-sub', 'Other loaded alerts'));
      for (const a of others.slice(0, 3)) list.append(alertLink(a));
    }
    return box;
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
        const name = parent?.name ? `${text(parent.name)} · ${p.parent.pid}` : id ? `PID ${p.parent.pid}` : 'Parent unknown';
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
      const label = el('small', '', `${group.name} · ${group.rows.length}`);
      label.title = label.textContent;
      const options = el('optgroup');
      options.label = label.textContent;
      picker.append(options);
      const points = cluster(group.rows.length, groups.length === 1);
      const w = Math.max(...points.map(p => Math.abs(p.x))) + 11;
      const h = Math.max(...points.map(p => Math.abs(p.y))) + 12;
      const image = svg('svg', { viewBox: `${-w} ${-h} ${2 * w} ${2 * h}`, width: w * 2, height: h * 2 });
      group.rows.forEach((p, i) => {
        const { x, y } = points[i];
        const linked = links.has(keyOf(p.key));
        const parent = parents.has(keyOf(p.key));
        const name = `${text(p.name)} · PID ${p.key.pid}${linked ? ' · Open alert' : ''}${parent ? ' · Parent' : ''}`;
        const cell = svg('g', { transform: `translate(${x} ${y})`, class: linked ? 'ov-linked' : parent ? 'ov-parent' : 'ov-cell' });
        const title = svg('title', {});
        title.textContent = name;
        cell.append(title, svg('path', { d: 'M0 -9 7.8 -4.5V4.5L0 9 -7.8 4.5V-4.5Z' }));
        if (linked) cell.append(svg('circle', { r: 2.5 }));
        cell.addEventListener('click', () => inspect(p));
        image.append(cell);
        const option = el('option', '', `${name} · start ${p.key.start_ns} ns`);
        options.append(option);
        cells.push({ cell, p, linked });
      });
      region.append(label, image);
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
      picker.title = picker.selectedOptions[0].textContent;
    }
    picker.addEventListener('change', updateSelection);
    updateSelection();
    const footer = el('div', 'ov-inspect');
    footer.append(picker, action);
    return [map, footer];
  }

  async function processMap(box, ctx, open) {
    let snapshot;
    try {
      [snapshot] = await Desktop.processes();
    } catch (error) {
      if (ctx.signal.aborted) return;
      box.lastElementChild.replaceWith(el('p', 'ov-note', `${error.title}. ${error.message}`), button('Retry', refresh, 'ov-retry'));
      return;
    }
    if (ctx.signal.aborted) return;
    box.lastElementChild.remove();
    if (snapshot.boot_id !== ctx.status.boot_id) {
      Desktop.markStale();
      box.append(el('p', 'ov-note ov-warn', 'Boot ID changed. Refresh before comparing processes.'), button('Refresh', refresh, 'ov-retry'));
      return;
    }
    const rows = snapshot.processes;
    const flags = [];
    if (snapshot.seeding) flags.push('Startup pending');
    if (snapshot.incomplete) flags.push('Incomplete coverage');
    if (snapshot.truncated) flags.push('Snapshot truncated');
    if (flags.length) box.append(el('small', 'ov-coverage ov-warn', flags.join(' · ')));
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
    const countLabel = `${rows.length} observed by parent`;
    const head = box.firstElementChild;
    head.append(el('small', '', countLabel), el('small', 'ov-legend ov-parent-key', 'Parent'));
    if (!ctx.alertError) head.append(el('small', 'ov-legend', 'Open alert'));
    box.append(...hive(rows, links, ctx.status, previous, missing));
  }

  function activity(ctx) {
    const title = el('small', '', 'Loaded alerts by last seen');
    const box = panel('Activity', 'ov-activity', title);
    if (ctx.alertError || !ctx.alerts.length) {
      const empty = el('div', 'ov-scroll');
      empty.append(el('p', 'ov-note', ctx.alertError ? 'Alert activity unavailable.' : 'No loaded alerts in this range.'));
      const caps = items(ctx.status.capabilities);
      if (caps.length) {
        empty.append(el('h3', 'ov-sub', 'Startup capabilities'));
        const facts = el('dl', 'shell-facts');
        for (const cap of caps) facts.append(el('dt', 'mono', text(cap.name)), el('dd', '', cap.available ? 'Available' : 'Unavailable'));
        empty.append(facts);
      }
      if (ctx.status.capabilities?.truncated) empty.append(el('small', 'ov-note ov-warn', 'Capability list truncated.'));
      empty.tabIndex = 0;
      box.append(empty);
      return box;
    }
    const times = ctx.alerts.map(a => a.lastSeen);
    const end = ctx.hours ? ctx.now : Math.max(...times);
    const start = ctx.from ?? Math.min(...times);
    const bins = Array.from({ length: end === start ? 1 : 24 }, () => []);
    const width = (end - start) / bins.length;
    for (const a of ctx.alerts) {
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
      const back = button('Back to activity', () => {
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
      if (bin.length >= 10) marker.classList.add('ov-wide');
      bar.append(marker, art);
      bars.append(bar);
    });
    for (const t of (width ? [start, start + (end - start) / 2, end] : [start])) axis.append(el('small', '', label(t)));
    plot.append(bars, axis);
    if (ctx.alerts.some(isOpen)) plot.append(el('small', 'ov-legend', 'Includes open alerts'));
    box.append(plot, detail);
    return box;
  }

  function sensorPanel(status, sensors) {
    const box = panel('Sensors', 'ov-sensors', el('small', '', 'Since agent start'));
    const list = el('div', 'ov-scroll');
    list.tabIndex = 0;
    list.setAttribute('role', 'region');
    list.setAttribute('aria-label', 'Sensor details and loss counters');
    list.addEventListener('toggle', ({ target }) => {
      if (target.open && target.contains(document.activeElement)) target.scrollIntoView({ block: 'nearest' });
    }, true);
    box.append(list);
    if (!sensors.length) list.append(el('p', 'ov-note', 'No sensor counters reported.'));
    if (status.sensors?.truncated) list.append(el('p', 'ov-note ov-warn', 'Sensor list truncated. Totals cover reported sensors only.'));
    const totalSeen = totalOf(sensors, 'seen');
    for (const s of sensors) {
      const details = el('details');
      details.open = sensors.length <= 2;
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
    const losses = items(status.pipeline).filter(row => /(?:^|[._])(?:lost|dropped|refused|evicted|failed)(?:[._]|$)/.test(row.name));
    const warnings = losses.filter(row => BigInt(row.value) > 0n).length;
    const coverage = el('details');
    coverage.append(el('summary', warnings ? 'ov-warn' : '', `Loss and failure counters${warnings ? ` · ${warnings} nonzero` : ''}`));
    const counters = el('dl');
    for (const row of losses) counters.append(el('dt', 'mono', text(row.name)), el('dd', 'mono', row.value));
    coverage.append(losses.length ? counters : el('small', 'ov-note', 'Not reported.'));
    if (status.pipeline?.truncated) coverage.append(el('small', 'ov-note ov-warn', 'Pipeline counters truncated.'));
    list.append(coverage);
    return box;
  }

  Desktop.register('overview', async (root, ctx) => {
    const open = ctx.alerts.filter(isOpen);
    const sensors = items(ctx.status.sensors);
    const page = el('div', 'overview');
    const map = panel('Process map', 'ov-map');
    map.firstElementChild.setAttribute('aria-live', 'polite');
    map.append(el('p', 'ov-note', 'Reading observed processes…'));
    page.append(strip(ctx, open, sensors), map, review(ctx, open), activity(ctx), sensorPanel(ctx.status, sensors));
    root.append(page);
    await processMap(map, ctx, open);
  });
})();
