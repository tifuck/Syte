window.Desktop = (() => {
  'use strict';
  const { el, icon, button, uptime } = window.Controls;
  const { text, items } = window.Agent;
  const byId = id => document.getElementById(id);
  const main = byId('main');
  const menu = byId('drawer');
  const overlay = byId('overlay');
  const content = byId('overlay-body');
  const range = byId('range');
  const badge = el('span', 'badge');
  const groups = {
    Monitor: { overview: 'Overview', alerts: 'Alerts', processes: 'Processes', network: 'Network', files: 'Files' },
    Respond: { quarantine: 'Quarantine', allowlist: 'Allowlist', response: 'Response log' },
    Configure: { rules: 'Rules', settings: 'Settings' }
  };
  const titles = Object.assign({}, ...Object.values(groups));
  const missing = {
    network: 'Alert evidence is not a list of active network connections.',
    files: 'Alert evidence is not a history of file activity.',
    quarantine: 'The installed console cannot read quarantine records or restore files.',
    allowlist: 'The installed console cannot read or change allowlist entries.',
    response: 'Alert acknowledgements are not a response log.',
    rules: 'Rule counters do not identify the active rules or their configuration.',
    settings: 'The installed console cannot read or change the agent configuration.'
  };
  const modes = {
    Off: 'The rule or feature is disabled.',
    Audit: 'The rule reports detections without automatically stopping them.',
    Protect: 'The rule may request a configured response, subject to agent safeguards.'
  };
  const routes = new Map();
  const nav = new Map();
  let route = 'overview';
  let selected = null;
  let controller;
  let loading = false;
  let problem = null;
  let snapshot = null;
  let staleTimer;
  let stale = false;
  let viewError = null;
  let updateSearch;

  // Optional reads can lose the agent after status succeeds, even if a screen
  // handles its own failure. Ignore late errors from a replaced snapshot.
  function viewRead(read) {
    return async (...args) => {
      const current = snapshot;
      const origin = controller;
      try {
        return await read(...args);
      } catch (error) {
        if (current && current === snapshot) {
          if (error.title === 'Stale snapshot') {
            markStale(error, origin);
          } else {
            viewError = error;
            showStatus();
          }
        }
        throw error;
      }
    };
  }
  const actions = viewRead(args => Agent.actions(args, snapshot?.status));
  const allowlist = viewRead(args => Agent.allowlist(args, snapshot?.status));
  const show = viewRead(Agent.show);
  const processes = viewRead(Agent.processes);
  const readRules = viewRead(Agent.rules);

  async function rules(args) {
    if (snapshot?.configError?.title === 'Stale snapshot') throw snapshot.configError;
    return readRules(args, snapshot?.status, snapshot?.config);
  }

  // Settings and the mode label must describe the very same publication.
  async function config() {
    if (snapshot?.configError) throw snapshot.configError;
    if (!snapshot?.config) throw Object.assign(new Error('Refresh to read the configuration.'), { title: 'Read unavailable' });
    return snapshot.config;
  }

  function register(name, render) {
    if (!Object.hasOwn(titles, name) || routes.has(name) || typeof render !== 'function') {
      throw new Error('Invalid desktop route');
    }
    routes.set(name, render);
  }

  function announce(message) {
    byId('announce').textContent = message;
  }

  function go(name, selection = null) {
    if (!nav.has(name)) return;
    menu.close();
    overlay.close();
    route = name;
    selected = selection;
    renderScreen();
    byId('screen-title').focus();
  }

  function modal(title, ...children) {
    menu.close();
[... 6416 characters of output omitted ...]
    if (!snapshot) return;
    snapshot.config = null;
    snapshot.configError = error ?? Object.assign(new Error('The agent restarted. Refresh to read a consistent snapshot.'),
      { title: 'Stale snapshot' });
    if (route === 'settings' || (route === 'rules' && origin !== controller)) renderScreen(true);
    showStatus();
  }

  // Shell-only builds expose real reads without simulating missing screens.
  async function basic(root, ctx) {
    if (missing[route]) {
      root.append(message(route, `${titles[route]} unavailable`, missing[route], button('Back to overview', () => go('overview'))));
      return;
    }
    const page = el('div', 'shell-page');
    root.append(page);
    if (route === 'overview') {
      const sensors = el('section', 'panel shell-panel');
      sensors.append(el('h3', '', 'Sensor totals since agent start'));
      const rows = items(ctx.status.sensors);
      if (!rows.length) sensors.append(el('p', 'muted', 'No sensor counters reported.'));
      for (const s of rows) {
        const row = el('div', 'shell-row');
        row.append(el('strong', '', text(s.name)), el('span', 'mono', `${s.seen} seen · ${s.sent} sent · ${s.dropped} dropped`));
        sensors.append(row);
      }
      page.append(el('h2', '', `Local agent · Up ${uptime(ctx.status.uptime_ns)}`), sensors);
    }
    const panel = el('section', 'panel shell-panel');
    page.append(panel);
    if (route === 'processes') {
      panel.append(el('p', '', 'Reading observed processes…'));
      const [data] = await processes();
      if (ctx.signal.aborted) return;
      panel.replaceChildren(el('h2', '', 'Observed processes'));
      if (data.boot_id !== ctx.status.boot_id) {
        markStale();
        panel.append(el('p', '', 'Agent restarted. Refresh before comparing observations.'), button('Refresh', refresh));
        return;
      }
      if (data.seeding) panel.append(el('p', '', 'Startup collection pending.'));
      if (data.incomplete) panel.append(el('p', '', 'Process coverage is incomplete.'));
      if (data.truncated) panel.append(el('p', '', 'Snapshot truncated.'));
      if (!data.processes.length) panel.append(el('p', 'muted', 'No processes returned.'));
      for (const p of data.processes) {
        const row = el('div', 'shell-row mono');
        row.append(el('strong', '', `${p.key.pid} · ${text(p.name)}`), el('span', 'muted', text(p.exe)));
        panel.append(row);
      }
    } else if (route === 'alerts' && selected) {
      panel.append(el('p', '', 'Reading alert…'));
      const { alert } = await show(selected);
      if (ctx.signal.aborted) return;
      panel.replaceChildren(el('h2', '', alert.title), el('p', 'muted', summary(alert)),
        facts([['Rule', alert.rule], ['Alert ID', alert.id], ['Matches', alert.body.alert.payload.count]]),
        button('Back to alerts', () => go('alerts')));
    } else {
      panel.append(el('h3', '', route === 'overview' ? 'Needs review' : 'Loaded alerts'), alertList(route === 'overview'));
    }
  }

  async function renderScreen(keepScroll = false) {
    controller?.abort();
    controller = new AbortController();
    const { signal } = controller;
    const root = byId('screen');
    const tools = byId('screen-tools');
    const scroll = keepScroll ? main.scrollTop : 0;
    root.replaceChildren();
    tools.replaceChildren();
    main.scrollTop = 0;
    for (const [id, node] of nav) {
      if (id === route) node.setAttribute('aria-current', 'page');
      else node.removeAttribute('aria-current');
    }
    byId('screen-title').textContent = titles[route];
    byId('range-control').hidden = !['overview', 'alerts'].includes(route);
    if (loading && !snapshot) {
      root.append(message('refresh', 'Reading local data…', 'Checking the agent and loading alert records.'));
    } else if (problem) {
      root.append(message('host', problem.title, problem.message, button('Reconnect', refresh)));
    } else {
      const render = routes.get(route) || basic;
      try {
        await render(root, { ...snapshot, selected, signal, tools });
        if (!signal.aborted) main.scrollTop = scroll;
      } catch (error) {
        if (signal.aborted) return;
        tools.replaceChildren();
        root.replaceChildren(message('info', error?.title || 'View unavailable',
          error?.title ? error.message : 'Could not display this response.', button('Retry', refresh)));
        announce(`${titles[route]} unavailable`);
      }
    }
  }

  function showStatus() {
    const notes = [];
    const s = snapshot?.status;
    if (stale) notes.push('Snapshot at least a minute old. Refresh for current data.');
    if (snapshot?.alertError) notes.push(`Alerts: ${snapshot.alertError.title}.`);
    if (snapshot?.configError) notes.push(`Settings: ${snapshot.configError.title}. Refresh to retry.`);
    if (viewError) notes.push(`Last read: ${viewError.title}. Refresh to retry.`);
    if (snapshot?.partial) notes.push('Newer alert changes may be missing.');
    if (snapshot?.truncated) notes.push(`Older alerts omitted. Showing the latest ${snapshot.allAlerts.length} loaded alerts.`);
    if ([s?.pipeline, s?.sensors, s?.capabilities].some(list => list?.truncated)) notes.push('Agent status truncated.');
    byId('notice-text').textContent = notes.join(' ');
    const newer = byId('newer');
    if (!snapshot?.partial && document.activeElement === newer) main.focus();
    newer.hidden = !snapshot?.partial;
    newer.setAttribute('aria-disabled', String(loading));
    byId('notice').hidden = !notes.length;
    const failures = [problem, snapshot?.alertError, snapshot?.configError, viewError].filter(Boolean);
    const error = failures.find(e => e.title === 'Disconnected') || failures[0];
    const state = error?.title || (stale ? 'Stale snapshot' : loading ? 'Connecting…' : 'Connected');
    const connected = Boolean(s) && !stale && !error && !loading;
    byId('connection').textContent = state;
    const running = snapshot?.config;
    const current = running && !stale && !loading && error?.title !== 'Disconnected' &&
      items(s.pipeline).some(row => row.name === 'config.reloads' && row.value === running.generation);
    document.querySelector('#modes p').textContent = current ?
      `Effective: ${running.effective_mode} · Configured: ${running.configured_mode}` : 'Not reported. View definitions:';
    const open = snapshot?.alerts.filter(isOpen).length || 0;
    badge.hidden = !open;
    badge.textContent = open;
    badge.setAttribute('aria-label', `${open} loaded open alerts`);
    for (const id of ['watcher', 'host']) byId(id).classList.toggle('connected', connected);
    for (const id of ['watcher', 'bell']) byId(id).classList.toggle('attention', Boolean(open));
    byId('bell').setAttribute('aria-label', open ? `Notifications, ${open} loaded open alerts` : 'Notifications');
    byId('refresh').setAttribute('aria-disabled', String(loading));
    byId('host').disabled = byId('bell').disabled = !s;
    range.disabled = !s || Boolean(snapshot.alertError);
    announce([state, ...notes].join('. '));
  }

  function applyRange(keepScroll = false) {
    const hours = Number(range.value);
    const from = hours ? snapshot.now - hours * 3600000 : null;
    const alerts = snapshot.allAlerts.filter(a => from === null || (a.lastSeen >= from && a.lastSeen <= snapshot.now));
    Object.assign(snapshot, { hours, from, alerts });
    showStatus();
    renderScreen(keepScroll);
  }

  function canUpdate() {
    return !document.hidden && (!overlay.open || byId('commands')) &&
      !document.activeElement.closest('#screen, #screen-tools');
  }

  function expire() {
    stale = Boolean(snapshot);
    showStatus();
    if (canUpdate()) readSnapshot(true);
    else staleTimer = setTimeout(expire, 60000);
  }

  function refresh() {
    return readSnapshot(false);
  }

  async function readSnapshot(background) {
    if (loading) return;
    if (!background && overlay.open && !byId('commands')) overlay.close();
    clearTimeout(staleTimer);
    loading = true;
    if (!snapshot) renderScreen();
    showStatus();
    let next = null;
    let failure = null;
    try {
      const status = await Agent.status();
      const previous = snapshot?.status.host_id === status.host_id && snapshot.status.boot_id === status.boot_id &&
        BigInt(status.uptime_ns) >= BigInt(snapshot.status.uptime_ns) ? snapshot : null;
      next = { status, now: Date.now(), allAlerts: [], partial: false, truncated: false, alertError: null };
      try { Object.assign(next, await Agent.alerts(previous)); } catch (error) { next.alertError = error; }
      try { next.config = await Agent.config(status); } catch (error) { next.configError = error; }
    } catch (error) {
      failure = error;
    }
    loading = false;
    staleTimer = setTimeout(expire, 60000);
    // Do not replace a control the user began editing during a background read.
    if (background && !canUpdate()) {
      viewError = failure || next?.alertError || next?.configError || viewError;
      showStatus();
      return;
    }
    if (document.activeElement.closest('#screen, #screen-tools')) byId('refresh').focus();
    snapshot = next;
    problem = failure;
    viewError = null;
    stale = false;
    if (snapshot) applyRange(true);
    else {
      showStatus();
      renderScreen();
    }
    if (overlay.open && byId('commands')) updateSearch();
  }

  document.addEventListener('DOMContentLoaded', () => {
    for (const [group, entries] of Object.entries(groups)) {
      const section = byId('sections');
      section.append(el('h2', '', group));
      for (const [id, label] of Object.entries(entries)) {
        const node = button(label, () => go(id));
        node.prepend(icon(id));
        if (id === 'alerts') node.append(badge);
        if (!routes.has(id) && missing[id]) {
          const status = icon('info', 13);
          status.classList.add('unavailable');
          node.append(status);
          node.title = `${label} unavailable`;
          node.setAttribute('aria-label', `${label}, unavailable, view explanation`);
        }
        section.append(node);
        nav.set(id, node);
      }
    }
    for (const mode of Object.keys(modes)) {
      const node = button(mode, () => describe(mode));
      node.setAttribute('aria-label', `Explain ${mode} mode`);
      node.setAttribute('aria-haspopup', 'dialog');
      document.querySelector('#modes > div').append(node);
    }
    for (const [id, name, run] of [
      ['host', 'down', host], ['refresh', 'refresh', refresh], ['bell', 'bell', notifications],
      ['close', 'close', () => overlay.close()], ['close-nav', 'close', () => menu.close()],
      ['menu', 'menu', () => { menu.append(byId('sidebar')); menu.showModal(); byId('close-nav').focus(); }]
    ]) {
      byId(id).append(icon(name));
      byId(id).addEventListener('click', run);
    }
    menu.addEventListener('close', () => byId('console').prepend(byId('sidebar')));
    window.addEventListener('resize', () => { if (menu.open && !byId('menu').offsetWidth) menu.close(); });
    byId('newer').addEventListener('click', refresh);
    byId('range-control').append(icon('down', 14));
    range.addEventListener('change', () => {
      selected = null;
      applyRange();
      announce(`${snapshot.alerts.length} loaded alerts in selected range`);
    });
    byId('search').prepend(icon('search'));
    byId('search').addEventListener('click', () => search());
    document.addEventListener('keydown', e => {
      if (e.ctrlKey && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        search();
      }
    });
    refresh();
  });

  return Object.freeze({ register, go, refresh, announce, markStale, ...Controls, text, items, show, processes, actions, allowlist, rules, config });
})();
