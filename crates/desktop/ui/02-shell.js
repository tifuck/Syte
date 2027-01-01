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
  const notice = byId('notice');
  const historyInfo = byId('history-info');
  const noticeText = byId('notice-text');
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
    Off: 'Behavior rules default to off. Individual rules can override that default. Collection, content checks and health reporting do not pause.',
    Audit: 'The rule reports detections without automatically stopping them.',
    Protect: 'Rules still run in Audit. Local root can confirm manual actions outside this window. Experimental pre-exec denial requires separate opt-in. See Settings for its status.'
  };
  const routes = new Map();
  const nav = new Map();
  let route = 'overview';
  let selected = null;
  let controller;
  let loading = false;
  let problem = null;
  let snapshot = null;
  let alertHistory = null;
  let staleTimer;
  let stale = false;
  let viewError = null;
  let updateSearch;

  // Optional reads can lose the agent after status succeeds, even if a screen
  // handles its own failure. Ignore late errors from a replaced snapshot.
  function viewRead(read, screenOnly = false) {
    return async (...args) => {
      const current = snapshot;
      const origin = controller;
      try {
        return await read(...args);
      } catch (error) {
        if (current && current === snapshot && (!screenOnly || origin === controller)) {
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
  const show = viewRead(id => Agent.show(id,
    !snapshot || stale || snapshot.configError?.title === 'Stale snapshot' ? null : snapshot.status), true);
  const processes = viewRead(Agent.processes);
  const readRules = viewRead(Agent.rules);
  const observations = viewRead(() => Agent.observations());
  const network = viewRead((args, previous) => Agent.network(args, snapshot?.status, previous), true);
  const networkImages = viewRead(() => Agent.networkImages(snapshot?.status), true);
  const citations = viewRead((event, since, active) => Agent.citations(event, since, active, snapshot?.status), true);
  const incidents = viewRead((alert, since, active) => Agent.incidents(alert, since, active, snapshot?.status), true);
  // Not an agent read: a missing or failed record must not mark the view.
  const updateStatus = () => Agent.updateStatus();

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

  function go(name, selection = null, { keepFilter = false } = {}) {
    if (!nav.has(name)) return;
    menu.close();
    overlay.close();
    route = name;
    selected = selection;
    renderScreen(false, !keepFilter);
    byId('screen-title').focus();
  }

  function modal(title, ...children) {
    menu.close();
    byId('overlay-title').textContent = title;
    content.replaceChildren(...children);
    if (!overlay.open) overlay.showModal();
    content.scrollTop = 0;
    byId('close').focus();
  }

  function facts(pairs) {
    const dl = el('dl', 'shell-facts');
    for (const [label, value] of pairs) dl.append(el('dt', '', label), el('dd', 'mono', value));
    return dl;
  }

  function disclosure(title, ...children) {
    const box = el('details', 'shell-details');
    box.append(el('summary', '', title), ...children);
    return box;
  }

  function healthState(problems) {
    return !problems ? 'unavailable' : problems.length ? 'degraded' : 'ok';
  }

  function health(status) {
    const problems = status.health_problems;
    const state = healthState(problems);
    const box = el('div', 'shell-health');
    box.append(el('strong', state === 'ok' ? '' : 'shell-warning', `Agent health: ${state}`));
    if (problems?.length) {
      const list = el('ul');
      for (const reason of problems) list.append(el('li', '', text(reason)));
      box.append(el('p', 'muted', 'Some activity may be missing from this device’s reports.'),
        disclosure(`Monitoring issues (${problems.length})`, list));
    }
    return box;
  }

  function capabilityRows(list) {
    const box = el('div', 'shell-probes');
    const rows = items(list);
    if (list?.truncated) box.append(el('div', 'shell-warning', 'Capability list truncated.'));
    if (!rows.length) box.append(el('p', '', 'No capabilities reported.'));
    for (const row of rows) {
      const line = el('div', 'shell-probe');
      const state = row.available ? 'Available' : 'Unavailable';
      line.append(el('span', 'mono', text(row.name)),
        el('span', row.required && !row.available ? 'shell-warning' : 'muted', row.required ? `${state} · required` : state));
      if (row.detail != null) line.append(el('small', '', text(row.detail)));
      box.append(line);
    }
    return box;
  }

  function host() {
    const s = snapshot.status;
    modal('This device', facts([
      ['Last read', new Date(snapshot.now).toLocaleString()],
      ['Agent version', text(s.agent_version)], ['Uptime', uptime(s.uptime_ns)]
    ]), health(s), el('p', '', 'Connected means Syte can read this device. Some monitoring may still be limited.'),
    button('Refresh snapshot', refresh, 'shell-link'), disclosure('Host identity', facts([
      ['Schema', s.schema_version], ['Host ID', s.host_id], ['Boot ID', s.boot_id]
    ])));
    const counters = items(s.pipeline).map(row => [text(row.name), row.value]);
    const probes = s.capabilities?.truncated ? 'Startup capabilities · Truncated' : 'Startup capabilities';
    content.append(disclosure(probes, capabilityRows(s.capabilities)),
      disclosure(s.pipeline?.truncated ? 'Pipeline counters · Truncated' : 'Pipeline counters',
        counters.length ? facts(counters) : el('p', '', 'Not reported.')));
  }

  function describe(mode) {
    const definitions = Object.entries(modes).map(([name, value]) => {
      const item = disclosure(name, el('p', '', value));
      item.open = name === mode;
      return item;
    });
    modal('Response mode', el('strong', '', byId('effective').textContent), el('small', '', byId('configured').textContent),
      el('p', '', 'Definitions only. Changing policy requires administrator access outside this window.'),
      ...definitions, button('View settings', () => go('settings')));
  }

  function result(symbol, title, detail, run, key = title) {
    const row = button('', run);
    row.dataset.result = key;
    const label = el('span', '', title);
    if (detail) label.append(el('small', '', detail));
    row.append(icon(symbol, 18), label);
    return row;
  }

  const isOpen = a => a.state === 'open' || a.state === 'reopened';
  const summary = a => `${a.severity} · ${a.activity ? 'Activity' : a.state} · ${new Date(a.lastSeen).toLocaleString()}`;
  const alertRow = a => result('alerts', a.title, summary(a), () => go('alerts', a.id), a.id);

  function historyScope() {
    const notes = [];
    if (snapshot?.partial) notes.push('Newer alerts may be missing.');
    if (snapshot?.truncated) {
      notes.push('History truncated. Syte keeps up to 200 records here, giving alerts priority over routine activity.');
      if (!snapshot.partial) notes.push('Some alerts may be missing.');
    }
    return notes.join(' ');
  }

  function alertList(openOnly) {
    const list = el('div', 'shell-results');
    const { alerts, findings, alertError, allAlerts } = snapshot;
    if (alertError) {
      list.append(el('p', '', `${alertError.title}. ${alertError.message}`), button('Retry', refresh));
      return list;
    }
    if (snapshot.partial || snapshot.truncated) list.append(el('p', '', historyScope()));
    const rows = openOnly ? findings.filter(isOpen) : findings;
    if (openOnly) list.append(el('p', '', `Open and reopened alerts · ${range.selectedOptions[0].textContent}`));
    if (openOnly && findings.some(a => a.state === 'unknown')) list.append(el('p', '', 'Alerts with unknown state are excluded.'));
    if (!rows.length) {
      const empty = !allAlerts.length ? 'The agent returned no alerts.' : !alerts.length ?
        'No loaded alerts in this time range.' : !findings.length ? 'Only activity loaded in this range. See the Activity filter in Alerts.' :
          'No known open alerts in this selection.';
      list.append(el('p', '', empty));
    }
    for (const alert of rows) list.append(alertRow(alert));
    return list;
  }

  function notifications() {
    modal('Notifications', alertList(true));
    if (snapshot.partial) content.prepend(button('Load newer alerts', refresh));
  }

  function search() {
    const input = el('input');
    input.id = 'commands';
    input.type = 'search';
    input.placeholder = 'Commands, titles, rule IDs or full alert ID…';
    input.setAttribute('aria-label', 'Search commands, loaded alerts and activity, or open a stored alert by full ID');
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.maxLength = 128;
    const list = el('div', 'shell-results');
    const count = el('small');
    count.setAttribute('role', 'status');
    function update() {
      const focused = document.activeElement.dataset.result;
      const commands = Object.entries(titles).map(([id, title]) =>
        [id, title, !routes.has(id) && missing[id] ? 'View availability' : '', () => go(id)]);
      if (!loading) commands.push(['refresh', problem ? 'Reconnect' : 'Refresh', 'Read local data', refresh]);
      if (!loading && snapshot?.newerError?.blocked) commands.push(['refresh', 'Read alerts from start',
        'Replace the loaded window with the earliest retained changes', () => {
          overlay.close();
          readSnapshot(false, true);
        }]);
      if (snapshot) commands.push(['host', 'Local host', 'This device', host], ['bell', 'Notifications', 'Open alerts', notifications]);
      for (const mode of Object.keys(modes)) commands.push(['info', `${mode} mode`, 'View definition', () => describe(mode)]);
      const key = input.value;
      const needle = key.trim().toLowerCase();
      const matches = value => value.toLowerCase().includes(needle);
      list.replaceChildren();
      // Never resolve a complete key by prefix, case folding or the current range.
      if (Agent.alertId(key)) {
        if (snapshot) list.append(result('alerts', 'Open stored alert by ID', key, () => {
          go('alerts', key);
          document.querySelector('.alert-back')?.focus();
        }, key));
        count.textContent = snapshot ? 'Look up this exact ID, including outside loaded history.' : 'Reconnect to look up this ID.';
      } else if (/^[\da-f-]{32,}\//i.test(needle)) {
        count.textContent = 'Use the full lowercase boot UUID, a slash and the decimal event ID.';
      } else {
        for (const command of commands) if (matches(command[1])) list.append(result(...command));
        for (const a of snapshot?.alerts ?? []) {
          if ((!a.activity || needle) && matches(`${a.title} ${a.rule} ${a.id}`)) list.append(alertRow(a));
        }
        const n = list.childElementCount;
        count.textContent = n ? `${n} result${n === 1 ? '' : 's'}` : 'No matches';
        if (snapshot?.alertError || !snapshot) count.textContent += ' · Alerts unavailable';
        else count.textContent += snapshot.partial || snapshot.truncated ? ' · Partial alert history' : ' · Records in selected range';
      }
      if (focused) ([...list.children].find(row => row.dataset.result === focused) || input).focus();
    }
    input.addEventListener('input', update);
    const body = el('div', 'shell-results');
    body.append(input, count, list);
    body.addEventListener('keydown', e => {
      if (e.isComposing) return;
      // WebKit consumes Escape in a search field before the dialog can dismiss.
      if (e.target === input && e.key === 'Escape') {
        e.preventDefault();
        overlay.close();
        return;
      }
      if (e.target === input && e.key === 'Enter') {
        e.preventDefault();
        list.firstElementChild?.click();
      }
      if (!['ArrowDown', 'ArrowUp'].includes(e.key)) return;
      e.preventDefault();
      const rows = [input, ...list.children];
      const index = rows.indexOf(e.target) + (e.key === 'ArrowDown' ? 1 : -1);
      rows[(index + rows.length) % rows.length].focus();
    });
    modal('Command search', body);
    updateSearch = update;
    update();
    input.focus();
  }

  function message(symbol, title, description, action) {
    const frame = el('div', 'shell-page');
    const box = el('section', 'panel shell-message');
    box.append(icon(symbol, 24), el('h2', '', title), el('p', '', description));
    if (action) box.append(action);
    frame.append(box);
    return frame;
  }

  // A confirmed boot or publication change outlives unrelated read errors.
  function markStale(error, origin) {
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

  async function renderScreen(keepScroll = false, entering = false) {
    controller?.abort();
    controller = new AbortController();
    const { signal } = controller;
    const root = byId('screen');
    const tools = byId('screen-tools');
    const scroll = keepScroll ? main.scrollTop : 0;
    if (root.contains(notice)) main.prepend(notice);
    root.classList.toggle('enter', !keepScroll && byId('screen-title').textContent !== titles[route]);
    root.replaceChildren();
    tools.replaceChildren();
    main.scrollTop = 0;
    for (const [id, node] of nav) {
      if (id === route) node.setAttribute('aria-current', 'page');
      else node.removeAttribute('aria-current');
    }
    byId('screen-title').textContent = titles[route];
    byId('range-control').hidden = !['overview', 'alerts'].includes(route);
    placeNotice();
    if (loading && !snapshot) {
      root.append(message('refresh', 'Reading local data…', 'Checking the agent and loading alert records.'));
    } else if (problem) {
      root.append(message('host', problem.title, problem.message, button('Reconnect', refresh)));
    } else {
      const render = routes.get(route) || basic;
      try {
        const pending = render(root, { ...snapshot, selected, entering, signal, tools });
        placeNotice();
        await pending;
        if (!signal.aborted) main.scrollTop = scroll;
      } catch (error) {
        if (signal.aborted) return;
        tools.replaceChildren();
        if (root.contains(notice)) main.prepend(notice);
        root.replaceChildren(message('info', error?.title || 'View unavailable',
          error?.title ? error.message : 'Could not display this response.', button('Retry', refresh)));
        announce(`${titles[route]} unavailable`);
      }
    }
  }

  // A bounded alert list is local context, not a device-wide failure.
  function placeNotice() {
    const limited = !historyInfo.hidden;
    const review = limited && route === 'overview' && main.querySelector('.ov-review');
    notice.hidden = !noticeText.textContent || (limited && !review && route !== 'alerts');
    if (review && notice.parentElement !== review) review.append(notice);
    else if (!review && notice.parentElement !== main) main.prepend(notice);
  }

  function showStatus() {
    const notes = [];
    const s = snapshot?.status;
    if (stale) notes.push('Snapshot at least a minute old. Refresh for current data.');
    if (snapshot?.reset) notes.push(`${snapshot.reset} Reading alerts from the first retained change; earlier gaps are unknown.`);
    if (snapshot?.alertError) notes.push(`Alerts: ${snapshot.alertError.title}. ${snapshot.alertError.message}`);
    if (snapshot?.configError) notes.push(`Settings: ${snapshot.configError.title}. Refresh to retry.`);
    if (viewError) notes.push(`Last read: ${viewError.title}. Refresh to retry.`);
    if (snapshot?.newerError) {
      const error = snapshot.newerError;
      notes.push(`Partial alert history: ${error.title}. ${error.blocked ? `${error.message} ` : ''}Use Load newer alerts to retry.`);
      if (error.blocked) notes.push('To reset, use Ctrl K: Read alerts from start.');
    }
    if ([s?.pipeline, s?.sensors, s?.capabilities, s?.coverage?.checks].some(list => list?.truncated)) notes.push('Some monitoring details are unavailable.');
    const scope = historyScope();
    historyInfo.hidden = notes.length > 0 || !scope;
    const parent = historyInfo.hidden ? notice : historyInfo;
    if (noticeText.parentElement !== parent) parent.append(noticeText);
    noticeText.textContent = notes.join(' ') || scope;
    if (scope) notes.push(scope);
    const newer = byId('newer');
    if (!snapshot?.partial && document.activeElement === newer) main.focus();
    newer.hidden = !snapshot?.partial;
    newer.setAttribute('aria-disabled', String(loading));
    placeNotice();
    const failures = [problem, snapshot?.alertError, snapshot?.newerError, snapshot?.configError, viewError].filter(Boolean);
    const error = failures.find(e => e.title === 'Disconnected') || failures[0];
    const state = error?.title || (stale ? 'Stale snapshot' : loading ? 'Connecting…' : 'Connected');
    const connected = Boolean(s) && !stale && !error && !loading;
    byId('connection').textContent = state;
    const running = snapshot?.config;
    const current = running && !stale && !loading && !['Disconnected', 'Stale snapshot'].includes(error?.title) &&
      items(s.pipeline).some(row => row.name === 'config.reloads' && row.value === running.generation);
    const effective = current ? (running.effective_mode === 'audit' ? 'Report only' : 'Default: Off') : 'Not reported';
    byId('effective').textContent = effective;
    byId('configured').textContent = current ? `Configured: ${running.configured_mode}` : 'Response mode';
    byId('modes').setAttribute('aria-label', `Response mode: ${effective}. ${byId('configured').textContent}. View definitions`);
    const open = snapshot?.findings.filter(isOpen).length || 0;
    badge.hidden = !open;
    badge.textContent = open;
    badge.setAttribute('aria-label', `${open} loaded open alerts`);
    for (const id of ['watcher', 'host']) byId(id).classList.toggle('connected', connected);
    for (const id of ['watcher', 'bell']) byId(id).classList.toggle('attention', Boolean(open));
    const bellLabel = open ? `Notifications, ${open} loaded open alerts` : 'Notifications';
    byId('bell').title = scope ? `${bellLabel}. Limited alert history` : bellLabel;
    byId('bell').setAttribute('aria-label', bellLabel);
    byId('refresh').setAttribute('aria-disabled', String(loading));
    byId('host').disabled = byId('bell').disabled = !s;
    range.disabled = !s || Boolean(snapshot.alertError);
    if (s && !stale && !loading && !error) notes.unshift(`Agent health: ${healthState(s.health_problems)}.`);
    announce([state, ...notes].join('. '));
  }

  function applyRange(keepScroll = false, keepScreen = false) {
    const hours = Number(range.value);
    const from = hours ? snapshot.now - hours * 3600000 : null;
    const alerts = snapshot.allAlerts.filter(a => from === null || (a.lastSeen >= from && a.lastSeen <= snapshot.now));
    Object.assign(snapshot, { hours, from, alerts, findings: alerts.filter(a => !a.activity) });
    showStatus();
    if (!keepScreen) renderScreen(keepScroll);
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

  // Explicit Follow renews the shell snapshot before it expires. Keep the live
  // controls (including keyboard focus) only for the requesting screen.
  async function renewNetwork(ctx) {
    if (ctx.signal.aborted || route !== 'network' || selected !== 'evidence') return false;
    const current = await readSnapshot(false, false, controller);
    if (!current || ctx.signal.aborted || !Agent.sameRun(ctx.status, current.status)) return false;
    const error = current.alertError || current.newerError || current.configError;
    if (error) throw error;
    Object.assign(ctx, current);
    return true;
  }

  async function readSnapshot(background, fromStart = false, renewing = null) {
    if (loading) return;
    if (!background && overlay.open && !byId('commands')) overlay.close();
    clearTimeout(staleTimer);
    loading = true;
    if (!snapshot) renderScreen();
    showStatus();
    let next = null;
    let previous = null;
    let history;
    let failure = null;
    try {
      const status = await Agent.status();
      if (Agent.sameRun(alertHistory, status)) previous = alertHistory.history;
      next = { status, now: Date.now(), allAlerts: [], partial: false, truncated: false, alertError: null };
      if (alertHistory && !previous) next.reset = 'Host or agent changed.';
      // Don't spin on a broken record or cursor. An explicit refresh can retry it.
      const blocked = previous?.newerError?.blocked || previous?.alertError?.blocked;
      try {
        history = background && blocked ? previous : await Agent.alerts(fromStart ? null : previous, status);
      } catch (error) {
        history = { alertError: error, pageSize: error.pageSize };
      }
      let discard = fromStart && history.alertError;
      try {
        next.config = await Agent.config(status);
      } catch (error) {
        next.configError = error;
        // A successful config read confirms the boot after the list. Without
        // that witness, recheck status before committing any new cursor.
        if (error.title === 'Stale snapshot') discard = error;
        else if (history !== previous && !history.alertError) {
          try { await Agent.confirmRun(status); } catch (unconfirmed) { discard = unconfirmed; }
        }
      }
      if (discard) {
        history = previous?.cursor ? { ...previous, partial: true, newerError: discard } : { partial: true, alertError: discard };
      } else if (fromStart && !next.reset) next.reset = 'Alert history reset.';
      Object.assign(next, history);
    } catch (error) {
      failure = error;
    }
    loading = false;
    staleTimer = setTimeout(expire, 60000);
    // Do not replace a control the user began editing during a background read.
    if (background && !canUpdate()) {
      viewError = failure || next?.alertError || next?.newerError || next?.configError || viewError;
      showStatus();
      return;
    }
    const keepScreen = Boolean(renewing && renewing === controller && next);
    if (!keepScreen && document.activeElement.closest('#screen, #screen-tools')) byId('refresh').focus();
    if (!previous) {
      // A disconnected alert lookup can resume only on the same run.
      if (next && route === 'alerts') selected = null;
      if (!next && route !== 'alerts') selected = null;
      if (overlay.open && !byId('commands')) overlay.close();
    }
    // A failed status read hides the snapshot. Keep only the scoped alert window for recovery.
    if (next) {
      const { host_id, boot_id, uptime_ns } = next.status;
      alertHistory = { host_id, boot_id, uptime_ns, history };
    }
    snapshot = next;
    problem = failure;
    viewError = null;
    stale = false;
    if (snapshot) applyRange(true, keepScreen);
    else {
      showStatus();
      renderScreen();
    }
    if (overlay.open && byId('commands')) updateSearch();
    if (keepScreen) return snapshot;
  }

  document.addEventListener('DOMContentLoaded', () => {
    for (const [group, entries] of Object.entries(groups)) {
      const section = byId('sections');
      section.append(el('h2', 'sr-only', group));
      for (const [id, label] of Object.entries(entries)) {
        const node = button(label, () => go(id));
        node.prepend(icon(id, 18));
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
    byId('modes').prepend(icon('shield', 18));
    byId('modes').addEventListener('click', () => describe());
    for (const [id, name, run] of [
      ['host', 'info', host], ['refresh', 'refresh', refresh], ['bell', 'bell', notifications],
      ['close', 'close', () => overlay.close()], ['close-nav', 'close', () => menu.close()],
      ['menu', 'menu', () => { menu.append(byId('sidebar')); menu.showModal(); byId('close-nav').focus(); }]
    ]) {
      byId(id).append(icon(name, id === 'host' ? 16 : 18));
      byId(id).addEventListener('click', run);
    }
    menu.addEventListener('close', () => byId('console').prepend(byId('sidebar')));
    window.addEventListener('resize', () => { if (menu.open && !byId('menu').offsetWidth) menu.close(); });
    byId('newer').addEventListener('click', refresh);
    const compact = window.matchMedia('(max-width: 440px)');
    function rangeLabels() {
      const labels = ['1h', '24h', '7d', 'All'];
      for (const option of range.options) option.label = compact.matches ? labels[option.index] : option.textContent;
    }
    compact.addEventListener('change', rangeLabels);
    rangeLabels();
    range.addEventListener('change', () => {
      selected = null;
      applyRange();
      const activity = snapshot.alerts.length - snapshot.findings.length;
      const coverage = snapshot.partial || snapshot.truncated ? ' · Partial alert history' : '';
      const period = range.selectedOptions[0].textContent;
      announce(`${period} · ${snapshot.findings.length} loaded alerts${activity ? ` · Activity: ${activity}` : ''} in selected range${coverage}`);
    });
    byId('search').title = 'Search commands and loaded alerts, or open by full alert ID (Ctrl+K)';
    byId('search').setAttribute('aria-label', byId('search').title);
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

  const { ackSupport, acknowledge } = Agent;
  return Object.freeze({ register, go, refresh, announce, markStale, modal, health, capabilityRows, pager: window.createPager, ...Controls, text, items, show, processes, actions, allowlist, rules, config, observations, network, renewNetwork, networkImages, cites: Agent.cites, citations, incidents, peerAddress: Agent.peerAddress, updateStatus, ackSupport, acknowledge });
})();
