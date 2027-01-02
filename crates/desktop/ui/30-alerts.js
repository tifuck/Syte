(() => {
  'use strict';
  const { register, go, refresh, announce, show, el, button, text, items, icon, glyph, pager, ackSupport, acknowledge } = window.Desktop;
  const open = a => !a.activity && (a.state === 'open' || a.state === 'reopened');
  const filters = [
    ['All', a => !a.activity],
    ['Open', open],
    ['Acknowledged', a => !a.activity && a.state === 'acknowledged'],
    ['Activity', a => a.activity]
  ];
  const tabs = ['Summary', 'Process tree', 'Timeline', 'Raw event'];
  const integrityFields = new Map([
    ['file.path', 'Watched path'], ['file.id', 'Current file ID'],
    ['fim.previous_sha256', 'Previous SHA-256'], ['fim.current_sha256', 'Current SHA-256']
  ]);
  let filter = 'All';
  let queueId;
  let currentId;
  let currentTab = 0;
  let currentRaw;
  // The last finished acknowledgement, shown once after its refresh.
  let ackResult = null;
  const ackText = {
    checking: 'Checking that the alert is unchanged…',
    confirming: 'Confirm in the system dialog. Cancel is the default.',
    authorizing: 'Waiting for administrator authentication…',
    committing: 'Recording the acknowledgement. It can no longer be cancelled.',
    acknowledged: 'Acknowledged. The review is recorded and the alert was refreshed.',
    cancelled: 'Cancelled. Nothing was recorded.',
    denied: 'Authentication failed or was refused. Nothing was recorded.',
    unavailable: 'Acknowledgement unavailable: the helper, authentication or the agent could not serve it. Nothing was recorded.',
    refused: 'The agent refused the acknowledgement. Nothing was recorded. Review the alert again.',
    stale: 'The alert or the agent changed since this review. Nothing was recorded. Review the refreshed alert.',
    rejected: 'The helper rejected the request. Nothing was recorded.',
    unknown: 'Outcome unknown: the acknowledgement may have been recorded. Check the state and audit history before trying again.'
  };
  const ackSetup = {
    absent: 'Acknowledgement needs the installed desktop client.',
    missing: 'Administrator acknowledgement is not set up on this host. An administrator can run syte-ctl alerts ack with this alert ID.',
    busy: 'Another acknowledgement is still finishing. Select the alert again later.',
    available: 'Records that an administrator reviewed this alert. It does not stop processes or suppress future alerts.'
  };

  const titleCase = s => s.charAt(0).toUpperCase() + s.slice(1);
  const activityKind = row => row.body.alert.payload.category === 'integrity' ? 'Integrity' : 'First-seen';
  const tone = severity => ['high', 'critical'].includes(severity) ? 'hot' : severity === 'medium' ? 'warm' : '';
  const iso = ms => new Date(ms).toISOString();
  const day = new Intl.DateTimeFormat('en', { timeZone: 'UTC', month: 'short', day: 'numeric', year: 'numeric' });
  const wall = ns => typeof ns === 'string' && /^\d{1,20}$/.test(ns) ?
    iso(Number(BigInt(ns) / 1000000n)).slice(0, 23).replace('T', ' ') : 'Unavailable';
  const integer = n => Number.isSafeInteger(n) && n >= 0 ? String(n) : 'Unavailable';
  const user = u => [u?.name && text(u.name), u?.id && `UID ${text(u.id)}`].filter(Boolean).join(' · ') || 'Unavailable';
  const note = message => el('p', 'alert-note', message);
  const warning = message => el('p', 'alert-warning', message);

  function card(title, caption) {
    const section = el('section', 'alert-section');
    const header = el('header');
    header.append(el('h3', '', title));
    if (caption) header.append(el('small', '', caption));
    section.append(header);
    return section;
  }

  function facts(entries) {
    const list = el('dl');
    for (const [key, value] of entries) {
      if (value == null) continue;
      const field = el('dd', 'mono', value);
      if (key.endsWith('SHA-256') && /^[0-9a-f]{64}$/i.test(value)) field.firstChild.splitText(32).before(el('wbr'));
      list.append(el('dt', '', key), field);
    }
    return list;
  }

  function arrowKeys(group, move) {
    group.addEventListener('keydown', event => {
      const buttons = [...group.children];
      const index = buttons.indexOf(event.target);
      if (index < 0) return;
      const keys = move ? ['ArrowUp', 'ArrowDown'] : ['ArrowLeft', 'ArrowRight'];
      let next;
      if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = buttons.length - 1;
      else if (keys.includes(event.key)) next = (index + (event.key === keys[0] ? -1 : 1) + buttons.length) % buttons.length;
      else return;
      event.preventDefault();
      if (move) move(next);
      else buttons[next].click();
      buttons[next].focus();
    });
  }

  const decimal = value => typeof value === 'string' && /^(0|[1-9]\d{0,19})$/.test(value) && BigInt(value) <= 18446744073709551615n;
  const hostId = value => typeof value === 'string' && /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(value);

  function sameProcess(evt, event) {
    const key = evt.proc?.key;
    const actor = event?.proc?.key;
    return window.Agent.processKey(key) && window.Agent.processKey(actor) && actor.pid === key.pid && actor.start_ns === key.start_ns &&
      event.host_id === evt.host_id && event.boot_id === evt.boot_id && decimal(event.event_id) &&
      event.event_id !== evt.event_id && decimal(event.ts_mono_ns);
  }

  function endpoint(value) {
    if (typeof value !== 'string' || value.length > 64) return false;
    const match = /^(?:\[([\da-f:.]+)(?:%(\d{1,10}))?\]|(\d+(?:\.\d+){3})):(\d{1,5})$/i.exec(value);
    if (!match || Number(match[4]) > 65535 || Number(match[2]) > 4294967295) return false;
    if (match[3]) return match[3].split('.').every(o => /^(0|[1-9]\d{0,2})$/.test(o) && Number(o) <= 255);
    // Use the browser's IPv6 parser, without the optional numeric scope ID.
    try { return Boolean(new URL(`https://[${match[1]}]`).hostname); } catch { return false; }
  }

  const networkSequence = rule => rule === 'LNX-C2-0002' || rule === 'LNX-C2-0003';
  const networkRule = rule => rule === 'LNX-C2-0001' || networkSequence(rule);

  const networkFinding = p => p.category === 'anomaly' && typeof p.rule_id === 'string' && p.rule_id.startsWith('network:');

  // The match key can group by a local service or a prefix. It is not a substitute for a recorded peer.
  function networkObservation({ payload: p }) {
    if (!networkFinding(p)) return;
    const ev = p.evidence;
    const parts = items(ev.dedupe?.object);
    function field(name) {
      if (ev.dedupe?.object?.truncated || parts.length > 4) return;
      const matches = parts.filter(part => part?.field === name);
      if (matches.length === 1 && typeof matches[0].value === 'string') return matches[0].value;
    }
    const dns = ['network:listed-domain', 'network:dns-burst', 'network:dns-tunnel', 'network:generated-domains'].includes(p.rule_id);
    const resolver = field('net.resolver');
    const connections = items(ev.connections);
    const socket = !dns && !ev.connections?.truncated && connections.length === 1 ? connections[0] : null;
    const connected = socket?.protocol === 'udp' && field('net.endpoint')?.endsWith(' connected_socket');
    let object;
    if (dns && endpoint(resolver)) object = ['DNS resolver', resolver];
    else if (endpoint(socket?.remote)) object = [connected ? 'Connected socket peer' : 'Observed peer', socket.remote];
    else if (socket?.remote === undefined && endpoint(socket?.local)) object = ['Local endpoint', socket.local];
    return { dns, socket, connected, object, field };
  }

  function connectionAttempt(evt, cited) {
    const { rule_id, evidence: ev } = evt.payload;
    if (!networkRule(rule_id)) return false;
    const refs = items(ev.events);
    const connections = items(ev.connections);
    const peer = connections[0];
    if (ev.events?.truncated || ev.connections?.truncated || connections.length !== 1 ||
      refs.length !== (rule_id === 'LNX-C2-0001' ? 1 : 2) || !hostId(evt.host_id) || !window.Agent.processKey(evt.proc?.key) ||
      !refs.every(ref => ref?.boot_id === evt.boot_id && decimal(ref.event_id) && ref.event_id !== evt.event_id) ||
      (refs.length === 2 && refs[0].event_id === refs[1].event_id) || peer?.direction !== 'outbound' ||
      peer.protocol !== 'tcp' || !endpoint(peer.remote) || (peer.local !== undefined && !endpoint(peer.local))) return false;
    // Only the cited exec carries the fileless marker, not the queue entry.
    if (!cited) return rule_id !== 'LNX-C2-0003';
    const last = cited.at(-1)?.event;
    const target = last?.payload;
    return last?.kind === 'net.connect' && sameProcess(evt, last) && target?.direction === peer.direction &&
      target.protocol === peer.protocol && target.remote === peer.remote && target.local === peer.local;
  }

  function findingTitle(row, attempt) {
    switch (row.body.alert.payload.rule_id) {
      case 'LNX-C2-0001': return attempt ? 'Connection attempt to a listed IP' : 'IP indicator match';
      case 'LNX-C2-0002': return attempt ? 'TCP connection attempt · /dev/shm rule' : 'Execution and network rule match';
      case 'LNX-C2-0003': return attempt ? 'Fileless execution then a TCP attempt' : 'Fileless execution rule match';
      default: return row.title || 'Untitled alert';
    }
  }

  function findingObject(row, attempt, network) {
    if (network) return network.object;
    const evt = row.body.alert;
    const ev = evt.payload.evidence;
    const fields = items(ev.dedupe?.object).slice(0, 4);
    const match = name => fields.find(part => text(part?.field) === name)?.value;
    const exe = evt.proc?.snapshot?.exe ?? items(ev.processes).at(-1)?.snapshot?.exe ?? match('process.exe');
    const file = items(ev.files)[0]?.path ?? match('file.path');
    const remote = items(ev.connections)[0]?.remote;
    if (attempt) return ['Attempted destination', text(remote)];
    if (row.rule.startsWith('LNX-EXEC-') && exe != null) return ['Executable', text(exe)];
    if (file != null) return ['File', text(file)];
    if (remote != null) return ['Remote', text(remote)];
    if (exe != null) return ['Executable', text(exe)];
    return null;
  }

  function browser(page, ctx, selected) {
    const rail = el('section', 'alert-rail panel');
    rail.setAttribute('aria-label', 'Loaded alerts and activity');
    page.append(rail);
    if (ctx.alertError) {
      const error = el('div', 'alert-error');
      error.append(warning(ctx.alertError.title), note(ctx.alertError.message), button('Retry', refresh));
      rail.append(error);
      return;
    }
    function emptyMessage(name) {
      const kind = name === 'Activity' ? 'activity' : name === 'All' ? 'alerts' : `${name.toLowerCase()} alerts`;
      const heading = `No ${kind} in this range`;
      if (ctx.partial || ctx.truncated) return [`No ${kind} in the loaded records`, 'The history for this range may be incomplete.'];
      if (!ctx.allAlerts.length) return ['No records to show', 'Syte returned no alerts or activity. Refresh to check again.'];
      if (!ctx.alerts.length) return [heading, 'Choose All loaded to see records outside this time range.'];
      if (name === 'Activity') return [heading, 'First-seen program paths and informational file changes appear here.'];
      if (ctx.alerts.every(a => a.activity)) return [heading, 'Select Activity to see first-seen program paths and file changes.'];
      return [heading, 'Select All to see alerts in other states.'];
    }
    const controls = el('div', 'alert-filters');
    controls.setAttribute('role', 'group');
    controls.setAttribute('aria-label', 'Alerts and activity');
    const list = el('div', 'alert-rows');
    list.setAttribute('role', 'group');
    let rows;
    // Browsing the queue never replaces an open detail or restarts its acknowledgement.
    function move(index) {
      list.querySelector('[tabindex="0"]').tabIndex = -1;
      list.children[index].tabIndex = 0;
      queueId = rows[index].id;
      pages.reveal(index);
    }
    const pages = pager(list, ctx.signal, { label: 'Alerts', onTurn: move });
    arrowKeys(list, move);
    rail.append(controls, list, pages.footer);
    for (const [name, matches] of filters) {
      const count = ctx.alerts.filter(matches).length;
      const choice = button(name, () => {
        if (filter === name) return;
        filter = name;
        queueId = selected && matches(selected) ? selected.id : null;
        if (ctx.selected && !queueId) {
          go('alerts', null, { keepFilter: true });
          document.querySelector('.alert-filters [aria-pressed="true"]')?.focus();
        } else populate();
        announce(!count ? emptyMessage(name).join('. ') : name === 'Activity' ?
          `${count} activity records loaded in this range` : `${name} alerts loaded in this range: ${count}`);
      });
      if (name === 'Activity') choice.title = 'First-seen executable paths and informational file content changes';
      choice.append(' ', el('span', '', count));
      controls.append(choice);
    }
    const timeLabel = el('small', '', 'Last seen · UTC');
    controls.append(timeLabel);
    const today = iso(ctx.now).slice(0, 10);
    function populate() {
      const index = filters.findIndex(([name]) => name === filter);
      filters.forEach((_, i) => controls.children[i].setAttribute('aria-pressed', String(i === index)));
      const label = filter === 'Activity' ? 'Activity' : 'Alerts';
      list.setAttribute('aria-label', `${label} by latest change. Use up and down arrows to browse. Times in UTC.`);
      pages.footer.setAttribute('aria-label', `${label} pages`);
      rows = ctx.alerts.filter(filters[index][1]);
      timeLabel.hidden = !rows.length;
      const anchor = Math.max(0, rows.findIndex(row => row.id === queueId));
      list.replaceChildren();
      if (!rows.length) {
        const [heading, hint] = emptyMessage(filter);
        const empty = el('div', 'alert-empty');
        empty.append(icon('info', 22), el('h3', '', heading), note(hint));
        list.append(empty);
      }
      for (const [i, row] of rows.entries()) {
        const item = button('', () => {
          if (row.id === ctx.selected) move(i);
          else go('alerts', row.id);
          const active = document.querySelector('.alert-row[aria-current]');
          if (active?.offsetWidth) active.focus();
          else document.querySelector('.alert-back')?.focus();
        }, 'alert-row');
        if (row.state === 'acknowledged') item.classList.add('alert-reviewed');
        const when = iso(row.lastSeen);
        const date = when.slice(0, 10);
        const time = el('time');
        time.dateTime = when;
        time.title = `Last seen ${when.slice(0, 19).replace('T', ' ')} UTC`;
        time.setAttribute('aria-label', time.title);
        if (date !== today) time.append(el('span', '', day.format(row.lastSeen)), ' ');
        time.append(when.slice(11, 16));
        const attempt = connectionAttempt(row.body.alert);
        const network = networkObservation(row.body.alert);
        const object = findingObject(row, attempt, network);
        const title = findingTitle(row, attempt);
        const primary = row.activity && object ? object[1] : title;
        item.title = [title, object && `${object[0]}: ${object[1]}`, row.rule].filter(Boolean).join(' · ');
        const meta = el('small');
        const state = row.state === 'unknown' ? 'State unknown' : titleCase(row.state);
        const severity = el('span', `alert-tag ${tone(row.severity)}`, titleCase(row.severity) || 'Unknown');
        severity.append(el('span', '', ' severity'));
        meta.append(el('span', 'sr-only', `${row.rule} · `), severity,
          el('span', 'alert-state', row.activity ? activityKind(row) : state));
        if (object && !row.activity) {
          const target = network?.dns || network?.connected ? `${object[0]}: ${object[1]}` : object[1];
          meta.append(el('span', 'alert-target', target));
        }
        const symbol = !row.activity ? 'alerts' : activityKind(row) === 'Integrity' ? 'files' : 'processes';
        item.append(glyph(symbol, row.state === 'acknowledged' ? '' : tone(row.severity)), el('strong', '', primary), meta, time);
        item.tabIndex = i === anchor ? 0 : -1;
        if (row.id === ctx.selected) item.setAttribute('aria-current', 'true');
        list.append(item);
      }
      pages.reset(rows.length, anchor);
    }
    populate();
  }

  function header(detail, bar, row, signal, title) {
    const evt = row.body.alert;
    const identity = el('div', 'alert-identity');
    const id = el('code', '', row.id);
    const feedback = el('small');
    feedback.setAttribute('role', 'status');
    const copy = button('Copy ID', async () => {
      try {
        await navigator.clipboard.writeText(row.id);
        if (!signal.aborted) feedback.textContent = 'ID copied';
      } catch {
        if (signal.aborted) return;
        // WebKit may deny the clipboard API. Keep a visible manual selection on failure.
        const selection = window.getSelection();
        selection.selectAllChildren(id);
        let copied = false;
        try { copied = document.execCommand('copy'); } catch { /* Manual copy below. */ }
        if (copied) selection.removeAllRanges();
        feedback.textContent = copied ? 'ID copied' : 'ID selected. Press Ctrl+C to copy.';
      }
    });
    copy.setAttribute('aria-label', row.activity ? 'Copy activity ID' : 'Copy alert ID');
    bar.append(el('span', `alert-tag pill ${tone(row.severity)}`, titleCase(row.severity) || 'Severity unknown'),
      el('span', 'alert-state', row.activity ? 'Activity' : titleCase(row.state)));
    const when = wall(evt.payload.evidence.last_seen ?? evt.ts_wall);
    const info = el('p', 'muted', `${when} UTC · Rule `);
    info.append(el('code', '', row.rule));
    identity.append(id, copy, feedback);
    const context = el('details', 'alert-context');
    const toggle = el('summary');
    toggle.append(el('span', '', `Last seen ${day.format(row.lastSeen)} at ${when.slice(11, 16)} UTC`),
      el('span', '', row.activity ? 'Record ID' : 'ID & review'));
    context.append(toggle, info, identity);
    detail.append(el('h2', '', title), context);
    return context;
  }

  // Offered only for the current, complete detail of an open or reopened
  // alert, and only while the native channel reports a root-owned helper.
  async function acknowledgement(after, alert, current, signal) {
    const shown = ackResult?.id === alert.id ? ackResult.state : null;
    ackResult = null;
    if (alert.activity || (!open(alert) && !shown)) return;
    const box = el('div', 'alert-ack');
    const status = el('p', 'alert-note', shown ? ackText[shown] : '');
    status.setAttribute('role', 'status');
    after.after(box);
    if (!open(alert)) {
      box.append(status);
      return;
    }
    let pending = null;
    const action = button('Acknowledge', () => {
      if (action.getAttribute('aria-disabled') === 'true' || pending) return;
      action.setAttribute('aria-disabled', 'true');
      update('checking');
      pending = acknowledge(alert.id, alert.body.cursor, update);
    });
    const stop = button('Cancel', () => pending?.cancel());
    stop.setAttribute('aria-label', 'Cancel acknowledgement');
    stop.hidden = true;
    action.setAttribute('aria-disabled', 'true');
    box.append(action, stop, status);
    signal.addEventListener('abort', () => pending?.detach(), { once: true });
    function update(state) {
      if (signal.aborted) return;
      const done = Object.hasOwn(ackText, state) && !['checking', 'confirming', 'authorizing', 'committing'].includes(state);
      status.textContent = ackText[state];
      status.className = done && !['acknowledged', 'cancelled'].includes(state) ? 'alert-warning' : 'alert-note';
      stop.hidden = done || state === 'committing';
      announce(ackText[state]);
      if (!done) return;
      pending = null;
      if (state === 'acknowledged' || state === 'stale') {
        ackResult = { id: alert.id, state };
        refresh();
      } else action.setAttribute('aria-disabled', 'false');
    }
    if (!current) {
      status.textContent = 'Refresh before acknowledging: the alert changed since the list was read.';
      return;
    }
    if (!shown) status.textContent = 'Checking whether administrator acknowledgement is available…';
    const support = await ackSupport();
    if (signal.aborted || pending) return;
    if (!shown) status.textContent = ackSetup[support];
    action.setAttribute('aria-disabled', String(support !== 'available'));
    if (!shown && (support === 'absent' || support === 'missing')) after.append(box);
  }

  function processNode(proc, role) {
    const snap = proc?.snapshot;
    const pid = integer(proc?.key?.pid);
    const name = snap?.name != null ? text(snap.name) : snap?.exe != null ? text(snap.exe) : 'Name not recorded';
    const args = items(proc?.argv).slice(0, 256).map(arg => JSON.stringify(text(arg))).join(' ');
    return {
      role, name, label: `PID ${pid}`, icon: 'processes',
      fields: [['Process', name], ['PID', pid], ['Start (ns)', text(proc?.key?.start_ns)],
        ['Executable', text(snap?.exe)], ['Effective UID', snap?.creds && text(snap.creds.euid)],
        ['Parent', snap?.parent && `${integer(snap.parent.pid)}@${text(snap.parent.start_ns)}`],
        ['Arguments', proc?.argv && (args + (proc.argv.truncated ? ' … (truncated)' : ''))],
        ['Provenance', proc?.provenance && text(proc.provenance.label)],
        ['Package', proc?.provenance?.package && text(proc.provenance.package)]]
    };
  }

  function evidenceNodes(evt, attempt) {
    const ev = evt.payload.evidence;
    const chain = items(ev.processes).slice(-16);
    if (!chain.length && evt.proc) chain.push(evt.proc);
    const lineage = chain.map((proc, i) => processNode(proc, i === chain.length - 1 ? 'Process' : 'Ancestor'));
    const related = [];
    if (ev.target) related.push(processNode(ev.target, 'Target process'));
    const unconfirmed = networkFinding(evt.payload) || (!attempt && networkRule(evt.payload.rule_id));
    const role = attempt ? 'Connection attempt' : unconfirmed ? 'Network evidence' : 'Connection';
    for (const conn of items(ev.connections).slice(0, 16)) {
      related.push({ role, name: text(conn?.remote ?? conn?.local), icon: 'network',
        label: attempt ? 'TCP attempt · outbound' : [text(conn?.protocol), !unconfirmed && conn?.direction && text(conn.direction)].filter(Boolean).join(' · '),
        fields: [[attempt ? 'Attempted destination' : 'Remote', text(conn?.remote)], ['Local', text(conn?.local)],
          ['Protocol', text(conn?.protocol)], ['Direction', text(conn?.direction)]] });
    }
    for (const file of items(ev.files).slice(0, 16)) {
      related.push({ role: 'File', name: text(file?.path), label: 'File', icon: 'files',
        fields: [['Path', text(file?.path)], ['File ID', text(file?.id)], ['SHA-256', text(file?.sha256)]] });
    }
    return { lineage, related };
  }

  function svgElement(name, attrs) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', name);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
    return node;
  }

  // Branches connect evidence to the finding, not inferred children or socket owners.
  function branches(count) {
    const mid = count * 25;
    const svg = svgElement('svg', { viewBox: `0 0 60 ${mid * 2}`, 'aria-hidden': true });
    for (let i = 0; i < count; i++) {
      const y = i * 50 + 25;
      svg.append(svgElement('path', { d: `M0 ${mid} C30 ${mid} 30 ${y} 60 ${y}` }));
    }
    return svg;
  }

  function graph({ lineage, related }) {
    const section = card(lineage.length ? 'Process lineage' : 'Related evidence');
    if (!lineage.length && !related.length) {
      section.append(note('No process, connection or file evidence was supplied.'));
      return section;
    }
    const view = el('div', 'alert-chain');
    const diagram = el('div', 'alert-diagram');
    const inspector = el('div', 'alert-inspector');
    inspector.hidden = true;
    let selected;
    function inspect(node, branch) {
      const reveal = () => choice.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      const choice = button('', () => {
        selected?.setAttribute('aria-pressed', 'false');
        selected = selected === choice ? null : choice;
        inspector.hidden = !selected;
        if (selected) {
          choice.setAttribute('aria-pressed', 'true');
          inspector.replaceChildren(el('h3', '', node.role), facts(node.fields));
          reveal();
          inspector.firstElementChild.scrollIntoView({ block: 'nearest' });
          announce(`${node.role} details below the diagram`);
        }
      }, branch ? 'alert-branch' : 'alert-node');
      choice.addEventListener('focus', () => {
        if (choice.matches(':focus-visible')) reveal();
      });
      choice.setAttribute('aria-pressed', 'false');
      if (node.role === 'Process') choice.classList.add('subject');
      const label = el('span');
      choice.title = `${node.role}: ${node.name} · ${node.label}`;
      label.append(el('strong', '', node.name), el('small', '', node.role));
      if (node.label !== node.role) label.append(el('span', 'sr-only', node.label));
      choice.append(icon(node.icon, branch ? 20 : 24), label);
      return choice;
    }
    for (const proc of lineage) diagram.append(inspect(proc, false));
    if (related.length) {
      const side = el('div', 'alert-related');
      if (lineage.length) diagram.append(branches(related.length));
      for (const node of related) side.append(inspect(node, true));
      diagram.append(side);
    }
    view.append(diagram);
    section.append(view, inspector);
    if (related.length && lineage.length) section.append(note('Branches show related evidence, not ownership. Select an item for details.'));
    else if (lineage.length !== 1) section.append(note('Select an item for its recorded details.'));
    return section;
  }

  function tree({ lineage, related }) {
    const section = card('Process tree', 'At the time of detection');
    section.classList.add('alert-tree');
    if (!lineage.length) section.append(note('No process lineage was recorded.'));
    else if (lineage.length > 1) section.append(note('Oldest ancestor first.'));
    for (const node of [...lineage, ...related]) {
      if (node === related[0]) section.append(el('h3', '', 'Related evidence'));
      const item = el('details');
      const summary = el('summary');
      summary.title = `${node.name} · ${node.label}`;
      summary.append(icon(node.icon, 18), el('strong', '', node.name), el('small', '', node.role));
      item.append(summary, facts(node.fields));
      section.append(item);
    }
    return section;
  }

  function sequenceRule(row) {
    const rule = row.body.alert.payload.rule_id;
    return networkSequence(rule) || rule === 'LNX-PERSIST-0005';
  }

  function sequenceSummary(evt, cited, attempt) {
    const first = cited[0]?.event;
    const last = cited[1]?.event;
    const network = networkSequence(evt.payload.rule_id);
    const fileless = evt.payload.rule_id === 'LNX-C2-0003';
    const snapshot = first?.proc?.snapshot;
    const target = last?.payload;
    const path = value => {
      if (value?.truncated) return false;
      if (value?.hex !== undefined) return value.str === undefined && typeof value.hex === 'string' &&
        value.hex.length <= 8192 && /^2f(?:[\da-f]{2})*$/i.test(value.hex) &&
        (!network || /^2f6465762f73686d2f/i.test(value.hex));
      const str = typeof value === 'string' ? value : value?.str;
      return typeof str === 'string' && str.startsWith(network ? '/dev/shm/' : '/') &&
        str.length <= 4096 && new TextEncoder().encode(str).length <= 4096;
    };
    const id = value => {
      const parts = typeof value === 'string' && /^(0|[1-9]\d{0,19}):(0|[1-9]\d{0,38})$/.exec(value);
      return parts && BigInt(parts[1]) <= 18446744073709551615n && BigInt(parts[2]) <= 340282366920938463463374607431768211455n;
    };
    const complete = network ? attempt :
      ['file.write_close', 'file.rename_to'].includes(last?.kind) && id(target?.id) && path(target.path);
    if (first?.kind !== 'process.exec') return { issue: 'Earlier execution unavailable. The remaining evidence cannot confirm the sequence.' };
    const kind = first.payload?.fileless;
    const origin = fileless ? kind === 'memfd' || kind === 'deleted' : path(snapshot?.exe);
    if (cited.length !== 2 || evt.payload.evidence.events?.truncated || !complete ||
      !id(snapshot?.exe_id) || !origin || !hostId(evt.host_id) || !sameProcess(evt, first) || !sameProcess(evt, last)) {
      return { issue: 'Incomplete or inconsistent evidence. The sequence cannot be confirmed.' };
    }
    const elapsed = BigInt(last.ts_mono_ns) - BigInt(first.ts_mono_ns);
    if (elapsed < 0n || elapsed > 60000000000n) return { issue: 'Citation times do not confirm the 60-second sequence.' };
    const steps = fileless ? `fileless execution (${kind}), then an outbound TCP attempt` :
      network ? 'execution from /dev/shm, then an outbound TCP attempt' : 'execution, then a cron or systemd file event';
    return { summary: `Syte observed ${steps} under the same process key within 60 seconds. ` +
      `Time between observations: ${Number(elapsed) / 1000000} ms.` };
  }

  function timeline(alert, { cited, sequence, attempt, network }, compact) {
    const evt = alert.body.alert;
    const ev = evt.payload.evidence;
    const headerDate = wall(ev.last_seen ?? evt.ts_wall).slice(0, 10);
    const section = card(compact ? 'What happened' : 'Timeline', 'In evidence order · UTC');
    if (sequence) {
      section.classList.add('alert-sequence');
      section.append(sequence.issue ? warning(sequence.issue) : el('p', '', sequence.summary));
    }
    const list = el('ol');
    const sources = [];
    function add(ns, label, extra, source, highlighted = false) {
      const item = el('li', highlighted ? 'alert-match' : '');
      const date = wall(ns);
      const stamp = el('time', '', date === 'Unavailable' ? 'No time' : date.slice(11));
      if (date !== 'Unavailable' && (!compact || date.slice(0, 10) !== headerDate)) {
        stamp.prepend(el('small', '', date.slice(0, 10)));
      }
      const content = el('div', '', label);
      if (extra) content.append(el('small', '', compact && !sequence && !attempt && extra.length > 84 ? `${extra.slice(0, 80)}…` : extra));
      if (source) {
        if (compact && !network) sources.push([label, source]);
        else content.append(el('small', 'mono', source));
      }
      item.append(stamp, content);
      list.append(item);
    }
    const visible = compact ? cited.slice(0, 4) : cited;
    let hasFileActor = false;
    for (const { ref, event } of visible) {
      if (!event) {
        add(null, 'Cited event unavailable', null, `${text(ref?.boot_id)}/${text(ref?.event_id)}`);
        continue;
      }
      const key = event.proc?.key;
      const snap = event.proc?.snapshot;
      const known = window.Agent.processKey(key);
      const id = network ? `${text(ref.boot_id)}/${text(ref.event_id)}` : `#${text(event.event_id)}`;
      const source = [`${text(event.kind)} · ${id}`];
      const who = known ? `PID ${key.pid}, start ${key.start_ns} ns` : 'Process unknown';
      if (typeof event.kind === 'string' && event.kind.startsWith('file.')) {
        hasFileActor ||= known;
        source.push(known ? `File actor: ${who}` : 'File actor unknown');
      } else if (event.proc || sequence || attempt) source.push(who);
      let context = event.payload?.path ?? event.payload?.remote ?? snap?.name;
      let label = text(event.kind);
      switch (event.kind) {
        case 'process.exec':
          label = 'Program executed';
          context = snap?.exe ?? (sequence ? null : snap?.name);
          source.push(`Executable ID ${text(snap?.exe_id)}`);
          break;
        case 'net.connect':
          label = attempt ? 'Connection attempted' : 'Network event';
          context = event.payload?.remote;
          source.push(text(event.payload?.protocol), text(event.payload?.direction));
          break;
        case 'file.sensitive_read':
          if (network) label = 'Sensitive file opened for reading';
          break;
        case 'auth.login':
        case 'auth.sudo':
        case 'auth.su':
          if (network) {
            label = 'Authentication reported';
            context = event.payload?.outcome;
          }
          break;
        case 'file.create':
        case 'file.rename_to':
        case 'file.write_close':
          label = event.kind === 'file.create' ? 'File appeared at this path' :
            event.kind === 'file.rename_to' ? 'Rename observed · destination' : 'Write-close observed';
          context = event.payload?.path;
          source.push(`File ID ${text(event.payload?.id)}`);
          break;
      }
      add(event.ts_wall, label, context != null && text(context), source.join(' · '));
    }
    add(ev.first_seen ?? evt.ts_wall, 'First match', compact ? null : alert.rule, null, true);
    if ((Number.isSafeInteger(evt.payload.count) && evt.payload.count > 1) ||
      (ev.last_seen && ev.last_seen !== (ev.first_seen ?? evt.ts_wall))) {
      add(ev.last_seen ?? evt.ts_wall, 'Last match', null, null, true);
    }
    section.append(list);
    if (visible.length < cited.length) section.append(note(`Showing 4 of ${cited.length} events. Open Timeline for all.`));
    if (!cited.length) section.append(note('No source events cited.'));
    if (alert.rule === 'LNX-PERSIST-0005') {
      section.append(note('A file report can arrive after the process starts another program. These observations do not identify the writer or the exact time of the change.'));
    } else if (hasFileActor) section.append(note('The process recorded with a file event may not have written the file.'));
    const state = alert.body.state;
    if (state?.acknowledged) {
      const ack = state.acknowledged;
      section.append(note(`Acknowledged by ${user(ack.by)} at ${wall(ack.at)} UTC.`));
    } else if (alert.state === 'reopened') section.append(note('A new match reopened this alert after it was acknowledged.'));
    else if (!state) section.append(note('Syte did not report whether this alert was acknowledged.'));
    if (!compact && state) {
      const history = items(state.history);
      section.append(el('h3', '', 'Review history'));
      if (history.length > 1) section.append(note('Shown in the order recorded.'));
      if (state.history?.truncated || history.length > 16) section.append(warning('Earlier audit records omitted.'));
      if (!history.length) section.append(note('Syte returned no review records for this alert.'));
      const audit = el('ol');
      for (const record of history.slice(-16)) {
        const line = el('li');
        const who = record?.user ? `${text(record.actor)} · ${user(record.user)}` : text(record?.actor);
        const action = record?.action === 'alert.acknowledge' ? 'Acknowledged' :
          record?.action === 'alert.reopen' ? 'Reopened' : text(record?.action);
        const entry = el('div', '', action);
        entry.append(el('small', '', who));
        if (action !== text(record?.action)) entry.append(el('small', 'mono', text(record.action)));
        line.append(el('time', '', wall(record?.at)), entry);
        audit.append(line);
      }
      section.append(audit);
    }
    return { section, sources };
  }

  function networkGuidance(rule) {
    switch (rule) {
      case 'network:listed-peer':
        return 'The peer address matched an indicator at lookup time. Check the list, port and operation. A match alone does not establish malicious activity.';
      case 'network:listed-domain':
        return 'The question matched an indicator, not the resolver address. Check the list and which program requested the lookup.';
      case 'network:dns-tunnel':
      case 'network:dns-burst':
        return 'Review the burst of long DNS labels against expected software activity. The pattern does not prove tunneling or data loss.';
      case 'network:generated-domains':
        return 'Check which program made these varied DNS requests. The pattern does not prove the names were generated by malware.';
      case 'network:beacon':
        return 'Compare the intervals and supporting evidence with expected polling or keepalives. Regular timing alone does not establish remote control.';
      case 'network:fan-out':
        return 'Check whether this program normally contacts many addresses in a short time. The peer shown is the triggering observation, not the whole group.';
      case 'network:upload':
      case 'network:exfiltration':
        return 'Compare the sent bytes and peer with expected backups or sync jobs. Byte counts do not identify content or prove data theft.';
      case 'network:download':
      case 'network:download-surge':
        return 'Compare the received bytes and peer with expected downloads or updates. Byte counts do not show what was received or whether anything ran.';
      case 'network:after-read':
        return 'Check the sensitive file open and later network operation. Their timing does not show that the file was read or sent.';
      case 'network:failures':
        return 'Review repeated connection failures against outages and retry settings. A failed socket does not establish successful contact.';
      case 'network:listener-change':
      case 'network:inbound-change':
      case 'network:udp-bind-change':
        return 'Check the local port against expected service changes. A bind or listener alone does not show incoming traffic or external reachability.';
      case 'network:unexpected-service':
      case 'network:service-change':
        return 'Check whether this program normally uses the new destination port. A change from prior observations is not proof of misuse.';
      default:
        return 'Review the reported operation and any cited events. The alert is not a snapshot of current connections.';
    }
  }

  function networkFacts(section, evt, { dns, socket, connected, object, field }, cited) {
    const phase = field('net.phase');
    const source = field('net.byte_source');
    const key = source === 'socket_counter' ? null : evt.proc?.key;
    const actor = window.Agent.processKey(key) && key.pid > 0 && decimal(evt.ts_mono_ns) && BigInt(key.start_ns) <= BigInt(evt.ts_mono_ns) ?
      `PID ${key.pid}, start ${key.start_ns} ns` : 'Unavailable';
    const display = name => {
      const value = field(name);
      return value && text(value);
    };
    const available = cited.filter(c => c.event).length;
    const entries = [
      ['Operation', dns ? 'DNS question' : phase ? text(phase).replaceAll('_', ' ') : 'Unavailable'],
      [dns ? 'Requester' : 'Caller', actor],
      ['Earlier opener', display('net.originator')],
      ['Question type', dns ? text(field('net.qtype')) : null],
      ['Local endpoint', object?.[0] !== 'Local endpoint' && endpoint(socket?.local) ? socket.local : null],
      ['Transport', socket && [text(socket.protocol), socket.direction && text(socket.direction)].filter(Boolean).join(' · ')],
      ['Indicator list', display('net.list')],
      ['Supporting evidence', display('net.support')],
      ['Confidence', text(evt.payload.confidence)],
      ['Citations', cited.length ? `${available} of ${cited.length} available` : 'No source events cited']
    ];
    section.append(facts(entries));
    if (!object) section.append(warning(dns ? 'DNS resolver unavailable.' : 'No single endpoint confirmed.'));
    if (available < cited.length) section.append(warning('Some cited events are unavailable. Check Timeline for their IDs.'));
    if (cited.length) section.append(note('Earlier events give context. They do not establish the cause of this operation.'));
    if (dns) section.append(note('A DNS question does not prove an answer or a visit. The resolver can serve many clients.'));
    if (phase === 'attempt') section.append(note('A TCP attempt does not prove contact or data transfer.'));
    if (connected) section.append(note('The peer comes from the connected socket, not the message. It does not establish a sender.'));
    if (phase === 'udp_send') section.append(note('A UDP send does not confirm delivery.'));
    if (phase === 'udp_receive') section.append(note('A UDP address does not verify the sender’s identity.'));
    if (source === 'socket_counter') section.append(note('Socket counter changes are not attributed to a program and are not wire totals.'));
    if (source === 'syscall' || ['network:exfiltration', 'network:download-surge'].includes(evt.payload.rule_id)) {
      section.append(note('Measured system call bytes are a lower bound, not wire totals. Connection direction is not byte direction.'));
    }
  }

  function guidance(row, object, attempt) {
    const file = object?.[0] === 'File' ? object[1] : null;
    const p = row.body.alert.payload;
    if (typeof p.rule_id !== 'string') return;
    switch (p.rule_id) {
      case 'fim:content-changed':
        if (p.category !== 'integrity') return;
        return 'Content changed at this path since the last check. Was there an update or planned maintenance? This does not tell us who made the change or whether it was harmful.';
      case 'LNX-EXEC-0009':
        return 'After 24 hours of learning, Syte saw a program run from a path it hadn’t seen on this device. This does not mean the file is new or harmful. Check for a recent update or build and look at what started the program.';
      case 'LNX-EXEC-0001':
        return 'The shell can receive input and send output over the network. This can allow remote control, but doesn’t show that commands arrived. Check whether the service normally starts a shell this way.';
      case 'LNX-EXEC-0004':
        return 'Bash received a script path in /dev/shm, a shared writable area. Check the arguments and parent for a build or maintenance job. The arguments do not show that the script ran.';
      case 'LNX-EXEC-0008':
        return 'Programs rarely run from /dev/shm, a shared writable area. Check the executable and parent against expected builds or tests. The path alone does not establish malicious content.';
      case 'LNX-C2-0001':
        if (!attempt) return 'The cited events do not confirm an outbound attempt. Check the process, destination and rule context.';
        return 'The destination is on a list of IP addresses to watch. Check the program, address and port, and verify that the list entry is current. The attempt does not prove contact or data transfer.';
      case 'LNX-C2-0002':
        if (!attempt) return 'Check the cited events before linking the process to network activity.';
        return 'Check the program, what started it and the destination against expected builds or tests. The address falls outside the rule’s excluded ranges but may still be on this host. The attempt does not prove contact or malware.';
      case 'LNX-C2-0003':
        if (!attempt) return 'Check the cited executable ID, fileless marker and network event before linking these observations.';
        return 'Check for expected updates or sandbox activity. Compare what started the process and where it tried to connect. A process can switch programs. The attempt does not prove contact, identify which program made it or establish malware.';
      case 'LNX-PERSIST-0006':
        return 'Compare this system shell startup or crontab path with planned package and administrator updates. The event does not identify the writer or show that a command ran.';
      case 'LNX-PERSIST-0007':
        return 'Check whether the user expected an SSH authorization, shell, autostart or user unit update. The event does not identify the writer or show that access was granted or a program ran.';
      case 'LNX-PERSIST-0005':
        return 'Execution from a temporary directory is unusual alongside a cron or systemd file event. Compare the target and parent process with planned maintenance. The events do not establish file contents, enablement or malware.';
      case 'LNX-PERSIST-0001':
        return 'Files in /etc/cron.d can schedule commands. Compare the file with expected package or administrator changes. A file event does not prove a job was added.';
      case 'LNX-PERSIST-0002':
        return 'Systemd units can start services or timers. Check the unit against expected system changes. A file event does not prove a unit was enabled.';
      case 'LNX-PERSIST-0003':
        if (file !== '/etc/ld.so.preload') return;
        return 'A change to /etc/ld.so.preload can affect which libraries programs load system-wide. Compare the file and its permissions with expected maintenance. The event does not prove a library was loaded.';
      case 'agent:store-capped':
        return 'Older evidence may be missing. Check the alert volume and storage limit before relying on this history.';
      case 'agent:pack-refused':
      case 'agent:local-rules-skipped':
      case 'agent:rule-homes-dropped':
      case 'agent:rule-homes-read-failed':
        return 'Some rules or paths may not be monitored. Check the loaded rules and agent logs for configuration errors.';
      case 'agent:sensor-failed':
      case 'agent:queue-loss':
      case 'agent:rule-evaluation-exhausted':
        return 'Syte may have missed events or matches. Check sensor health, dropped events and the agent logs for this period.';
    }
    if (!file || p.category !== 'malware') return;
    if (p.rule_id.startsWith('ioc:')) return 'The file hash matched an indicator list. Verify the hash, source and list entry. A match alone does not show the file ran.';
    if (p.rule_id.startsWith('yara:')) return 'A YARA rule matched file content. Check the rule and file source. A match alone does not show the file ran.';
  }

  function explanation(row, { sequence, attempt, network, cited }) {
    const evt = row.body.alert;
    const object = sequence && !attempt ? null : findingObject(row, attempt, network);
    const advice = network ? networkGuidance(evt.payload.rule_id) : guidance(row, object, attempt);
    const count = evt.payload.count;
    const matches = Number.isSafeInteger(count) && count > 0 ? `${count} ${count === 1 ? 'match' : 'matches'}` : null;
    const section = card(row.activity ? `${activityKind(row)} activity` : 'What to review', matches);
    if (object) {
      const path = el('p', 'alert-object');
      path.append(el('span', 'muted', `${object[0]}: `), el('code', '', object[1]));
      section.append(path);
    }
    section.append(el('p', 'alert-guidance', advice || 'Compare the time and any programs or files listed here with what you were doing on this device.'));
    if (matches && count > 1) section.append(note('The evidence describes the first match.'));
    if (network) networkFacts(section, evt, network, cited);
    if (network || networkRule(evt.payload.rule_id)) {
      const link = el('div', 'alert-network');
      const tab = network?.dns ? 'DNS' : 'History';
      link.append(button(`Open Network · ${tab}`, () => networkEvidence.open(tab)), note(network?.dns ?
        'Compare the resolver and time in DNS. Questions are temporary and may have expired.' :
        'Compare History by time and endpoint. Records may expire. Only matching event IDs link observations.'));
      section.append(link);
    }
    return section;
  }

  function matchDetails(row, sources) {
    const p = row.body.alert.payload;
    const ev = p.evidence;
    const details = el('details', 'alert-facts');
    const entries = [['Rule', row.rule], ['Category', text(p.category)], ['Confidence', text(p.confidence)], ['User', user(ev.user)],
      ['Login from', ev.login_ip && text(ev.login_ip)], ['ATT&CK', items(p.attack).slice(0, 16).map(text).join(', ') || 'Not reported']];
    const labels = p.rule_id === 'fim:content-changed' && p.category === 'integrity' ? integrityFields : null;
    for (const part of items(ev.dedupe?.object).slice(0, 4)) {
      entries.push([labels?.get(part?.field) ?? text(part?.field), text(part?.value)]);
    }
    if (labels) entries.push(['Previous file ID', 'Unknown']);
    details.append(el('summary', '', 'Rule and evidence details'), facts(entries));
    if (sources.length) details.append(facts(sources));
    details.append(note('No numeric score reported. Response mode and administrator actions are unavailable here.'));
    return details;
  }

  function raw(evt, cited) {
    const section = card('Raw event', 'Formatted JSON');
    const records = new Map();
    const picker = el('select');
    picker.setAttribute('aria-label', 'Event to inspect');
    for (const record of [evt, ...cited.map(c => c.event)]) {
      if (!record) continue;
      const key = JSON.stringify([record.host_id, record.boot_id, record.event_id]);
      if (records.has(key)) continue;
      records.set(key, record);
      const boot = record.boot_id === evt.boot_id ? '' : ` · ${text(record.boot_id)}`;
      const option = el('option', '', `${text(record.kind)} · #${text(record.event_id)}${boot}`);
      option.value = key;
      picker.append(option);
    }
    const missing = warning('The selected event is no longer available. Choose another event.');
    missing.setAttribute('role', 'status');
    const output = el('pre', 'mono');
    output.tabIndex = 0;
    function update() {
      const record = records.get(picker.value);
      missing.hidden = Boolean(record);
      output.hidden = !record;
      if (!record) return;
      currentRaw = picker.value;
      // Escape directional overrides even in JSON, keeping the original value recoverable.
      output.textContent = JSON.stringify(record, null, 2).replace(
        /[\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
        ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
    }
    if (currentRaw && !records.has(currentRaw)) {
      const removed = el('option', '', 'Event unavailable');
      removed.value = currentRaw;
      removed.disabled = true;
      picker.prepend(removed);
    }
    if (currentRaw) picker.value = currentRaw;
    picker.addEventListener('change', update);
    update();
    section.append(picker, missing, output);
    return section;
  }

  function reviewEvidence(data) {
    const evt = data.alert.body.alert;
    const network = networkObservation(evt);
    const cited = items(evt.payload.evidence.events).slice(0, 32).map(ref => {
      const ids = [evt.host_id, ref?.boot_id, ref?.event_id];
      if (!ids.every(id => typeof id === 'string' && id.length)) return { ref };
      if (network && (ref.boot_id !== evt.boot_id || ref.event_id === evt.event_id || !decimal(ref.event_id))) return { ref };
      const matches = data.events.filter(({ body }) => body.host_id === evt.host_id &&
        body.boot_id === ref.boot_id && body.event_id === ref.event_id);
      return { ref, event: matches.length === 1 ? matches[0].body : undefined };
    });
    const outbound = connectionAttempt(evt, cited);
    const sequence = sequenceRule(data.alert) && sequenceSummary(evt, cited, outbound);
    return { cited, network, sequence, attempt: outbound && !sequence?.issue };
  }

  function evidence(detail, data, review) {
    const evt = data.alert.body.alert;
    const ev = evt.payload.evidence;
    const { cited, sequence, attempt } = review;
    const nodes = evidenceNodes(evt, attempt);
    const cut = [['processes', ev.processes, 16], ['files', ev.files, 16], ['connections', ev.connections, 16],
      ['events', ev.events, 32], ['techniques', evt.payload.attack, 16], ['match fields', ev.dedupe?.object, 4]]
      .filter(([, list, limit]) => list?.truncated || items(list).length > limit).map(([name]) => name);
    if (cut.length) detail.append(warning(`Truncated evidence: ${cut.join(', ')}.`));
    const strip = el('div', 'alert-tabs');
    strip.setAttribute('role', 'tablist');
    strip.setAttribute('aria-label', data.alert.activity ? 'Activity details' : 'Alert details');
    const panel = el('div', 'alert-content');
    panel.id = 'alert-content';
    panel.setAttribute('role', 'tabpanel');
    panel.tabIndex = 0;
    function select(index) {
      const scrolled = panel.firstElementChild && panel.getBoundingClientRect().top < strip.getBoundingClientRect().bottom;
      currentTab = index;
      for (const [i, tab] of [...strip.children].entries()) {
        tab.setAttribute('aria-selected', String(i === index));
        tab.tabIndex = i === index ? 0 : -1;
      }
      panel.setAttribute('aria-labelledby', strip.children[index].id);
      if (index === 0) {
        const { section, sources } = timeline(data.alert, review, true);
        const details = matchDetails(data.alert, sources);
        panel.replaceChildren(explanation(data.alert, review));
        if (sequence) panel.prepend(section);
        else if (cited.length) panel.append(section);
        else details.append(section);
        panel.append(graph(nodes), details);
        const subject = panel.querySelector('.alert-node.subject');
        if (subject) {
          const view = subject.closest('.alert-chain');
          const fan = view.querySelector('.alert-related');
          const center = subject.offsetLeft + subject.offsetWidth / 2 - view.clientWidth / 2;
          // In a narrow view, prefer the evidence fan over older ancestors while the subject stays visible.
          const end = fan ? fan.offsetLeft + fan.offsetWidth - view.clientWidth : center;
          view.scrollLeft = Math.min(Math.max(center, end), subject.offsetLeft - 8);
          view.scrollTop = subject.offsetTop + subject.offsetHeight / 2 - view.clientHeight / 2;
        }
      } else if (index === 1) panel.replaceChildren(tree(nodes));
      else if (index === 2) panel.replaceChildren(timeline(data.alert, review, false).section);
      else panel.replaceChildren(raw(evt, cited));
      if (scrolled) panel.scrollIntoView({ block: 'start' });
    }
    tabs.forEach((label, i) => {
      const tab = button(label, () => select(i));
      tab.id = `alert-tab-${i}`;
      tab.setAttribute('role', 'tab');
      tab.setAttribute('aria-controls', panel.id);
      strip.append(tab);
    });
    arrowKeys(strip);
    detail.append(strip, panel);
    select(currentTab);
  }

  register('alerts', async (root, ctx) => {
    const id = ctx.selected;
    // Explicit list navigation opens All, even from Alerts. Back and refresh keep the filter.
    if (ctx.entering && !id) {
      filter = 'All';
      queueId = null;
    }
    const listed = ctx.alerts.find(a => a.id === id);
    const linked = listed ?? ctx.allAlerts.find(a => a.id === id);
    if (linked && !filters.find(([name]) => name === filter)[1](linked)) filter = linked.activity ? 'Activity' : 'All';
    if (id !== currentId) {
      if (id) queueId = id;
      currentTab = 0;
      currentRaw = undefined;
    }
    currentId = id;
    const page = el('div', 'alert-page paged-route');
    page.classList.toggle('selected', Boolean(id));
    root.append(page);
    browser(page, ctx, listed);
    if (!id) return;

    const article = el('article', 'alert-detail panel');
    article.setAttribute('aria-label', linked?.activity ? 'Selected activity' : 'Selected alert');
    const bar = el('header', 'alert-bar');
    const detail = el('div', 'alert-body');
    detail.tabIndex = 0;
    const back = button(linked?.activity ? 'Back to activity' : 'Back to alerts', () => {
      queueId = id;
      go('alerts', null, { keepFilter: true });
      const row = root.querySelector('.alert-row[tabindex="0"]');
      (row || root.querySelector('.alert-filters [aria-pressed="true"]') || root.querySelector('.alert-rail button'))?.focus();
    }, 'alert-back');
    bar.append(back);
    article.append(bar, detail);
    page.append(article);
    document.addEventListener('keydown', event => {
      if (event.key !== 'Escape' || event.defaultPrevented || event.isComposing || document.querySelector('dialog[open]')) return;
      event.preventDefault();
      back.click();
    }, { signal: ctx.signal });
    const pending = note(linked?.activity ? 'Reading activity…' : 'Reading alert…');
    detail.append(pending);
    let data;
    try {
      data = await show(id);
    } catch (error) {
      if (ctx.signal.aborted) return;
      const message = error.title === 'Not found' ? 'No stored alert has this ID. It may have been pruned.' :
        error.title === 'Response too large' ? 'This alert and its evidence exceed the desktop response limit.' : error.message;
      pending.replaceWith(warning(error.title), note(message), button('Retry', refresh));
      if (window.Agent.alertId(id)) detail.prepend(el('code', '', id));
      announce(`Alert unavailable. ${error.title}. ${message}`);
      return;
    }
    if (ctx.signal.aborted) return;
    pending.remove();
    const current = listed && listed.body.cursor === data.alert.body.cursor && listed.state === data.alert.state &&
      listed.activity === data.alert.activity;
    if (!linked && data.alert.activity) article.setAttribute('aria-label', 'Selected activity');
    if (!listed) detail.append(warning(`Selected ${data.alert.activity ? 'activity' : 'alert'} is outside the loaded list or time range.`));
    else if (!current) detail.append(warning('Alert changed since the list was read. Refresh to update the list.'));
    const review = reviewEvidence(data);
    const title = findingTitle(data.alert, review.attempt);
    const info = header(detail, bar, data.alert, ctx.signal, title);
    evidence(detail, data, review);
    announce(`${title} · ${data.alert.severity} · ${data.alert.activity ? 'activity' : data.alert.state}`);
    if (listed && !ctx.newerError) acknowledgement(info, data.alert, current, ctx.signal);
    else ackResult = null;
  });
})();
