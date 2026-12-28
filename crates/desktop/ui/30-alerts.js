(() => {
  'use strict';
  const { register, go, refresh, announce, show, el, button, text, items, icon, pager, ackSupport, acknowledge } = window.Desktop;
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

  function findingObject(row, attempt) {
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
      if (ctx.partial || ctx.truncated) {
        const kind = name === 'Activity' ? 'activity' : name === 'All' ? 'alerts' : `${name.toLowerCase()} alerts`;
        return `No ${kind} in the loaded records for this range. History is incomplete.`;
      }
      if (!ctx.allAlerts.length) return 'The agent returned no alerts or activity.';
      if (name === 'Activity') return 'No activity in this range.';
      if (!ctx.alerts.length) return 'No alerts in this range. Try All loaded.';
      if (ctx.alerts.every(a => a.activity)) return 'No alerts in this range. Select Activity for first-seen paths and file content changes.';
      return 'No matches. Select All to see other alert states.';
    }
    const controls = el('div', 'alert-filters');
    controls.setAttribute('role', 'group');
    controls.setAttribute('aria-label', 'Alerts and activity');
    const columns = el('div', 'alert-columns');
    columns.setAttribute('aria-hidden', 'true');
    for (const label of ['Finding', 'Severity', 'State', 'Last seen (UTC)']) columns.append(el('span', '', label));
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
    rail.append(controls, columns, list, pages.footer);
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
        announce(!count ? emptyMessage(name) : name === 'Activity' ?
          `${count} activity records loaded in this range` : `${name} alerts loaded in this range: ${count}`);
      });
      if (name === 'Activity') choice.title = 'First-seen executable paths and informational file content changes';
      choice.append(' ', el('span', '', count));
      controls.append(choice);
    }
    controls.append(el('small', '', 'Latest first · Ctrl K for full ID'));
    const today = iso(ctx.now).slice(0, 10);
    function populate() {
      const index = filters.findIndex(([name]) => name === filter);
      filters.forEach((_, i) => controls.children[i].setAttribute('aria-pressed', String(i === index)));
      const label = filter === 'Activity' ? 'Activity' : 'Alerts';
      list.setAttribute('aria-label', `${label} by latest change. Use up and down arrows to browse. Times in UTC.`);
      pages.footer.setAttribute('aria-label', `${label} pages`);
      rows = ctx.alerts.filter(filters[index][1]);
      const anchor = Math.max(0, rows.findIndex(row => row.id === queueId));
      list.replaceChildren();
      columns.hidden = !rows.length;
      if (!rows.length) list.append(note(emptyMessage(filter)));
      for (const [i, row] of rows.entries()) {
        const item = button('', () => {
          if (row.id === ctx.selected) move(i);
          else go('alerts', row.id);
          const active = document.querySelector('.alert-row[aria-current]');
          if (active?.offsetWidth) active.focus();
          else document.querySelector('.alert-back')?.focus();
        }, 'alert-row');
        const when = iso(row.lastSeen);
        const date = when.slice(0, 10);
        const time = el('time');
        time.dateTime = when;
        time.title = `${when.slice(0, 19).replace('T', ' ')} UTC`;
        time.append(el('span', date === today ? 'alert-extended' : '', `${date} `),
          el('span', date !== today ? 'alert-extended' : '', when.slice(11, 16)));
        const attempt = connectionAttempt(row.body.alert);
        const object = findingObject(row, attempt);
        const title = findingTitle(row, attempt);
        const primary = row.activity && object ? object[1] : title;
        const secondary = !object ? row.rule : row.activity ? `${row.rule} · ${title}` : `${object[1]} · ${row.rule}`;
        if (object) item.title = `${object[0]}: ${object[1]} · ${title}`;
        item.append(el('strong', '', primary), el('small', 'mono', secondary),
          el('span', `alert-tag ${tone(row.severity)}`, titleCase(row.severity) || 'Unknown'),
          el('span', 'alert-state', row.activity ? activityKind(row) : titleCase(row.state)), time);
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
    bar.append(el('span', `alert-tag ${tone(row.severity)}`, titleCase(row.severity) || 'Severity unknown'),
      el('span', 'alert-state', row.activity ? 'Activity' : titleCase(row.state)));
    const info = el('p', 'muted', `Last seen ${wall(evt.payload.evidence.last_seen ?? evt.ts_wall)} UTC · Rule `);
    info.append(el('code', '', row.rule));
    identity.append(id, copy, feedback);
    const context = el('div', 'alert-context');
    context.id = 'alert-context';
    context.append(info, identity);
    const toggle = button('', () => {
      toggle.setAttribute('aria-expanded', String(toggle.getAttribute('aria-expanded') !== 'true'));
    }, 'alert-more');
    toggle.setAttribute('aria-expanded', 'false');
    toggle.setAttribute('aria-controls', context.id);
    toggle.append(icon('right'), el('span', '', `${row.activity ? 'Activity' : 'Alert'} #${text(evt.event_id)}`),
      el('small', 'mono', row.rule), el('span', '', row.activity ? 'Details' : 'ID & review'));
    detail.append(el('h2', '', title), toggle, context);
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
    const name = snap?.name != null ? text(snap.name) : snap?.exe != null ? text(snap.exe) : 'Process';
    const args = items(proc?.argv).slice(0, 256).map(arg => JSON.stringify(text(arg))).join(' ');
    return {
      role, name, label: `PID ${pid}`,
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
    const unconfirmed = !attempt && networkRule(evt.payload.rule_id);
    const role = attempt ? 'Connection attempt' : unconfirmed ? 'Network evidence' : 'Connection';
    for (const conn of items(ev.connections).slice(0, 16)) {
      related.push({ role, name: text(conn?.remote ?? conn?.local),
        label: attempt ? 'TCP attempt · outbound' : [text(conn?.protocol), !unconfirmed && conn?.direction && text(conn.direction)].filter(Boolean).join(' · '),
        fields: [[attempt ? 'Attempted destination' : 'Remote', text(conn?.remote)], ['Local', text(conn?.local)],
          ['Protocol', text(conn?.protocol)], ['Direction', text(conn?.direction)]] });
    }
    for (const file of items(ev.files).slice(0, 16)) {
      related.push({ role: 'File', name: text(file?.path), label: 'File',
        fields: [['Path', text(file?.path)], ['File ID', text(file?.id)], ['SHA-256', text(file?.sha256)]] });
    }
    return { lineage, related };
  }

  function svgElement(name, attrs) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', name);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
    return node;
  }

  function mark() {
    const svg = svgElement('svg', { viewBox: '0 0 36 36', 'aria-hidden': true });
    svg.append(svgElement('path', { d: 'M18 2 32 10V26L18 34 4 26V10Z' }),
      svgElement('circle', { cx: 18, cy: 18, r: 3 }));
    return svg;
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

  function graph({ lineage, related }, severity) {
    const heading = lineage.length ? `${lineage.length} in lineage` : 'No lineage reported';
    const section = card('Process lineage', related.length ? `${heading} · ${related.length} related` : heading);
    if (!lineage.length && !related.length) {
      section.append(note('No process, connection or file evidence was supplied.'));
      return section;
    }
    const view = el('div', `alert-chain ${tone(severity)}`);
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
      label.append(el('strong', '', node.name), el('small', 'mono', node.label));
      choice.append(el('small', 'alert-role', node.role), mark(), label);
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
    section.append(note(related.length ? 'Branches show related evidence, not ownership. Select a node to inspect it.' :
      'Select a process to inspect its recorded details.'));
    return section;
  }

  function tree({ lineage, related }) {
    const section = card('Process tree', 'Recorded at detection · oldest ancestor first');
    if (!lineage.length) section.append(note('No process lineage was recorded.'));
    for (const node of [...lineage, ...related]) {
      const item = el('details');
      const summary = el('summary');
      summary.append(icon('right'), el('small', '', node.role), el('strong', '', node.name), el('small', 'mono', node.label));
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

  function timeline(alert, { cited, sequence, attempt }, compact) {
    const evt = alert.body.alert;
    const ev = evt.payload.evidence;
    const headerDate = wall(ev.last_seen ?? evt.ts_wall).slice(0, 10);
    const section = card('Timeline', sequence ? 'Observation times · UTC · evidence order' : 'UTC · evidence order');
    if (sequence) {
      section.classList.add('alert-sequence');
      section.append(sequence.issue ? warning(sequence.issue) : el('p', '', sequence.summary));
    }
    const severity = tone(alert.severity);
    if (severity) section.classList.add(severity);
    const list = el('ol');
    function add(ns, label, extra, highlighted = false) {
      const item = el('li', highlighted ? 'alert-match' : '');
      const date = wall(ns);
      const stamp = el('time', 'mono', date === 'Unavailable' ? 'No time' : date.slice(11));
      if (date !== 'Unavailable' && (!compact || date.slice(0, 10) !== headerDate)) {
        stamp.prepend(el('small', '', date.slice(0, 10)));
      }
      const content = el('div', '', label);
      if (extra) content.append(el('small', 'mono', compact && !sequence && !attempt && extra.length > 84 ? `${extra.slice(0, 80)}…` : extra));
      item.append(stamp, content);
      list.append(item);
    }
    const visible = compact ? cited.slice(0, 4) : cited;
    let hasFileActor = false;
    for (const { ref, event } of visible) {
      if (!event) {
        add(null, 'Cited event unavailable', `${text(ref?.boot_id)}/${text(ref?.event_id)}`);
        continue;
      }
      const context = event.payload?.path ?? event.payload?.remote ?? event.proc?.snapshot?.name;
      const key = event.proc?.key;
      const file = typeof event.kind === 'string' && event.kind.startsWith('file.');
      let actor = event.proc && `PID ${integer(key?.pid)}`;
      if (file) {
        const known = window.Agent.processKey(key);
        hasFileActor ||= known;
        actor = known ? `File actor: PID ${key.pid}, start ${key.start_ns} ns` : 'File actor unknown';
      }
      if (sequence || attempt) {
        const snap = event.proc?.snapshot;
        const who = window.Agent.processKey(key) ? `PID ${key.pid}, start ${key.start_ns} ns` : 'Process unknown';
        const source = `${text(event.kind)} · #${text(event.event_id)}`;
        if (event.kind === 'process.exec') {
          add(event.ts_wall, 'Program executed', `${text(snap?.exe)} · Executable ID ${text(snap?.exe_id)} · ${who} · ${source}`);
          continue;
        }
        if (event.kind === 'net.connect') {
          const peer = event.payload;
          add(event.ts_wall, attempt ? 'Connection attempted' : 'net.connect',
            `${text(peer?.remote)} · ${text(peer?.protocol)} · ${text(peer?.direction)} · ${who} · ${source}`);
          continue;
        }
        if (event.kind === 'file.write_close' || event.kind === 'file.rename_to') {
          const label = event.kind === 'file.rename_to' ? 'Rename observed · destination' : 'Write-close observed';
          add(event.ts_wall, label, `${text(event.payload?.path)} · File ID ${text(event.payload?.id)} · ${who} · ${source}`);
          continue;
        }
      }
      add(event.ts_wall, text(event.kind), [actor, context != null && text(context),
        !compact && `#${text(event.event_id)}`].filter(Boolean).join(' · '));
    }
    if (visible.length < cited.length) section.append(note(`Showing 4 of ${cited.length} citations. Open Timeline for all.`));
    if (!cited.length) section.append(note('No source events cited.'));
    if (alert.rule === 'LNX-PERSIST-0005') {
      section.append(note('A file report can arrive after the process starts another program. These observations do not identify the writer or the exact time of the change.'));
    } else if (hasFileActor) section.append(note('The file actor is the process observed for that event, not necessarily the writer.'));
    add(ev.first_seen ?? evt.ts_wall, 'First match', alert.rule, true);
    if ((Number.isSafeInteger(evt.payload.count) && evt.payload.count > 1) ||
      (ev.last_seen && ev.last_seen !== (ev.first_seen ?? evt.ts_wall))) {
      add(ev.last_seen ?? evt.ts_wall, 'Last match', null, true);
    }
    section.append(list);
    const state = alert.body.state;
    if (state?.acknowledged) {
      const ack = state.acknowledged;
      section.append(note(`Acknowledged by ${user(ack.by)} at ${wall(ack.at)} UTC.`));
    } else if (alert.state === 'reopened') section.append(note('Reopened after another match following acknowledgement.'));
    else if (!state) section.append(note('The agent did not report acknowledgement state.'));
    if (!compact && state) {
      const history = items(state.history);
      section.append(el('h3', '', 'Audit history · store order'));
      if (state.history?.truncated || history.length > 16) section.append(warning('Earlier audit records omitted.'));
      if (!history.length) section.append(note('No audit records returned.'));
      const audit = el('ol');
      for (const record of history.slice(-16)) {
        const line = el('li');
        const who = record?.user ? `${text(record.actor)} · ${user(record.user)}` : text(record?.actor);
        line.append(el('time', 'mono', wall(record?.at)), el('span', '', `${text(record?.action)} · ${who}`));
        audit.append(line);
      }
      section.append(audit);
    }
    return section;
  }

  function guidance(row, object, attempt) {
    const file = object?.[0] === 'File' ? object[1] : null;
    const p = row.body.alert.payload;
    if (typeof p.rule_id !== 'string') return;
    switch (p.rule_id) {
      case 'fim:content-changed':
        if (p.category !== 'integrity') return;
        return 'Content changed between observations of this path. The previous file ID is unknown. Compare the change with expected updates or maintenance. It does not establish who wrote the contents or whether they are malicious.';
      case 'LNX-EXEC-0009':
        return 'After its 24-hour learning period, Syte saw a program run at a path it had not recorded on this host. First seen does not mean the file is new or malicious. Check for a recent update or build and look at the parent process.';
      case 'LNX-EXEC-0001':
        return 'Network sockets on both shell input and output can allow remote control. Check whether the parent service normally starts a shell this way. The match does not show that commands arrived.';
      case 'LNX-EXEC-0004':
        return 'Bash received a script path in /dev/shm, a shared writable area. Check the arguments and parent for a build or maintenance job. The arguments do not show that the script ran.';
      case 'LNX-EXEC-0008':
        return 'Programs rarely run from /dev/shm, a shared writable area. Check the executable and parent against expected builds or tests. The path alone does not establish malicious content.';
      case 'LNX-C2-0001':
        if (!attempt) return 'The cited events do not confirm an outbound attempt. Check the process, destination and rule context.';
        return 'The destination IP matched an indicator list. The attempt does not prove contact or data transfer. Check the process, destination and port. Verify that the list entry is current.';
      case 'LNX-C2-0002':
        if (!attempt) return 'Check the cited events before linking the process to network activity.';
        return 'The destination falls outside the rule’s excluded ranges but may still be on this host. The attempt does not prove contact or malware. Check the process, parent and destination against expected builds or tests.';
      case 'LNX-C2-0003':
        if (!attempt) return 'Check the cited executable ID, fileless marker and network event before linking these observations.';
        return 'Check the parent and destination against expected updates or sandbox activity. A process can switch programs. The attempt does not prove contact, identify which program made it or establish malware.';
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

  function explanation(row) {
    const p = row.body.alert.payload;
    const ev = p.evidence;
    const section = card(row.activity ? `${activityKind(row)} activity` : 'Why it alerted');
    const rule = el('p', '', 'Rule ');
    rule.append(el('code', '', text(p.rule_id)), Number.isSafeInteger(p.count) && p.count > 0 ?
      ` matched ${p.count === 1 ? 'once' : `${p.count} times`}.` : ' matched.');
    if (Number.isSafeInteger(p.count) && p.count > 1) rule.append(' Evidence reflects the first match.');
    const entries = [['Category', text(p.category)], ['Confidence', text(p.confidence)], ['User', user(ev.user)],
      ['Login from', ev.login_ip && text(ev.login_ip)], ['ATT&CK', items(p.attack).slice(0, 16).map(text).join(', ') || 'Not reported']];
    const labels = p.rule_id === 'fim:content-changed' && p.category === 'integrity' ? integrityFields : null;
    for (const part of items(ev.dedupe?.object).slice(0, 4)) {
      entries.push([labels?.get(part?.field) ?? text(part?.field), text(part?.value)]);
    }
    section.append(rule, facts(entries), note('No numeric score reported. Response mode and administrator actions are unavailable here.'));
    return section;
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
    const cited = items(evt.payload.evidence.events).slice(0, 32).map(ref => {
      const ids = [evt.host_id, ref?.boot_id, ref?.event_id];
      if (!ids.every(id => typeof id === 'string' && id.length)) return { ref };
      const matches = data.events.filter(({ body }) => body.host_id === evt.host_id &&
        body.boot_id === ref.boot_id && body.event_id === ref.event_id);
      return { ref, event: matches.length === 1 ? matches[0].body : undefined };
    });
    const outbound = connectionAttempt(evt, cited);
    const sequence = sequenceRule(data.alert) && sequenceSummary(evt, cited, outbound);
    return { cited, sequence, attempt: outbound && !sequence?.issue };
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
        const history = timeline(data.alert, review, true);
        const pair = el('div', 'alert-pair');
        if (!sequence) pair.append(history);
        pair.append(explanation(data.alert));
        panel.replaceChildren(graph(nodes, data.alert.severity), pair);
        const object = sequence && !attempt ? null : findingObject(data.alert, attempt);
        const advice = guidance(data.alert, object, attempt);
        if (advice) panel.prepend(el('p', 'alert-guidance', advice));
        if (sequence) panel.prepend(history);
        if (object) {
          const path = el('p', 'alert-object');
          path.append(el('span', 'muted', `${object[0]}: `), el('code', '', object[1]));
          panel.prepend(path);
        }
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
      else if (index === 2) panel.replaceChildren(timeline(data.alert, review, false));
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
    back.prepend(icon('right'));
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
