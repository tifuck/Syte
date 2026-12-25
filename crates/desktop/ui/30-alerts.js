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
      if (key === 'SHA-256' && /^[0-9a-f]{64}$/i.test(value)) field.firstChild.splitText(32).before(el('wbr'));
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

  function findingObject(row) {
    const evt = row.body.alert;
    const ev = evt.payload.evidence;
    const fields = items(ev.dedupe?.object).slice(0, 4);
    const match = name => fields.find(part => text(part?.field) === name)?.value;
    const exe = evt.proc?.snapshot?.exe ?? items(ev.processes).at(-1)?.snapshot?.exe ?? match('process.exe');
    const file = items(ev.files)[0]?.path ?? match('file.path');
    const remote = items(ev.connections)[0]?.remote;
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
      if (ctx.alerts.every(a => a.activity)) return 'No alerts in this range. Select Activity to see first-seen paths.';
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
      choice.append(' ', el('span', '', count));
      controls.append(choice);
    }
    controls.append(el('small', '', 'Latest changes first'));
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
        const object = findingObject(row);
        const title = row.title || 'Untitled alert';
        const primary = row.activity && object ? object[1] : title;
        const secondary = !object ? row.rule : row.activity ? `${row.rule} · ${title}` : `${object[1]} · ${row.rule}`;
        if (object) item.title = `${object[0]}: ${object[1]} · ${title}`;
        item.append(el('strong', '', primary), el('small', 'mono', secondary),
          el('span', `alert-tag ${tone(row.severity)}`, titleCase(row.severity) || 'Unknown'),
          el('span', 'alert-state', row.activity ? 'Activity' : titleCase(row.state)), time);
        item.tabIndex = i === anchor ? 0 : -1;
        if (row.id === ctx.selected) item.setAttribute('aria-current', 'true');
        list.append(item);
      }
      pages.reset(rows.length, anchor);
    }
    populate();
  }

  function header(detail, bar, row, signal) {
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
    detail.append(el('h2', '', row.title || 'Untitled alert'), toggle, context);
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

  function evidenceNodes(evt) {
    const ev = evt.payload.evidence;
    const chain = items(ev.processes).slice(-16);
    if (!chain.length && evt.proc) chain.push(evt.proc);
    const lineage = chain.map((proc, i) => processNode(proc, i === chain.length - 1 ? 'Process' : 'Ancestor'));
    const related = [];
    if (ev.target) related.push(processNode(ev.target, 'Target process'));
    for (const conn of items(ev.connections).slice(0, 16)) {
      related.push({ role: 'Connection', name: text(conn?.remote ?? conn?.local),
        label: [text(conn?.protocol), conn?.direction && text(conn.direction)].filter(Boolean).join(' · '),
        fields: [['Remote', text(conn?.remote)], ['Local', text(conn?.local)],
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

  function timeline(alert, cited, compact) {
    const evt = alert.body.alert;
    const ev = evt.payload.evidence;
    const headerDate = wall(ev.last_seen ?? evt.ts_wall).slice(0, 10);
    const section = card('Timeline', 'UTC · evidence order');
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
      if (extra) content.append(el('small', 'mono', compact && extra.length > 84 ? `${extra.slice(0, 80)}…` : extra));
      item.append(stamp, content);
      list.append(item);
    }
    const visible = compact ? cited.slice(0, 4) : cited;
    for (const { ref, event } of visible) {
      if (!event) {
        add(null, 'Cited event unavailable', `${text(ref?.boot_id)}/${text(ref?.event_id)}`);
        continue;
      }
      const context = event.payload?.path ?? event.payload?.remote ?? event.proc?.snapshot?.name;
      add(event.ts_wall, text(event.kind), [context != null && text(context), event.proc && `PID ${integer(event.proc.key?.pid)}`,
        !compact && `#${text(event.event_id)}`].filter(Boolean).join(' · '));
    }
    if (visible.length < cited.length) section.append(note(`Showing 4 of ${cited.length} citations. Open Timeline for all.`));
    if (!cited.length) section.append(note('No source events cited.'));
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

  function guidance(row, object) {
    const file = object?.[0] === 'File' ? object[1] : null;
    const p = row.body.alert.payload;
    if (typeof p.rule_id !== 'string') return;
    switch (p.rule_id) {
      case 'LNX-EXEC-0009':
        return 'After its 24-hour learning period, Syte saw a program run at a path it had not recorded on this host. First seen does not mean the file is new or malicious. Check for a recent update or build and look at the parent process.';
      case 'LNX-EXEC-0001':
        return 'Network sockets on both shell input and output can allow remote control. Check whether the parent service normally starts a shell this way. The match does not show that commands arrived.';
      case 'LNX-EXEC-0004':
        return 'Bash received a script path in /dev/shm, a shared writable area. Check the arguments and parent for a build or maintenance job. The arguments do not show that the script ran.';
      case 'LNX-EXEC-0008':
        return 'Programs rarely run from /dev/shm, a shared writable area. Check the executable and parent against expected builds or tests. The path alone does not establish malicious content.';
      case 'LNX-PERSIST-0001':
        return 'Files in /etc/cron.d can schedule commands. Compare the file with expected package or administrator changes. A file event does not prove a job was added.';
      case 'LNX-PERSIST-0002':
        return 'Systemd units can start services or timers. Check the unit against expected system changes. A file event does not prove a unit was enabled.';
      case 'LNX-PERSIST-0003':
        if (file !== '/etc/ld.so.preload') return;
        return 'A change to /etc/ld.so.preload can affect which libraries programs load system-wide. Compare the file and its permissions with expected maintenance. This event does not identify the writer, show the contents or prove a library was loaded.';
      case 'LNX-C2-0001': {
        const direction = items(p.evidence.connections)[0]?.direction;
        const match = 'The remote address matched an indicator list. Check whether the listing is current.';
        if (direction === 'inbound') return `${match} Check whether the service normally accepts inbound connections from this address. The match does not prove any data was exchanged.`;
        if (direction === 'outbound') return `${match} Check which process made the outbound attempt. The match does not prove the peer answered or data was exchanged.`;
        return `${match} Check the process and connection details. The match alone does not establish direction or data transfer.`;
      }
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
    const section = card(row.activity ? 'About this activity' : 'Why it alerted');
    const rule = el('p', '', 'Rule ');
    rule.append(el('code', '', text(p.rule_id)), Number.isSafeInteger(p.count) && p.count > 0 ?
      ` matched ${p.count === 1 ? 'once' : `${p.count} times`}.` : ' matched.');
    if (Number.isSafeInteger(p.count) && p.count > 1) rule.append(' Evidence reflects the first match.');
    const entries = [['Category', text(p.category)], ['Confidence', text(p.confidence)], ['User', user(ev.user)],
      ['Login from', ev.login_ip && text(ev.login_ip)], ['ATT&CK', items(p.attack).slice(0, 16).map(text).join(', ') || 'Not reported']];
    for (const part of items(ev.dedupe?.object).slice(0, 4)) entries.push([text(part?.field), text(part?.value)]);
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

  function evidence(detail, data) {
    const evt = data.alert.body.alert;
    const ev = evt.payload.evidence;
    const nodes = evidenceNodes(evt);
    const cited = items(ev.events).slice(0, 32).map(ref => {
      const ids = [evt.host_id, ref?.boot_id, ref?.event_id];
      if (!ids.every(id => typeof id === 'string' && id.length)) return { ref };
      const event = data.events.find(({ body }) => body.host_id === evt.host_id &&
        body.boot_id === ref.boot_id && body.event_id === ref.event_id)?.body;
      return { ref, event };
    });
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
        const pair = el('div', 'alert-pair');
        pair.append(timeline(data.alert, cited, true), explanation(data.alert));
        panel.replaceChildren(graph(nodes, data.alert.severity), pair);
        const object = findingObject(data.alert);
        const advice = guidance(data.alert, object);
        if (advice) panel.prepend(el('p', 'alert-guidance', advice));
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
      else if (index === 2) panel.replaceChildren(timeline(data.alert, cited, false));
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
      pending.replaceWith(warning(error.title), note(error.message), button('Retry', refresh));
      announce(`Alert unavailable. ${error.title}`);
      return;
    }
    if (ctx.signal.aborted) return;
    pending.remove();
    const current = listed && listed.body.cursor === data.alert.body.cursor && listed.state === data.alert.state &&
      listed.activity === data.alert.activity;
    if (!listed) detail.append(warning('Selected alert is outside the loaded list or time range.'));
    else if (!current) detail.append(warning('Alert changed since the list was read. Refresh to update the list.'));
    const info = header(detail, bar, data.alert, ctx.signal);
    evidence(detail, data);
    announce(`${data.alert.title} · ${data.alert.severity} · ${data.alert.activity ? 'activity' : data.alert.state}`);
    acknowledgement(info, data.alert, current, ctx.signal);
  });
})();
