// ctl --json: snapshots are bodies, alert operations return protocol lines.
window.Agent = (() => {
  'use strict';
  const pending = new Map();
  let nextId = 1;
  const limit = 100;
  const record = x => x !== null && typeof x === 'object' && !Array.isArray(x);
  const uuid = x => typeof x === 'string' && /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(x);
  const canonicalUuid = x => uuid(x) && x === x.toLowerCase();
  const decimal = x => typeof x === 'string' && /^\d{1,20}$/.test(x) && BigInt(x) <= 18446744073709551615n;
  const unsigned = s => decimal(s) && (s === '0' || !s.startsWith('0'));
  const validCursor = s => typeof s === 'string' && /^[!-~]{1,128}$/.test(s);
  const alertId = s => typeof s === 'string' && s.length <= 57 && s[36] === '/' &&
    canonicalUuid(s.slice(0, 36)) && unsigned(s.slice(37));
  const sameRun = (previous, current) => previous?.host_id === current.host_id &&
    previous.boot_id === current.boot_id && BigInt(previous.uptime_ns) <= BigInt(current.uptime_ns);
  const items = list => Array.isArray(list) ? list : Array.isArray(list?.items) ? list.items : [];

  function text(value) {
    const raw = typeof value === 'string' ? value : value?.str;
    const bytes = typeof value?.hex === 'string' && /^(?:[\da-f]{2})+$/i.test(value.hex);
    const s = typeof raw === 'string' ? raw : bytes ? `hex: ${value.hex}` : 'Unavailable';
    return s.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
      ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`) +
      (value?.truncated === true ? ' … (truncated)' : '');
  }

  function failure(reason) {
    const code = typeof reason === 'string' ? reason.toLowerCase().replace(/[_-]/g, ' ') : '';
    const errors = [
      [/permission|denied|forbidden|unauthorized/, 'Access denied', 'Ask an administrator for read access to the local agent.'],
      [/bridge/, 'Bridge unavailable', 'Open the installed desktop client to contact the local agent.'],
      [/ended the response early/, 'Incomplete read', 'The agent ended the response early. Records may be missing.'],
      [/cannot start/, 'CLI unavailable', 'Check the local syte-ctl installation.'],
      [/cannot read syte|syte ctl failed/, 'CLI read failed', 'The local CLI could not return a response.'],
      [/agent refused/, 'Read unavailable', 'The agent refused this request or the data is unavailable.'],
      [/invalid desktop request/, 'Invalid request', 'The desktop request was rejected by the local bridge.'],
      [/stale snapshot/, 'Stale snapshot', 'The agent restarted or reloaded. Refresh to read a consistent snapshot.'],
      [/network cursor lost/, 'History gap', 'The continuation was lost. Refresh for the newest retained records.'],
      [/network scope changed/, 'Network scope changed', 'Refresh to read the new policy. Previous results were cleared.'],
      [/stalled cursor/, 'Invalid response', 'Alert cursor stalled or repeated. This page was not accepted.'],
      [/broken cursor/, 'Invalid response', 'The alert cursor is invalid. This page was not accepted.'],
      [/cursor refused/, 'Read unavailable', 'The agent refused this read. The saved alert cursor may no longer be valid.'],
      [/unreadable alert/, 'Unreadable alert', 'A single record exceeds the response limit. Catch-up stopped before it.'],
      [/not found|missing/, 'Not found', 'The requested record or local component could not be found.'],
      [/disconnect|stopped|connection refused|offline|unreachable|not running|no socket/, 'Disconnected', 'Check that the local agent is running and its control socket is available.'],
      [/unknown request|incompatible|version|unsupported|does not support|protocol/, 'Incompatible response', 'Check that the agent, CLI and desktop versions match.'],
      [/busy/, 'Agent busy', 'The request could not be served. Wait a moment and retry.'],
      [/timeout|timed out/, 'Timed out', 'The local request did not finish in time.'],
      [/truncated|too large|limit|oversize/, 'Response too large', 'The read exceeded the local response limit.'],
      [/invalid|malformed|parse/, 'Invalid response', 'The local response did not match the expected format.']
    ];
    const [, title, message] = errors.find(([pattern]) => pattern.test(code)) ||
      [null, 'Read unavailable', 'The local agent or CLI could not provide this data.'];
    return Object.assign(new Error(message), { title });
  }

  function check(condition) {
    if (!condition) throw failure('invalid');
  }

  window.agentReply = reply => {
    const request = pending.get(reply?.id);
    if (!request) return;
    pending.delete(reply.id);
    clearTimeout(request.timer);
    if (reply.ok === false) request.reject(failure(reply.error));
    else if (reply.ok === true && Array.isArray(reply.data)) request.resolve(reply.data);
    else request.reject(failure('invalid'));
  };

  function read(op, args = {}) {
    if (pending.size >= 4) return Promise.reject(failure('busy'));
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const fail = error => window.agentReply({ id, ok: false, error });
      const timer = setTimeout(() => fail('timeout'), 15000);
      pending.set(id, { resolve, reject, timer });
      try {
        window.webkit.messageHandlers.agent.postMessage(JSON.stringify({ id, op, args }));
      } catch {
        fail('bridge');
      }
    });
  }

  function capability(row) {
    // A probe may already have been cut below this reader's byte limit.
    const detail = row?.detail;
    const value = detail?.hex === undefined ? detail?.str ?? detail : { hex: detail.hex };
    return typeof row?.name === 'string' && typeof row.available === 'boolean' &&
      (row.required === undefined || typeof row.required === 'boolean') &&
      (value == null || wireText(value, 512));
  }

  const u32 = n => Number.isInteger(n) && n >= 0 && n <= 0xffffffff;
  function coverageCheck(row) {
    const states = ['live', 'off', 'restart_required', 'paused', 'degraded', 'stale', 'unavailable', 'unknown'];
    return code(row?.name) && states.includes(row.state) && code(row.reason) && typeof row.required === 'boolean' &&
      (!Object.hasOwn(row, 'last_success_age_s') || u32(row.last_success_age_s));
  }
  const code = value => typeof value === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(value);

  function checkCoverage(coverage) {
    const monitors = ['udp_monitor', 'dns_queries', 'scan_downloads', 'watch_user_persistence'];
    check(record(coverage) && unsigned(coverage.generation));
    for (const settings of [coverage.requested, coverage.running]) {
      check(record(settings) && monitors.every(key => typeof settings[key] === 'boolean'));
    }
    const { checks, delivery, last_scan: scan } = coverage;
    check((Array.isArray(checks) || (checks?.truncated === true && Array.isArray(checks.items))) &&
      items(checks).length <= 64 && items(checks).every(coverageCheck));
    if (delivery != null) {
      check(record(delivery) && typeof delivery.degraded === 'boolean' && typeof delivery.over_budget === 'boolean' &&
        [delivery.episodes, delivery.losses, delivery.retries].every(unsigned) &&
        (delivery.last_write_age_s == null || u32(delivery.last_write_age_s)));
    }
    if (scan != null) {
      check(record(scan) && canonicalUuid(scan.boot_id) &&
        [scan.generation, scan.ioc_hashes, scan.yara_rules, scan.bytes, scan.elapsed_ns].every(unsigned) &&
        [scan.files, scan.matched, scan.clean, scan.skipped, scan.timed_out].every(u32) &&
        scan.files === scan.matched + scan.clean + scan.skipped + scan.timed_out &&
        (scan.stopped == null || code(scan.stopped)) && (scan.complete == null || typeof scan.complete === 'boolean') &&
        [scan.findings_queued, scan.findings_dropped].every(n => n == null || u32(n)));
    }
  }

  async function status() {
    const data = await read('status');
    const s = data[0];
    check(data.length === 1 && canonicalUuid(s?.host_id) && canonicalUuid(s.boot_id) && unsigned(s.uptime_ns) &&
      Number.isSafeInteger(s.schema_version) && s.schema_version > 0 && text(s.agent_version) !== 'Unavailable');
    if (s.coverage != null) checkCoverage(s.coverage);
    // Native health includes probe, pipeline, delivery and coverage failures.
    const problems = s.health_problems;
    check(problems === undefined || (Array.isArray(problems) && problems.length <= 128 + 5 &&
      problems.every(reason => typeof reason === 'string' && reason.length > 0 && reason.length <= 512)));
    for (const [name, max] of [['sensors', 64], ['pipeline', 256], ['capabilities', 128]]) {
      const list = s[name];
      if (list === undefined) continue;
      check((Array.isArray(list) || Array.isArray(list?.items)) && items(list).length <= max);
      for (const row of items(list)) {
        check(typeof row?.name === 'string');
        if (name === 'sensors') check(['seen', 'sent', 'filtered', 'dropped'].every(k => decimal(row[k])));
        if (name === 'pipeline') check(decimal(row.value));
        if (name === 'capabilities') check(capability(row));
      }
    }
    return s;
  }

  async function publication(op, args, status) {
    const data = await read(op, args);
    const body = data[0];
    check(data.length === 1 && uuid(body?.boot_id) && decimal(body.generation) &&
      (body.generation === '0' || !body.generation.startsWith('0')) &&
      ['off', 'audit', 'protect'].includes(body.configured_mode));
    if (body.boot_id !== status?.boot_id || (status.coverage && status.coverage.generation !== body.generation) ||
        items(status.pipeline).some(row => row.name === 'config.reloads' && row.value !== body.generation)) {
      throw failure('stale snapshot');
    }
    return body;
  }

  async function rules(args, status, config) {
    const offset = args?.offset;
    if (!record(args) || Object.keys(args).length !== 1 || !Object.hasOwn(args, 'offset') ||
        !Number.isInteger(offset) || offset < 0 || offset > 0xffffffff) throw failure('invalid desktop request');
    const page = await publication('rules.list', { offset }, status);
    if (config && (page.generation !== config.generation || page.configured_mode !== config.configured_mode)) {
      throw failure('stale snapshot');
    }
    check(page.offset === offset && Number.isInteger(page.total) && page.total >= 0 && page.total <= 8192 &&
      Array.isArray(page.rules) && page.rules.length === Math.min(64, Math.max(0, page.total - offset)) &&
      page.next_offset === (offset + 64 < page.total ? offset + 64 : null));
    return page;
  }

  async function config(status) {
    const body = await publication('config.show', {}, status);
    check(body.enforcement_supported === false && body.effective_mode === (body.configured_mode === 'off' ? 'off' : 'audit') &&
      ['error', 'warn', 'info', 'debug', 'trace'].includes(body.log_level) &&
      [body.queue_capacity, body.queue_bytes, body.client_buffer_bytes].every(n => Number.isInteger(n) && n > 0 && n <= 0xffffffff) &&
      (Array.isArray(body.capabilities) || Array.isArray(body.capabilities?.items)) && items(body.capabilities).length <= 128 &&
      items(body.capabilities).every(capability));
    return body;
  }

  function alertRecord(line, host) {
    const body = line?.body;
    const event = body?.alert;
    const payload = event?.payload;
    const ns = payload?.evidence?.last_seen ?? event?.ts_wall;
    check(line?.type === 'alert' && event?.kind === 'alert.raise' && canonicalUuid(event.host_id) &&
      canonicalUuid(event.boot_id) && unsigned(event.event_id) && unsigned(ns) && record(payload) &&
      typeof payload.severity === 'string' && record(payload.evidence));
    if (event.host_id !== host) throw failure('stale snapshot');
    if (!validCursor(body.cursor)) throw failure('broken cursor');
    const state = body.state;
    check(state == null || (record(state) && (state.acknowledged == null || record(state.acknowledged)) &&
      (state.reopened === undefined || typeof state.reopened === 'boolean')));
    return {
      id: `${event.boot_id}/${event.event_id}`, body,
      title: text(payload.title), rule: text(payload.rule_id), severity: text(payload.severity),
      activity: (payload.rule_id === 'LNX-EXEC-0009' && payload.category === 'anomaly' &&
        payload.confidence === 'low' && ['low', 'info'].includes(payload.severity)) ||
        (payload.rule_id === 'fim:content-changed' && payload.category === 'integrity' && payload.severity === 'info'),
      lastSeen: Number(BigInt(ns) / 1000000n),
      state: !state ? 'unknown' : state.acknowledged ? 'acknowledged' : state.reopened ? 'reopened' : 'open'
    };
  }

  async function alerts(previous, scope) {
    // ctl lists changes oldest first. Look past full activity-only pages, but
    // never advance the opaque cursor on a failed, malformed or repeated page.
    let cursor = previous?.cursor;
    let pageSize = previous?.pageSize ?? limit;
    if ((cursor !== undefined && !validCursor(cursor)) || !Number.isInteger(pageSize) || pageSize < 1 || pageSize > limit) {
      throw failure('invalid desktop request');
    }
    const host = scope?.host_id ?? (await status()).host_id;
    const deadline = performance.now() + 1500;
    const rows = [];
    const recent = previous?.recent ?? [];
    const seen = new Set([cursor, ...recent, ...(previous?.allAlerts ?? []).map(row => row.body.cursor)]);
    // Brent's cycle detector keeps one page boundary for progressively longer
    // spans. A loop longer than the recent window still revisits a checkpoint.
    let checkpoint = previous?.checkpoint ?? { cursor, pages: 0, span: 1 };
    let partial = false;
    let newerError = null;
    for (let attempt = 0; attempt < 4; attempt++) {
      try {
        const lines = await read('alerts.list', { limit: pageSize, since: cursor });
        check(lines.length <= pageSize);
        const batch = lines.map(line => alertRecord(line, host));
        for (const row of batch) {
          if (seen.has(row.body.cursor) || row.body.cursor === checkpoint.cursor) throw failure('stalled cursor');
          seen.add(row.body.cursor);
        }
        rows.push(...batch);
        if (batch.length) {
          cursor = batch.at(-1).body.cursor;
          const pages = checkpoint.pages + 1;
          checkpoint = pages === checkpoint.span ?
            { cursor, pages: 0, span: Math.min(checkpoint.span * 2, Number.MAX_SAFE_INTEGER) } : { ...checkpoint, pages };
        }
        partial = batch.length === pageSize;
        if (!partial || batch.some(a => !a.activity) || performance.now() >= deadline) break;
      } catch (error) {
        if (error.title === 'Response too large') {
          // Shrink at the same cursor. A slow read can exhaust the budget
          // before the next attempt, so keep the smaller size across refreshes.
          if (pageSize > 1) {
            pageSize = Math.floor(pageSize / 4) || 1;
            if (attempt < 3 && performance.now() < deadline) continue;
          } else error = failure('unreadable alert');
        }
        if (cursor !== undefined && error.title === 'Invalid request') error = failure('broken cursor');
        if (cursor !== undefined && error.title === 'Read unavailable') error = failure('cursor refused');
        error.blocked = error.title === 'Invalid response' || error.title === 'Unreadable alert' ||
          (cursor !== undefined && error.title === 'Read unavailable');
        error.pageSize = pageSize;
        if (cursor === undefined) throw error;
        partial = true;
        newerError = error;
        break;
      }
    }
    // Detect cycles across refreshes even when Activity has already been evicted.
    const cursors = recent.concat(rows.map(row => row.body.cursor)).slice(-4 * limit);
    const latest = new Map();
    for (const row of [...rows.reverse(), ...(previous?.allAlerts ?? [])]) {
      if (!latest.has(row.id)) latest.set(row.id, row);
    }
    // Keep change order, but spend the history budget on alerts before activity.
    const history = [...latest.values()];
    let slots = 2 * limit - history.filter(a => !a.activity).length;
    const allAlerts = history.filter(a => !a.activity || slots-- > 0).slice(0, 2 * limit);
    const truncated = Boolean(previous?.truncated) || latest.size > allAlerts.length;
    return { allAlerts, cursor, truncated, partial, newerError, checkpoint, recent: cursors, pageSize: partial ? pageSize : limit };
  }

  async function confirmRun(scope) {
    if (!sameRun(scope, await status())) throw failure('stale snapshot');
  }

  async function show(id, scope) {
    if (!alertId(id)) throw failure('invalid desktop request');
    if (scope === null) throw failure('stale snapshot');
    scope ??= await status();
    let lines;
    try {
      lines = await read('alerts.show', { id });
    } catch (error) {
      if (error.title === 'Not found') await confirmRun(scope);
      throw error;
    }
    const alert = alertRecord(lines[0], scope.host_id);
    const events = lines.slice(1);
    check(alert.id === id && events.length <= 32 && events.every(line => line?.type === 'event' && record(line.body)));
    // A retained alert can predate this boot. Check the responding agent,
    // not the stored event's boot, before displaying a separate lookup.
    await confirmRun(scope);
    return { alert, events };
  }

  const eventId = key => `${key.boot_id}/${key.event_id}`;
  const eventKey = key => fields(key, ['boot_id', 'event_id']) && canonicalUuid(key.boot_id) && unsigned(key.event_id);

  // A network event is not an alert. Only a citation in this host's evidence links them.
  function cites(row, event, scope) {
    const alert = row.body.alert, refs = alert.payload.evidence.events;
    return row.id !== eventId(event) && alert.host_id === scope.host_id && alert.boot_id === event.boot_id && !refs?.truncated &&
      items(refs).length <= 32 && items(refs).some(ref => eventKey(ref) && eventId(ref) === eventId(event));
  }

  // Separate cursors: investigation must not move the shell's alert window.
  async function citations(event, since, active, scope) {
    if (!eventKey(event) || (since !== undefined && !validCursor(since))) throw failure('invalid desktop request');
    for (const size of [32, 8, 2, 1]) {
      if (!active()) return;
      let lines;
      try {
        lines = await read('alerts.list', { since, limit: size });
      } catch (error) {
        if (error.title !== 'Response too large') throw error;
        if (size === 1) throw failure('unreadable alert');
        continue;
      }
      check(lines.length <= size);
      const rows = lines.map(line => alertRecord(line, scope.host_id));
      const cursors = rows.map(row => row.body.cursor);
      check(new Set([since, ...cursors]).size === rows.length + 1);
      const found = rows.filter(row => cites(row, event, scope)).map(({ id, rule }) => ({ id, rule }));
      return { found, count: rows.length, next: rows.length === size ? cursors.at(-1) : undefined };
    }
  }

  function incidentRow(r) {
    check(eventKey(r?.id) && validCursor(r.cursor) &&
      ['info', 'low', 'medium', 'high', 'critical'].includes(r.severity) && unsigned(r.first_seen) && unsigned(r.last_seen) &&
      unsigned(r.alert_count) && (r.root === null || processKey(r.root)) && (r.session === null || processKey(r.session)) &&
      (r.closed === null || (unsigned(r.closed?.at) && code(r.closed.reason))));
    return eventId(r.id);
  }

  async function incidents(alert, since, active, scope) {
    if (!alertId(alert) || (since !== undefined && !validCursor(since))) throw failure('invalid desktop request');
    const lines = await read('incidents.list', { since });
    const page = lines[0];
    check(lines.length === 1 && canonicalUuid(page?.boot_id));
    if (page.boot_id !== scope.boot_id) throw failure('stale snapshot');
    const rows = observationList(page.incidents, 4);
    const ids = rows.map(incidentRow);
    check(page.more === (rows.length === 4) && page.cursor === (rows.at(-1)?.cursor ?? since ?? null) &&
      new Set(ids).size === rows.length && new Set([since, ...rows.map(r => r.cursor)]).size === rows.length + 1);
    const found = [];
    for (const id of ids) {
      if (!active()) return;
      const data = await read('incidents.show', { id });
      const item = data[0];
      check(data.length === 1 && canonicalUuid(item?.boot_id) && incidentRow(item.incident) === id);
      if (item.boot_id !== scope.boot_id) throw failure('stale snapshot');
      const keys = observationList(item.alerts, 64);
      check(keys.every(eventKey) && item.incident.alert_count === String(keys.length));
      const members = keys.map(eventId);
      check(new Set(members).size === keys.length);
      // The incident's opening alert can be pruned. Membership needs a live link.
      if (members.includes(alert)) found.push({ id, incident: item.incident, members });
    }
    return { found, count: ids.length, next: page.more ? page.cursor : undefined };
  }

  async function processes() {
    const data = await read('processes');
    const s = data[0];
    check(data.length === 1 && uuid(s?.boot_id) && Array.isArray(s.processes) && s.processes.length <= 512 &&
      ['incomplete', 'seeding', 'truncated'].every(k => typeof s[k] === 'boolean') &&
      s.processes.every(p => Number.isSafeInteger(p?.key?.pid) && decimal(p.key.start_ns)));
    return data;
  }

  const storeKey = s => typeof s === 'string' && /^[1-9]\d{0,18}$/.test(s) && BigInt(s) <= 9223372036854775807n;

  const recordScopes = Object.freeze(['path', 'hash', 'lineage', 'user', 'rule']);
  const nonEmpty = value => (typeof value === 'string' ? value.length : (value.str ?? value.hex ?? '').length) > 0;

  function checkAction(row) {
    const { action, actor, dry_run, outcome, alert, allowlist } = row;
    check(Object.keys(row).length === 8 && unsigned(row.at) && typeof dry_run === 'boolean' &&
      ['agent', 'operator', 'rule'].includes(actor));
    if (alert !== null) check(record(alert) && Object.keys(alert).length === 2 && uuid(alert.boot_id) &&
      alert.boot_id === alert.boot_id.toLowerCase() && unsigned(alert.event_id));
    if (allowlist !== null) check(record(allowlist) && Object.keys(allowlist).length === 2 &&
      storeKey(allowlist.id) && recordScopes.includes(allowlist.scope));
    if (['alert.acknowledge', 'alert.reopen', 'allowlist.add', 'allowlist.remove', 'allowlist.expire'].includes(action)) {
      const agent = action === 'alert.reopen' || action === 'allowlist.expire';
      check(outcome === 'ok' && !dry_run && actor === (agent ? 'agent' : 'operator'));
      check(action.startsWith('alert.') ? alert && !allowlist : allowlist && !alert);
    } else if (['manual.kill', 'manual.kill_tree', 'manual.suspend', 'manual.suspend_tree', 'manual.resume',
      'manual.quarantine', 'manual.restore', 'manual.block_ip', 'manual.unblock'].includes(action)) {
      check(actor === 'operator' && alert !== null && allowlist === null &&
        (dry_run ? ['simulated', 'failed', 'refused'] : ['pending', 'done', 'failed', 'refused']).includes(outcome));
    } else if (action === 'block_exec' && outcome === 'pending') {
      check(actor === 'rule' && !dry_run && alert === null && allowlist === null);
    } else {
      check(['kill', 'suspend', 'quarantine', 'block_exec', 'block_ip'].includes(action) && !allowlist &&
        (dry_run ? ['simulated', 'refused'] : ['done', 'failed', 'refused']).includes(outcome));
    }
  }

  function wireText(value, max) {
    if (typeof value === 'string') return value.length <= max && new TextEncoder().encode(value).length <= max;
    if (!record(value)) return false;
    const keys = Object.keys(value);
    const truncated = value.truncated === true;
    if (truncated ? keys.length !== 2 : keys.length !== 1) return false;
    if (typeof value.str === 'string') return !truncated ? false : wireText(value.str, max);
    return typeof value.hex === 'string' && (truncated ? value.hex.length === 2 * max : value.hex.length <= 2 * max) &&
      /^(?:[\da-f]{2})+$/.test(value.hex);
  }

  function checkEntry(row) {
    const by = row.added_by;
    check(Object.keys(row).length === 8 && recordScopes.includes(row.scope) && unsigned(row.added) &&
      (row.expires === null || unsigned(row.expires)) && record(by) &&
      Object.keys(by).every(k => k === 'id' ? unsigned(by.id) && BigInt(by.id) <= 4294967295n :
        k === 'name' && wireText(by.name, 256)) && wireText(row.value, 16387) && wireText(row.reason, 512) &&
      (row.rule === null || (row.scope !== 'rule' && wireText(row.rule, 256))));
    check(nonEmpty(row.value) && nonEmpty(row.reason) && (row.rule === null || nonEmpty(row.rule)));
  }

  async function records(op, args = {}, status) {
    if (!record(args) || Object.keys(args).some(k => k !== 'before')) throw failure('invalid desktop request');
    const before = Object.hasOwn(args, 'before') ? args.before : undefined;
    if (Object.hasOwn(args, 'before') && !storeKey(before)) throw failure('invalid desktop request');
    const data = await read(op, before === undefined ? {} : { before });
    const page = data[0];
    const actions = op === 'actions.list';
    const rows = actions ? page?.actions : page?.entries;
    check(data.length === 1 && uuid(page?.boot_id) && page.boot_id === page.boot_id.toLowerCase() &&
      Object.keys(page).length === 3 && Array.isArray(rows) && rows.length <= (actions ? 32 : 8));
    let last = before;
    for (const row of rows) {
      const id = actions ? row?.seq : row?.id;
      check(storeKey(id) && (!last || BigInt(id) < BigInt(last)));
      if (actions) checkAction(row);
      else checkEntry(row);
      last = id;
    }
    check(page.next_before === null || (rows.length && page.next_before === last && last !== '1'));
    if (page.boot_id !== status?.boot_id) throw failure('stale snapshot');
    return page;
  }
  const actions = (args, status) => records('actions.list', args, status);
  const allowlist = (args, status) => records('allowlist.list', args, status);


  const observationCauses = ['missing', 'denied', 'failed', 'malformed', 'stale', 'limited', 'other_namespace', 'unmatched'];
  const canonical = (s, max) => typeof s === 'string' && /^(0|[1-9]\d*)$/.test(s) && s.length <= max && BigInt(s) <= 18446744073709551615n;
  const ipv4 = s => s.split('.').length === 4 && s.split('.').every(o => /^(0|[1-9]\d{0,2})$/.test(o) && Number(o) <= 255);
  const tcpStates = ['established', 'syn_sent', 'syn_recv', 'fin_wait1', 'fin_wait2', 'time_wait', 'close',
    'close_wait', 'last_ack', 'listen', 'closing', 'new_syn_recv', 'bound_inactive'];
  const socketAddress = s => {
    if (typeof s !== 'string' || s.length > 64) return false;
    const m = /^(?:\[([0-9a-fA-F:.]+(?:%[0-9A-Za-z_.-]{1,32})?)\]|([0-9.]+)):(\d{1,5})$/.exec(s);
    if (!m) return false;
    const port = Number(m[3]);
    if (!Number.isSafeInteger(port) || port > 65535) return false;
    if (m[2] !== undefined) return ipv4(m[2]);
    return m[1].includes(':') && m[1].split('%')[0].length >= 2;
  };
  const processKey = k => record(k) && Object.keys(k).length === 2 && Number.isSafeInteger(k.pid) &&
    k.pid >= 0 && k.pid <= 4294967295 && canonical(k.start_ns, 20);
  function fileId(value) {
    const parts = typeof value === 'string' && /^(0|[1-9]\d{0,19}):(0|[1-9]\d{0,38})$/.exec(value);
    return parts && unsigned(parts[1]) && BigInt(parts[2]) <= 340282366920938463463374607431768211455n;
  }

  // A source can mark a prefix truncated before reaching the NameText byte limit.
  function packageName(value) {
    if (value?.truncated === true && typeof value.hex === 'string' && Object.keys(value).length === 2) {
      return wireText({ hex: value.hex }, 256);
    }
    return wireText(value, 256);
  }

  // The agent never cuts these lists and ctl refuses a cut one: anything else is invalid.
  function observationList(value, max) {
    check(Array.isArray(value) && value.length <= max);
    return value;
  }

  function observationGaps(value) {
    check(record(value) && Object.keys(value).length === observationCauses.length &&
      observationCauses.every(name => Number.isSafeInteger(value[name]) && value[name] >= 0 && value[name] <= 4294967295));
  }

  function activityEndpoint(value) {
    if (!socketAddress(value)) return false;
    const host = value.slice(0, value.lastIndexOf(':'));
    if (value[host.length + 1] === '0') return false;
    if (!host.startsWith('[')) {
      const first = Number(host.split('.')[0]);
      return host !== '0.0.0.0' && (first < 224 || first > 239);
    }
    const [ip, scope] = host.slice(1, -1).split('%');
    if (scope !== undefined && (!/^[1-9]\d{0,9}$/.test(scope) || Number(scope) > 4294967295)) return false;
    if (ip === '::' || /^ff[\da-f]{2}:/.test(ip)) return false;
    // Rust formats mapped IPv4 addresses in dotted decimal, unlike URL.
    if (ip.startsWith('::ffff:') && ipv4(ip.slice(7))) return true;
    if (/^::ffff:[\da-f]{1,4}:[\da-f]{1,4}$/.test(ip)) return false;
    try {
      return new URL(`https://[${ip}]`).hostname === `[${ip}]`;
    } catch { return false; }
  }

  function flowTime(flow) {
    check(record(flow) && Object.keys(flow).every(k => ['process', 'remote', 'started', 'established',
      'closed', 'failed', 'sent', 'received'].includes(k)) && processKey(flow.process) && flow.process.pid > 0 &&
      activityEndpoint(flow.remote) && typeof flow.failed === 'boolean' && unsigned(flow.started) &&
      flow.started !== '0' && BigInt(flow.started) >= BigInt(flow.process.start_ns));
    const established = Object.hasOwn(flow, 'established');
    const closed = Object.hasOwn(flow, 'closed');
    check(established || closed);
    if (established) check(!flow.failed && unsigned(flow.established) && BigInt(flow.established) >= BigInt(flow.started));
    if (closed) check(unsigned(flow.closed) && BigInt(flow.closed) >= BigInt(flow.established ?? flow.started));
    if (Object.hasOwn(flow, 'sent') || Object.hasOwn(flow, 'received')) {
      check(closed && unsigned(flow.sent) && unsigned(flow.received));
    }
    return BigInt(flow.closed ?? flow.established);
  }

  const questionName = name => typeof name === 'string' && name.length <= 253 &&
    name.split('.').every(label => /^[a-z0-9_-]{1,63}$/.test(label) && !label.startsWith('-') && !label.endsWith('-'));

  function datagramTime(packet) {
    check(record(packet) && Object.keys(packet).every(k => ['local', 'remote', 'outbound', 'at', 'bytes', 'query'].includes(k)) &&
      activityEndpoint(packet.local) && activityEndpoint(packet.remote) &&
      packet.local.startsWith('[') === packet.remote.startsWith('[') && typeof packet.outbound === 'boolean' &&
      unsigned(packet.at) && packet.at !== '0' && Number.isSafeInteger(packet.bytes) && packet.bytes >= 0 &&
      packet.bytes <= (packet.local.startsWith('[') ? 65527 : 65507));
    if (Object.hasOwn(packet, 'query')) {
      const name = packet.query;
      check(packet.outbound && packet.remote.endsWith(':53') && questionName(name) && packet.bytes >= 18 + name.length);
    }
    return BigInt(packet.at);
  }

  // Independent of the sampled holders and their observation window.
  function recentActivity(sample, field, time) {
    if (!Object.hasOwn(sample, field)) return undefined;
    const rows = observationList(sample[field], 64);
    let previous;
    for (const row of rows) {
      const at = time(row);
      check(previous === undefined || previous >= at);
      previous = at;
    }
    return rows;
  }

  async function observations() {
    const data = await read('observations');
    const s = data[0];
    check(data.length === 1 && record(s) && Object.keys(s).every(k => ['boot_id', 'observed_ns', 'age_ns',
      'stale', 'incomplete', 'eligible', 'offered', 'processes', 'sockets', 'gaps', 'socket_gaps', 'tcp_flows', 'udp_activity'].includes(k)) &&
      uuid(s.boot_id) && canonical(s.observed_ns, 20) && canonical(s.age_ns, 20) &&
      typeof s.stale === 'boolean' && typeof s.incomplete === 'boolean' &&
      Number.isSafeInteger(s.eligible) && s.eligible >= 0 && s.eligible <= 4294967295 &&
      Number.isSafeInteger(s.offered) && s.offered >= 0 && s.offered <= s.eligible);
    observationGaps(s.gaps);
    observationGaps(s.socket_gaps);
    const processes = observationList(s.processes, 512);
    const sockets = observationList(s.sockets, 4096);
    for (const p of processes) {
      check(record(p) && Object.keys(p).every(k => ['key', 'state', 'cpu_ticks', 'rss_bytes', 'service',
        'executable', 'session_leader', 'net_namespace'].includes(k)) && processKey(p.key) &&
        (p.session_leader === undefined || processKey(p.session_leader)) &&
        (p.net_namespace === undefined || fileId(p.net_namespace)) &&
        typeof p.state === 'string' && p.state.length === 1 &&
        canonical(p.cpu_ticks, 20) && canonical(p.rss_bytes, 20) &&
        (p.service === null || wireText(p.service, 255)));
      const f = p.executable;
      check(f === null || (record(f) && Object.keys(f).every(k =>
        ['id', 'path', 'size_bytes', 'mode', 'mtime_secs', 'package', 'package_checksum'].includes(k)) &&
        fileId(f.id) && wireText(f.path, 512) && (f.package === undefined || packageName(f.package)) &&
        (f.package_checksum === undefined || (typeof f.package_checksum === 'boolean' && f.package !== undefined && nonEmpty(f.package))) &&
        canonical(f.size_bytes, 20) && Number.isSafeInteger(f.mode) && f.mode >= 0 && f.mode <= 4294967295 &&
        typeof f.mtime_secs === 'string' && /^-?(0|[1-9]\d{0,18})$/.test(f.mtime_secs) &&
        BigInt(f.mtime_secs) >= -9223372036854775808n && BigInt(f.mtime_secs) <= 9223372036854775807n));
    }
    for (const so of sockets) {
      const c = so?.connection;
      check(record(so) && Object.keys(so).every(k => ['owner', 'inode', 'connection', 'listening', 'tcp_state'].includes(k)) &&
        processKey(so.owner) && canonical(so.inode, 20) && typeof so.listening === 'boolean' && record(c) &&
        (!Object.hasOwn(so, 'tcp_state') || (c.protocol === 'tcp' && tcpStates.includes(so.tcp_state) &&
          (so.tcp_state === 'listen') === so.listening)) &&
        Object.keys(c).every(k => ['protocol', 'local', 'remote'].includes(k)) &&
        typeof c.protocol === 'string' && /^[a-z][a-z0-9._-]{0,63}$/.test(c.protocol) && socketAddress(c.local) &&
        (c.remote === undefined || socketAddress(c.remote)));
    }
    return {
      boot_id: s.boot_id, observed_ns: s.observed_ns, age_ns: s.age_ns, stale: s.stale,
      incomplete: s.incomplete, eligible: s.eligible, offered: s.offered,
      processes, sockets, gaps: s.gaps, socket_gaps: s.socket_gaps,
      tcp_flows: recentActivity(s, 'tcp_flows', flowTime),
      udp_activity: recentActivity(s, 'udp_activity', datagramTime)
    };
  }

  async function networkImages(scope) {
    const data = await read('network.images');
    const sample = data[0];
    check(data.length === 1 && fields(sample, ['boot_id', 'stale', 'images']) && canonicalUuid(sample.boot_id) && typeof sample.stale === 'boolean');
    if (sample.boot_id !== scope.boot_id) throw failure('stale snapshot');
    const names = new Map(), seen = new Set();
    for (const image of observationList(sample.images, 512)) {
      check(fields(image, ['key', 'id', 'path']) && processKey(image.key) && fileId(image.id) && wireText(image.path, 512));
      const id = `${image.key.pid}@${image.key.start_ns}`;
      check(!seen.has(id));
      seen.add(id);
      if (!sample.stale && typeof image.path === 'string' && image.path.startsWith('/') && image.path.split('/').at(-1)) {
        names.set(`${id}/${image.id}`, text(image.path.split('/').at(-1)));
      }
    }
    return names;
  }

  // The native bridge round-trips NetworkPage and calls valid_for. Keep the
  // document independently bounded, including the previous-page comparison.
  const fields = (obj, keys) => record(obj) && Object.keys(obj).every(k => keys.includes(k) && obj[k] != null);
  const positive = n => unsigned(n) && n !== '0';
  const actorAt = (p, at) => processKey(p) && p.pid > 0 && BigInt(p.start_ns) <= BigInt(at);
  const networkSocket = s => fields(s, ['netns', 'lifetime']) && positive(s.netns) && positive(s.lifetime);
  function peerAddress(endpoint) {
    const host = endpoint.slice(0, endpoint.lastIndexOf(':'));
    if (!host.startsWith('[')) return host;
    const ip = host.slice(1, -1).split('%')[0];
    return ip.startsWith('::ffff:') && ipv4(ip.slice(7)) ? ip.slice(7) : ip;
  }

  function networkEndpoint(endpoint, local = false) {
    if (!socketAddress(endpoint)) return false;
    const wildcard = local && /^(?:0\.0\.0\.0|\[::(?:%([1-9]\d{0,9}))?\]):[1-9]/.exec(endpoint);
    if (wildcard) return !wildcard[1] || u32(Number(wildcard[1]));
    if (!activityEndpoint(endpoint)) return false;
    const host = peerAddress(endpoint);
    return host !== '255.255.255.255' && (!ipv4(host) || activityEndpoint(`${host}:1`));
  }

  function connection(c, scope) {
    check(fields(c, ['protocol', 'direction', 'local', 'remote']) &&
      (c.protocol === 'tcp' || (scope.udp && c.protocol === 'udp')) &&
      [undefined, 'inbound', 'outbound'].includes(c.direction) &&
      (c.local === undefined || networkEndpoint(c.local, true)) && (c.remote === undefined || networkEndpoint(c.remote)) &&
      (!c.local || !c.remote || c.local.startsWith('[') === c.remote.startsWith('[')));
  }

  // Absent means not reported. Only a UDP operation has a peer source.
  function peerSource({ peer_source: source, connection: c }, operation) {
    check(source === undefined || (operation && c.protocol === 'udp' && c.remote && ['message', 'connected_socket'].includes(source)));
  }

  function measurement(t, scope) {
    const keys = ['sent', 'received', 'sent_packets', 'received_packets'];
    check(scope.accounting && fields(t, ['source', ...keys]) && ['syscall', 'socket_counter'].includes(t.source) &&
      keys.some(k => unsigned(t[k])) && keys.every(k => t[k] === undefined || unsigned(t[k])) &&
      ['sent', 'received'].every(k => !positive(t[k]) || t[`${k}_packets`] !== '0'));
  }

  function networkRecord(row, page) {
    const scope = page.coverage;
    check(fields(row, ['boot_id', 'seq', 'fact', 'event', 'executable']) && canonicalUuid(row.boot_id) && positive(row.seq) &&
      (row.event === undefined || (fields(row.event, ['boot_id', 'event_id']) && row.event.boot_id === row.boot_id && unsigned(row.event.event_id))));
    const f = row.fact;
    check(fields(f, ['at', 'wall', 'phase', 'socket', 'connection', 'peer_source', 'process', 'actor', 'cgroup', 'ifindex', 'started', 'errno', 'traffic']) &&
      positive(f.at) && unsigned(f.wall) && (row.boot_id !== page.boot_id || BigInt(f.at) <= BigInt(page.at)) &&
      (f.started === undefined || (positive(f.started) && BigInt(f.started) <= BigInt(f.at))) &&
      (f.socket === undefined || networkSocket(f.socket)) && (f.ifindex === undefined || (u32(f.ifindex) && f.ifindex > 0)) &&
      (f.errno === undefined || (u32(f.errno) && f.errno > 0 && f.errno <= 4095 && ['failed', 'closed'].includes(f.phase))));
    const age = BigInt(page.wall) - BigInt(f.wall);
    check(scope.history_ms ? age >= 0n && age < BigInt(scope.history_ms) * 1000000n : row.boot_id === page.boot_id);
    const { phase, actor, connection: c, traffic: t } = f;
    if (actor === 'unknown') check(f.process === undefined && f.cgroup === undefined && row.executable === undefined);
    else {
      check((f.cgroup === undefined || positive(f.cgroup)) && (row.executable === undefined || fileId(row.executable)));
      if (actor === 'caller') check(actorAt(f.process, f.at) && !['closed', 'established'].includes(phase));
      else check(actor === 'originator' && f.socket && actorAt(f.process, f.started ?? f.at) &&
        ['established', 'closed', 'failed', 'udp_close', 'transfer'].includes(phase));
    }
    connection(c, scope);
    const peer = c.remote && c.direction;
    const bound = c.local && !c.remote && !c.direction;
    if (phase === 'transfer') check(peer && t);
    else if (c.protocol === 'tcp') {
      check((phase === 'listen' && bound && actor === 'caller') ||
        (phase === 'accept' && peer === 'inbound' && actor === 'caller') ||
        (phase === 'attempt' && peer === 'outbound') || (phase === 'closed' && bound) ||
        (['established', 'closed', 'failed'].includes(phase) && peer));
    } else {
      // An unknown peer is absent, never a placeholder, and still needs its socket.
      const operation = (c.remote || f.socket) && c.direction;
      check((['udp_open', 'udp_close'].includes(phase) && f.socket && !c.direction) ||
        (phase === 'udp_bind' && bound && actor === 'caller') ||
        (phase === 'udp_send' && operation === 'outbound') || (phase === 'udp_receive' && operation === 'inbound'));
    }
    peerSource(f, ['udp_send', 'udp_receive'].includes(phase));
    if (t !== undefined) {
      measurement(t, scope);
      if (t.source === 'socket_counter') check(f.socket && ['established', 'failed', 'closed', 'udp_close', 'transfer'].includes(phase));
      else check((phase === 'udp_send' && !t.received && !t.received_packets) ||
        (phase === 'udp_receive' && !t.sent && !t.sent_packets) || (phase === 'transfer' && actor !== 'originator'));
    }
  }

  // Current-scope groups, not interval buckets. An absent caller stays unassigned.
  function networkTotals(p) {
    check(p.coverage.accounting);
    const totals = observationList(p.totals, 64), groups = new Set();
    for (const t of totals) {
      check(fields(t, ['since', 'last', 'netns', 'protocol', 'source', 'process', 'executable', 'sent', 'received', 'incomplete']) &&
        positive(t.since) && t.since === totals[0].since && positive(t.last) &&
        BigInt(t.since) <= BigInt(t.last) && BigInt(t.last) <= BigInt(p.at) && positive(t.netns) &&
        (t.protocol === 'tcp' || (t.protocol === 'udp' && p.coverage.udp)) &&
        (t.source === 'syscall' || (t.source === 'socket_counter' && t.protocol === 'tcp' && t.process === undefined)) &&
        (t.process === undefined || actorAt(t.process, t.last)) &&
        (t.executable === undefined || (t.process && fileId(t.executable) && !t.executable.endsWith(':0'))) &&
        (t.sent !== undefined || t.received !== undefined) && (t.sent === undefined || unsigned(t.sent)) &&
        (t.received === undefined || unsigned(t.received)) && [undefined, true, false].includes(t.incomplete));
      const id = `${t.netns}/${t.protocol}/${t.source}/${t.process?.pid}@${t.process?.start_ns}/${t.executable}`;
      check(!groups.has(id));
      groups.add(id);
    }
  }

  function networkDns(d, now) {
    check(fields(d, ['at', 'local', 'remote', 'netns', 'question', 'qtype', 'answer', 'ttl_s', 'expires', 'requester']) &&
      positive(d.at) && BigInt(d.at) <= now && now - BigInt(d.at) < 300000000000n && questionName(d.question) &&
      networkEndpoint(d.local) && networkEndpoint(d.remote) && d.local.startsWith('[') === d.remote.startsWith('[') &&
      d.remote.endsWith(':53') && u32(d.qtype) && d.qtype > 0 && d.qtype <= 65535 &&
      (d.netns === undefined || positive(d.netns)) && (d.requester === undefined || (d.netns && actorAt(d.requester, d.at))));
    if (d.answer === undefined) return check(d.ttl_s === undefined && d.expires === undefined);
    check(d.netns && typeof d.answer === 'string' && d.answer.length <= 45 && !d.answer.includes('%') &&
      ((d.qtype === 1 && ipv4(d.answer) && networkEndpoint(`${d.answer}:1`)) ||
       (d.qtype === 28 && networkEndpoint(`[${d.answer}]:1`))) &&
      u32(d.ttl_s) && positive(d.expires) && now < BigInt(d.expires) &&
      BigInt(d.expires) - BigInt(d.at) <= BigInt(d.ttl_s) * 1000000000n);
  }

  function networkContext(item, page) {
    const label = v => typeof v === 'string' && v.length > 0 && wireText(v, 256) && !/[\u0000-\u001f\u007f-\u009f]/.test(v);
    check(fields(item, ['peer', 'prefix', 'prefix_len', 'source', 'generation', 'published', 'expires', 'country', 'country_code', 'asn', 'organization']) &&
      page.records.some(r => r.fact.connection.remote && peerAddress(r.fact.connection.remote) === item.peer) &&
      label(item.source) && unsigned(item.generation) && unsigned(item.published) && unsigned(item.expires) &&
      BigInt(item.published) <= BigInt(page.wall) && BigInt(page.wall) < BigInt(item.expires) &&
      (item.country === undefined || label(item.country)) && (item.asn === undefined || (u32(item.asn) && item.asn > 0)) &&
      (item.country_code === undefined || (typeof item.country_code === 'string' && /^[A-Z]{2}$/.test(item.country_code))) &&
      (item.organization === undefined || (item.asn && label(item.organization))) && (item.country || item.country_code || item.asn));
    const v4 = ipv4(item.peer);
    const width = v4 ? 32 : 128;
    check(u32(item.prefix_len) && item.prefix_len <= width && typeof item.prefix === 'string' && item.prefix.length <= 39 &&
      (v4 ? ipv4(item.prefix) : /^[a-f0-9:]+$/.test(item.prefix) && networkEndpoint(`[${item.prefix}]:1`, true)));
    const bits = ip => {
      if (v4) return ip.split('.').reduce((a, part) => a * 256n + BigInt(part), 0n);
      const [head, tail] = ip.split('::');
      const sides = s => s ? s.split(':') : [];
      const a = sides(head), b = sides(tail);
      return [...a, ...Array(8 - a.length - b.length).fill('0'), ...b].reduce((n, h) => n * 65536n + BigInt(`0x${h}`), 0n);
    };
    const shift = BigInt(width - item.prefix_len);
    check((bits(item.peer) >> shift) << shift === bits(item.prefix));
  }

  // Transient patterns from the detector, not records or alerts.
  function networkActivity(p) {
    check(p.coverage.detection);
    const now = BigInt(p.at), groups = new Map();
    let newest = now;
    for (const a of observationList(p.activity, 64)) {
      check(fields(a, ['kind', 'at', 'wall', 'process', 'executable', 'netns', 'protocol', 'peer', 'peer_source', 'started', 'interval_ns', 'samples', 'omitted', 'incomplete']) &&
        positive(a.at) && BigInt(a.at) <= newest && now - BigInt(a.at) < 1800000000000n && unsigned(a.wall) && actorAt(a.process, a.at) &&
        (a.executable === undefined || fileId(a.executable)) && positive(a.netns) && networkEndpoint(a.peer) &&
        (a.protocol === 'tcp' || (a.protocol === 'udp' && p.coverage.udp)) &&
        (a.peer_source === undefined || (a.protocol === 'udp' && ['message', 'connected_socket'].includes(a.peer_source))) &&
        (a.omitted === undefined || unsigned(a.omitted)) && [undefined, true, false].includes(a.incomplete));
      if (a.kind === 'periodic') {
        check(positive(a.started) && BigInt(a.started) < BigInt(a.at) && positive(a.interval_ns) && u32(a.samples) && a.samples > 1);
      } else check(a.kind === 'first_peer' && a.started === undefined && a.interval_ns === undefined && a.samples === undefined);
      newest = BigInt(a.at);
      const id = `${a.process.pid}@${a.process.start_ns}/${a.kind}`;
      const more = `${a.omitted ?? '0'}/${a.incomplete ?? false}`;
      check((groups.get(id) ?? more) === more);
      groups.set(id, more);
    }
  }

  // Keep timing outside the wire object and include the full request in its age.
  const packetWindows = new WeakMap();
  function packetRemaining(window) {
    const clock = packetWindows.get(window);
    if (!clock) return 0;
    return clock.ms - Math.ceil(Math.max(0, performance.now() - clock.tick, Date.now() - clock.start));
  }

  function networkPackets(p, start, tick) {
    const checks = p.coverage.checks.filter(c => c.name === 'network_packets');
    check(checks.length <= 1);
    const state = checks[0]?.state, w = p.packets;
    if (w === undefined) return check(!['live', 'degraded'].includes(state));
    const losses = ['kernel_dropped', 'rejected', 'omitted'];
    check(p.coverage.enabled && !p.coverage.paused && fields(w, ['since', 'checked', 'partial', 'peers', ...losses]) &&
      positive(w.since) && positive(w.checked) && BigInt(w.since) <= BigInt(w.checked) && BigInt(w.checked) <= BigInt(p.at) &&
      typeof w.partial === 'boolean' && losses.every(k => unsigned(w[k])) &&
      state === (w.partial || losses.some(k => positive(w[k])) ? 'degraded' : 'live'));
    const windowLeft = BigInt(w.since) + 60000000000n - BigInt(p.at);
    const checkLeft = BigInt(w.checked) + 5000000000n - BigInt(p.at);
    check(windowLeft > 0n && checkLeft > 0n);
    const groups = new Set(), byte = n => u32(n) && n <= 255;
    for (const row of observationList(w.peers, 64)) {
      check(fields(row, ['peer', 'ifindex', 'protocol', 'direction', 'icmp', 'count']) && positive(row.count) &&
        typeof row.peer === 'string' && row.peer.length <= 39 && u32(row.ifindex) && row.ifindex > 0 && row.ifindex <= 2147483647 &&
        ['inbound', 'outbound'].includes(row.direction) && byte(row.protocol) &&
        ![0, 43, 44, 59, 60, 135, 139, 140, 255].includes(row.protocol) && (row.protocol !== 17 || p.coverage.udp));
      const v4 = ipv4(row.peer), first = Number(row.peer.split('.')[0]);
      check(v4 ? first > 0 && first < 224 : /^[0-9a-f:]+$/.test(row.peer) && networkEndpoint(`[${row.peer}]:1`));
      check(row.direction === 'outbound' || !(v4 ? first === 127 : row.peer === '::1'));
      if (row.protocol === 1 || row.protocol === 58) {
        check((row.protocol === 1) === v4 && Array.isArray(row.icmp) && row.icmp.length === 2 && row.icmp.every(byte));
      } else check(row.icmp === undefined);
      const id = `${row.peer}/${row.ifindex}/${row.direction}/${row.protocol}/${row.icmp}`;
      check(!groups.has(id));
      groups.add(id);
    }
    packetWindows.set(w, { start, tick, ms: Number((windowLeft < checkLeft ? windowLeft : checkLeft) / 1000000n) });
  }

  async function network(args = {}, status, previous) {
    if (!fields(args, ['before', 'limit']) || (Object.hasOwn(args, 'before') && !positive(args.before)) ||
        (Object.hasOwn(args, 'limit') && !(u32(args.limit) && args.limit >= 1 && args.limit <= 64)) ||
        args.before !== previous?.next_before) throw failure('invalid desktop request');
    const start = Date.now(), tick = performance.now();
    const data = await read('network.list', args);
    const p = data[0];
    check(data.length === 1 && fields(p, ['boot_id', 'at', 'wall', 'generation', 'next_before', 'records', 'traffic', 'totals', 'dns', 'context', 'activity', 'packets', 'coverage', 'gaps']) &&
      canonicalUuid(p.boot_id) && positive(p.at) && unsigned(p.wall) && unsigned(p.generation));
    if (p.boot_id !== status?.boot_id) throw failure('stale snapshot');
    const c = p.coverage, gaps = p.gaps;
    const flags = ['enabled', 'udp', 'dns', 'accounting', 'detection', 'paused'];
    check(fields(c, [...flags, 'history_ms', 'checks']) && flags.every(k => typeof c[k] === 'boolean') &&
      u32(c.history_ms) && c.history_ms <= 604800000 && (!c.dns || c.udp) &&
      (c.enabled || !(c.udp || c.accounting || c.detection || c.history_ms)) &&
      observationList(c.checks, 16).every(row => fields(row, ['name', 'state', 'reason', 'required', 'last_success_age_s']) && coverageCheck(row)) &&
      fields(gaps, ['cursor_lost', 'tracking', 'ring', 'invalid', 'queue', 'history', 'traffic', 'dns', 'store', 'activity']) &&
      typeof gaps.cursor_lost === 'boolean' && Object.keys(gaps).every(k => k === 'cursor_lost' || unsigned(gaps[k])));
    const rows = observationList(p.records, args.limit ?? 64);
    const traffic = observationList(p.traffic, 64), dns = observationList(p.dns, 64);
    check((c.enabled && !c.paused) || !(rows.length || traffic.length || dns.length || p.totals !== undefined || p.context !== undefined || p.activity !== undefined));
    check(p.next_before === undefined || (positive(p.next_before) && rows.length && !gaps.cursor_lost &&
      (c.history_ms || p.next_before === rows.at(-1)?.seq) && (!args.before || BigInt(p.next_before) < BigInt(args.before))));
    if (gaps.cursor_lost) throw failure('network cursor lost');
    if (previous && (p.generation !== previous.generation || p.boot_id !== previous.boot_id || BigInt(p.at) < BigInt(previous.at) ||
        [...flags, 'history_ms'].some(k => c[k] !== previous.coverage[k]))) throw failure('network scope changed');
    const last = new Map((previous?.records ?? []).map(r => [r.boot_id, BigInt(r.seq)]));
    for (const row of rows) {
      networkRecord(row, p);
      check((!last.has(row.boot_id) || BigInt(row.seq) < last.get(row.boot_id)) &&
        (!args.before || c.history_ms || BigInt(row.seq) < BigInt(args.before)));
      last.set(row.boot_id, BigInt(row.seq));
    }
    for (const b of traffic) {
      check(fields(b, ['start', 'end', 'socket', 'connection', 'peer_source', 'process', 'executable', 'traffic']) &&
        unsigned(b.start) && positive(b.end) && BigInt(b.start) < BigInt(b.end) && BigInt(b.end) <= BigInt(p.at) &&
        (b.socket === undefined || networkSocket(b.socket)) && (b.process === undefined || actorAt(b.process, b.end)) &&
        (b.executable === undefined || (b.process && fileId(b.executable))));
      connection(b.connection, c);
      measurement(b.traffic, c);
      peerSource(b, b.traffic.source === 'syscall');
      check((b.connection.remote || (b.connection.protocol === 'udp' && b.connection.direction && b.socket && b.traffic.source === 'syscall')) &&
        (b.traffic.source === 'syscall' || (b.socket && !b.process)));
    }
    if (p.totals !== undefined) networkTotals(p);
    for (const d of dns) {
      check(c.dns);
      networkDns(d, BigInt(p.at));
    }
    if (p.context !== undefined) for (const item of observationList(p.context, 64)) networkContext(item, p);
    if (p.activity !== undefined) networkActivity(p);
    networkPackets(p, start, tick);
    return p;
  }

  // The recorded result of the last `syte-ctl update check`, not a
  // live check: the page never fetches releases or installs anything.
  const semver = x => typeof x === 'string' && /^(0|[1-9]\d{0,18})\.(0|[1-9]\d{0,18})\.(0|[1-9]\d{0,18})$/.test(x);
  const updateErrors = ['update download failed', 'update installation failed; check installed version and service state'];
  async function updateStatus() {
    const data = await read('update.status');
    const s = data[0];
    check(data.length === 1 && record(s) && Object.keys(s).length === 7 && semver(s.current_version) &&
      (s.latest_version === null || semver(s.latest_version)) && typeof s.verified === 'boolean' &&
      typeof s.update_available === 'boolean' && ['stable', 'beta'].includes(s.channel) &&
      (s.checked_at === null || (typeof s.checked_at === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s.checked_at))) &&
      (s.error === null || (typeof s.error === 'string' && s.error.length > 0 && wireText(s.error, 512) &&
        !/[\u0000-\u001f\u007f-\u009f]/.test(s.error))) &&
      s.verified === (s.latest_version !== null) && (!s.verified || s.checked_at !== null) &&
      (!s.update_available || s.verified));
    if (s.error === null) return s;
    const error = updateErrors.find(reason => reason === s.error) ?? 'update failed; details unavailable';
    return { ...s, error };
  }

  // Acknowledgement (docs/architecture/DESKTOP-ACK.md). The page only asks;
  // native code re-reads, confirms, authenticates and commits, then reports
  // the generation and one state name. No token or result data reaches here.
  const ackProgress = ['checking', 'confirming', 'authorizing', 'committing'];
  const ackOutcomes = ['acknowledged', 'cancelled', 'denied', 'unavailable', 'refused', 'stale', 'rejected', 'unknown'];
  const ackListeners = new Map();
  let ackGen = 0;
  let probing = null;

  function postAck(message) {
    try {
      window.webkit.messageHandlers.ack.postMessage(JSON.stringify(message));
      return true;
    } catch {
      return false;
    }
  }

  window.ackReply = (gen, state) => {
    if (gen === '0') {
      if (probing && ['available', 'missing', 'busy'].includes(state)) probing.done(state);
      return;
    }
    const listener = ackListeners.get(gen);
    if (!listener || ![...ackProgress, ...ackOutcomes].includes(state)) return;
    if (ackOutcomes.includes(state)) ackListeners.delete(gen);
    listener(state);
  };

  // 'available', 'missing' (no helper owned by root), 'busy' or 'absent' (no native channel).
  function ackSupport() {
    if (!window.webkit?.messageHandlers?.ack) return Promise.resolve('absent');
    if (probing) return probing.promise;
    let done;
    const promise = new Promise(resolve => { done = resolve; });
    const timer = setTimeout(() => probing?.done('missing'), 6000);
    probing = { promise, done: state => { clearTimeout(timer); probing = null; done(state); } };
    if (!postAck({ op: 'probe' })) probing.done('absent');
    return promise;
  }

  // Never retried. cancel() asks native code to stop before Commit; it may
  // still report a later state. detach() also ignores every later state.
  function acknowledge(id, cursor, onState) {
    const gen = String(++ackGen);
    ackListeners.set(gen, onState);
    if (!postAck({ op: 'start', gen: ackGen, id, cursor })) {
      ackListeners.delete(gen);
      queueMicrotask(() => onState('unavailable'));
    }
    const cancel = () => ackListeners.has(gen) && postAck({ op: 'cancel', gen: Number(gen) });
    return { cancel, detach: () => { cancel(); ackListeners.delete(gen); } };
  }

  return Object.freeze({ status, sameRun, confirmRun, alerts, alertId, show, processes, actions, allowlist, rules, config, observations, network, networkImages, packetRemaining, cites, citations, incidents, peerAddress, updateStatus, recordScopes, items, text, processKey, ackSupport, acknowledge });
})();
