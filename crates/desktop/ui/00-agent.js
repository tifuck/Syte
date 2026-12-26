// ctl --json: snapshots are bodies, alert operations return protocol lines.
window.Agent = (() => {
  'use strict';
  const pending = new Map();
  let nextId = 1;
  const limit = 100;
  const record = x => x !== null && typeof x === 'object' && !Array.isArray(x);
  const uuid = x => typeof x === 'string' && /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(x);
  const decimal = x => typeof x === 'string' && /^\d{1,20}$/.test(x) && BigInt(x) <= 18446744073709551615n;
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
      [/not found|missing/, 'Not found', 'The requested record or local component could not be found.'],
      [/disconnect|stopped|connection refused|offline|unreachable|not running|no socket/, 'Disconnected', 'Check that the local agent is running and its control socket is available.'],
      [/incompatible|version|unsupported|does not support|protocol/, 'Incompatible response', 'Check that the agent, CLI and desktop versions match.'],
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

  async function status() {
    const data = await read('status');
    const s = data[0];
    check(data.length === 1 && uuid(s?.host_id) && uuid(s.boot_id) && decimal(s.uptime_ns) &&
      Number.isSafeInteger(s.schema_version) && s.schema_version > 0 && text(s.agent_version) !== 'Unavailable');
    // One reason per required probe plus up to five pipeline failures.
    const problems = s.health_problems;
    check(problems === undefined || (Array.isArray(problems) && problems.length <= 128 + 5 &&
      problems.every(reason => typeof reason === 'string' && reason.length > 0)));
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
    if (body.boot_id !== status?.boot_id || items(status.pipeline).some(row =>
      row.name === 'config.reloads' && row.value !== body.generation)) throw failure('stale snapshot');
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

  function alertRecord(line) {
    const body = line?.body;
    const event = body?.alert;
    const payload = event?.payload;
    const ns = payload?.evidence?.last_seen ?? event?.ts_wall;
    check(line?.type === 'alert' && typeof body?.cursor === 'string' && /^[!-~]{1,128}$/.test(body.cursor) &&
      event?.kind === 'alert.raise' &&
      uuid(event.boot_id) && decimal(event.event_id) && decimal(ns) && record(payload) &&
      typeof payload.severity === 'string' && record(payload.evidence));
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

  async function alerts(previous) {
    // ctl lists changes oldest first. Look past full activity-only pages, but
    // never advance the opaque cursor on a failed, malformed or repeated page.
    const deadline = performance.now() + 1500;
    const rows = [];
    let cursor = previous?.cursor;
    const seen = new Set([cursor]);
    let partial = false;
    let newerError = null;
    for (let page = 0; page < 4; page++) {
      try {
        const lines = await read('alerts.list', { limit, since: cursor });
        check(lines.length <= limit);
        const batch = lines.map(alertRecord);
        for (const row of batch) {
          check(!seen.has(row.body.cursor));
          seen.add(row.body.cursor);
        }
        rows.push(...batch);
        cursor = batch.at(-1)?.body.cursor ?? cursor;
        partial = batch.length === limit;
        if (!partial || batch.some(a => !a.activity) || performance.now() >= deadline) break;
      } catch (error) {
        if (cursor === undefined) throw error;
        partial = true;
        newerError = error;
        break;
      }
    }
    const latest = new Map();
    for (const row of [...rows.reverse(), ...(previous?.allAlerts ?? [])]) {
      if (!latest.has(row.id)) latest.set(row.id, row);
    }
    // Keep change order, but spend the history budget on alerts before activity.
    const history = [...latest.values()];
    let slots = 2 * limit - history.filter(a => !a.activity).length;
    const allAlerts = history.filter(a => !a.activity || slots-- > 0).slice(0, 2 * limit);
    const truncated = Boolean(previous?.truncated) || latest.size > allAlerts.length;
    return { allAlerts, cursor, truncated, partial, newerError };
  }

  async function show(id) {
    const [boot, event] = typeof id === 'string' ? id.split('/') : [];
    check(uuid(boot) && decimal(event) && id === `${boot}/${event}`);
    const lines = await read('alerts.show', { id });
    const alert = alertRecord(lines[0]);
    const events = lines.slice(1);
    check(alert.id === id && events.length <= 32 && events.every(line => line?.type === 'event' && record(line.body)));
    return { alert, events };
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
  const unsigned = s => decimal(s) && (s === '0' || !s.startsWith('0'));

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

  async function observations() {
    const data = await read('observations');
    const s = data[0];
    check(data.length === 1 && record(s) && Object.keys(s).length === 11 &&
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
      processes, sockets, gaps: s.gaps, socket_gaps: s.socket_gaps
    };
  }

  // The recorded result of the last `syte-ctl update check`, not a
  // live check: the page never fetches releases or installs anything.
  const semver = x => typeof x === 'string' && /^(0|[1-9]\d{0,18})\.(0|[1-9]\d{0,18})\.(0|[1-9]\d{0,18})$/.test(x);
  async function updateStatus() {
    const data = await read('update.status');
    const s = data[0];
    check(data.length === 1 && record(s) && Object.keys(s).length === 7 && semver(s.current_version) &&
      (s.latest_version === null || semver(s.latest_version)) && typeof s.verified === 'boolean' &&
      typeof s.update_available === 'boolean' && ['stable', 'beta'].includes(s.channel) &&
      (s.checked_at === null || (typeof s.checked_at === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s.checked_at))) &&
      (s.error === null || (typeof s.error === 'string' && s.error.length > 0 && s.error.length <= 512)) &&
      (s.verified || s.latest_version === null) && (!s.update_available || (s.verified && s.checked_at !== null)));
    return s;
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

  return Object.freeze({ status, alerts, show, processes, actions, allowlist, rules, config, observations, updateStatus, recordScopes, items, text, processKey, ackSupport, acknowledge });
})();
