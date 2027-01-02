// Browser-only `observations` replies in the ctl wire contract: Connection with
// local/remote socket addresses and both gap groups. Isolated only; load after
// ../fixture.js in one script hash. Never include in the product build.
document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case') || '';
  if (!scenario.startsWith('obs-')) return;
  const activity = scenario.startsWith('obs-activity');
  const legacy = scenario === 'obs-activity-missing';
  const inactive = scenario === 'obs-activity-off';
  const split = scenario.startsWith('obs-udp-') ? scenario.slice('obs-udp-'.length) : null;
  const dns = scenario.startsWith('obs-dns-') ? scenario.slice('obs-dns-'.length) : null;
  const tracking = scenario.startsWith('obs-flows-') ? scenario.slice('obs-flows-'.length) : null;
  const cutChecks = dns === 'cut' || tracking === 'cut';
  const cut = scenario === 'obs-activity-truncated';
  const limited = scenario === 'obs-ip-limited';
  const absent = scenario === 'obs-ip-absent';
  const pastLoss = scenario === 'obs-ip-detached-loss';
  const detached = scenario === 'obs-ip-detached' || pastLoss;
  const loss = scenario === 'obs-ip-loss';
  const impossible = scenario === 'obs-ip-impossible';
  const dates = loss || impossible || scenario === 'obs-ip-dates';
  const conflict = ['obs-ip-conflict', 'obs-ip-invalid-built', 'obs-ip-duplicate-built'].includes(scenario);
  const duplicate = scenario === 'obs-ip-duplicate';
  const truncated = scenario === 'obs-ip-truncated';
  const mixedGeneration = scenario === 'obs-udp-generation-conflict';
  const duplicateGeneration = scenario === 'obs-udp-generation-duplicate';
  const udpGeneration = scenario === 'obs-udp-generation' || mixedGeneration || duplicateGeneration;
  const states = [
    ['established', 'Established'], ['syn_sent', 'SYN sent'], ['syn_recv', 'SYN received'],
    ['fin_wait1', 'FIN wait 1'], ['fin_wait2', 'FIN wait 2'], ['time_wait', 'Time wait'], ['close', 'Closed'],
    ['close_wait', 'Close wait'], ['last_ack', 'Last ACK'], ['listen', 'Listening'], ['closing', 'Closing'],
    ['new_syn_recv', 'New SYN received'], ['bound_inactive', 'Bound inactive']
  ];

  const boot = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
  const otherBoot = '12345678-1234-1234-1234-123456789abc';
  const gaps = () => ({ missing: 0, denied: 0, failed: 0, stale: 0, limited: 0, malformed: 0, unmatched: 0, other_namespace: 0 });
  const names = ['relay', 'indexer', 'session', 'archive', 'worker', 'notifier', 'preview', 'monitor'];
  const modes = [0o755, 0o775, 0o757, 0o4755, 0o2750, 0o1755, 0o4555, 0o700];
  let calls = 0;
  let corrupt;

  function sample() {
    const processes = Array.from({ length: 42 }, (_, i) => {
      const n = i % names.length;
      return {
        key: { pid: 501 + i, start_ns: String(i + 1) },
        state: 'S', service: n === 2 ? null : `${names[n]}.service`,
        cpu_ticks: String(381 + i * 147), rss_bytes: String(4000 * (i + 1)),
        executable: {
          id: `2049:${2304 + n}`, path: `/opt/example/bin/${names[n]}`,
          size_bytes: String(9007199254740992n + BigInt(n)), mode: 0o100000 | modes[n],
          mtime_secs: n ? String(1768000000 - 43201 * n) : '-1'
        }
      };
    });
    const sockets = processes.map(({ key }, i) => {
      // As the sampler: a TCP listener has no peer; UDP without a peer counts as listening.
      const tcp = i % 2 === 0;
      const listener = tcp && i % 4 === 0;
      const peer = !listener && (i % 3 === 0 || i === 7 || i === 14);
      const v6 = i % 3 === 1 && i !== 4;
      const local = i === 4 ? '192.0.2.5:8080' : v6 ? `[2001:db8::5]:${8080 + i}` : `192.0.2.5:${8080 + i}`;
      const remote = !peer ? null : v6 ? `[2001:db8::a]:${i === 7 ? 0 : 443 + i}` : `203.0.113.${10 + i}:${443 + i}`;
      const connection = { protocol: tcp ? 'tcp' : 'udp', local, ...(remote ? { remote } : {}) };
      return { owner: key, inode: String(i === 4 ? 41 : 41 + i), connection, listening: tcp ? listener : !peer };
    });
    const data = {
      boot_id: boot, observed_ns: '9007199254750000', age_ns: '1200000000',
      stale: false, incomplete: false, eligible: 42, offered: 42, processes, sockets,
      gaps: gaps(), socket_gaps: gaps()
    };
    switch (scenario) {
      case 'obs-empty':
      case 'obs-gap-empty':
        data.processes = []; data.sockets = []; data.eligible = 0; data.offered = 0;
        if (scenario === 'obs-gap-empty') { data.incomplete = true; data.gaps.denied = 3; data.gaps.missing = 1; }
        break;
      case 'obs-activity-off':
        data.tcp_flows = [];
        break;
      case 'obs-activity':
      case 'obs-activity-truncated': {
        const process = { pid: 501, start_ns: '9007199254740993' };
        const flow = { process, remote: '[2001:db8::b]:443', started: '9007199254740994', failed: false };
        data.tcp_flows = [
          { ...flow, established: '9007199254740995', closed: '9007199254740999', sent: '18446744073709551615', received: '0' },
          { ...flow, remote: '192.0.2.6:443', closed: '9007199254740998' },
          { ...flow, remote: '192.0.2.7:443', closed: '9007199254740997', failed: true },
          { ...flow, remote: '192.0.2.8:443', established: '9007199254740996' }
        ];
        data.udp_activity = [
          { local: '192.0.2.5:42000', remote: '203.0.113.7:53', outbound: true, at: '9007199254740994', bytes: 64, query: 'example.com' },
          { local: '[2001:db8::1]:2354', remote: '[2001:db8::2]:5432', outbound: false, at: '9007199254740993', bytes: 0 }
        ];
        if (cut) {
          data.sockets = [];
          data.stale = true;
          data.incomplete = true;
        }
        corrupt?.(data);
        break;
      }
      case 'obs-tcp-states':
        sockets.length = 17;
        states.forEach(([state], i) => {
          const socket = sockets[i];
          socket.inode = String(100 + i);
          socket.tcp_state = state;
          socket.listening = state === 'listen';
          socket.connection = { protocol: 'tcp', local: `192.0.2.5:${8080 + i}` };
          if (!socket.listening && state !== 'bound_inactive') socket.connection.remote = '203.0.113.7:443';
        });
        corrupt?.(sockets);
        break;
      case 'obs-context':
        processes[0].key.start_ns = '9007199254740994';
        processes[1].key.start_ns = '9007199254740993';
        processes[0].session_leader = processes[1].key;
        processes[0].net_namespace = '4:9007199254740995';
        processes[0].executable.package = 'example-relay';
        processes[1].executable.package = { str: '<indexer>', truncated: true };
        processes[2].executable.package = { hex: 'ff', truncated: true };
        Object.assign(processes[3].executable, { package: 'example-archive', package_checksum: true });
        Object.assign(processes[4].executable, { package: 'example-worker', package_checksum: false });
        corrupt?.(processes[0]);
        break;
      case 'obs-context-missing':
        processes[1].net_namespace = '4:123';
        processes[2].session_leader = processes[0].key;
        break;
      case 'obs-key':
        processes[0].key.start_ns = '9007199254740993';
        processes[1].key.pid = 1501; processes[1].key.start_ns = '9007199254740993';
        processes[2].key.pid = 501; processes[2].key.start_ns = '90071992547409930';
        processes[3].service = '501@9007199254740993.service';
        break;
      case 'obs-dashboard':
        data.incomplete = true;
        data.socket_gaps.unmatched = 5;
        processes[4].executable = processes[0].executable;
        for (const i of [8, 16]) {
          sockets[i].listening = false;
          sockets[i].tcp_state = 'established';
          sockets[i].connection.remote = '203.0.113.7:443';
          sockets[i].connection.local = `192.0.2.5:${8080 + i}`;
        }
        break;
      case 'obs-socket-gap':
        data.incomplete = true; data.socket_gaps.denied = 1; data.sockets = [];
        break;
      case 'obs-file-gap':
        data.incomplete = true; for (const p of processes) p.executable = null;
        break;
      case 'obs-reused':
        processes[0].key = { pid: 501, start_ns: '9007199254740992' };
        processes[0].net_namespace = '4:123';
        processes[0].session_leader = processes[0].key;
        processes[0].executable.package = 'example-relay';
        processes[0].executable.package_checksum = true;
        sockets[0].owner = { pid: 501, start_ns: '9007199254740993' };
        break;
      case 'obs-truncated':
        data.incomplete = true;
        data.processes = { items: processes.slice(0, 5), truncated: true };
        data.sockets = { items: sockets.slice(0, 6), truncated: true };
        break;
      case 'obs-partial':
        data.incomplete = true; processes[0].executable = null;
        Object.assign(data.gaps, { missing: 2, denied: 1, failed: 1, stale: 1 });
        Object.assign(data.socket_gaps, { limited: 1, malformed: 2, unmatched: 5, other_namespace: 3 });
        break;
      case 'obs-incomplete':
        data.incomplete = true;
        break;
      case 'obs-aggregate':
        data.eligible = 512; data.offered = 42; data.incomplete = true;
        break;
      case 'obs-stale':
        data.stale = true; data.age_ns = '12000000000';
        break;
      case 'obs-boot':
        data.boot_id = otherBoot;
        break;
      case 'obs-malformed':
        data.sockets = {};
        break;
      case 'obs-long':
        processes[0].service = '<test> 東京 ' + 'segment'.repeat(16) + '.service';
        processes[0].executable.path = { str: `/opt/<test>/東京/${'segment'.repeat(32)}`, truncated: true };
        processes[1].executable.path = { hex: '2f6fffc3' };
        processes[1].executable.mtime_secs = '-9223372036854775808';
        break;
      default: break;
    }
    return data;
  }
  if (scenario === 'obs-missing') {
    const { observations, ...shell } = window.Desktop;
    window.Desktop = Object.freeze(shell);
    return;
  }
  // Processes screen gets the same exact key so View process can select it.
  const processReads = new Set();
  const inject = reply => {
    const result = reply.ok && reply.data?.[0];
    if (split && result?.pipeline) {
      const add = (key, value) => result.pipeline.push({ name: `network.udp.${key}`, value: String(value) });
      add('dropped', split === 'saturated' ? '18446744073709551615' : 3);
      if (split !== 'legacy') {
        add('kernel_dropped', split === 'saturated' ? '18446744073709551614' : 1);
        add('recheck_discarded', 2);
        add('other_discarded', split === 'mismatch' ? 1 : 0);
        add('stats_failed', 4);
        if (split === 'duplicate') add('kernel_dropped', 1);
        if (split === 'stats') add('stats_failed', 4);
        if (split === 'cut') result.pipeline = { items: result.pipeline, truncated: true };
      }
    }
    if (activity && !legacy && result?.pipeline) {
      result.pipeline.push({ name: 'sensor.process.tcp.available', value: '1' },
        { name: 'sensor.process.tcp.missed', value: '0' }, { name: 'sensor.process.tcp.lost', value: '9007199254740993' },
        { name: 'sensor.process.tcp.invalid', value: '1' }, { name: 'network.udp.active', value: inactive ? '0' : '1' },
        { name: 'network.dns.enabled', value: inactive ? '0' : '1' },
        { name: 'network.udp.dropped', value: '3' }, { name: 'network.udp.invalid', value: '0' });
      if (!inactive) result.pipeline.push({ name: 'network.udp.pauses', value: '2' });
      if (cut) result.pipeline = { items: result.pipeline, truncated: true };
    }
    if (udpGeneration && result?.pipeline) {
      // Keep identical, valid drop arithmetic in all three publication cases.
      const reloads = result.pipeline.find(row => row.name === 'config.reloads');
      if (duplicateGeneration) result.pipeline.push({ ...reloads });
      const generation = mixedGeneration ? String(BigInt(reloads.value) - 1n) : reloads.value;
      const running = { udp_monitor: true, dns_queries: false, scan_downloads: false, watch_user_persistence: false };
      result.pipeline.push({ name: 'network.udp.active', value: '1' }, { name: 'network.udp.pauses', value: '1' });
      result.coverage = { generation, requested: { ...running }, running, delivery: null, last_scan: null,
        checks: [{ name: 'udp_monitor', state: 'degraded', reason: 'loss_since_start', required: false }] };
    }
    if ((inactive || dns || tracking) && result?.pipeline) {
      const active = ['live', 'disabled', 'cut', 'duplicate', 'restart'].includes(dns);
      const enabled = active && dns !== 'disabled' && dns !== 'restart';
      if (dns || tracking) {
        for (const [name, value] of Object.entries({
          'network.udp.active': Number(active), 'network.dns.enabled': Number(enabled),
          'network.udp.dropped': 0, 'network.udp.invalid': 0, 'network.udp.pauses': active ? 0 : 1,
          'sensor.process.tcp.available': 1, 'sensor.process.tcp.failed': 7, 'sensor.process.tcp.lost': 0,
          'sensor.process.tcp.missed': 0, 'sensor.process.tcp.invalid': 0
        })) result.pipeline.push({ name, value: String(value) });
      }
      if (dns === 'legacy') delete result.coverage;
      else {
        const running = { udp_monitor: !inactive && !tracking, dns_queries: enabled || dns === 'paused',
          scan_downloads: false, watch_user_persistence: false };
        const check = (name, state, reason) => ({ name, state, reason, required: false });
        const off = name => check(name, 'off', 'not_requested');
        const paused = name => check(name, 'paused', 'capture_suspended');
        const checks = [
          !running.udp_monitor ? off('udp_monitor') : active ? check('udp_monitor', 'live', 'capture_active') : paused('udp_monitor'),
          dns === 'paused' ? paused('dns_queries') : dns === 'restart' ? check('dns_queries', 'restart_required', 'still_off') :
            enabled ? check('dns_queries', 'live', 'questions_enabled') : off('dns_queries'),
          off('scan_downloads'), off('watch_user_persistence')
        ];
        if (dns === 'duplicate') checks.push(off('dns_queries'));
        result.pipeline.push({ name: 'sensor.process.built_in', value: '1' });
        if (tracking !== 'degraded') Object.assign(result.sensors[0], { sent: '23', dropped: '0' });
        const tcp = { name: 'tcp_flows', state: 'live', reason: 'attached', required: true };
        if (tracking === 'degraded') Object.assign(tcp, { state: 'degraded', reason: 'loss_since_start' });
        if (tracking === 'unavailable') Object.assign(tcp, { state: 'unavailable', reason: 'sensor_stopped' });
        if (tracking !== 'missing') checks.push(tcp);
        if (tracking === 'duplicate') checks.push({ ...tcp });
        result.coverage = { generation: result.pipeline.find(row => row.name === 'config.reloads').value,
          requested: { ...running, dns_queries: running.dns_queries || dns === 'restart' }, running,
          checks: cutChecks ? { items: checks, truncated: true } : checks, delivery: null, last_scan: null };
      }
    }
    if (scenario.startsWith('obs-ip-') && result?.pipeline && scenario !== 'obs-ip-missing') {
      const content = [{ name: 'ioc.sha256', value: '42' }];
      if (scenario !== 'obs-ip-incomplete') content.push({ name: 'ioc.ip', value: scenario === 'obs-ip-zero' ? '0' : '7' });
      result.rule_health = {
        homes_dropped: '0', homes_unresolved: '0', home_read_failures: '0', evaluations_exhausted: '0', content
      };
      if (limited) {
        content.push({ name: 'ioc.local_skipped', value: '2' });
        result.pipeline = result.pipeline.filter(row => !row.name.startsWith('sensor.process.'));
        result.pipeline.push({ name: 'sensor.process.built_in', value: '0' });
      } else {
        result.pipeline.push({ name: 'sensor.process.connect.attached', value: detached || absent ? '0' : '1' });
        const built = value => result.pipeline.push({ name: 'sensor.process.built_in', value });
        if (absent || scenario === 'obs-ip-conflict') built('0');
        if (scenario === 'obs-ip-invalid-built') built('2');
        if (scenario === 'obs-ip-duplicate-built') { built('1'); built('1'); }
      }
      if (dates || detached || absent || duplicate || truncated || scenario === 'obs-ip-loaded') {
        const quality = [
          { name: 'ioc.ip.local.lists', value: impossible ? '5' : '7' },
          { name: 'ioc.ip.local.stale', value: dates ? '3' : '0' },
          { name: 'ioc.ip.local.future', value: dates ? '2' : '0' },
          { name: duplicate ? 'ioc.ip.local.stale' : 'ioc.ip.local.undated', value: dates ? '1' : '0' }
        ];
        result.rule_health.ip_quality = quality;
        result.pipeline.push(
          { name: 'sensor.process.connect.lost.ring', value: loss || pastLoss ? '9007199254740993' : '0' },
          { name: 'sensor.process.connect.lost.unreadable', value: loss ? '5' : '0' },
          { name: 'sensor.process.connect.records.malformed', value: loss || duplicate ? '6' : '0' },
          { name: 'queue.evicted', value: loss ? '7' : '0' },
          { name: duplicate ? 'sensor.process.connect.lost.ring' : 'queue.refused', value: loss ? '8' : '0' });
        if (duplicate) {
          content.push({ name: 'ioc.ip', value: '0' });
          result.pipeline.push({ name: 'sensor.process.connect.attached', value: '0' });
        }
        if (truncated) {
          result.rule_health.content = { items: content, truncated: true };
          result.rule_health.ip_quality = { items: quality, truncated: true };
          result.pipeline = { items: result.pipeline, truncated: true };
        }
      }
    }
    if (scenario === 'obs-ip-off' && result?.configured_mode) {
      result.configured_mode = 'off';
      if (result.effective_mode) result.effective_mode = 'off';
    }
    const body = processReads.delete(reply?.id) && result;
    if (body?.processes && Array.isArray(body.processes) && !body.processes.some(p => p?.key?.pid === 501 && p.key.start_ns === '9007199254740993')) {
      body.processes = [{ key: { pid: 501, start_ns: '9007199254740993' }, parent: null,
        name: 'relay', exe: '/opt/example/bin/relay', uid: '1000', tty: null, has_tty: false,
        observed_ns: '9007199254740000' }, ...body.processes];
    }
    return reply;
  };
  const receive = window.agentReply;
  window.agentReply = reply => receive(inject(reply));
  const bridge = window.webkit.messageHandlers.agent;
  const post = bridge.postMessage;
  bridge.postMessage = message => {
    const request = JSON.parse(message);
    if (limited && request.op === 'config.show') {
      return window.agentReply({ id: request.id, ok: false, data: [], error: 'Permission denied on the agent socket' });
    }
    if (request.op === 'processes') processReads.add(request.id);
    if (request.op !== 'observations') return post.call(bridge, message);
    calls++;
    if (scenario === 'obs-slow') return setTimeout(() => window.agentReply({ id: request.id, ok: true, data: [sample()], error: null }), 1500);
    if (scenario === 'obs-denied') return window.agentReply({ id: request.id, ok: false, data: [], error: 'Permission denied on the agent socket' });
    if (scenario === 'obs-retry' && calls === 1) return window.agentReply({ id: request.id, ok: false, data: [], error: 'Agent is busy' });
    return window.agentReply({ id: request.id, ok: true, data: [JSON.parse(JSON.stringify(sample()))], error: null });
  };
  window.checkObservations = async () => {
    const query = selector => document.querySelector(selector);
    const assert = (ok, message) => { if (!ok) throw new Error(message); };
    const rows = () => document.querySelectorAll('.obs-record').length;
    const inspect = () => query('.obs-detail')?.textContent || '';
    const fact = name => [...document.querySelectorAll('.obs-detail dt')].find(dt => dt.textContent === name)?.nextElementSibling.textContent;
    const network = Boolean(query('.obs-network'));
    if (udpGeneration) {
      assert(network && query('.obs-recent'), 'Missing Network controls');
      query('.obs-recent').click();
      query('.obs-activity-filters button:last-child').click();
      const report = query('#overlay[open] .obs-activity [role="status"]');
      const has = text => report.textContent.includes(text);
      assert(has('Stale status') === mixedGeneration && has(mixedGeneration ? 'UDP: unknown' : 'UDP: degraded') &&
        has(mixedGeneration ? 'dropped: unknown' : 'dropped: 3'), 'Wrong UDP publication or aggregate');
      const unknown = mixedGeneration || duplicateGeneration;
      const sources = unknown ? 'unknown' : 'kernel: 1 · address recheck discards: 2 · other discards: 0';
      assert(has(`Drop sources — ${sources}`) && has(`Failed stats reads: ${unknown ? 'unknown' : 4} (not packets)`),
        `Wrong UDP source generation: ${report.textContent}`);
      query('#close').click();
      return true;
    }
    const filter = name => [...document.querySelectorAll('.obs-chips button')].find(b => b.textContent === name).click();
    const search = value => {
      const input = query('.obs-bar input');
      input.value = value;
      input.dispatchEvent(new Event('input'));
    };
    const link = () => query('.obs-detail .shell-link');
    const summary = query('.obs-coverage summary')?.textContent || '';
    const coverageText = query('.obs-coverage')?.textContent || '';
    const destination = query('.obs-destination');
    const recent = query('.obs-recent');
    if (!network) assert(!destination && !recent, 'Network controls leaked into Files');
    if (split) {
      assert(network && recent, 'Missing Network controls');
      recent.click();
      const panel = query('#overlay[open] .obs-activity');
      const has = text => panel.textContent.includes(text);
      assert(!has('Drop sources') && !has('Failed stats reads'), 'UDP losses on TCP panel');
      const udp = query('.obs-activity-filters button:last-child');
      udp.click();
      const total = split === 'cut' ? 'unknown' : split === 'saturated' ? '18446744073709551615' : '3';
      assert(has(`dropped: ${total}`) && panel.scrollWidth <= panel.clientWidth + 1, 'Lost UDP total or clipped sources');
      if (split === 'legacy') assert(!has('Drop sources') && !has('Failed stats reads'), 'Invented historical loss cause');
      else {
        const kernel = split === 'saturated' ? '18446744073709551614' : '1';
        const sources = ['cut', 'duplicate', 'mismatch'].includes(split) ? 'unknown' :
          `kernel: ${kernel} · address recheck discards: 2 · other discards: 0`;
        assert(has(`Drop sources — ${sources}`) && has(`Failed stats reads: ${split === 'cut' || split === 'stats' ? 'unknown' : 4} (not packets)`),
          'Inconsistent UDP loss attribution');
        const now = Date.now;
        try {
          Date.now = () => now() + 60000;
          udp.click();
          assert(has('Stale status') && has('Drop sources — unknown') && has('Failed stats reads: unknown'), 'Expired UDP evidence');
        } finally { Date.now = now; }
      }
      query('#close').click();
      return true;
    }
    if (dns || tracking) {
      assert(network && rows() === 42 && recent && destination, 'Missing Network controls');
      const before = calls;
      recent.click();
      const panel = query('#overlay[open] .obs-activity');
      const has = text => panel.textContent.includes(text);
      const warning = panel.querySelector('.shell-warning');
      assert(has('Failed connections observed since startup: 7 (not sensor loss)') &&
        has('Gaps since startup — missed: 0 · lost: 0 · invalid: 0') && !panel.querySelector('small.shell-warning') &&
        (cutChecks ? warning?.textContent === 'Coverage checks truncated' : !warning), 'TCP outcomes counted as sensor loss');
      const state = cutChecks || tracking === 'missing' || tracking === 'duplicate' ? 'unknown' :
        tracking === 'degraded' || tracking === 'unavailable' ? tracking : 'available';
      assert(has(`TCP tracking: ${state}`), `Ignored TCP coverage in favor of gauge: ${panel.textContent}`);
      if (tracking) {
        query('#close').click();
        assert(calls === before && rows() === 42, 'Tracking evidence changed socket holders');
        return true;
      }
      const udp = query('.obs-activity-filters button:last-child');
      udp.click();
      const expected = {
        live: 'active · DNS questions: enabled', disabled: 'active · DNS questions: disabled',
        paused: 'paused · DNS questions: paused', legacy: 'inactive · DNS questions: unknown',
        restart: 'active · DNS questions: restart required', cut: 'unknown · DNS questions: unknown',
        duplicate: 'active · DNS questions: unknown'
      };
      assert(expected[dns] && has(`UDP: ${expected[dns]}`), `Wrong DNS state: ${panel.textContent}`);
      assert(has('DNS questions: disabled') === (dns === 'disabled') && has('Coverage checks truncated') === (dns === 'cut'),
        'Inferred a DNS preference from capture gauges');
      if (dns === 'paused') assert(has('dropped: 0') && has('pauses: 1') && has('DNS · Requested: on · Running: on'),
        'Paused worker inferred zero gaps or disabled settings');
      if (dns === 'restart') assert(has('DNS · Requested: on · Running: off'), 'Lost restart-only change');
      if (dns === 'legacy') assert(!has('Requested:'), 'Inferred policy from legacy gauges');
      const now = Date.now;
      try {
        Date.now = () => now() + 60000;
        udp.click();
        assert(has('Stale status') && has('UDP: unknown · DNS questions: unknown') && !has('Requested:'), 'Expired monitor status');
      } finally { Date.now = now; }
      query('#close').click();
      assert(rows() === 42 && calls === before, 'Monitor status changed the holder sample');
      return true;
    }
    if (activity) {
      assert(network && rows() === (cut ? 0 : 42) && recent && destination, 'Activity replaced holders or IP coverage');
      if (cut) assert(summary.includes('Stale sample · Partial sample') && !summary.includes('Partial socket coverage'),
        'Unknown sample limits attributed to socket holders');
      const before = calls;
      recent.click();
      const panel = query('#overlay[open] .obs-activity');
      const [tcp, udp] = document.querySelectorAll('.obs-activity-filters button');
      const entries = () => [...panel.querySelectorAll('li')].map(row => row.textContent);
      const has = text => panel.textContent.includes(text);
      function checkExact(...values) {
        const rows = [...panel.querySelectorAll('li')];
        assert(rows.every(row => row.querySelector('details:not([open]) > summary')), 'Missing collapsed details');
        const details = rows[0].querySelector('details');
        const toggle = details.querySelector('summary');
        assert(!rows[0].innerText.includes('900719925474099'), 'Raw times shown by default');
        toggle.click();
        assert(details.open && details.textContent.includes('ns since boot') && values.every(value => details.textContent.includes(value)),
          'Exact details unavailable');
        toggle.click();
        assert(!details.open, 'Exact values did not collapse');
      }
      assert(panel?.tabIndex === 0 && tcp.getAttribute('aria-pressed') === 'true' && has('Separate from socket holders'), 'Inaccessible activity');
      assert(has(`TCP tracking: ${cut || legacy ? 'unknown' : 'available'}`), 'Wrong TCP tracking status');
      if (legacy || inactive) {
        assert(!entries().length && has(inactive ? 'No entries in this snapshot' : 'List not reported'), 'Missing vs empty flows');
      } else {
        const flows = entries();
        checkExact('501@9007199254740993', 'Started 9007199254740994', 'Established 9007199254740995',
          'Closed 9007199254740999', 'Bytes sent: 18446744073709551615 · Received: 0');
        const visible = [...panel.querySelectorAll('li')].map(row => row.innerText);
        assert(visible[0].includes('Started 104d 5h 59m 59s after boot') && visible[0].includes('Setup 1 ns · Start to close 5 ns') &&
          visible[0].includes('Sent: ≈16 EiB · Received: 0 B') && !visible[0].includes('18446744073709551615'), 'Unreadable TCP timing or sizes');
        assert(!visible[1].includes('Setup') && visible[1].includes('Start to close 4 ns') && visible[1].includes('Sent: unknown') &&
          visible[3].includes('Setup 2 ns') && !visible[3].includes('Start to close'), 'Inferred unobserved duration or byte count');
        assert(flows.length === 4 && flows[0].includes('Established then closed') && flows[0].includes('[2001:db8::b]:443') &&
          flows[0].includes('501@9007199254740993') && flows[0].includes('Started 9007199254740994') &&
          flows[0].includes('Established 9007199254740995') && flows[0].includes('Closed 9007199254740999') &&
          flows[0].includes('Bytes sent: 18446744073709551615 · Received: 0'), 'Lost lifetime, times or byte precision');
        assert(!panel.querySelector('button, a') && !has('relay.service') && has('not wire totals'), 'Traffic attributed to holder');
        assert(flows[1].includes('Closed · establishment unknown') && flows[1].includes('Bytes sent: unknown') &&
          flows[2].includes('Failed') && flows.filter(row => row.includes('Failed')).length === 1 && flows[3].includes('Closed unknown') &&
          flows[3].includes('Establishment observed · no close observed') && has('A close can be missed'),
          'Inferred outcome or byte totals');
        if (cut) assert(has('Stale sample') && has('Partial sample') && has('Status counters truncated') && has('lost: unknown'), 'Unmarked gaps');
        else assert(has('lost: 9007199254740993'), 'Lost TCP gap precision');
      }
      udp.click();
      assert(udp.getAttribute('aria-pressed') === 'true' && tcp.getAttribute('aria-pressed') === 'false' && !has('Connector') &&
        has('opt-in') && has('no process attribution'), 'Mixed TCP and UDP evidence');
      if (legacy || inactive) {
        assert(has('List not reported') && has(inactive ? 'UDP: inactive · DNS questions: disabled' : 'UDP: unknown · DNS questions: unknown'),
          'Inferred UDP or DNS support from sockets');
      } else {
        const packets = entries();
        checkExact('At 9007199254740994 · Payload: 64 B');
        assert(panel.querySelector('li').innerText.includes('104d 5h 59m 59s after boot · Payload: 64 B'), 'Unreadable UDP timing or size');
        assert(packets.length === 2 && packets[0].includes('Observed outgoing') && packets[0].includes('Local 192.0.2.5:42000') &&
          packets[0].includes('Remote 203.0.113.7:53') && packets[0].includes('At 9007199254740994 · Payload: 64 B') &&
          packets[0].includes('DNS question: example.com') && packets[1].includes('Observed incoming') && packets[1].includes('Payload: 0 B') &&
          !packets[1].includes('DNS question'), 'Incorrect UDP observations');
        assert(cut ? has('UDP: unknown · DNS questions: unknown') && has('dropped: unknown') :
          has('UDP: active · DNS questions: enabled') && has('dropped: 3') && has('pauses: 2'), 'Incorrect UDP coverage');
      }
      const now = Date.now;
      try {
        Date.now = () => now() + 60001;
        tcp.click();
        assert(has('Stale status') && has('TCP tracking: unknown'), 'Expired status treated as current');
      } finally { Date.now = now; }
      query('#close').click();
      assert(calls === before && rows() === (cut ? 0 : 42), 'Filters made another read or changed holders');
      if (scenario !== 'obs-activity') return;
      try {
        for (const change of [
          s => { s.tcp_flows = { items: s.tcp_flows, truncated: true }; },
          s => { s.udp_activity = { items: s.udp_activity, truncated: true }; },
          s => { s.tcp_flows = Array(65).fill(s.tcp_flows[0]); },
          s => { s.udp_activity = Array(65).fill(s.udp_activity[0]); },
          s => { s.tcp_flows[0].sent = 1; }, s => { s.tcp_flows[0].received = '00'; },
          s => { s.tcp_flows[0].failed = true; }, s => { s.udp_activity.reverse(); },
          s => { s.udp_activity[0].query = '<img src=x>'; },
          s => { s.udp_activity[0].query = { str: 'example.com', truncated: true }; },
          s => { s.udp_activity[0].query = 'example.com.'; }, s => { s.udp_activity[0].payload = 'raw'; }
        ]) {
          corrupt = change;
          const error = await window.Agent.observations().catch(e => e);
          assert(error.title === 'Invalid response', `Accepted invalid activity: ${change}`);
        }
        corrupt = s => {
          delete s.tcp_flows;
          s.udp_activity = Array.from({ length: 64 }, (_, i) => ({ ...s.udp_activity[1], at: String(64 - i) }));
          s.udp_activity[0].bytes = 1536;
        };
        await window.Desktop.refresh();
        await new Promise(requestAnimationFrame);
        assert(!panel.isConnected && recent !== query('.obs-recent'), 'Refresh retained old activity');
        query('.obs-recent').click();
        assert(query('.obs-activity').textContent.includes('List not reported'), 'Old flows survived replacement');
        query('.obs-activity-filters button:last-child').click();
        const fresh = document.querySelectorAll('.obs-activity li');
        assert(fresh[0].innerText.includes('64 ns after boot · Payload: 1.5 KiB') &&
          fresh[0].querySelector('details').textContent.includes('At 64 · Payload: 1536 B'), 'Lost fractional payload precision');
        assert(fresh.length === 64 && fresh[0].textContent.includes('At 64 ·') && fresh[63].textContent.includes('At 1 ·') &&
          !query('.obs-activity').textContent.includes('example.com'), 'Wrong replacement window');
        query('#close').click();
      } finally { corrupt = undefined; }
    } else if (scenario.startsWith('obs-ip-')) {
      assert(network && rows() === 42 && destination, 'Destination status must not replace the sample');
      const zero = scenario === 'obs-ip-zero';
      const missing = scenario === 'obs-ip-missing';
      const off = scenario === 'obs-ip-off';
      const unknown = missing || duplicate || truncated;
      const count = unknown || scenario === 'obs-ip-incomplete' ? 'not reported' : zero ? '0 loaded' : '7 loaded';
      const sensor = unknown || conflict ? 'not reported' : limited || absent ? 'not built in' : detached ? 'not attached' : 'attached';
      assert(destination.textContent.includes(`IP indicators: ${count} · TCP hook: ${sensor}`), destination.textContent);
      assert(destination.textContent.includes('Global mode: off') === off, 'Wrong mode');
      const details = limited || dates || pastLoss || duplicate || truncated;
      assert(destination.textContent.includes('Check details') === details, 'Wrong visible coverage warning');
      assert(destination.classList.contains('obs-warning') === (zero || detached || off || absent || details), 'Wrong coverage warning');
      const now = Date.now;
      try {
        if (limited) Date.now = () => now() + 60001;
        destination.click();
      } finally {
        Date.now = now;
      }
      const notes = query('#overlay[open] #overlay-body')?.textContent || '';
      assert(destination.textContent.includes('Last snapshot') && notes.includes('Refresh to check'), 'Unclear snapshot age');
      assert(notes.includes('Stale status snapshot') === limited, 'Status age not checked on open');
      assert(notes.includes('global mode unknown') === limited, 'Wrong configuration availability');
      assert(notes.includes('lacks the process sensor') === (limited || absent), 'Missing sensor confused with unknown status');
      if (limited) assert(notes.includes('lists skipped: 2') && notes.includes('all list types') && notes.includes('agent log'), 'Missing skipped lists');
      assert(notes.includes('sampled socket holders') && notes.includes('outbound connection attempts') &&
        notes.includes('including refused attempts') && notes.includes('inbound TCP accepts') &&
        notes.includes('A listener alone is not a match'), 'Missing source distinction');
      assert(notes.includes('Status counters truncated') === truncated, 'Wrong counter truncation');
      if (impossible || duplicate || missing || truncated) {
        assert(notes.includes('Local IP list dates: not reported') && !notes.includes('Date concerns:') &&
          !notes.includes('Older than 30 UTC days:') && !notes.includes('Future date:') &&
          !notes.includes('Missing or unusable date:'), 'Incomplete or impossible dates treated as valid');
      } else if (dates) {
        assert(notes.includes('Local IP lists loaded: 7') && notes.includes('Older than 30 UTC days: 3') &&
          notes.includes('Future date: 2') && notes.includes('Missing or unusable date: 1') &&
          notes.includes('do not establish trust or expire lists'), 'Missing advisory dates');
      }
      if (loss) {
        assert(notes.includes('TCP attempt gaps since agent startup — Ring loss: 9007199254740993 · Unreadable: 5 · Malformed: 6') &&
          notes.includes('Shared queue losses since agent startup (all event types) — Evicted: 7 · Refused: 8'), 'Wrong loss scope or counts');
      } else if (pastLoss) {
        assert(notes.includes('TCP attempt gaps since agent startup — Ring loss: 9007199254740993'), 'Detached hook lost historical counts');
      } else if (duplicate || missing || truncated) {
        assert(notes.includes('Ring loss: not reported') && notes.includes('Refused: not reported') &&
          !notes.includes('0 recorded') && !notes.includes('None reported'), 'Unknown counters treated as zero');
        if (duplicate) assert(notes.includes('Malformed: 6') && !notes.includes('Unreadable:'), 'Mixed counters mishandled');
      } else if (scenario === 'obs-ip-loaded' || detached || absent) {
        assert(notes.includes('Date concerns: 0 recorded') && notes.includes('TCP attempt gaps since agent startup — 0 recorded') &&
          notes.includes('all event types) — 0 recorded'), 'Complete zero counters not distinguished');
        assert(notes.includes('Zero gaps do not mean that attempts were observed'), 'Zero losses imply observation');
      } else if (limited) {
        assert(notes.includes('Current destination coverage unknown') && !notes.includes('0 recorded') &&
          !notes.includes('None reported'), 'Stale status treated as current');
      }
      assert(notes.includes('effective mode of LNX-C2-0001') && notes.includes('does not block'), 'Rule activation overstated');
      assert(notes.includes('*.ioc.txt') === zero && notes.includes('reload the agent') === zero, 'Wrong list guidance');
      assert(notes.includes('Without the TCP hook') === detached, 'Wrong sensor guidance');
      query('#close').click();
    } else if (scenario === 'obs-tcp-states') {
      assert(network && rows() === 17, 'Mixed state sample unavailable');
      for (const [i, [, label]] of states.entries()) {
        search(`${501 + i}@${1 + i}`);
        const row = query('.obs-record .obs-extra')?.textContent;
        assert(rows() === 1 && row.startsWith(label) && fact('State') === label, `Wrong sampled state: ${label}`);
        if (i === 0) assert(row.includes('203.0.113.7:443') && fact('Peer') === '203.0.113.7:443', 'State hid peer');
      }
      search('515@15');
      assert(fact('State') === 'Unknown' && query('.obs-record .obs-extra').textContent.startsWith('Unknown') &&
        fact('Peer') === '203.0.113.24:457', 'Inferred TCP state from peer');
      search('516@16');
      assert(fact('State') === 'Not applicable (UDP)' && !query('.obs-record').textContent.includes('Unknown'), 'Implied TCP state on UDP');
      search('FIN wait 1');
      assert(rows() === 1 && fact('State') === 'FIN wait 1', 'Human state search');
      search('new_syn_recv');
      assert(rows() === 1 && fact('State') === 'New SYN received', 'Wire state search');
      search('');
      filter('Established'); assert(rows() === 1 && fact('State') === 'Established', 'Established filter');
      filter('Pending (SYN)'); assert(rows() === 3 && fact('State') === 'SYN sent', 'Pending filter');
      filter('TCP listeners'); assert(rows() === 2 && fact('State') === 'Listening', 'Legacy and current listeners');
      try {
        for (const change of [
          s => { s[0].tcp_state = 'connected'; },
          s => { s[0].tcp_state = 'listen'; },
          s => { s[9].tcp_state = 'established'; },
          s => { s[15].tcp_state = 'established'; }
        ]) {
          corrupt = change;
          const error = await window.Agent.observations().catch(e => e);
          assert(error.title === 'Invalid response', `Accepted malformed TCP state: ${change}`);
        }
      } finally {
        corrupt = undefined;
      }
    } else if (scenario === 'obs-context') {
      search('501@9007199254740994');
      assert(rows() === 1 && fact('Session leader') === '502@9007199254740993' &&
        fact('Network namespace') === '4:9007199254740995' && fact('Package') === 'example-relay', 'Lost process context');
      assert(inspect().includes('host dpkg path owner, not proof of integrity or trust') &&
        inspect().includes('does not establish ownership of the running executable or files inside a container'), 'Overstated package evidence');
      assert(fact('dpkg checksum') === 'Unknown', 'Inferred checksum from package name');
      assert(inspect().includes('not a login identity'), 'Implied login identity');
      if (network) assert(inspect().includes('holder') && inspect().includes('does not prove where'), 'Implied socket origin');
      search('502@9007199254740993');
      assert(rows() === 1 && fact('Package') === '<indexer> … (truncated)' && !query('.obs-detail indexer'), 'Unsafe package text');
      search('503@3');
      assert(fact('Package') === 'hex: ff … (truncated)' && coverageText.includes('Package name truncated'), 'Missing truncation');
      if (network) assert(!summary.includes('Partial'), 'Truncated package name changed socket coverage');
      search('504@4');
      assert(fact('dpkg checksum') === 'Matches' && inspect().includes('does not establish trust'), 'Overstated checksum match');
      search('505@5');
      assert(fact('dpkg checksum') === 'Differs' && inspect().includes('alone does not show malware'), 'Lost checksum difference');
      try {
        for (const change of [
          p => { p.session_leader = { pid: 1, start_ns: '18446744073709551616' }; },
          p => { p.session_leader = { ...p.key, extra: true }; },
          p => { p.net_namespace = '4:340282366920938463463374607431768211456'; },
          p => { p.net_namespace = '04:123'; },
          p => { p.executable.package = 'é'.repeat(129); },
          p => { p.executable.package_checksum = 'false'; },
          p => { p.executable.package_checksum = null; },
          p => { p.executable.package_checksum = 0; },
          p => { delete p.executable.package; p.executable.package_checksum = false; },
          p => { p.executable.package = ''; p.executable.package_checksum = true; },
          p => { delete p.executable.package; p.executable.extra = true; },
          p => { delete p.net_namespace; p.extra = true; }
        ]) {
          corrupt = change;
          const error = await window.Agent.observations().catch(e => e);
          assert(error.title === 'Invalid response', `Accepted malformed context: ${change}`);
        }
      } finally {
        corrupt = undefined;
      }
    } else if (scenario === 'obs-context-missing') {
      search('501@1');
      assert(fact('dpkg checksum') === 'Unknown', 'Inferred checksum without package');
      assert(rows() === 1 && fact('Package') === 'Not reported' && !inspect().includes('path owner') &&
        fact('Session leader') === 'Not reported' && fact('Network namespace') === 'Not reported', 'Inferred missing context');
      search('502@2');
      assert(fact('Network namespace') === '4:123' && fact('Session leader') === 'Not reported', 'Namespace alone');
      search('503@3');
      assert(fact('Session leader') === '501@1' && fact('Network namespace') === 'Not reported', 'Leader alone');
    } else if (scenario === 'obs-key' || scenario === 'obs-expire') {
      const original = window.Desktop;
      const now = Date.now;
      const calls = [];
      window.Desktop = Object.freeze({ ...original, go: (...args) => calls.push(args) });
      try {
        const open = link();
        if (scenario === 'obs-expire') {
          Date.now = () => now() + 60000;
          open.click();
          assert(!calls.length && !link() && inspect().includes('Stale sample'), 'Expired navigation');
          assert(document.activeElement === query('.obs-detail h2'), 'Lost focus on expiry');
        } else {
          search('501@900719925474099');
          assert(!rows(), 'Partial start matched');
          open.click();
          assert(!calls.length, 'Detached selection navigated');
          search(' 501@9007199254740993 ');
          assert(rows() === 1 && inspect().includes('relay.service'), 'Matched PID suffix, start prefix or service');
          link().click();
          const [route, target] = calls[0] || [];
          assert(calls.length === 1 && route === 'processes' && target.pid === 501 &&
            target.start_ns === '9007199254740993' && target.boot_id === boot &&
            Object.keys(target).length === 3, 'Wrong process selection');
        }
      } finally {
        window.Desktop = original;
        Date.now = now;
      }
    } else if (scenario === 'obs-socket-gap' || scenario === 'obs-file-gap') {
      const sockets = scenario === 'obs-socket-gap';
      const affected = network === sockets;
      const expected = sockets ? 'Partial socket coverage' : 'Partial executable coverage';
      assert(summary.includes(affected ? expected : 'Other sample limitations'), 'Wrong coverage label: ' + summary);
      assert(rows() === (affected ? 0 : 42), 'Wrong records');
      assert(coverageText.includes(sockets ? 'Access denied: 1' : 'Without executable metadata: 42'), 'Missing gap');
      assert(query('.obs-page').textContent.includes('Coverage is uncertain') === affected, 'Wrong empty state');
    } else if (scenario === 'obs-stale' || scenario === 'obs-boot') {
      assert(!link(), 'Stale or cross-boot process link');
      if (scenario === 'obs-stale') {
        assert(rows() === 42 && summary.includes('Stale'), 'Unmarked stale rows');
        if (network) {
          destination.click();
          assert(query('#overlay-body').textContent.includes('Last status snapshot'), 'Stale sample aged fresh status');
          query('#close').click();
        }
      } else assert(!rows() && query('.obs-page').textContent.includes('Boot changed'), 'Cross-boot records');
    } else if (scenario === 'obs-reused') {
      assert(fact('dpkg checksum') === 'Unknown', 'Borrowed checksum across process lifetimes');
      assert(network && inspect().includes('9007199254740993') && !inspect().includes('relay.service') &&
        !inspect().includes('example-relay') && !inspect().includes('4:123') && !inspect().includes('501@'), 'Wrong lifetime joined');
    } else if (scenario === 'obs-incomplete') {
      assert(rows() === 42 && query('.obs-coverage summary').getAttribute('aria-label') === 'Partial sample' &&
        coverageText.includes('cause is unknown') && coverageText.includes('recent network activity'), 'Unexplained limits misattributed');
    } else if (scenario === 'obs-aggregate') {
      assert(coverageText.includes('42 offered of 512 eligible'), 'Missing offered/eligible: ' + coverageText);
      assert(summary.includes('Partial'), 'Aggregate incompleteness must be partial: ' + summary);
    } else if (scenario === 'obs-empty') {
      if (network) assert(destination?.textContent.includes('IP indicators: not reported'), 'Empty sockets do not imply zero IPs');
      assert(rows() === 0 && summary.includes('Sample details') && coverageText.includes('0 offered of 0 eligible') &&
        !query('.obs-page').textContent.includes('Coverage is uncertain'), 'Empty sample ' + summary);
    } else if (scenario === 'obs-gap-empty') {
      assert(coverageText.includes('Missing: 1') && coverageText.includes('Access denied: 3'), 'Missing gap counters: ' + coverageText);
      assert(rows() === 0 && query('.obs-page').textContent.includes('No records returned'), 'Empty gap page');
    } else if (scenario === 'obs-partial') {
      assert(network ? rows() === 42 : rows() === 41, 'Wrong partial records ' + rows());
      assert(coverageText.includes('Process or field gaps') && coverageText.includes('Access denied: 1') &&
        coverageText.includes('Limit reached: 1') && coverageText.includes('Unmatched: 5') &&
        coverageText.includes('Other namespace: 3'), coverageText);
      assert(coverageText.split('Socket gaps').length === 2, 'Socket gaps listed more than once');
    } else if (scenario === 'obs-full' || scenario === 'obs-long') {
      assert(rows() === 42, 'Expected 42 observations ' + rows());
      if (network) {
        filter('TCP'); assert(rows() === 21, 'TCP ' + rows());
        filter('UDP'); assert(rows() === 21, 'UDP ' + rows());
        filter('TCP listeners'); assert(rows() === 11 && fact('State') === 'Listening', 'TCP listeners only ' + rows());
        filter('Established'); assert(!rows(), 'Inferred established state');
        filter('Pending (SYN)'); assert(!rows(), 'Inferred pending state');
        filter('With peer'); assert(rows() === 12, 'Expected peers ' + rows());
        filter('All');
        if (scenario !== 'obs-long') {
          search('[2001:db8::a]:0');
          assert(rows() === 1 && inspect().includes('Process 508'), 'Zero peer port lost ' + rows());
          search('192.0.2.5:8080');
          assert(rows() === 2, 'Shared endpoint ' + rows());
        }
      } else {
        filter('Group writable'); assert(rows() === 6, 'Group writable ' + rows());
        filter('Other writable'); assert(rows() === 5, 'Other writable ' + rows());
        filter('Set-ID'); assert(rows() === 15, 'Set-ID ' + rows());
        filter('All');
        search('501@1');
        assert(rows() === 1 && inspect().includes('1969-12-31 23:59:59 UTC'), 'Signed mtime ' + rows());
        if (scenario === 'obs-long') {
          search('502@2');
          assert(rows() === 1 && inspect().includes('-9223372036854775808 s since epoch') &&
            inspect().includes('hex: 2f6fffc3'), 'Long values ' + inspect().slice(0, 200));
        }
      }
      search('no-such-record');
      assert(!rows() && query('.obs-detail').hidden && !query('.obs-detail button'), 'Stale inspector');
      query('.obs-list > button').click();
      assert(rows() === 42 && document.activeElement === query('.obs-bar input'), 'Reset and focus ' + rows());
    } else {
      throw new Error('Use an automated case from the observations README');
    }
  };
});
