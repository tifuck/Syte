// Browser-only `observations` replies in the ctl wire contract: Connection with
// local/remote socket addresses and both gap groups. Isolated only; load after
// ../fixture.js in one script hash. Never include in the product build.
document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case') || '';
  if (!scenario.startsWith('obs-')) return;
  const limited = scenario === 'obs-ip-limited';

  const boot = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
  const otherBoot = '12345678-1234-1234-1234-123456789abc';
  const gaps = () => ({ missing: 0, denied: 0, failed: 0, stale: 0, limited: 0, malformed: 0, unmatched: 0, other_namespace: 0 });
  const names = ['relay', 'indexer', 'session', 'archive', 'worker', 'notifier', 'preview', 'monitor'];
  const modes = [0o755, 0o775, 0o757, 0o4755, 0o2750, 0o1755, 0o4555, 0o700];
  let calls = 0;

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
      case 'obs-key':
        processes[0].key.start_ns = '9007199254740993';
        processes[1].key.pid = 1501; processes[1].key.start_ns = '9007199254740993';
        processes[2].key.pid = 501; processes[2].key.start_ns = '90071992547409930';
        processes[3].service = '501@9007199254740993.service';
        break;
      case 'obs-socket-gap':
        data.incomplete = true; data.socket_gaps.denied = 1; data.sockets = [];
        break;
      case 'obs-file-gap':
        data.incomplete = true; for (const p of processes) p.executable = null;
        break;
      case 'obs-reused':
        processes[0].key = { pid: 501, start_ns: '9007199254740992' };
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
      } else result.pipeline.push({ name: 'sensor.process.connect.attached', value: scenario === 'obs-ip-detached' ? '0' : '1' });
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
    const network = Boolean(query('.obs-network'));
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
    if (!network) assert(!destination, 'Destination coverage leaked into Files');
    if (scenario.startsWith('obs-ip-')) {
      assert(network && rows() === 42 && destination, 'Destination status must not replace the sample');
      const zero = scenario === 'obs-ip-zero';
      const missing = scenario === 'obs-ip-missing';
      const detached = scenario === 'obs-ip-detached';
      const off = scenario === 'obs-ip-off';
      const count = missing || scenario === 'obs-ip-incomplete' ? 'not reported' : zero ? '0 loaded' : '7 loaded';
      const sensor = missing ? 'not reported' : limited ? 'not built in' : detached ? 'not attached' : 'attached';
      assert(destination.textContent.includes(`IP indicators: ${count} · TCP hook: ${sensor}`), destination.textContent);
      assert(destination.textContent.includes('Global mode: off') === off, 'Wrong mode');
      assert(destination.classList.contains('obs-warning') === (zero || detached || off || limited), 'Wrong coverage warning');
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
      assert(notes.includes('lacks the process sensor') === limited, 'Missing sensor confused with unknown status');
      if (limited) assert(notes.includes('lists skipped: 2') && notes.includes('all list types') && notes.includes('agent log'), 'Missing skipped lists');
      assert(notes.includes('sampled socket holders') && notes.includes('outbound connection attempts'), 'Missing source distinction');
      assert(notes.includes('effective mode of LNX-C2-0001') && notes.includes('does not block'), 'Rule activation overstated');
      assert(notes.includes('*.ioc.txt') === zero && notes.includes('reload the agent') === zero, 'Wrong list guidance');
      assert(notes.includes('Without the TCP hook') === detached, 'Wrong sensor guidance');
      query('#close').click();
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
      assert(summary.includes(affected ? 'Partial' : 'Other sample limitations'), 'Wrong coverage label: ' + summary);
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
      assert(network && inspect().includes('9007199254740993') && !inspect().includes('relay.service'), 'Wrong lifetime joined');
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
        filter('TCP listeners'); assert(rows() === 11, 'TCP listeners only ' + rows());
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
