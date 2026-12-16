// Isolated view inputs, not a native bridge or a live sample.
document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  if (!scenario?.startsWith('obs-')) return;
  const gaps = () => ({ missing: 0, denied: 0, failed: 0, stale: 0, limited: 0, malformed: 0, unmatched: 0, other_namespace: 0 });
  const names = ['relay', 'indexer', 'session', 'archive', 'worker', 'notifier', 'preview', 'monitor'];
  const modes = [0o755, 0o775, 0o757, 0o4755, 0o2750, 0o1755, 0o4644, 0o700];
  let reads = 0;

  function sample() {
    const processes = Array.from({ length: 16 }, (_, i) => {
      const n = i % names.length;
      return {
        key: { pid: 501 + i, start_ns: String(i + 1) },
        service: n === 2 ? null : `${names[n]}.service`,
        cpu_ticks: String(381 + i * 147), rss_bytes: String(4000 * (i + 1)),
        executable: {
          id: `2049:${2304 + n}`, path: `/opt/example/bin/${names[n]}`,
          size_bytes: String(9007199254740992n + BigInt(n)), mode: 0o100000 | modes[n],
          mtime_secs: n ? String(1768000000 - 43201 * n) : '-1'
        }
      };
    });
    const sockets = processes.map(({ key }, i) => {
      const peer = i % 4 >= 2 && i !== 14;
      const v6 = i % 3 === 1;
      return {
        owner: key, protocol: i % 2 ? 'udp' : 'tcp',
        local_ip: i === 4 ? '192.0.2.5' : v6 ? '2001:db8::5' : '192.0.2.5',
        local_port: i === 4 ? 8080 : 8080 + i, listening: i % 4 < 2,
        remote_ip: !peer ? null : v6 ? '2001:db8::a' : `203.0.113.${10 + i}`,
        remote_port: !peer ? null : i === 7 ? 0 : 443 + i
      };
    });
    const data = {
      boot_id: '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0', observed_ns: '9007199254750000',
      stale: false, incomplete: false, processes, sockets, gaps: gaps(), socket_gaps: gaps()
    };
    switch (scenario) {
      case 'obs-empty':
      case 'obs-gap-empty':
        data.processes = [];
        data.sockets = [];
        if (scenario === 'obs-gap-empty') data.gaps.denied = 3;
        break;
      case 'obs-key':
        processes[0].key.start_ns = '9007199254740993';
        processes[0].key.extra = 'not-part-of-selection';
        processes[1].key.pid = 1501;
        processes[1].key.start_ns = '9007199254740993';
        processes[2].key.pid = 501;
        processes[2].key.start_ns = '90071992547409930';
        processes[3].service = '501@9007199254740993.service';
        break;
      case 'obs-socket-gap':
        data.incomplete = true;
        data.socket_gaps.denied = 1;
        data.sockets = [];
        break;
      case 'obs-file-gap':
        data.incomplete = true;
        for (const p of processes) p.executable = null;
        break;
      case 'obs-reused':
        processes[0].key = { pid: 501, start_ns: '9007199254740992' };
        sockets[0].owner = { pid: 501, start_ns: '9007199254740993' };
        break;
      case 'obs-truncated':
        data.processes = { items: processes.slice(0, 5), truncated: true };
        data.sockets = { items: sockets.slice(0, 6), truncated: true };
        break;
      case 'obs-partial':
        data.incomplete = true;
        processes[0].executable = null;
        Object.assign(data.gaps, { missing: 2, denied: 1, failed: 1, stale: 1 });
        Object.assign(data.socket_gaps, { limited: 1, malformed: 2, unmatched: 5, other_namespace: 3 });
        break;
      case 'obs-stale': data.stale = true; break;
      case 'obs-boot': data.boot_id = '01234567-89ab-cdef-0123-456789abcdef'; break;
      case 'obs-malformed': data.sockets = {}; break;
      case 'obs-long':
        processes[0].service = '<test> 東京 ' + 'segment'.repeat(16) + '.service';
        processes[0].executable.path = { str: `/opt/<test>/東京/${'segment'.repeat(32)}`, truncated: true };
        processes[1].executable.path = { hex: '2f6fffc3' };
        processes[1].executable.mtime_secs = '-9223372036854775808';
        break;
    }
    return data;
  }

  // Replace only the screen-facing method; the shared fixture still supplies status and Processes.
  async function observations() {
    const attempt = ++reads;
    await new Promise(resolve => setTimeout(resolve, scenario === 'obs-slow' ? 2000 : 30));
    if (scenario === 'obs-denied') throw Object.assign(new Error('Permission denied for the sample.'), { title: 'Access denied' });
    if (scenario === 'obs-retry' && attempt === 1) throw Object.assign(new Error('Sample not ready.'), { title: 'Agent busy' });
    return sample();
  }
  window.Desktop = Object.freeze({ ...Desktop, observations });

  window.checkObservations = () => {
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
    if (scenario === 'obs-key' || scenario === 'obs-expire') {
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
            target.start_ns === '9007199254740993' && target.boot_id === '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0' &&
            Object.keys(target).length === 3, 'Wrong process selection');
        }
      } finally {
        window.Desktop = original;
        Date.now = now;
      }
    } else if (scenario === 'obs-socket-gap' || scenario === 'obs-file-gap') {
      const sockets = scenario === 'obs-socket-gap';
      const affected = network === sockets;
      assert(summary.includes(affected ? 'Partial' : 'Other sample limitations'), 'Wrong coverage label');
      assert(rows() === (affected ? 0 : 16), 'Wrong records');
      assert(query('.obs-coverage').textContent.includes(sockets ? 'Access denied: 1' : 'Without executable metadata: 16'), 'Missing gap');
      assert(query('.obs-page').textContent.includes('Coverage is uncertain') === affected, 'Wrong empty state');
    } else if (scenario === 'obs-stale' || scenario === 'obs-boot') {
      assert(!link(), 'Stale or cross-boot process link');
      if (scenario === 'obs-stale') assert(rows() === 16 && summary.includes('Stale'), 'Unmarked stale rows');
      else assert(!rows() && query('.obs-page').textContent.includes('Boot changed'), 'Cross-boot records');
    } else if (scenario === 'obs-reused') {
      assert(network && inspect().includes('9007199254740993') && !inspect().includes('relay.service'), 'Wrong lifetime joined');
    } else if (scenario === 'obs-full') {
      assert(rows() === 16, 'Expected 16 observations');
      if (network) {
        filter('TCP listeners');
        assert(rows() === 4, 'TCP listeners only');
        filter('With peer');
        assert(rows() === 7, 'Expected seven peers');
        search('[2001:db8::a]:0');
        assert(rows() === 1 && inspect().includes('Process 508'), 'Zero peer port lost');
      } else {
        filter('Set-ID');
        assert(rows() === 6, 'Set-ID filter');
        search('4644');
        assert(rows() === 2 && inspect().includes('rwSr--r--'), 'Setuid without execute');
        filter('All');
        search('501@1');
        assert(rows() === 1 && inspect().includes('1969-12-31 23:59:59 UTC'), 'Signed mtime');
      }
      search('no-such-record');
      assert(!rows() && query('.obs-detail').hidden && !query('.obs-detail button'), 'Stale inspector');
      query('.obs-list button').click();
      assert(rows() === 16 && document.activeElement === query('.obs-bar input'), 'Reset and focus');
    } else throw new Error('Use an automated case from the observations README');
  };
});
