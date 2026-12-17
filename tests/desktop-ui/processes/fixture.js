// Optional extension to ../fixture.js for isolated Processes captures only.
document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  if (!['hive', 'reuse', 'boot-change', 'boot-links', 'filtered', 'same-tick', 'evidence', 'alerts-loss'].includes(scenario)) return;
  const receive = window.agentReply;
  const otherBoot = '01234567-89ab-cdef-0123-456789abcdef';
  const first = { pid: 501, start_ns: '9007199254740992' };
  const replacement = { pid: 501, start_ns: '9007199254740993' };
  const second = { pid: 502, start_ns: '502' };
  let reads = 0;
  let boot;

  function inventory() {
    const rows = [];
    for (const [name, count] of [['worker', 102], ['relay', 73], ['index', 59], ['session', 46], ['timer', 21], ['job', 16]]) {
      for (let i = 0; i < count; i++) {
        const pid = 501 + rows.length;
        const reused = scenario === 'reuse' && reads > 1 && pid === first.pid;
        rows.push({
          key: reused ? replacement : pid === first.pid ? first : { pid, start_ns: String(pid) },
          parent: i ? rows[rows.length - i].key : null,
          name: reused ? 'new-lifetime' : `${name}-${i}`, exe: `/opt/example/${name}`,
          uid: String(1000 + (pid % 4)), tty: i === 3 ? 'pts/1' : null, has_tty: i === 3,
          observed_ns: String(9007199254741000n + BigInt((pid * 127) % 317))
        });
      }
    }
    if (scenario === 'reuse' && reads > 1) {
      // Leave the children bound to their unlisted parent, not its replacement.
      for (const row of rows) if (row.parent === replacement) row.parent = first;
    }
    if (scenario === 'filtered' && reads > 1) {
      if (reads === 3) return rows.filter(row => row.key.pid !== second.pid).reverse();
      rows.reverse();
    }
    if (scenario === 'same-tick' && reads > 1) {
      // The only observable change is the time of the image observation.
      rows[0].observed_ns = String(BigInt(rows[0].observed_ns) + 1n);
    }
    return rows;
  }

  window.agentReply = reply => {
    // The unchanged incremental alerts page is empty on the first refresh.
    if (scenario === 'alerts-loss' && reads === 1 && reply.ok && !reply.data.length) {
      return receive({ id: reply.id, ok: false, error: 'Access denied' });
    }
    const snapshot = reply.data[0];
    if (scenario === 'boot-links' && snapshot?.boot_id) {
      boot ??= snapshot.boot_id;
      snapshot.boot_id = boot;
    }
    // Overview also reads processes. Only change the Processes screen's replies.
    if (Array.isArray(snapshot?.processes) && document.querySelector('.processes-route')) {
      reads++;
      if (scenario === 'boot-change') snapshot.boot_id = otherBoot;
      snapshot.processes = inventory();
    }
    for (const line of reply.data) {
      if (line.type !== 'alert') continue;
      const event = line.body.alert;
      const evidence = event.payload.evidence;
      event.proc.key = first;
      if (event.event_id === '1') event.boot_id = otherBoot;
      if (event.event_id === '2') event.proc.key = { pid: 501, start_ns: '3' };
      if (event.event_id === '3') evidence.target = { key: second };
      if (event.event_id === '4') {
        evidence.processes = [{ key: { pid: 603, start_ns: '603' } }, { key: first }];
        if (scenario === 'evidence') {
          evidence.processes = { items: evidence.processes, truncated: true };
          // One ns later than alert 5, despite the earlier change cursor and raise time.
          evidence.last_seen = String(BigInt(Date.now() - 12 * 60000) * 1000000n + 1n);
        }
      }
      if (event.event_id === '5') {
        if (scenario === 'filtered') evidence.target = { key: { pid: 503, start_ns: '503' } };
        evidence.files = [{ path: '/tmp/<sample>.txt' }];
        evidence.connections = [{ protocol: 'tcp', local: '192.0.2.1:49152', remote: '203.0.113.1:443' }];
      }
    }
    receive(reply);
  };

  // Call once after opening Processes. The shell refresh promise ends before the route read.
  window.checkProcesses = async () => {
    const get = selector => document.querySelector(selector);
    const control = name => get(`[data-focus="${name}"]`);
    const assert = (ok, message) => { if (!ok) throw new Error(message); };
    const selected = () => get('.proc-cell[aria-pressed=true]');
    const original = `row-${first.pid}@${first.start_ns}`;
    const refresh = async (action = Desktop.refresh, expected = '.proc-detail') => {
      await action();
      await new Promise((resolve, reject) => {
        const observer = new MutationObserver(() => {
          if (!get(expected)) return;
          observer.disconnect();
          clearTimeout(timer);
          resolve();
        });
        const timer = setTimeout(() => { observer.disconnect(); reject(new Error(`Missing ${expected}`)); }, 3000);
        observer.observe(get('#screen'), { childList: true, subtree: true });
      });
    };
    const cleared = reason => {
      assert(!selected() && !get('.proc-inspector footer'), 'Unexpected selection or inspector actions');
      assert(get('.proc-detail h2').textContent === reason, reason);
    };
    const mismatch = () => {
      assert(!get('.proc-cell, .proc-inspector') && get('.proc-warning').textContent.includes('Boot changed'), 'Wrong boot');
      if (Desktop.markStale) {
        assert(get('#connection').textContent === 'Stale snapshot' && !get('#host.connected, #watcher.connected') &&
          get('#notice-text').textContent.includes('Stale snapshot'), 'Snapshot mismatch must mark the shell stale');
      }
    };
    assert(reads === 1, 'Use a fresh first Processes read');
    if (scenario === 'boot-change') {
      mismatch();
      return;
    }
    assert(selected() === control(original) && get('.proc-key-note').textContent.includes('Same-tick'), 'Initial correlation');
    assert(document.querySelectorAll('.proc-link').length === 3, 'Expected all three matching loaded alerts');
    if (scenario === 'boot-links') {
      const link = (target, expected) => refresh(() => Desktop.go('processes', target), expected);
      const warning = '.proc-message .proc-warning';
      const rejected = () => {
        assert(!get('.proc-cell, .proc-inspector') && get(warning).textContent.includes('another boot'), 'Stale link');
        assert(get('#connection').textContent === 'Connected' && get('#host.connected') && get('#watcher.connected'),
          'Obsolete link must not invalidate a healthy snapshot');
      };
      const oldBoot = boot;
      await link(second);
      assert(selected() === control('row-502@502'), 'Overview link');
      await refresh();
      assert(selected() === control('row-502@502'), 'Same-boot refresh');
      // The first process read for a fresh Overview link races a reboot.
      boot = otherBoot;
      await link({ ...second }, warning);
      mismatch();
      await refresh(Desktop.refresh, warning);
      rejected();
      await link({ ...second, boot_id: oldBoot }, warning);
      rejected();
      await link({ ...second, boot_id: boot });
      assert(selected() === control('row-502@502'), 'Current boot link');
    } else if (scenario === 'evidence') {
      assert(get('#range-control').hidden && get('#range').value === '1', 'Choose Last hour before entering Processes');
      assert(get('.proc-chart .proc-warning') && get('.proc-detail .proc-warning'), 'Missing chain truncation');
      assert(get('.proc-link').dataset.focus.endsWith('/4') && get('.proc-inspector footer button').dataset.focus.endsWith('/4'), 'Latest detection');
    } else if (scenario === 'filtered') {
      control('view').click();
      control('Alerts').click();
      const query = value => { control('query').value = value; control('query').dispatchEvent(new Event('input')); };
      query('relay');
      cleared('Selection hidden by filters');
      control('clear').click();
      assert(selected() === control(original), 'Original selection after clearing filters');
      control('Alerts').click();
      query('worker');
      control('row-502@502').click();
      await refresh();
      assert(get('.proc-list') && control('query').value === 'worker' && control('Alerts').getAttribute('aria-pressed') === 'true', 'View and filters');
      assert(get('.proc-cell') === control('row-503@503') && selected() === control('row-502@502'), 'Reordered selection');
      assert(get('.proc-detail h2').textContent === 'worker-1', 'Inspector must agree with selection');
      await refresh();
      cleared('Process not in snapshot');
      await refresh();
      assert(control('row-502@502'), 'Original key returned');
      cleared('Process key reappeared');
    } else if (scenario === 'alerts-loss') {
      control('Alerts').click();
      await refresh();
      assert(control('Alerts').disabled && control('Alerts').getAttribute('aria-pressed') === 'true' && !get('.proc-cell'), 'Do not widen unavailable filter');
      await refresh();
      assert(selected() === control(original) && document.querySelectorAll('.proc-cell').length === 3, 'Recovered filter');
    } else if (scenario === 'reuse' || scenario === 'same-tick') {
      await refresh();
      cleared(scenario === 'reuse' ? 'Process not in snapshot' : 'Process observation changed');
      const next = scenario === 'reuse' ? `row-501@${replacement.start_ns}` : original;
      control(next).dispatchEvent(new MouseEvent('click'));
      assert(selected() === control(next), 'Explicit reselection');
      if (scenario === 'reuse') assert(!get('.proc-link, .proc-relative'), 'Stale links after key change');
    }
  };
});
