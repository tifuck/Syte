// Optional extension to ../fixture.js for isolated Processes captures only.
document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  if (!['hive', 'reuse', 'boot-change'].includes(scenario)) return;
  const receive = window.agentReply;
  const otherBoot = '01234567-89ab-cdef-0123-456789abcdef';
  const first = { pid: 501, start_ns: '9007199254740992' };
  const replacement = { pid: 501, start_ns: '9007199254740993' };
  const second = { pid: 502, start_ns: '502' };
  let reads = 0;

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
    return rows;
  }

  window.agentReply = reply => {
    const snapshot = reply.data[0];
    if (Array.isArray(snapshot?.processes)) {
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
      if (event.event_id === '4') evidence.processes = [{ key: { pid: 603, start_ns: '603' } }, { key: first }];
      if (event.event_id === '5') {
        evidence.files = [{ path: '/tmp/<sample>.txt' }];
        evidence.connections = [{ protocol: 'tcp', local: '192.0.2.1:49152', remote: '203.0.113.1:443' }];
      }
    }
    receive(reply);
  };
});
