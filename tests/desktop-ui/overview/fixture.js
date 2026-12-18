// Isolated extension for the shared desktop fixture, loaded before DOMContentLoaded.
window.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  if (!['overview', 'quiet', 'reuse', 'reboot', 'selection'].includes(scenario)) return;
  let reads = 0;
  const nextBoot = 'abababab-1111-2222-3333-444444444444';
  const reply = window.agentReply;
  const stored = new Map();
  const bridge = window.webkit.messageHandlers.agent;
  const post = bridge.postMessage;
  bridge.postMessage = message => {
    const { id, op, args } = JSON.parse(message);
    if (op === 'alerts.show' && stored.has(args.id)) {
      reply({ id, ok: true, data: [stored.get(args.id)] });
    } else post(message);
  };
  window.agentReply = result => {
    const row = result.data?.[0];
    if (row?.sensors) {
      reads++;
      if (scenario === 'selection' && reads >= 6) row.boot_id = nextBoot;
      row.sensors = [
        ['process', 3240, 3200, 40, 4], ['file', 1531, 1400, 131, 0], ['network', 972, 970, 2, 0],
        ['login', 33, 29, 4, 0], ['kernel', 44, 36, 1, 7], ['scanner', 0, 0, 0, 0]
      ].map(([name, seen, sent, filtered, dropped]) => ({
        name, seen: String(seen), sent: String(sent), filtered: String(filtered), dropped: String(dropped)
      }));
      row.pipeline.push(
        { name: 'queue.refused', value: '7' }, { name: 'queue.evicted', value: '4' },
        { name: 'sensor.process.lost.ring', value: '1' }
      );
    } else if (row?.processes) {
      const template = { ...row.processes[0], observed_ns: '1000' };
      const jobs = ['indexer', 'scheduler', 'worker', 'logger', 'sync'];
      const parents = jobs.map((name, i) => ({ ...template, name, key: { pid: 401 + i, start_ns: String(i + 1) }, parent: null }));
      row.processes = [...parents];
      for (const [i, size] of [79, 51, 47, 29, 18].entries()) {
        for (let j = 0; j < size; j++) {
          const pid = row.processes.length + 496;
          const start_ns = scenario === 'reuse' && pid === 501 ? '50' : String(pid - 500);
          row.processes.push({ ...template, name: `${jobs[i]}-${j}`, key: { pid, start_ns }, parent: parents[i].key });
        }
      }
      if (scenario === 'reboot' && reads === 1) row.boot_id = nextBoot;
      if (scenario === 'selection') {
        if (reads === 2) row.processes.reverse();
        if (reads === 3) row.processes.find(p => p.key.pid === 580).key.start_ns = '998';
        if (reads === 4) row.processes = [];
        if (reads >= 6) row.boot_id = nextBoot;
      }
    } else if (row?.type === 'alert' && result.data.length === 5) {
      const [, template, , reopened, open] = result.data;
      const history = [];
      for (let hour = 23; hour >= 0; hour--) {
        for (let j = 0; j <= hour % 5; j++) {
          const id = String(100 + history.length);
          const alert = structuredClone(template);
          const event = alert.body.alert;
          alert.body.cursor = `h${id}`;
          event.event_id = id;
          event.payload.title = `Reviewed observation ${id}`;
          event.ts_wall = String(BigInt(Date.now() - (hour * 60 + j + 1) * 60000) * 1000000n);
          alert.body.state.acknowledged.at = event.ts_wall;
          history.push(alert);
          stored.set(`${event.boot_id}/${id}`, alert);
        }
      }
      reopened.body.alert.proc.key = { pid: 580, start_ns: '80' };
      stored.set(`${reopened.body.alert.boot_id}/4`, reopened);
      result.data = scenario === 'quiet' ? [] : [...history, reopened, open];
    }
    reply(result);
  };
}, { capture: true, once: true });
