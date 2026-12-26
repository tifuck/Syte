// Isolated extension for the shared desktop fixture, loaded before DOMContentLoaded.
window.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  const nextBoot = 'abababab-1111-2222-3333-444444444444';
  const reply = window.agentReply;
  if (scenario === 'partial' || scenario === 'activity-retention') {
    window.checkOverviewHistory = async () => {
      const retention = scenario === 'activity-retention';
      function check(count, note) {
        const review = document.querySelector('.ov-review');
        if (review.querySelector('header small').textContent !== count || (note && !review.textContent.includes(note))) {
          throw new Error(`Wrong loaded alert scope: ${review.textContent}`);
        }
      }
      check(retention ? '1 open in loaded records' : '100 open in loaded records', 'Newer alerts may be missing.');
      await Desktop.refresh();
      if (retention) {
        check('1 open in loaded records', 'History truncated');
        const range = document.getElementById('range');
        range.value = '1';
        range.dispatchEvent(new Event('change'));
        check('0 open in loaded records', 'Some alerts may be missing.');
      } else check('100 open');
      return true;
    };
    return;
  }
  if (scenario?.startsWith('coverage-')) {
    const variant = scenario.slice('coverage-'.length);
    const loss = variant === 'losses';
    const saturated = variant === 'saturated';
    const off = variant === 'off';
    window.agentReply = result => {
      const row = result.data?.[0];
      if (variant === 'stale' && row?.processes) row.boot_id = nextBoot;
      if (row?.sensors) {
        Object.assign(row.sensors[0], { sent: loss ? '16' : '23', dropped: loss ? '11' : '0' });
        row.rule_health = { content: [{ name: 'ioc.ip', value: '0' }] };
        const counters = {
          'sensor.process.built_in': '1', 'sensor.process.connect.attached': off ? '0' : '1',
          'sensor.file.ld_so_preload.watched': off ? '0' : '1', 'sensor.file.cron_d.watched': off ? '0' : '1',
          'sensor.file.systemd_system.watched': off ? '0' : '1',
          'sensor.process.connect.lost.ring': loss ? '2' : '0', 'sensor.process.connect.lost.unreadable': loss ? '3' : '0',
          'queue.evicted': loss ? '4' : '0', 'queue.refused': loss ? '7' : '0',
          'alerts.live_missed': loss ? '9007199254740993' : '0', 'alerts.live_saturated': loss || saturated ? '6' : '0',
          'alerts.live_abandoned': loss ? '1' : '0'
        };
        if (variant === 'legacy-hook') delete counters['sensor.process.built_in'];
        if (variant === 'partial') {
          delete counters['sensor.process.connect.attached'];
          delete counters['sensor.file.systemd_system.watched'];
          counters['sensor.file.cron_d.watched'] = '0';
          delete counters['alerts.live_missed'];
        }
        if (variant === 'conflict') {
          counters['sensor.process.built_in'] = '0';
          counters['sensor.file.ld_so_preload.watched'] = '2';
          row.pipeline.push({ name: 'sensor.file.cron_d.watched', value: '0' }, { name: 'queue.evicted', value: '5' });
        }
        if (variant !== 'legacy') {
          for (const [name, value] of Object.entries(counters)) row.pipeline.push({ name, value });
        }
        if (variant === 'truncated') row.pipeline = { items: row.pipeline, truncated: true };
      }
      reply(result);
    };
    window.checkOverviewCoverage = () => {
      const assert = (ok, message) => { if (!ok) throw new Error(message); };
      const box = document.querySelector('.ov-pipeline');
      assert(box?.offsetHeight && box.scrollWidth <= box.clientWidth && document.querySelector('#ov-sensors').hidden,
        'Coverage must fit outside the collapsed sensor details');
      assert(document.querySelector('.ov-read .shell-health').textContent === 'Agent health: ok', 'Core health changed');
      const current = box.querySelector('.ov-current');
      const history = box.querySelector('.ov-history');
      if (variant === 'truncated' || variant === 'stale') {
        assert(!current && !history && box.textContent.includes('unknown') && box.textContent.includes(variant), 'Untrusted snapshot');
      } else {
        const flags = [...current.querySelectorAll('span')].map(node => node.textContent.split(': ')[1]);
        const expected = { partial: 'unknown on off unknown', conflict: 'unknown unknown unknown on',
          legacy: 'unknown unknown unknown unknown', off: 'off off off off' };
        assert(flags.join(' ') === (expected[variant] || 'on on on on'), current.textContent);
        assert(current.querySelectorAll('.ov-warn').length === flags.filter(flag => flag === 'off').length, 'Wrong warnings');
        const totals = history.textContent;
        assert(totals.startsWith('Since startup') && !history.querySelector('.ov-threat, .ov-warn'), 'Losses presented as incidents');
        if (loss || saturated) {
          const values = [...history.querySelectorAll('strong')].map(node => node.textContent);
          const refused = 'Live checks refused (at capacity): 6';
          if (saturated) {
            assert(values.join(' · ') === refused && totals.includes('Missed automatic live checks: 0'), totals);
          } else {
            const groups = [...history.querySelectorAll('small')];
            assert(groups.length === 3 && groups.every(group => group.childElementCount === 2), 'Expected separate TCP, queue and live rows');
            assert(values.join(' · ') === 'TCP ring drops: 2 · TCP unreadable: 3 · Queue evicted: 4 · Queue refused: 7 · ' +
              `Missed automatic live checks: ${9007199254740993n.toLocaleString()} · ${refused}`, totals);
            assert(document.querySelector('.ov-strip > dl > div:last-child dd').textContent === '11', 'Double-counted drops');
          }
          const details = new Map([...document.querySelectorAll('#ov-sensors dt')].map(dt => [dt.textContent, dt.nextElementSibling.textContent]));
          assert(details.get('alerts.live_missed') === (loss ? '9007199254740993' : '0') &&
            details.get('alerts.live_saturated') === '6' && details.get('alerts.live_abandoned') === (loss ? '1' : '0'), 'Missing live loss details');
        } else if (variant === 'partial' || variant === 'conflict') {
          assert(totals.includes('Some loss totals unknown') && !totals.includes(variant === 'partial' ? 'Missed' : 'Queue evicted'), totals);
        } else if (variant === 'legacy') assert(totals.includes('not reported') && !totals.includes('0'), totals);
        else assert(history.querySelectorAll('span').length === 6 && !history.querySelector('strong'), totals);
      }
      const [network, host] = box.querySelectorAll('button');
      host.click();
      assert(document.querySelector('#overlay[open] #overlay-body')?.textContent.includes('Pipeline counters'), 'Host details');
      document.getElementById('close').click();
      network.click();
      assert(document.getElementById('screen-title').textContent === 'Network', 'Network route');
      return true;
    };
    return;
  }
  if (!['overview', 'quiet', 'reuse', 'reboot', 'selection'].includes(scenario)) return;
  let reads = 0;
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
