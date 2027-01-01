// Browser-only CLI reply supplement. Keep the real Agent and Desktop APIs.
document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  const boot = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
  const restarted = '12345678-90ab-cdef-0123-456789abcdef';
  const off = scenario === 'rules-off';
  const empty = scenario === 'rules-empty';
  const long = scenario === 'rules-long';
  const focus = scenario === 'rules-focus';
  const previous = '9007199254740992';
  const shared = {
    boot_id: scenario === 'rules-stale' ? restarted : boot,
    generation: '9007199254740993', configured_mode: off ? 'off' : 'protect'
  };
  if (scenario?.startsWith('update-')) {
    const variant = scenario.slice('update-'.length);
    const download = 'update download failed';
    const install = 'update installation failed; check installed version and service state';
    const legacy = `${download}: https://example.com/mirror /srv/example <detail>`;
    const reply = window.agentReply;
    window.agentReply = response => {
      const s = response.data?.[0];
      if (s?.current_version) {
        if (variant === 'fetch') Object.assign(s, { latest_version: null, verified: false, update_available: false, error: download });
        if (variant === 'activation') s.error = install;
        if (variant === 'legacy') s.error = legacy;
        if (variant === 'invalid') s.error = { title: legacy, message: legacy };
        if (variant === 'no-manifest') Object.assign(s, { update_available: false, latest_version: null });
        if (variant === 'no-time') Object.assign(s, { update_available: false, checked_at: null });
        if (variant === 'read-failure') return reply({ id: response.id, ok: false, data: [], error: legacy });
        if (variant === 'success') Object.assign(s, { current_version: '0.2.0', update_available: false });
        if (variant === 'never') Object.assign(s, { latest_version: null, verified: false, update_available: false, checked_at: null });
      }
      reply(response);
    };
    window.checkUpdateStatus = async () => {
      const assert = (ok, message) => { if (!ok) throw new Error(message); };
      const box = [...document.querySelectorAll('.settings-group')].find(node => node.querySelector('h3')?.textContent === 'Updates');
      assert(box && !box.open && box.querySelector('summary')?.offsetHeight, 'Missing Updates disclosure');
      box.querySelector('summary').click();
      assert(box.open && box.querySelector('details') && box.scrollWidth <= box.clientWidth + 1, 'Open Settings and wait for Updates');
      assert(!/example\.com|\/srv\/|<detail>|up to date/.test(box.textContent) && !box.querySelector('detail'), 'Unsafe update output');
      const status = await Agent.updateStatus().catch(error => error);
      if (['invalid', 'no-manifest', 'no-time', 'read-failure'].includes(variant)) {
        const title = variant === 'read-failure' ? 'Read unavailable' : 'Invalid response';
        assert(status.title === title && !box.querySelector('dl') && box.children.length === 3 &&
          box.querySelector('[role="status"]')?.textContent === 'Update status unavailable. Check the desktop and CLI versions.',
          'Accepted invalid update data or exposed a read error');
        const commands = box.querySelector('details');
        assert(commands.querySelector('summary')?.textContent === 'Administrator commands' &&
          commands.textContent.includes('sudo syte-ctl update check') && commands.textContent.includes('sudo syte-ctl update apply'),
          'Missing administrator commands');
        return true;
      }
      const expected = { fetch: download, activation: install, legacy: 'update failed; details unavailable', success: null, never: null };
      assert(Object.keys(status).length === 7 && status.error === expected[variant] &&
        (box.querySelector('.settings-audit')?.textContent ?? null) === expected[variant], 'Wrong public update reason');
      const facts = new Map([...box.querySelectorAll('dt')].map(dt => [dt.textContent, dt.nextElementSibling.textContent]));
      const verified = variant !== 'fetch' && variant !== 'never';
      const activation = variant === 'activation';
      assert(!facts.has(activation ? 'Installed version' : 'Last observed version'), 'Misleading version label');
      assert(facts.get(activation ? 'Last observed version' : 'Installed version') === (variant === 'success' ? '0.2.0' : '0.1.0') &&
        facts.get('Recorded manifest') === (verified ? '0.2.0' : 'Unknown') &&
        facts.get('Manifest signature') === (verified ? 'Verified at last check' : 'Not verified') &&
        box.textContent.includes('does not confirm installation or current service health'), 'Manifest confused with activation');
      const available = variant === 'never' ? 'Not checked yet' : variant === 'fetch' ? 'Unknown' : variant === 'success' ? 'No' : 'Yes';
      assert(facts.get('Update available') === available && facts.get('Channel') === 'stable' &&
        facts.get('Last recorded check') === (variant === 'never' ? 'Never' : new Date('2026-12-17T08:30:00Z').toLocaleString()),
        'Lost update history');
      return true;
    };
  }
  if (scenario?.startsWith('rules-preexec-')) {
    const reply = window.agentReply;
    const variant = scenario.slice('rules-preexec-'.length);
    if (variant === 'audit' || variant === 'conflict') shared.configured_mode = 'audit';
    window.agentReply = response => {
      const status = response.data?.[0];
      if (Array.isArray(status?.pipeline)) {
        const counters = {
          configured: variant === 'disabled' ? '0' : '1',
          armed: ['disabled', 'audit', 'inactive'].includes(variant) ? '0' : '1',
          seen: '9007199254740993', allowed: '9007199254740991', denied: '2',
          timed_out: '3', saturated: '4', missed: '5', cached: '6', protected: '7', audit_failed: '8', errors: '9'
        };
        if (variant === 'partial') delete counters.armed;
        for (const [name, value] of Object.entries(counters)) status.pipeline.push({ name: `preexec.${name}`, value });
        if (variant === 'duplicate') status.pipeline.push({ name: 'preexec.armed', value: '0' });
        if (variant === 'partial') status.pipeline = { items: status.pipeline, truncated: true };
      }
      reply(response);
    };
  }
  if (scenario?.startsWith('rules-ip-')) {
    const reply = window.agentReply;
    const zero = scenario === 'rules-ip-zero';
    const partial = scenario === 'rules-ip-partial';
    const missing = scenario === 'rules-ip-missing';
    window.agentReply = response => {
      const status = response.data?.[0];
      if (Array.isArray(status?.pipeline)) {
        const content = [{ name: 'ioc.ip', value: '42' }, { name: 'ioc.local_skipped', value: '4' }];
        status.rule_health = { content };
        if (!missing) {
          const rows = [
            { name: 'ioc.ip.local.lists', value: zero ? '0' : '9' },
            { name: 'ioc.ip.local.stale', value: zero ? '0' : '3' },
            { name: 'ioc.ip.local.future', value: partial ? '<tag>' : zero ? '0' : '2' }
          ];
          if (!partial) rows.push({ name: 'ioc.ip.local.undated', value: zero ? '0' : '1' });
          status.rule_health.ip_quality = partial ? { items: rows, truncated: true } : rows;
        }
      }
      reply(response);
    };
    window.checkRuleIpQuality = () => {
      const assert = (ok, message) => { if (!ok) throw new Error(message); };
      const open = document.querySelector('.rules-pack button');
      assert(open, 'Open Rules first');
      open.click();
      const body = document.querySelector('#overlay[open] .rules-generation');
      const facts = new Map([...body.querySelectorAll('dt')].map(dt => [dt.textContent, dt.nextElementSibling.textContent]));
      assert(facts.get('Local IP lists loaded') === (missing ? 'Not reported' : zero ? '0' : '9'), 'Loaded list count');
      assert(facts.get('Local IOC skips (all types)') === '4' && facts.get('Local rule entries skipped') === '0', 'Separate skips');
      assert(body.textContent.includes('Local IP list counters truncated') === partial, 'Truncation notice');
      if (zero || missing) {
        assert(!facts.has('Missing or unusable date') && !facts.has('Future date') && !facts.has('Older than 30 UTC days'), 'Unexpected dates');
      } else {
        assert(facts.get('Missing or unusable date') === (partial ? 'Not reported' : '1'), 'Missing or unusable date count');
        assert(facts.get('Future date') === (partial ? 'Not reported' : '2') && !body.querySelector('tag'), 'Future date count');
        assert(facts.get('Older than 30 UTC days') === '3', 'Old list count');
        assert(body.textContent.includes('Dates are advisory. They do not establish trust or expire lists.'), 'Date limits');
      }
      return true;
    };
  }
  // Feed the synthetic counter through the shell's normal status validator.
  if (['rules-generation', 'rules-generation-truncated', 'rules-reload', 'rules-no-counter'].includes(scenario)) {
    const reply = window.agentReply;
    let first = true;
    window.agentReply = response => {
      const status = response.data?.[0];
      if (Array.isArray(status?.pipeline)) {
        const wrapped = scenario === 'rules-generation-truncated';
        if (scenario === 'rules-reload' || scenario === 'rules-no-counter') {
          status.pipeline = status.pipeline.filter(row => row.name !== 'config.reloads');
        } else if (first) {
          status.pipeline.find(row => row.name === 'config.reloads').value = previous;
        }
        if (wrapped) status.pipeline = { items: status.pipeline, truncated: true };
        first = false;
      }
      reply(response);
    };
  }
  const attempts = new Set();
  async function read(name) {
    await new Promise(resolve => setTimeout(resolve, scenario === 'rules-slow' ? 1500 : 30));
    if (scenario === 'rules-missing') throw new Error('Installed syte-ctl does not support this request');
    if (scenario === 'rules-denied' || (scenario === 'rules-retry' && !attempts.has(name))) {
      attempts.add(name);
      throw new Error('Permission denied on the agent socket');
    }
  }

  async function config() {
    await read('config');
    const probes = [{ name: 'namespace.pid.initial', available: true }, { name: 'btf', available: false }];
    return {
      ...shared, effective_mode: off ? 'off' : 'audit', enforcement_supported: false, log_level: 'info',
      queue_capacity: 16384, queue_bytes: 25165824, client_buffer_bytes: 2097152,
      capabilities: empty ? [] : long ? { items: probes, truncated: true } : probes
    };
  }

  function rule(index) {
    const status = ['stable', 'experimental', 'disabled', 'deprecated'][index % 4];
    const policy = off || index % 4 >= 2 ? 'off' : status === 'experimental' ? 'audit' : 'protect';
    const severity = ['low', 'medium', 'info', 'high', 'critical'][index % 5];
    return {
      id: `TEST-${index + 1}`,
      title: focus ? (index === 64 ? 'Earlier rule' : 'Same title') :
        long && !index ? { str: '<tag> 東京\n' + 'segment'.repeat(22), truncated: true } :
        `${['Review local activity', 'Process observation', 'File change', 'Earlier policy'][index % 4]} ${index + 1}`,
      description: long ? { str: 'Bounded preview '.repeat(20), truncated: true } : 'Synthetic rule for the isolated desktop fixture.\n',
      source: index < 64 ? 'packaged' : 'local', techniques: index % 2 ? [] : ['T1059.004'], status,
      base_severity: severity, severity: index || off ? severity : 'high',
      overrides: index || off ? null : { mode: 'protect', severity: 'high', min_confidence: null, response_replaced: false },
      policy_mode: policy, effective_mode: policy === 'off' ? 'off' : 'audit'
    };
  }

  async function rules({ offset }) {
    const invalid = offset && scenario === 'rules-boot-invalid' && !attempts.has('invalid');
    if (invalid) attempts.add('invalid');
    // Release the pending page without moving focus or racing a timer.
    if (offset && (focus || scenario === 'rules-reload-late' || invalid)) await new Promise(resolve => {
      function release(event) {
        if (event.key !== 'F8') return;
        event.preventDefault();
        document.removeEventListener('keydown', release);
        resolve();
      }
      document.addEventListener('keydown', release);
    });
    await read('rules');
    const total = empty ? 0 : 65;
    const page = {
      ...shared, pack: empty ? null : { id: 'default', version: '3', manifest_sha256: 'ab'.repeat(32) },
      pack_refused: empty, local_skipped: empty ? 2 : 0, diagnostics: empty ? 1 : 0,
      overrides: empty || off ? 0 : 1, offset, total, next_offset: total > offset + 64 ? offset + 64 : null,
      rules: Array.from({ length: Math.min(64, total - offset) }, (_, i) => rule(i + offset))
    };
    if (offset && ['rules-reload', 'rules-reload-reported', 'rules-reload-late'].includes(scenario) && !attempts.has('reload')) {
      attempts.add('reload');
      page.generation = previous;
    }
    if (offset && scenario === 'rules-restart') page.boot_id = restarted;
    if (scenario === 'rules-invalid' || invalid) page.next_offset = offset;
    return page;
  }

  const bridge = window.webkit.messageHandlers.agent;
  const post = bridge.postMessage;
  bridge.postMessage = message => {
    const { id, op, args } = JSON.parse(message);
    if (op === 'processes' && attempts.has('invalid') && !attempts.has('restart')) {
      attempts.add('restart');
      const body = { boot_id: restarted, seeding: false, incomplete: false, truncated: false, processes: [] };
      return window.agentReply({ id, ok: true, data: [body], error: null });
    }
    if (op !== 'config.show' && op !== 'rules.list') return post(message);
    const valid = op === 'config.show' ? Object.keys(args).length === 0 :
      Object.keys(args).length === 1 && Number.isInteger(args.offset) && args.offset >= 0 && args.offset <= 0xffffffff;
    if (!valid) return window.agentReply({ id, ok: false, data: [], error: 'Invalid desktop request' });
    const result = op === 'config.show' ? config() : rules(args);
    result.then(body => window.agentReply({ id, ok: true, data: [body], error: null }),
      error => window.agentReply({ id, ok: false, data: [], error: error.message }));
  };
});
