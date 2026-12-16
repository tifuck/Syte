// Browser-only supplement to ../fixture.js. Exercise the screen API, not the bridge.
document.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  const boot = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
  const restarted = '12345678-90ab-cdef-0123-456789abcdef';
  const off = scenario === 'rules-off';
  const empty = scenario === 'rules-empty';
  const long = scenario === 'rules-long';
  const shared = {
    boot_id: scenario === 'rules-stale' ? restarted : boot,
    generation: '9007199254740993', configured_mode: off ? 'off' : 'protect'
  };
  const attempts = new Set();
  async function read(name) {
    await new Promise(resolve => setTimeout(resolve, scenario === 'rules-slow' ? 1500 : 30));
    if (scenario === 'rules-denied' || (scenario === 'rules-retry' && !attempts.has(name))) {
      attempts.add(name);
      throw Object.assign(new Error('No read access to this operation.'), { title: 'Access denied' });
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
      title: long && !index ? { str: '<tag> 東京\n' + 'segment'.repeat(22), truncated: true } :
        `${['Review local activity', 'Process observation', 'File change', 'Earlier policy'][index % 4]} ${index + 1}`,
      description: long ? { str: 'Bounded preview '.repeat(20), truncated: true } : 'Synthetic rule for the isolated desktop fixture.',
      source: index < 64 ? 'packaged' : 'local', techniques: index % 2 ? [] : ['T1059.004'], status,
      base_severity: severity, severity: index || off ? severity : 'high',
      overrides: index || off ? null : { mode: 'protect', severity: 'high', min_confidence: null, response_replaced: false },
      policy_mode: policy, effective_mode: policy === 'off' ? 'off' : 'audit'
    };
  }

  async function rules({ offset }) {
    await read('rules');
    const total = empty ? 0 : 65;
    const page = {
      ...shared, pack: empty ? null : { id: 'default', version: '3', manifest_sha256: 'ab'.repeat(32) },
      pack_refused: empty, local_skipped: empty ? 2 : 0, diagnostics: empty ? 1 : 0,
      overrides: empty || off ? 0 : 1, offset, total, next_offset: total > offset + 64 ? offset + 64 : null,
      rules: Array.from({ length: Math.min(64, total - offset) }, (_, i) => rule(i + offset))
    };
    if (offset && scenario === 'rules-reload') page.generation = '9007199254740992';
    if (offset && scenario === 'rules-restart') page.boot_id = restarted;
    if (scenario === 'rules-invalid') page.next_offset = offset;
    return page;
  }

  const missing = scenario === 'rules-missing';
  window.Desktop = Object.freeze({ ...window.Desktop, rules: missing ? undefined : rules, config: missing ? undefined : config });
});
