(() => {
  'use strict';
  const { register, el, items, button, icon, go, refresh } = window.Desktop;

  function panel(title, symbol) {
    const box = el('section', 'panel');
    const heading = el('h3', '', title);
    heading.prepend(icon(symbol));
    box.append(heading);
    return box;
  }

  function facts(pairs) {
    const list = el('dl');
    for (const [label, value, className = 'mono'] of pairs) list.append(el('dt', '', label), el('dd', className, value));
    return list;
  }

  function preferences() {
    const box = panel('Rule list preferences', 'settings');
    const feedback = el('p', 'muted', 'Auto fits the window. Other sizes cap the number of rows. Closing the window resets these choices.');
    feedback.setAttribute('role', 'status');
    for (const [name, key, choices] of [
      ['Order by', 'order', ['Load order', 'Title', 'Severity']],
      ['Rows per page', 'pageSize', ['Auto', 8, 16, 32]]
    ]) {
      const label = el('label', '', name);
      const select = el('select');
      for (const choice of choices) select.append(new Option(choice, choice));
      select.value = rulePreferences[key];
      select.addEventListener('change', () => {
        rulePreferences[key] = choices[select.selectedIndex];
        const rows = rulePreferences.pageSize === 'Auto' ? 'fit to window' : `up to ${rulePreferences.pageSize} rows`;
        feedback.textContent = `This window: ${rulePreferences.order}, ${rows}. Closing the window resets these choices.`;
      });
      label.append(select);
      box.append(label);
    }
    const open = button('View rules', () => go('rules'));
    open.append(icon('right', 14));
    box.append(feedback, open);
    return box;
  }

  function response(config, values) {
    const box = panel('Response mode', 'response');
    const audit = config.effective_mode === 'audit';
    box.append(facts([
      ['Effective global rule mode', config.effective_mode, audit ? 'settings-mode settings-audit' : 'settings-mode'],
      ['Configured mode', config.configured_mode],
      ['Active rules', values.get('rules.active') ?? 'Unknown'],
      ['Loaded rule overrides', values.get('rules.overrides') ?? 'Unknown'],
      ['Automatic rule enforcement', config.enforcement_supported ? 'Supported' : 'Not supported']
    ]));
    const note = audit ? 'Rules report detections without stopping them automatically.' :
      'Off is a rule default, not a privacy pause. Collection and content checks can continue.';
    box.append(el('p', 'muted', note),
      el('p', 'muted', 'Overrides may change individual rules. Not every loaded override applies. Check effective modes in Rules.'));
    if (config.configured_mode === 'protect') {
      box.append(el('p', 'muted', 'Protect allows a local root operator to confirm manual actions outside this window.'));
    }
    return box;
  }

  function preexec(pipeline, state) {
    const box = panel('Experimental pre-exec denial', 'shield');
    const rows = items(pipeline).filter(row => row.name.startsWith('preexec.'));
    if (!rows.length) {
      box.append(el('p', 'muted', state));
      return box;
    }
    const count = key => {
      const matches = rows.filter(row => row.name === `preexec.${key}`);
      return matches.length === 1 ? matches[0].value : 'Not reported';
    };
    box.append(facts([['At snapshot', state]]),
      el('p', 'muted', 'Separate opt-in in Protect. Only eligible files directly in /var/tmp matching a known-bad SHA-256 can be denied. Timeouts allow execution.'));
    const totals = el('details', 'shell-details');
    totals.append(el('summary', '', 'Pre-exec counters'), facts([
      ['Seen', count('seen')], ['Allowed', count('allowed')], ['Denied', count('denied')],
      ['Timed out', count('timed_out')], ['Saturated', count('saturated')], ['Missed', count('missed')],
      ['Cached', count('cached')], ['Skipped (guard or rate limit)', count('protected')],
      ['Audit failures', count('audit_failed')], ['Errors', count('errors')]
    ]));
    box.append(totals);
    return box;
  }

  function running(config) {
    const box = panel('Running configuration', 'host');
    const bytes = n => `${n.toLocaleString()} bytes`;
    const watches = el('details', 'shell-details');
    watches.append(el('summary', '', 'Optional home monitoring'),
      el('p', 'muted', 'Both options default to off and require an agent restart. Directory counts alone cannot establish whether a monitor is running. Coverage is limited to 32 verified homes under /home.'),
      facts([
        ['scan_downloads', 'Check eligible files written or moved directly into Downloads. No integrity baseline.'],
        ['watch_user_persistence', 'Observe SSH authorization and user startup paths without reading their contents.']
      ]));
    const limits = el('details', 'shell-details');
    limits.append(el('summary', '', 'Identity and buffers'), facts([
      ['Boot ID', config.boot_id], ['Queue memory budget', bytes(config.queue_bytes)],
      ['Control client buffer', bytes(config.client_buffer_bytes)]
    ]));
    box.append(facts([
      ['Log level', config.log_level], ['Event queue limit', `${config.queue_capacity.toLocaleString()} events`],
      ['Generation', config.generation]
    ]), el('p', 'muted', 'Generation counts successful reloads since this agent started.'), limits, watches);
    return box;
  }

  function networkScope(ctx) {
    const box = panel('Network monitoring', 'network');
    const note = el('p', 'muted', 'Socket monitoring, accounting, audit detection and local retention are opt-in. Check effective scope and source ages without changing policy.');
    const result = el('div');
    result.setAttribute('role', 'status');
    const read = button('Check network scope', async () => {
      if (ctx.signal.aborted || !read.isConnected || read.disabled) return;
      read.disabled = true;
      result.textContent = 'Reading network scope…';
      try {
        const page = await Desktop.network({ limit: 1 });
        if (!ctx.signal.aborted && box.isConnected) result.replaceChildren(networkEvidence.scope(page));
      } catch (error) {
        if (ctx.signal.aborted || !box.isConnected) return;
        result.textContent = error.title === 'Incompatible response' ? 'Network scope unavailable on this version.' : 'Network scope unavailable. Refresh to retry.';
      } finally {
        read.disabled = false;
      }
    });
    box.append(note, read, result, button('Traffic & history', () => go('network', 'evidence')));
    return box;
  }

  function capabilities(list) {
    const box = panel('Startup capabilities', 'info');
    box.append(el('p', 'muted', 'These probes describe host support, not current sensor health.'),
      Desktop.capabilityRows(list));
    return box;
  }

  // The record of the last administrator or timer check. Never a live check,
  // never an install: both need root outside this window.
  function updates(signal) {
    const box = panel('Updates', 'refresh');
    const state = el('p', 'muted', 'Reading update status…');
    state.setAttribute('role', 'status');
    box.append(state);
    const commands = el('details', 'shell-details');
    commands.append(el('summary', '', 'Administrator commands'),
      el('p', 'muted', 'An administrator can check for and install signed releases outside this window.'),
      el('p', 'mono', 'sudo syte-ctl update check'), el('p', 'mono', 'sudo syte-ctl update apply'));
    (async () => {
      try {
        const s = await Desktop.updateStatus();
        if (signal.aborted) return;
        const checked = s.checked_at !== null;
        const available = !checked ? 'Not checked yet' : s.update_available ? 'Yes' : s.error || !s.verified ? 'Unknown' : 'No';
        const installFailed = s.error === 'update installation failed; check installed version and service state';
        state.replaceWith(facts([
          [installFailed ? 'Last observed version' : 'Installed version', s.current_version],
          ['Recorded manifest', s.latest_version ?? 'Unknown'],
          ['Manifest signature', s.verified ? 'Verified at last check' : 'Not verified'],
          ['Update available', available], ['Channel', s.channel],
          ['Last recorded check', checked ? new Date(s.checked_at).toLocaleString() : 'Never']
        ]));
        if (s.error) box.append(el('p', 'settings-audit', s.error));
        box.append(el('p', 'muted', 'A saved signature check does not confirm installation or current service health.'));
      } catch {
        if (signal.aborted) return;
        state.textContent = 'Update status unavailable. Check the desktop and CLI versions.';
      }
      box.append(commands);
    })();
    return box;
  }

  register('settings', async (root, ctx) => {
    const view = el('div', 'settings-view');
    const heading = el('header');
    heading.append(el('h2', '', 'Local agent'),
      el('p', 'muted', 'Agent policy is read only. List preferences apply to this window.'));
    const snapshot = agentCoverage.snapshot(ctx);
    const health = Desktop.health(ctx.status);
    if (!snapshot.stale) heading.append(health);
    const agent = el('div', 'settings-stack');
    const client = el('div', 'settings-stack');
    const state = el('p', 'muted', 'Reading running configuration…');
    state.setAttribute('role', 'status');
    agent.append(state);
    client.append(preferences(), updates(ctx.signal));
    view.append(heading, agent, client);
    root.append(view);
    function stale() {
      const notice = panel('Stale snapshot', 'info');
      notice.setAttribute('role', 'alert');
      const retry = button('Refresh and retry', refresh);
      notice.append(el('p', 'muted', 'Refresh to read current settings and coverage.'), retry);
      const focused = agent.contains(document.activeElement);
      health.remove();
      agent.replaceChildren(notice);
      if (focused) retry.focus();
    }
    if (snapshot.stale) return stale();
    const timer = setTimeout(stale, 60000 - snapshot.age);
    ctx.signal.addEventListener('abort', () => clearTimeout(timer), { once: true });
    const coverage = panel('Coverage and delivery', 'overview');
    coverage.append(agentCoverage.report(ctx, snapshot, true));
    agent.append(coverage, networkScope(ctx));
    try {
      if (typeof Desktop.config !== 'function') {
        throw new Error('This client cannot read running settings. Check the desktop, CLI and agent versions.');
      }
      const config = await Desktop.config();
      if (ctx.signal.aborted) return;
      checkRuleSnapshot(ctx.status, config);
      const probes = config.capabilities;
      if (!['off', 'audit', 'protect'].includes(config.configured_mode) || !['off', 'audit'].includes(config.effective_mode) ||
          typeof config.enforcement_supported !== 'boolean' || !['error', 'warn', 'info', 'debug', 'trace'].includes(config.log_level) ||
          ![config.queue_capacity, config.queue_bytes, config.client_buffer_bytes].every(n => Number.isSafeInteger(n) && n > 0) ||
          !(Array.isArray(probes) || Array.isArray(probes?.items)) || items(probes).length > 128 ||
          items(probes).some(row => typeof row?.name !== 'string' || typeof row.available !== 'boolean')) {
        throw new Error('The agent returned an incomplete or incompatible configuration. Check the client and agent versions.');
      }
      state.replaceWith(response(config, snapshot.values), preexec(ctx.status.pipeline, snapshot.arming));
      agent.append(running(config), capabilities(probes));
    } catch (error) {
      if (ctx.signal.aborted) return;
      if (error.title === 'Stale snapshot') return stale();
      const notice = panel(error.title || 'Configuration unavailable', 'info');
      notice.setAttribute('role', 'alert');
      notice.append(el('p', 'muted', error.message), button('Refresh and retry', refresh));
      state.replaceWith(notice);
    }
  });
})();
