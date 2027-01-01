(() => {
  'use strict';
  const { register, el, items, button, icon, go, refresh } = window.Desktop;

  function panel(title, symbol, preview) {
    const heading = el('h3', '', title);
    heading.prepend(icon(symbol, 18));
    if (preview === undefined) {
      const notice = el('section', 'panel');
      notice.append(heading);
      return notice;
    }
    const box = el('details', 'settings-group fold');
    const summary = el('summary');
    summary.append(heading, preview);
    box.append(summary);
    return box;
  }

  function facts(pairs) {
    const list = el('dl');
    for (const [label, value, className] of pairs) list.append(el('dt', '', label), el('dd', className, value));
    return list;
  }

  function details(label, ...content) {
    const box = el('details', 'shell-details');
    box.append(el('summary', '', label), ...content);
    return box;
  }

  function preferences() {
    const order = el('small', '', rulePreferences.order);
    const box = panel('Rule list', 'rules', order);
    const feedback = el('p', 'muted', 'Auto fits the window. Your choices reset when you close it.');
    feedback.setAttribute('role', 'status');
    for (const [name, key, choices] of [
      ['Sort by', 'order', ['Load order', 'Title', 'Severity']],
      ['Rows per page', 'pageSize', ['Auto', 8, 16, 32]]
    ]) {
      const label = el('label', '', name);
      const select = el('select');
      for (const choice of choices) select.append(new Option(typeof choice === 'number' ? `Up to ${choice}` : choice, choice));
      select.value = rulePreferences[key];
      select.addEventListener('change', () => {
        rulePreferences[key] = choices[select.selectedIndex];
        order.textContent = rulePreferences.order;
        const rows = rulePreferences.pageSize === 'Auto' ? 'fit to window' : `up to ${rulePreferences.pageSize} rows`;
        feedback.textContent = `This window: ${rulePreferences.order}, ${rows}. Closing the window resets these choices.`;
      });
      label.append(select);
      box.append(label);
    }
    box.append(feedback, button('View rules', () => go('rules'), 'settings-open'));
    return box;
  }

  function response(config, values) {
    const mode = config.effective_mode === 'audit' ? 'Report only' : 'Default off';
    const box = panel('Rule behavior', 'shield', el('small', '', mode));
    box.append(el('small', '', 'Read only'));
    const note = config.effective_mode === 'audit' ? 'By default, rules report matches without stopping them automatically.' :
      'Off is the default for rules, not a privacy pause. Collection and file checks can continue.';
    box.append(el('p', '', note), facts([
      ['Effective global rule mode', config.effective_mode, 'settings-mode'],
      ['Configured mode', config.configured_mode, 'settings-configured']
    ]));
    if (config.configured_mode === 'protect') {
      box.append(el('p', 'muted', 'Protect lets an administrator confirm manual actions outside this window.'));
    }
    box.append(details('Individual rules', facts([
      ['Active rules', values.get('rules.active') ?? 'Unknown'],
      ['Loaded rule overrides', values.get('rules.overrides') ?? 'Unknown'],
      ['Automatic rule enforcement', config.enforcement_supported ? 'Supported' : 'Not supported']
    ]), el('p', 'muted', 'Individual rules can use a different mode. Some overrides may not match a rule. Open Rules to see which mode each rule uses.')));
    return box;
  }

  function preexec(pipeline, state) {
    const box = details('Blocking before launch');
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
      el('p', 'muted', 'This experimental check needs a separate opt-in under Protect. It can block only eligible files directly in /var/tmp with a known-bad SHA-256 hash. If the check times out, the file can run.'));
    const totals = details('Pre-exec counters', facts([
      ['Seen', count('seen')], ['Allowed', count('allowed')], ['Denied', count('denied')],
      ['Timed out', count('timed_out')], ['Saturated', count('saturated')], ['Missed', count('missed')],
      ['Cached', count('cached')], ['Skipped (guard or rate limit)', count('protected')],
      ['Audit failures', count('audit_failed')], ['Errors', count('errors')]
    ]));
    box.append(totals);
    return box;
  }

  function running(config) {
    const bytes = n => `${n.toLocaleString()} bytes`;
    const watches = details('Home folders',
      el('p', 'muted', 'These options are off by default and require an agent restart. They cover up to 32 verified homes under /home. Folder counts alone do not show whether monitoring is running.'),
      facts([
        ['scan_downloads', 'Check eligible files saved or moved directly into Downloads. No integrity baseline.'],
        ['watch_user_persistence', 'Watch SSH authorization and user startup paths without reading their contents.']
      ]));
    const agent = details('Agent details',
      facts([
        ['Log level', config.log_level], ['Event queue limit', `${config.queue_capacity.toLocaleString()} events`],
        ['Queue memory budget', bytes(config.queue_bytes)], ['Control client buffer', bytes(config.client_buffer_bytes)],
        ['Boot ID', config.boot_id, 'mono'], ['Generation', config.generation, 'mono']
      ]), el('p', 'muted', 'Generation counts successful reloads since this agent started.'),
      el('h4', '', 'Startup checks'),
      el('p', 'muted', 'These checks show what the device supported at startup, not whether monitoring works now.'),
      Desktop.capabilityRows(config.capabilities));
    return [watches, agent];
  }

  function networkScope(ctx) {
    const box = details('Network monitoring');
    const note = el('p', 'muted', 'Connection monitoring, traffic counts, detection and saved history are optional. Check what the agent monitors and when it last checked each source.');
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
    const actions = el('div', 'settings-actions');
    actions.append(read, button('Traffic & history', () => go('network', 'evidence')));
    box.append(note, actions, result);
    return box;
  }

  // The record of the last administrator or timer check. Never a live check,
  // never an install: both need root outside this window.
  function updates(signal) {
    const version = el('small');
    const box = panel('Updates', 'refresh', version);
    const state = el('p', 'muted', 'Reading update status…');
    state.setAttribute('role', 'status');
    box.append(state);
    const commands = details('Administrator commands',
      el('p', 'muted', 'An administrator can check for and install signed releases outside this window.'),
      el('p', 'mono', 'sudo syte-ctl update check'), el('p', 'mono', 'sudo syte-ctl update apply'));
    (async () => {
      try {
        const s = await Desktop.updateStatus();
        if (signal.aborted) return;
        const checked = s.checked_at !== null;
        const available = !checked ? 'Not checked yet' : s.update_available ? 'Yes' : s.error || !s.verified ? 'Unknown' : 'No';
        const installFailed = s.error === 'update installation failed; check installed version and service state';
        version.textContent = s.error ? 'Update issue' : available === 'Yes' ? 'Update available' :
          available === 'No' ? s.current_version : available;
        state.replaceWith(facts([
          [installFailed ? 'Last observed version' : 'Installed version', s.current_version],
          ['Update available', available],
          ['Last recorded check', checked ? new Date(s.checked_at).toLocaleString() : 'Never']
        ]));
        if (s.error) box.append(el('p', 'settings-audit', s.error));
        box.append(details('Last check details', facts([
          ['Recorded manifest', s.latest_version ?? 'Unknown'],
          ['Manifest signature', s.verified ? 'Verified at last check' : 'Not verified'], ['Channel', s.channel]
        ]), el('p', 'muted', 'A saved signature check does not confirm installation or current service health.')));
      } catch {
        if (signal.aborted) return;
        version.textContent = 'Unavailable';
        state.textContent = 'Update status unavailable. Check the desktop and CLI versions.';
      }
      box.append(commands);
    })();
    return box;
  }

  register('settings', async (root, ctx) => {
    const view = el('div', 'settings-view');
    const snapshot = agentCoverage.snapshot(ctx);
    const agent = el('div', 'settings-stack');
    const client = el('div', 'settings-stack');
    const state = el('p', 'muted', 'Reading running configuration…');
    state.setAttribute('role', 'status');
    agent.append(state);
    client.append(preferences(), updates(ctx.signal));
    view.append(agent, client);
    root.append(view);
    function stale() {
      const notice = panel('Stale snapshot', 'info');
      notice.setAttribute('role', 'alert');
      const retry = button('Refresh and retry', refresh);
      notice.append(el('p', 'muted', 'Refresh to read current settings and coverage.'), retry);
      const focused = agent.contains(document.activeElement);
      agent.replaceChildren(notice);
      if (focused) retry.focus();
    }
    if (snapshot.stale) return stale();
    const timer = setTimeout(stale, 60000 - snapshot.age);
    ctx.signal.addEventListener('abort', () => clearTimeout(timer), { once: true });
    const problems = ctx.status.health_problems;
    const monitoring = panel('Monitoring', 'host', el('small', problems?.length ? 'shell-warning' : '',
      !problems ? 'Unknown' : problems.length ? 'Limited' : 'Active'));
    monitoring.append(Desktop.health(ctx.status), details('Coverage and alert delivery', agentCoverage.report(ctx, snapshot, true)), networkScope(ctx));
    agent.append(monitoring);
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
      const policy = response(config, snapshot.values);
      policy.append(preexec(ctx.status.pipeline, snapshot.arming));
      state.replaceWith(policy);
      monitoring.append(...running(config));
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
