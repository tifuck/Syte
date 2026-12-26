(() => {
  'use strict';
  const { register, el, text, items, button, icon, go, refresh } = window.Desktop;

  function panel(title, symbol) {
    const box = el('section', 'panel');
    const heading = el('h3', '', title);
    heading.prepend(icon(symbol));
    box.append(heading);
    return box;
  }

  function facts(pairs) {
    const list = el('dl');
    for (const [label, value] of pairs) list.append(el('dt', '', label), el('dd', 'mono', value));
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

  function response(config) {
    const box = panel('Response mode', 'response');
    const mode = el('div', 'settings-mode');
    const effective = el('strong', '', config.effective_mode);
    if (config.effective_mode === 'audit') effective.classList.add('settings-audit');
    mode.append(effective, el('span', 'muted', 'Effective global rule mode'));
    box.append(mode, facts([
      ['Configured mode', config.configured_mode],
      ['Automatic rule enforcement', config.enforcement_supported ? 'Supported' : 'Not supported']
    ]));
    const note = config.effective_mode === 'audit' ? 'Rules report detections without stopping them automatically.' :
      'The global default is off. Individual rules may have overrides.';
    box.append(el('p', 'muted', note));
    if (config.configured_mode === 'protect') {
      box.append(el('p', 'muted', 'Protect allows a local root operator to confirm manual actions outside this window.'));
    }
    return box;
  }

  function preexec(pipeline, mode) {
    const box = panel('Experimental pre-exec denial', 'shield');
    const rows = items(pipeline).filter(row => row.name.startsWith('preexec.'));
    if (!rows.length) {
      box.append(el('p', 'muted', !pipeline || pipeline.truncated ? 'Status unknown: incomplete counters.' :
        'Not supported by this agent build.'));
      return box;
    }
    const count = key => {
      const matches = rows.filter(row => row.name === `preexec.${key}`);
      return matches.length === 1 ? matches[0].value : 'Not reported';
    };
    const configured = count('configured');
    const armed = count('armed');
    let state = 'Unknown: incomplete or inconsistent counters';
    if (!pipeline.truncated) {
      if (configured === '0' && armed === '0') state = 'Disabled: no list selected';
      if (configured === '1' && armed === '0') state = 'Configured but not armed';
      if (configured === '1' && armed === '1' && mode === 'protect') state = 'Armed';
    }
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
    const limits = el('details', 'shell-details');
    limits.append(el('summary', '', 'Identity and buffers'), facts([
      ['Boot ID', config.boot_id], ['Queue memory budget', bytes(config.queue_bytes)],
      ['Control client buffer', bytes(config.client_buffer_bytes)]
    ]));
    box.append(facts([
      ['Log level', config.log_level], ['Event queue limit', `${config.queue_capacity.toLocaleString()} events`],
      ['Generation', config.generation]
    ]), el('p', 'muted', 'Generation counts successful reloads since this agent started.'), limits);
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
        if (typeof Desktop.updateStatus !== 'function') {
          throw new Error('This client cannot read update status. Check the desktop and CLI versions.');
        }
        const s = await Desktop.updateStatus();
        if (signal.aborted) return;
        const checked = s.checked_at !== null;
        const latest = s.latest_version === null ? 'Unknown' : `${s.latest_version} (signature verified)`;
        const available = !checked ? 'Not checked yet' : s.update_available ? 'Yes' : s.error ? 'Unknown' : 'No, up to date';
        state.replaceWith(facts([
          ['Installed version', s.current_version], ['Latest verified release', latest],
          ['Update available', available], ['Channel', s.channel],
          ['Last check', checked ? new Date(s.checked_at).toLocaleString() : 'Never']
        ]));
        if (s.error) box.append(el('p', 'settings-audit', `Last check or install failed: ${text(s.error)}`));
        box.append(commands);
      } catch (error) {
        if (signal.aborted) return;
        state.textContent = `${error.title || 'Update status unavailable'}. ${error.message}`;
        box.append(commands);
      }
    })();
    return box;
  }

  register('settings', async (root, ctx) => {
    const view = el('div', 'settings-view');
    const heading = el('header');
    heading.append(el('h2', '', 'Local agent'),
      el('p', 'muted', 'Agent policy is read only. List preferences apply to this window.'));
    if (ctx.configError?.title !== 'Stale snapshot') heading.append(Desktop.health(ctx.status));
    const agent = el('div', 'settings-stack');
    const client = el('div', 'settings-stack');
    const state = el('p', 'muted', 'Reading running configuration…');
    state.setAttribute('role', 'status');
    agent.append(state);
    client.append(preferences(), updates(ctx.signal));
    view.append(heading, agent, client);
    root.append(view);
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
      agent.replaceChildren(response(config), preexec(ctx.status.pipeline, config.configured_mode),
        running(config), capabilities(probes));
    } catch (error) {
      if (ctx.signal.aborted) return;
      const notice = panel(error.title || 'Configuration unavailable', 'info');
      notice.setAttribute('role', 'alert');
      notice.append(el('p', 'muted', error.message), button('Refresh and retry', refresh));
      agent.replaceChildren(notice);
    }
  });
})();
