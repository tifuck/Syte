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
    const feedback = el('p', 'muted', 'Applies immediately in this window. Closing it resets these choices.');
    feedback.setAttribute('role', 'status');
    for (const [name, key, choices] of [
      ['Order loaded rules by', 'order', ['Load order', 'Title', 'Severity']],
      ['Matches per page', 'pageSize', [8, 16, 32]]
    ]) {
      const label = el('label', '', name);
      const select = el('select');
      for (const choice of choices) select.append(new Option(choice, choice));
      select.value = rulePreferences[key];
      select.addEventListener('change', () => {
        rulePreferences[key] = choices[select.selectedIndex];
        feedback.textContent = `Applied to this window: ${rulePreferences.order}, ${rulePreferences.pageSize} per page. Closing it resets these choices.`;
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
    mode.append(effective, el('span', 'muted', 'Effective global mode'));
    box.append(mode, facts([
      ['Configured mode', config.configured_mode],
      ['Automatic enforcement', config.enforcement_supported ? 'Supported' : 'Not supported']
    ]));
    const note = config.effective_mode === 'audit' ? 'Audit reports detections without stopping them automatically.' :
      'The global default is off. Individual rules may have overrides.';
    box.append(el('p', 'muted', note));
    return box;
  }

  function running(config) {
    const box = panel('Running configuration', 'host');
    const bytes = n => `${n.toLocaleString()} bytes`;
    box.append(facts([
      ['Generation', config.generation], ['Boot ID', config.boot_id], ['Log level', config.log_level],
      ['Event queue limit', `${config.queue_capacity.toLocaleString()} events`],
      ['Queue memory budget', bytes(config.queue_bytes)], ['Control client buffer', bytes(config.client_buffer_bytes)]
    ]), el('p', 'muted', 'Generation counts successful reloads since this agent started.'));
    return box;
  }

  function capabilities(list) {
    const box = panel('Startup capabilities', 'info');
    const rows = items(list);
    box.append(el('p', 'muted', 'These probes describe host support, not current sensor health.'));
    if (list.truncated) box.append(el('p', 'settings-audit', 'The agent truncated this list.'));
    if (!rows.length) box.append(el('p', '', 'No capabilities reported.'));
    for (const row of rows) {
      const line = el('div', 'settings-probe');
      line.append(el('span', 'mono', text(row.name)), el('span', 'muted', row.available ? 'Available' : 'Unavailable'));
      box.append(line);
    }
    return box;
  }

  register('settings', async (root, ctx) => {
    const view = el('div', 'settings-view');
    const heading = el('header');
    heading.append(el('h2', '', 'Agent settings'),
      el('p', 'muted', 'Read only. Changing agent policy requires administrator authorization outside this window.'));
    const agent = el('div', 'settings-stack');
    const client = el('div', 'settings-stack');
    const state = el('p', 'muted', 'Reading running configuration…');
    state.setAttribute('role', 'status');
    agent.append(state);
    client.append(preferences());
    view.append(heading, agent, client);
    root.append(view);
    try {
      if (typeof Desktop.config !== 'function') {
        throw new Error('This client cannot read running settings. Check the desktop, CLI and agent versions.');
      }
      const config = await Desktop.config();
      if (ctx.signal.aborted) return;
      if (!config?.boot_id) throw new Error('The agent returned an invalid configuration. Check the client and agent versions.');
      if (config.boot_id !== ctx.status.boot_id) {
        throw new Error('The configuration does not match the latest agent status. Refresh to read both again.');
      }
      const probes = config.capabilities;
      if (typeof config.generation !== 'string' || !/^\d{1,20}$/.test(config.generation) ||
          !['off', 'audit', 'protect'].includes(config.configured_mode) || !['off', 'audit'].includes(config.effective_mode) ||
          typeof config.enforcement_supported !== 'boolean' || !['error', 'warn', 'info', 'debug', 'trace'].includes(config.log_level) ||
          ![config.queue_capacity, config.queue_bytes, config.client_buffer_bytes].every(n => Number.isSafeInteger(n) && n > 0) ||
          !(Array.isArray(probes) || Array.isArray(probes?.items)) || items(probes).length > 128 ||
          items(probes).some(row => typeof row?.name !== 'string' || typeof row.available !== 'boolean')) {
        throw new Error('The agent returned an incomplete or incompatible configuration. Check the client and agent versions.');
      }
      agent.replaceChildren(response(config), running(config));
      client.append(capabilities(probes));
    } catch (error) {
      if (ctx.signal.aborted) return;
      const notice = panel(error.title || 'Configuration unavailable', 'info');
      notice.setAttribute('role', 'alert');
      notice.append(el('p', 'muted', error.message), button('Refresh and retry', refresh));
      agent.replaceChildren(notice);
    }
  });
})();
