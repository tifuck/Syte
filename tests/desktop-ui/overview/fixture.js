// Isolated extension for the shared desktop fixture, loaded before DOMContentLoaded.
window.addEventListener('DOMContentLoaded', () => {
  'use strict';
  const scenario = new URLSearchParams(location.search).get('case');
  const nextBoot = 'abababab-1111-2222-3333-444444444444';
  const reply = window.agentReply;
  const lossKeys = ['sensor.process.records.no_key', 'sensor.process.fork.records.no_key', 'sensor.process.exit.records.no_key',
    'sensor.process.records.unknown_kind', 'sensor.process.exit.last_thread_unknown', 'sensor.file.roots.late', 'tree.evicted'];
  if (scenario === 'overview') {
    window.checkOverviewRange = () => {
      const range = document.getElementById('range');
      const live = document.querySelector('#announce[role="status"]');
      const compact = matchMedia('(max-width: 440px)').matches;
      if (!(range instanceof HTMLSelectElement) || range.disabled || !live) throw new Error('Missing native range or live status');
      range.focus();
      for (const [value, label, short, count] of [['1', 'Last hour', '1h', 2], ['24', 'Last 24 hours', '24h', 72]]) {
        range.value = value;
        range.dispatchEvent(new Event('change'));
        const option = range.selectedOptions[0];
        if (document.activeElement !== range || option.textContent !== label || option.label !== (compact ? short : label) ||
            live.textContent !== `${label} · ${count} loaded alerts in selected range`) throw new Error(`Wrong range: ${live.textContent}`);
        const chart = document.querySelector('section.ov-activity');
        const history = chart?.closest('details');
        if (!history?.querySelector('summary')?.offsetHeight) throw new Error('Missing alert history control');
        if (!history.open) history.querySelector('summary').click();
        if (!history.open) throw new Error('Alert history did not open');
        const heading = chart.querySelector('header > h2');
        if (!heading?.id || !heading.offsetHeight || heading.textContent !== 'Alerts over time' ||
            chart.getAttribute('aria-labelledby') !== heading.id || document.getElementById(heading.id) !== heading) {
          throw new Error('Activity section not named by its visible heading');
        }
      }
      return true;
    };
    // Check 'toolbar' after the first wheel, then call without arguments
    // after wheeling the content. Synthetic events cannot test hit targeting.
    let toolbarWheel = false;
    let toolbarChecked = false;
    let contentWheel = false;
    document.addEventListener('wheel', event => {
      if (!event.isTrusted || event.deltaY <= 0) return;
      if (event.target.closest('#topbar')) toolbarWheel = true;
      if (toolbarChecked && event.target.closest('#main')) contentWheel = true;
    }, { capture: true, passive: true });
    window.checkOverviewScroll = stage => {
      const assert = (ok, message) => { if (!ok) throw new Error(message); };
      const main = document.getElementById('main');
      const menu = document.getElementById('menu');
      const toolbar = document.getElementById('topbar');
      const last = document.querySelector('.overview > :last-child');
      const key = (target, key) => target.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
      function frame() {
        const doc = document.scrollingElement;
        const bar = toolbar.getBoundingClientRect();
        assert(!scrollY && !scrollX && doc.scrollHeight <= innerHeight + 1 && doc.scrollWidth <= innerWidth + 1,
          'Document overflowed or moved outside the viewport');
        assert(bar.top === 0 && bar.bottom <= main.getBoundingClientRect().top && main.clientHeight > 0 &&
          main.scrollWidth <= main.clientWidth + 1, 'Toolbar or main area clipped');
        if (innerWidth <= 760 || innerHeight < 500) assert(menu.offsetHeight && menu.getBoundingClientRect().left >= 0,
          'Navigation disappeared');
      }
      frame();
      assert(main.tabIndex === 0 && last && main.scrollHeight > main.clientHeight, 'Open the populated Overview at small size');
      if (stage === 'toolbar') {
        assert(toolbarWheel && main.scrollTop === 0, 'Wheel over toolbar first; it must not scroll the content');
        toolbarChecked = true;
        return true;
      }
      assert(contentWheel && main.scrollTop > 0, 'Wheel over Overview content after checking the toolbar');
      const select = document.getElementById('range');
      assert(key(select, 'End'), 'Overview stole native range keys');
      const refresh = document.getElementById('refresh');
      refresh.focus();
      key(refresh, 'End');
      frame();
      assert(document.activeElement === main && main.scrollTop > 0 && last.getBoundingClientRect().bottom <= innerHeight + 1,
        'Last Overview panel unreachable');
      key(main, 'Home');
      frame();
      assert(main.scrollTop === 0 && document.activeElement === main, 'Home did not return keyboard focus to the top');
      return true;
    };
  }
  const modeLabels = ['Effective global rule mode', 'Configured mode'];
  const noModeLabels = page => modeLabels.every(label => !page.textContent.includes(label));
  if (scenario === 'config-denied' || scenario === 'config-stale') {
    window.checkOverviewStatus = async () => {
      Desktop.go('settings');
      await new Promise(requestAnimationFrame);
      const page = document.querySelector('.settings-view');
      const notice = scenario === 'config-denied' ? 'Access denied' : 'Stale snapshot';
      if (!page.querySelector('[role="alert"]')?.textContent.includes(notice) || page.querySelector('.settings-mode') || !noModeLabels(page)) {
        throw new Error(`Expected ${notice} without current modes`);
      }
      return true;
    };
    return;
  }
  if (scenario?.startsWith('protection-')) {
    const variant = scenario.slice('protection-'.length);
    const generation = '9007199254740993';
    const previous = '9007199254740992';
    const max = '18446744073709551615';
    const optional = variant === 'optional';
    const failure = variant === 'delivery';
    const missing = variant === 'missing';
    const legacy = variant === 'legacy';
    const unavailable = variant === 'unavailable';
    const yaraOnly = variant === 'private-yara' || variant === 'public-yara';
    const losses = variant === 'losses';
    const seedRace = variant === 'seed-race';
    const ages = [
      [0, 'process_fork', 'event admitted to queue'],
      [1, 'process_exit', 'event admitted to queue'],
      [2, 'tcp_connect', 'connect attempt queued; not network delivery'],
      [3, 'tcp_flows', 'validated TCP transition'],
      [4, 'udp_monitor', 'local addresses revalidated'],
      [5, 'dns_queries', 'parsed local DNS query'],
      [6, 'scan_downloads', 'Downloads watch root rechecked; not a scan'],
      [7, 'watch_user_persistence', 'persistence watch root rechecked'],
      [8, 'ld_so_preload', '/etc watch root rechecked'],
      [9, 'cron_d', 'watch root rechecked'],
      [10, 'exec_ioc_checks', 'content check completed in this generation'],
      [11, 'alert_stream', 'stream line written; not client receipt'],
      [32, 'configuration', 'configuration published'],
      [32, 'rule_pack', 'verified rule pack published'],
      [32, 'ip_list_dates', 'loaded local IP list dates current at load'],
      [1, 'detectors', 'one applicable detector ran this generation'],
      [10, 'ioc_sha256', 'SHA-256 lookup this generation'],
      [2, 'ioc_ip', 'IP lookup this generation'],
      [11, 'yara', 'public YARA check this generation'],
      [1, 'behavior_rules', 'behavior rule pass this generation'],
      [5, 'first_seen', 'path lookup or write confirmed'],
      [1, 'consumer', 'event processing completed'],
      [1, 'process_tree', 'tree update confirmed'],
      [0, 'store', 'verified write'],
      [0, 'delivery', 'verified write'],
      [17, 'scan_worker', 'complete manual scan in this generation'],
      [17, 'last_scan', 'complete manual scan in this generation']
    ];
    const probes = ['namespace.pid.initial', 'namespace.time.initial', 'kernel.btf', 'bpf.ring_buffer', 'fanotify']
      .map(name => ({ name, required: true, available: true }));
    let recovered = false;
    let corrupt;
    window.agentReply = result => {
      const status = result.data?.[0];
      if (!legacy && status?.effective_mode) {
        status.capabilities = probes;
        if (optional) status.configured_mode = status.effective_mode = 'off';
      }
      if (!status?.sensors) return reply(result);
      if (legacy) {
        delete status.coverage;
        status.health_problems = ['coverage unknown (not reported)'];
        return reply(result);
      }
      // Supply the gauges behind the required checks, including real zero
      // loss counts. A failed TCP connection is intentionally nonzero.
      status.sensors = ['process', 'file'].map(name => ({ name, seen: '9', sent: '9', filtered: '0', dropped: '0' }));
      status.capabilities = probes;
      const counters = new Map(status.pipeline.map(row => [row.name, row.value]));
      const add = (prefix, names, value = '0') => {
        for (const key of names.split(' ')) counters.set(`${prefix}${key}`, value);
      };
      add('sensor.process.', 'built_in connect.attached tcp.available', '1');
      add('sensor.process.', 'lost.ring lost.assembly fork.lost.ring exit.lost.ring count_read_failed records.malformed fork.records.malformed exit.records.malformed');
      add('sensor.process.', 'connect.lost.ring connect.lost.unreadable connect.records.malformed tcp.missed tcp.lost tcp.invalid');
      add('sensor.process.', 'tcp.failed', '7');
      add('sensor.file.', 'ld_so_preload.watched shell_startup.watched cron_d.watched profile_d.watched systemd_system.watched', '1');
      add('sensor.file.', 'lost.overflow records.malformed marks.failed marks.unsupported_filesystem');
      add('queue.', 'refused evicted losing');
      add('consumer.', 'failed unstamped');
      add('tree.', 'seed_pending seed_incomplete refused guard_overflow');
      for (const key of lossKeys) counters.set(key, losses ? '1' : '0');
      add('tree.', 'seeds_rejected', seedRace ? '2' : '0');
      if (seedRace || variant === 'live') {
        add('tree.', 'expired', '4');
        add('sensor.process.', 'fork.records.threads exit.records.threads', '5');
      }
      add('config.', 'last_reload_failed');
      add('rules.', 'loaded active overrides pack.default.version', '1');
      add('rules.', 'last_pack_refused local_skipped');
      if (!unavailable) add('yara.', 'public_rules', variant === 'private-yara' ? '0' : '2');
      add('preexec.', 'configured armed', optional ? '0' : '1');
      add('alerts.', 'failed unstamped updated store_refused update_refused store_failed update_failed forget_lost incidents_record_failed incidents_record_lost');
      add('alerts.', 'stored', missing || (failure && !recovered) ? '0' : '1');
      if (unavailable) {
        counters.delete('rules.pack.default.version');
        add('rules.', 'loaded');
        counters.delete('rules.active');
        add('rules.', 'last_pack_refused', '1');
        add('preexec.', 'configured armed');
        for (const name of counters.keys()) if (name.startsWith('alerts.')) counters.delete(name);
        add('alerts.', 'store_available');
      }
      if (failure) add('alerts.', 'store_refused update_refused store_failed update_failed forget_lost incidents_record_failed incidents_record_lost', '2');
      if (optional) {
        add('network.', 'udp.active udp.dropped dns.enabled');
        add('network.', 'udp.pauses', '1');
      }
      status.pipeline = [...counters].map(([name, value]) => ({ name, value }));
      status.rule_health = { homes_dropped: '0', homes_unresolved: '0', home_read_failures: '0', evaluations_exhausted: '0',
        content: ['ioc.sha256', 'ioc.ip', 'ioc.lists', 'ioc.local_skipped', 'yara.rules'].map((name, i) => ({ name, value: ['2', '0', '1', '0', '3'][i] })) };
      if (unavailable || yaraOnly) {
        for (const counter of status.rule_health.content) {
          if (unavailable || counter.name !== 'yara.rules') counter.value = '0';
        }
      }
      const checks = [];
      const check = (names, reason, state = 'live', required = true) => {
        for (const name of names.split(' ')) checks.push({ name, required, state, reason });
      };
      check('probes', 'startup_probes_passed');
      check('process_exec process_fork process_exit tcp_connect tcp_flows', 'attached');
      check('ld_so_preload shell_startup cron_d profile_d systemd_system', 'watched');
      check('tcp_loss queue', 'no_reported_loss');
      if (losses) {
        check('process_loss process_tree', 'loss_since_start', 'degraded');
        check('file_loss', 'watch_gap_since_start', 'degraded');
      } else {
        check('process_loss file_loss process_tree', 'no_reported_loss');
        if (seedRace) check('tree_seed_history', 'partial_seed_possible', 'unknown', false);
      }
      check('consumer', 'consumer_running');
      check('configuration', 'published');
      check('rule_pack', 'verified_pack');
      check('detectors', 'detectors_enabled');
      check('scan_worker observations', 'worker_healthy');
      check('store', 'store_open');
      if (failure && !recovered) check('delivery', 'over_budget', 'degraded');
      else if (missing) check('delivery', 'no_verified_write', 'unknown');
      else check('delivery', 'write_verified');
      check('behavior_rules', 'report_only', 'live', false);
      if (unavailable) check('yara', 'none_loaded', 'unavailable', false);
      else if (variant === 'private-yara') check('yara', 'private_helpers_only', 'unavailable', false);
      else check('yara', 'public_rules_loaded', 'live', false);
      if (optional) {
        check('udp_monitor dns_queries', 'capture_suspended', 'paused', false);
        check('scan_downloads', 'still_off', 'restart_required', false);
        check('watch_user_persistence', 'not_requested', 'off', false);
      } else check('udp_monitor dns_queries scan_downloads watch_user_persistence', 'not_requested', 'off', false);
      const running = { udp_monitor: optional, dns_queries: optional, scan_downloads: false, watch_user_persistence: false };
      const delivery = { degraded: failure && !recovered, episodes: failure ? '3' : '0', losses: failure ? max : '0',
        retries: failure ? generation : '0', last_write_age_s: missing || (failure && !recovered) ? null : 0, over_budget: failure && !recovered };
      const scan = { boot_id: status.boot_id, generation, ioc_hashes: '2', yara_rules: '3', files: 1, matched: 0,
        clean: 1, skipped: 0, timed_out: 0, bytes: '42', elapsed_ns: '91', stopped: null, complete: true, findings_queued: 0, findings_dropped: 0 };
      if (yaraOnly) scan.ioc_hashes = '0';
      // Contradictory summaries must not inherit a positive check.
      if (variant === 'queued') scan.findings_queued = 1;
      if (variant === 'excess') Object.assign(scan, { matched: 1, clean: 0, findings_queued: 18 });
      if (variant === 'stale-scan') scan.generation = previous;
      if (failure) {
        Object.assign(scan, { files: 4, matched: 2, clean: 0, skipped: 1, timed_out: 1, stopped: 'time_limit',
          complete: false, findings_queued: 1, findings_dropped: 1 });
        check('last_scan', 'finding_dropped', 'degraded', false);
        check('delivery_history', 'loss_since_start', 'degraded', false);
      } else if (missing) {
        delete scan.complete;
        delete scan.findings_queued;
        delete scan.findings_dropped;
        check('last_scan', 'missing_evidence', 'unknown', false);
      } else if (variant === 'boot') {
        scan.boot_id = nextBoot;
        check('last_scan', 'different_generation', 'stale', false);
      } else if (optional) {
        scan.generation = previous;
        check('last_scan', 'different_generation', 'stale', false);
      } else if (variant === 'private-yara') check('last_scan', 'missing_evidence', 'unknown', false);
      else if (variant !== 'no-scan-row') check('last_scan', 'checks_complete', 'live', false);
      if (variant === 'live') {
        checks.find(row => row.name === 'probes').last_success_age_s = Number(BigInt(status.uptime_ns) / 1000000000n);
        checks.find(row => row.name === 'delivery').last_success_age_s = delivery.last_write_age_s;
        checks.find(row => row.name === 'last_scan').last_success_age_s = 17;
        checks.find(row => row.name === 'observations').last_success_age_s = 4;
      }
      status.coverage = { generation, checks, requested: { ...running, scan_downloads: optional }, running, delivery, last_scan: scan };
      if (variant === 'ages') {
        check('exec_ioc_checks alert_stream', 'loss_since_start', 'degraded', false);
        check('ioc_sha256', 'hashes_loaded', 'live', false);
        check('ioc_ip', 'networks_loaded', 'live', false);
        check('ip_list_dates', 'dates_current', 'live', false);
        check('first_seen', 'no_reported_loss', 'live', false);
        status.rule_health.content.find(c => c.name === 'ioc.ip').value = '1';
        status.rule_health.content.find(c => c.name === 'ioc.lists').value = '2';
        for (const [seconds, name] of ages) {
          const row = checks.find(row => row.name === name);
          row.last_success_age_s = seconds;
          if (Object.hasOwn(running, name)) {
            running[name] = status.coverage.requested[name] = true;
            Object.assign(row, { state: 'degraded', reason: name === 'watch_user_persistence' ? 'home_watch_gaps' : 'loss_since_start' });
          }
        }
      }
      status.health_problems = failure && !recovered ? ['delivery degraded (over_budget)'] : missing ? ['delivery unknown (no_verified_write)'] : [];
      if (losses) status.health_problems = ['process_loss degraded (loss_since_start)', 'file_loss degraded (watch_gap_since_start)',
        'process_tree degraded (loss_since_start)'];
      if (unavailable) {
        status.coverage.delivery = null;
        const reasons = { store: 'store_not_open', delivery: 'store_not_open', rule_pack: 'pack_refused',
          detectors: 'no_effective_detector', behavior_rules: 'no_rules' };
        status.health_problems = ['alert store unavailable (alerts.store_available 0)'];
        for (const row of checks) {
          if (reasons[row.name]) Object.assign(row, { state: 'unavailable', reason: reasons[row.name] });
          if (row.name === 'queue') Object.assign(row, { state: 'unknown', reason: 'missing_evidence' });
          if (row.name === 'last_scan') Object.assign(row, { state: 'degraded', reason: 'incomplete_scan' });
          if (row.required && row.state !== 'live') status.health_problems.push(`${row.name} ${row.state} (${row.reason})`);
        }
        Object.assign(scan, { ioc_hashes: '0', yara_rules: '0', complete: false, skipped: 1, clean: 0 });
      }
      if (variant === 'truncated') {
        status.coverage.checks = { items: checks, truncated: true };
        status.health_problems = ['coverage unknown (truncated evidence)'];
      }
      if (variant === 'conflict') {
        check('dns_queries', 'questions_enabled', 'live', false);
        check('last_scan', 'checks_complete', 'live', false);
        status.health_problems = ['dns_queries coverage ambiguous', 'last_scan coverage ambiguous'];
      }
      if (variant === 'generation') {
        status.coverage.generation = previous;
        status.health_problems = ['configuration stale (generation_mismatch)'];
      }
      if (variant === 'limit') while (checks.length < 64) check(`scope_${checks.length}`, 'x'.repeat(64), 'live', false);
      corrupt?.(status.coverage);
      return reply(result);
    };
    window.checkOverviewStatus = async () => {
      const query = selector => document.querySelector(selector);
      const assert = (ok, message) => { if (!ok) throw new Error(message); };
      function inspect(settings) {
        const page = query(settings ? '.settings-view' : '.overview');
        const box = page.querySelector('.shell-coverage');
        if (variant === 'generation') {
          assert(!box && page.textContent.toLowerCase().includes('stale snapshot') && !page.querySelector('.settings-mode, .shell-health') &&
            noModeLabels(page), 'Mixed generations');
          return;
        }
        if (settings) {
          for (const panel of [page.querySelector('.settings-mode').closest('details'), box.closest('.settings-group')]) {
            assert(!panel.open && panel.querySelector('summary').offsetHeight, 'Missing settings disclosure');
            panel.querySelector('summary').click();
            assert(panel.open, 'Cannot expand policy or monitoring');
          }
          const terms = [...page.querySelectorAll('dl > dt')].filter(dt => modeLabels.includes(dt.textContent));
          const modes = optional ? ['off', 'off'] : ['audit', 'protect'];
          assert(terms.length === 2 && terms[0].parentElement === terms[1].parentElement, 'Missing or duplicate response modes');
          terms.forEach((dt, i) => {
            const dd = dt.nextElementSibling;
            assert(dt.textContent === modeLabels[i] && dt.offsetHeight && dd?.matches('dd') && dd.offsetHeight &&
              !dd.childElementCount && dd.textContent === modes[i], `Missing or incorrect ${modeLabels[i]}`);
          });
          assert(terms[0].nextElementSibling.matches('.settings-mode'), 'Effective mode lost its pill');
        }
        const details = box?.closest('details');
        const toggle = details?.querySelector(':scope > summary');
        assert(toggle?.offsetHeight && !details.open, 'Missing monitoring details or diagnostics open by default');
        toggle.click();
        assert(details.open && box.offsetHeight && box.scrollWidth <= box.clientWidth + 1, 'Missing or clipped status');
        const has = phrase => box.textContent.includes(phrase);
        const health = page.querySelector('.shell-health').textContent;
        const writes = box.querySelector('.shell-delivery');
        writes.querySelector('summary').click();
        assert(writes.open && writes.querySelector('p').offsetHeight && has('Gaps before restart are unknown'), 'Delivery counters unreachable');
        if (legacy) {
          assert(has('Coverage checks unknown') && has('Alert delivery: unknown') && has('Last manual scan: not reported') &&
            health.includes('coverage unknown (not reported)') && page.textContent.includes(settings ? 'Active rulesUnknown' : 'Active rules: unknown'),
            'Legacy status invented evidence');
          return;
        }
        const checks = box.querySelector('.shell-checks');
        assert(checks.open === settings && has(`Generation ${generation} · Observed at 273600000000000 ns of agent uptime`), 'Lost observation scope');
        if (!settings) checks.querySelector('summary').click();
        const row = name => [...checks.querySelectorAll('li')].find(item => item.firstElementChild.textContent === name)?.textContent;
        if (variant === 'truncated') {
          assert(has('unknown · list truncated') && !has('Observed: live') && !has('Alert delivery: write verified') &&
            health.includes('truncated evidence') && has('Last manual scan: unknown'), 'Trusted a cut list');
          return;
        }
        assert(row('process_exec').includes('RequiredObserved: live') && row('udp_monitor').includes('Optional'), 'Lost check requirements');
        if (variant === 'ages') {
          for (const [seconds, name, scope] of ages) {
            assert(row(name).includes(`Last successful check: ${seconds} s ago (${scope})`), `Wrong check scope: ${name}`);
          }
          assert(row('process_exec').includes('Last successful check: unknown') && row('udp_monitor').includes('Observed: degraded') &&
            row('alert_stream').includes('Observed: degraded') && checks.scrollWidth <= checks.clientWidth + 1, 'Age hid a gap or overflowed');
        }
        if (losses) assert(health.includes('process_loss degraded') && health.includes('file_loss degraded') &&
          row('file_loss').includes('watch gap since start') && row('process_tree').includes('Observed: degraded'), 'Lost required gap evidence');
        if (variant === 'live') assert(health === 'Agent health: ok' && row('process_tree').includes('Observed: live'),
          'Normal expiry or thread filtering implied a gap');
        if (seedRace) assert(health === 'Agent health: ok' && row('process_tree').includes('RequiredObserved: live') &&
          row('tree_seed_history').includes('OptionalObserved: unknown · partial seed possible') && !row('process_tree').includes('loss since start'),
          'Startup rejections presented as confirmed live event loss');
        if (variant === 'limit') assert(checks.querySelectorAll('li').length === 64 && row('scope_63').includes('x'.repeat(64)) &&
          checks.scrollWidth <= checks.clientWidth + 1, 'Lost or clipped last check');
        if (variant === 'conflict') assert(row('dns_queries').includes('Observed: unknown') && health.includes('coverage ambiguous') &&
          row('last_scan').includes('Observed: unknown'), 'Accepted a duplicate');
        if (['queued', 'excess', 'no-scan-row', 'conflict', 'private-yara'].includes(variant)) {
          assert(has('Last manual scan: unknown') && !has('Last manual scan: complete') && !row('last_scan')?.includes('Observed: live'),
            'Inferred completion without consistent, unique scan evidence');
        }
        if (variant === 'queued') assert(has('matched: 0') && has('Findings queued: 1'), 'Hidden contradictory counts');
        if (variant === 'excess') assert(has('matched: 1') && has('Findings queued: 18'), 'Hidden excess findings');
        if (variant === 'private-yara') assert(has('0 IOC hashes, 3 YARA rules') && row('yara').includes('private helpers only'), 'Missing detector limitation');
        if (variant === 'public-yara') assert(has('0 IOC hashes, 3 YARA rules') && row('yara').includes('public rules loaded') &&
          has('Last manual scan: complete'), 'Rejected verified public YARA checks');
        if (optional || variant === 'stale-scan') assert(has('Last manual scan: stale') && !has('Last manual scan: complete') &&
          has(`generation ${previous} (stale)`), 'Stale scan promoted to complete');
        if (optional) {
          assert(health === 'Agent health: ok' && row('dns_queries').includes('Observed: paused · capture suspended') &&
            row('scan_downloads').includes('Observed: restart required') && row('scan_downloads').includes('Requested: on · Running: off') &&
            row('watch_user_persistence').includes('Observed: off') && has(`generation ${previous} (stale)`), 'Lost optional state or scan generation');
          assert(page.textContent.includes(settings ? 'not a privacy pause' : 'off (not a pause') && page.textContent.toLowerCase().includes('collection'),
            'Off represented as a collection pause');
        }
        if (variant === 'boot') assert(has('Last manual scan: stale · different agent boot') && !has('Last manual scan: complete') &&
          !has('Findings queued:'), 'Adopted another boot’s scan');
        if (unavailable) assert(health.includes('no_effective_detector') && row('rule_pack').includes('Observed: unavailable · pack refused') &&
          has('Alert delivery: unavailable') && has('Committed alerts: unknown') && has('Last manual scan: partial') &&
          has('0 IOC hashes, 0 YARA rules') && !has('write verified') && page.textContent.includes(settings ? 'Active rules0' : 'Active rules: 0'),
          'Presented disabled detection or a closed store as working');
        if (failure) {
          assert(health.includes('delivery degraded') && has('Alert delivery: degraded') && has('over budget') && has(`losses: ${max}`) &&
            has(`retries: ${generation} · episodes: 3`) && has('Last verified write: unknown'), 'Lost delivery failure');
          assert(has('Committed alerts: 0') && has('Writes refused: 2 · failed: 2') && has('Updates refused: 2 · failed: 2') &&
            has('Lost feedback: 2') && has('Incident writes failed: 2 · lost: 2'), 'Lost write counters');
          assert(has('Last manual scan: partial') && has('matched: 2 · skipped: 1 · timed out: 1 · stopped: time limit') &&
            has('Findings queued: 1 · dropped: 1') && has('not proof of committed alerts'), 'Lost match or overstated delivery');
        } else if (missing) {
          assert(has('Alert delivery: unknown') && has('Last manual scan: unknown') && has('Findings queued: unknown · dropped: unknown') &&
            !has('Last manual scan: complete'), 'Missing proof reported as successful');
        } else if (variant === 'live') {
          assert(row('last_scan').includes('Last successful check: 17 s ago') && row('delivery').includes('Last successful check: 0 s ago') &&
            row('probes').includes('Last successful check: 273600 s ago') && row('observations').includes('Last successful check: 4 s ago') &&
            ['process_exec', 'process_fork', 'process_exit', 'tcp_connect'].every(name => row(name).includes('Last successful check: unknown')) &&
            checks.textContent.includes('not times of observed events'), 'Missing check age or inferred event time');
          assert(health === 'Agent health: ok' && has('Last manual scan: complete') && has('Alert delivery: write verified') &&
            has('Last verified write: 0 s ago') && !checks.querySelector('.shell-warning'), 'Verified snapshot not shown');
          if (!settings) assert(has('audit (report only)') && has('Loaded overrides: 1') && has('Pre-exec: Armed'), 'Conflated default, override or arming');
          else assert(page.textContent.includes('Loaded rule overrides1') && page.textContent.includes('At snapshotArmed') &&
            page.textContent.includes('without stopping them automatically'), 'Lost rule policy');
        }
      }
      inspect(false);
      assert(!query('#ov-sensors').textContent.includes('sensor.process.tcp.failed'), 'TCP outcome was a sensor failure');
      if (variant === 'live') assert(!query('#ov-sensors summary.ov-warn'), 'Failed connection triggered a loss warning');
      if (losses || seedRace || variant === 'live') {
        const values = new Map([...document.querySelectorAll('#ov-sensors dt')].map(dt => [dt.textContent, dt.nextElementSibling.textContent]));
        assert(lossKeys.every(name => values.get(name) === (losses ? '1' : '0')), 'Missing or incorrect required loss counter');
        assert(query('#ov-sensors').textContent.includes(`tree.seeds_rejected: ${seedRace ? 2 : 0}`), 'Startup rejections missing');
        if (losses) assert(query('#ov-sensors summary.ov-warn')?.textContent.includes('7 nonzero'), 'Wrong nonzero loss count');
        else assert(!query('#ov-sensors summary.ov-warn'), 'Ordinary tree expiry, thread filtering or seed rejection counted as a gap');
      }
      Desktop.go('settings');
      await new Promise(requestAnimationFrame);
      inspect(true);
      if (failure) {
        recovered = true;
        await Desktop.refresh();
        await new Promise(requestAnimationFrame);
        const delivery = query('.shell-delivery').textContent;
        assert(delivery.includes('write verified') && delivery.includes(`losses: ${max}`) && delivery.includes('Committed alerts: 1') &&
          !delivery.includes('over budget'), 'Recovery erased losses or lacked verified write');
      }
      if (variant === 'live') {
        const now = Date.now;
        try {
          Date.now = () => now() + 60000;
          Desktop.go('overview');
          assert(query('.ov-pipeline').textContent.includes('stale snapshot') && !query('.overview .shell-coverage, .overview .shell-health'),
            'Expired Overview kept a live verdict or report');
          Desktop.go('settings');
          const page = query('.settings-view');
          assert(page.textContent.includes('Stale snapshot') && noModeLabels(page) && !query('.settings-mode, .shell-coverage, .shell-health'),
            'Expired settings still showed live coverage');
        } finally {
          Date.now = now;
          Desktop.go('settings');
        }
      }
      if (variant === 'private-yara') {
        try {
          corrupt = c => Object.assign(c.checks.find(row => row.name === 'last_scan'), { state: 'live', reason: 'checks_complete' });
          await Desktop.refresh();
          await new Promise(requestAnimationFrame);
          inspect(true);
        } finally { corrupt = undefined; }
      }
      if (variant === 'limit') {
        try {
          for (const change of [
            c => c.checks.push(c.checks[0]), c => { c.checks[0].reason = '<tag>'; }, c => { c.running.dns_queries = 'off'; },
            c => { c.delivery.retries = '18446744073709551616'; }, c => { c.last_scan.boot_id = nextBoot.toUpperCase(); },
            c => { c.last_scan.findings_dropped = 4294967296; }
          ]) {
            corrupt = change;
            const error = await Agent.status().catch(error => error);
            assert(error.title === 'Invalid response', `Accepted invalid coverage: ${change}`);
          }
        } finally { corrupt = undefined; }
      }
      return true;
    };
    return;
  }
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
      const notice = document.querySelector('.ov-review #notice');
      if (!notice?.offsetHeight || !notice.querySelector('#newer').offsetHeight || !notice.querySelector('#history-info > summary').offsetHeight) {
        throw new Error('Limited history and the next read must stay accessible beside the alert count');
      }
      Desktop.go('processes');
      if (notice.offsetHeight || document.querySelector('#main > #notice:not([hidden])')) throw new Error('Routine alert limits became a global warning');
      document.querySelector('#bell').click();
      const dialog = document.querySelector('#overlay[open]');
      if (!dialog?.innerText.includes('Newer alerts may be missing.') || !dialog.innerText.includes('Load newer alerts')) {
        throw new Error('Partial history is missing from notifications');
      }
      dialog.close();
      Desktop.go('overview');
      await Desktop.refresh();
      if (retention) {
        check('1 open in loaded records', 'History truncated');
        const range = document.getElementById('range');
        range.value = '1';
        range.dispatchEvent(new Event('change'));
        check('0 open in loaded records', 'Some alerts may be missing.');
        const announcement = document.getElementById('announce').textContent;
        if (announcement !== 'Last hour · 0 loaded alerts · Activity: 60 in selected range · Partial alert history') {
          throw new Error(`Lost activity count or history caveat: ${announcement}`);
        }
      } else check('100 open');
      return true;
    };
    return;
  }
  if (scenario?.startsWith('coverage-')) {
    const variant = scenario.slice('coverage-'.length);
    const downloads = variant === 'downloads';
    const loss = variant === 'losses';
    const saturated = variant === 'saturated';
    const off = variant === 'off';
    const interrupted = variant === 'stale' || variant === 'disconnected';
    let healthBefore;
    window.agentReply = result => {
      const row = result.data?.[0];
      if (interrupted && row?.processes) {
        healthBefore = document.querySelector('.ov-read .shell-health')?.textContent;
        if (variant === 'disconnected') return reply({ id: result.id, ok: false, data: [], error: 'Agent is not running' });
        row.boot_id = nextBoot;
      }
      if (row?.sensors) {
        Object.assign(row.sensors[0], { sent: loss ? '16' : '23', dropped: loss ? '11' : '0' });
        row.rule_health = { content: [{ name: 'ioc.ip', value: '0' }] };
        const counters = {
          'sensor.process.built_in': '1', 'sensor.process.connect.attached': off ? '0' : '1',
          'sensor.file.ld_so_preload.watched': off ? '0' : '1', 'sensor.file.cron_d.watched': off ? '0' : '1',
          'sensor.file.systemd_system.watched': off ? '0' : '1',
          'sensor.file.profile_d.watched': off || downloads ? '0' : '1', 'sensor.file.shell_startup.watched': off ? '0' : '1',
          'alerts.download_checked': downloads ? '9007199254740993' : '0',
          'alerts.download_missed': downloads ? '3' : '0', 'alerts.download_saturated': downloads ? '4' : '0',
          'sensor.process.connect.lost.ring': loss ? '2' : '0', 'sensor.process.connect.lost.unreadable': loss ? '3' : '0',
          'queue.evicted': loss ? '4' : '0', 'queue.refused': loss ? '7' : '0',
          'alerts.live_missed': loss ? '9007199254740993' : '0', 'alerts.live_saturated': loss || saturated ? '6' : '0',
          'alerts.live_abandoned': loss ? '1' : '0'
        };
        for (const key of [...lossKeys, 'tree.seeds_rejected']) counters[key] = '0';
        if (variant !== 'home-default') Object.assign(counters, {
          'sensor.home.downloads.watched': downloads ? '2' : '0', 'sensor.home.persistence.watched': downloads ? '7' : '0',
          'sensor.home.roots.expired': downloads ? '5' : '0', 'sensor.home.records.rejected': downloads ? '2' : '0',
          'sensor.home.roots.missing': '8'
        });
        if (downloads) Object.assign(counters, { 'alerts.live_missed': '8', 'alerts.live_saturated': '9' });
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
          counters['sensor.file.shell_startup.watched'] = '2';
          row.pipeline.push({ name: 'sensor.home.downloads.watched', value: '2' }, { name: 'alerts.download_checked', value: '1' });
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
      const summary = box?.closest('details')?.querySelector(':scope > summary');
      assert(summary?.offsetHeight && !box.closest('details').open, 'Diagnostics should start collapsed');
      summary.click();
      assert(box.closest('details').open && box.offsetHeight && box.scrollWidth <= box.clientWidth && document.querySelector('#ov-sensors').hidden,
        'Coverage must fit outside the collapsed sensor details');
      const health = document.querySelector('.ov-read .shell-health');
      assert((interrupted ? healthBefore : health?.textContent) === 'Agent health: ok', 'Core health changed');
      if (interrupted) assert(!health && !box.querySelector('.shell-coverage') &&
        document.querySelector('.ov-map').textContent.includes(variant === 'stale' ? 'Boot ID changed' : 'Disconnected'),
        'Interrupted process read retained a live verdict or report');
      const current = box.querySelector('.ov-current');
      const history = box.querySelector('.ov-history');
      const watches = box.querySelector('.ov-watches');
      const checks = box.querySelector('.ov-downloads');
      if (variant === 'truncated' || interrupted) {
        assert(!watches && !checks, 'Untrusted file coverage');
        assert(!current && !history && box.textContent.includes('unknown') && box.textContent.includes(interrupted ? 'stale' : variant),
          'Untrusted snapshot');
      } else {
        const flags = [...current.querySelectorAll('span')].map(node => node.textContent.split(': ')[1]);
        const expected = { partial: 'unknown on off unknown', conflict: 'unknown unknown unknown on',
          legacy: 'unknown unknown unknown unknown', off: 'off off off off' };
        assert(flags.join(' ') === (expected[variant] || 'on on on on'), current.textContent);
        assert(current.querySelectorAll('.ov-warn').length === flags.filter(flag => flag === 'off').length, 'Wrong warnings');
        const absent = watches.textContent.includes('Optional home watches: not reported (off by default)');
        assert(absent === (variant === 'home-default' || variant === 'legacy'), 'Wrong optional watch status');
        if (variant === 'home-default') {
          assert(!watches.querySelector('.ov-warn') && !watches.textContent.includes('unknown') &&
            checks.textContent.endsWith('hashes verified: 0 · missed: 0 · refused at capacity: 0'), 'Absent home gauges with live totals');
        } else if (variant === 'zero') {
          assert(!document.querySelector('#ov-sensors summary.ov-warn'), 'Missing optional directories warned as losses');
        } else if (variant === 'conflict' || variant === 'legacy') {
          assert(watches.textContent.includes('crontab: unknown') && (absent || watches.textContent.includes('Downloads unknown')) &&
            checks.textContent.includes('hashes verified: unknown'), 'Missing or conflicting telemetry treated as valid');
        } else if (off) {
          assert(watches.querySelectorAll('.ov-warn').length === 2 && watches.textContent.includes('Downloads 0, user persistence 0') &&
            !checks.querySelector('strong'), 'Optional watches treated as required');
        }
        const totals = history.textContent;
        assert(totals.startsWith('Since startup') && !history.querySelector('.ov-threat, .ov-warn'), 'Losses presented as incidents');
        if (downloads) {
          assert(watches.textContent.includes('profile.d: off, profile, bash.bashrc & crontab: on') &&
            watches.textContent.includes('Downloads 2, user persistence 7'), watches.textContent);
          assert(checks.textContent.endsWith(`hashes verified: ${9007199254740993n.toLocaleString()} · missed: 3 · refused at capacity: 4`) &&
            checks.querySelectorAll('strong').length === 2 && !checks.querySelector('.ov-warn, .ov-threat'), checks.textContent);
          assert(totals.includes('Missed automatic live checks: 8') && totals.includes('Live checks refused (at capacity): 9'), totals);
          const details = new Map([...document.querySelectorAll('#ov-sensors dt')].map(dt => [dt.textContent, dt.nextElementSibling.textContent]));
          assert(details.get('alerts.download_missed') === '3' && details.get('alerts.download_saturated') === '4' &&
            details.get('sensor.home.roots.expired') === '5' && details.get('sensor.home.records.rejected') === '2' &&
            !details.has('sensor.home.roots.missing') && !details.has('alerts.download_checked'), 'Wrong loss details');
        } else if (loss || saturated) {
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
