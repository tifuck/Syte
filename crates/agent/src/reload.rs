//! Configuration reload (P1.4.6): SIGHUP or `systemctl reload`.
//!
//! # What a reload does
//!
//! On the main thread, never in the signal handler (the `signals` thread
//! only forwards the request, `daemon` module docs):
//!
//! 1. Read the file with the startup reader
//!    ([`config_file::load`](syte_trusted_files::config_file::load):
//!    the same path, the same owner, mode and size checks, the same
//!    parser). The read is bounded by the size limit; the main thread is
//!    not watched by the watchdog, and no other thread waits for it.
//! 2. Refuse, changing nothing, when the file cannot be read or is
//!    invalid, when it was removed since the agent read it (below), or
//!    when its reloadable paths overlap the running value of a
//!    restart-only path ([`Config::reloaded`]). One error line names the
//!    file, key and line with the text `--check-config` prints, and the
//!    counters record the failure.
//! 3. Otherwise compute the new running configuration: the reloadable
//!    keys ([`RELOAD`]) from the file, every
//!    other key as it was at start. Log each changed reloadable key at
//!    info with its old and new value, and each changed restart-only key
//!    at warn with the value still in use. Values of secret keys are never
//!    shown ([`Config::changes`]).
//! 4. Load behavior rules, IOC lists and YARA rules from the new `rules.*`
//!    directories, response mode and a fresh home lookup. A compilation
//!    failure or pack refusal with an active pack keeps the configuration and
//!    the rule set as they were.
//! 5. Apply: every step is an infallible in-memory store (the log filter,
//!    the client buffer limit for new subscribers), then the shared handle
//!    ([`ConfigState::current`]) is swapped to the new configuration and
//!    rule set ([`ConfigState::rules`]) in one step. So the running configuration is always the last valid file's
//!    reloadable keys plus the startup values of the restart-only keys,
//!    and a reload applies all of its changes or none.
//!
//! Sensors, the queue, the consumer and the control thread keep running
//! throughout: a reload touches none of them.
//!
//! # A removed file
//!
//! An agent that read a file keeps its configuration when the file is
//! gone at reload time, and reports a failure: a deleted configuration is
//! more likely an accident or tampering than a request for the defaults
//! (write an empty file for those). An agent that started on the defaults
//! (no file at the default path) stays on them while there is still no
//! file. With `--config` a missing file is an error anyway, as at start.
//!
//! # Coalescing
//!
//! [`Requests`] holds at most one pending request: signals that arrive
//! while one is pending are merged into it, and one that arrives during a
//! reload causes exactly one more reload afterwards.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use syte_common::{Change, Config, Counter, Ident, KeyReload, RELOAD, Reload, RuleHealth};
use syte_engine::alert::AgentAlert;
use syte_trusted_files::config_file::{LoadError, Origin};

use crate::logger;
use crate::rules::{self, Rules};

/// Executable digests per agent, about 200 bytes each.
pub(crate) const EXEC_CACHE_ENTRIES: usize = 4096;

/// The running configuration as later consumers read it, and the reload
/// counters for `status`.
#[derive(Debug)]
pub struct ConfigState {
    running: Mutex<Running>,
    #[cfg(feature = "preexec-lab")]
    preexec_cache: Arc<syte_engine::ioc::VerdictCache>,
    reloads: AtomicU64,
    failures: AtomicU64,
    last_failed: AtomicBool,
    loaded_unix_s: AtomicU64,
    pack_refusals: AtomicU64,
    last_pack_refused: AtomicBool,
}

#[derive(Debug)]
struct Running {
    config: Arc<Config>,
    origin: Origin,
    rules: Arc<Rules>,
    rule_health: RuleHealth,
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl ConfigState {
    /// The state after startup read `config` from `origin` and loaded
    /// `rules` with it.
    pub fn new(config: Config, origin: Origin, rules: Rules) -> Self {
        let refused = rules.pack_refused();
        let mut rule_health = RuleHealth::default();
        rules.home_diagnostics().record(&mut rule_health);
        Self {
            running: Mutex::new(Running {
                config: Arc::new(config),
                origin,
                rules: Arc::new(rules),
                rule_health,
            }),
            #[cfg(feature = "preexec-lab")]
            preexec_cache: Arc::new(syte_engine::ioc::VerdictCache::new(EXEC_CACHE_ENTRIES)),
            reloads: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            last_failed: AtomicBool::new(false),
            loaded_unix_s: AtomicU64::new(now_unix_s()),
            pack_refusals: AtomicU64::new(u64::from(refused)),
            last_pack_refused: AtomicBool::new(refused),
        }
    }

    /// Share only digests across exec checks and reloads, never a policy verdict.
    #[cfg(feature = "preexec-lab")]
    pub(crate) fn preexec_cache(&self) -> Arc<syte_engine::ioc::VerdictCache> {
        Arc::clone(&self.preexec_cache)
    }

    /// Read on the publishing thread before considering pre-exec admission.
    #[cfg(feature = "preexec-lab")]
    pub(crate) fn last_reload_failed(&self) -> bool {
        self.last_failed.load(Ordering::Relaxed)
    }

    pub(crate) fn refuse(&self, why: String) -> Outcome {
        // Whoever sees the log line sees the counters that go with it.
        self.failures.fetch_add(1, Ordering::Relaxed);
        self.last_failed.store(true, Ordering::Relaxed);
        log::error!("reload: configuration refused: {why}; keeping the running configuration");
        Outcome::Refused(why)
    }

    /// Records whether the latest rule load refused the configured pack.
    fn note_pack(&self, refused: bool) {
        self.pack_refusals
            .fetch_add(u64::from(refused), Ordering::Relaxed);
        self.last_pack_refused.store(refused, Ordering::Relaxed);
    }

    fn lock(&self) -> MutexGuard<'_, Running> {
        // Only whole values are stored under the lock.
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The running configuration. The response policy (`response.mode`,
    /// P4.1.1) and the rule loader (`rules.*`, P3.1.6) read it here; a
    /// value taken stays valid and whole, the next call sees the latest
    /// reload.
    pub fn current(&self) -> Arc<Config> {
        Arc::clone(&self.lock().config)
    }

    /// One immutable snapshot of behavior rules, [`Rules::ioc`] and
    /// [`Rules::yara`], published with the configuration they were loaded
    /// with. A snapshot stays whole across reloads.
    pub fn rules(&self) -> Arc<Rules> {
        Arc::clone(&self.lock().rules)
    }

    /// Capture one publication for control readers. Build and encode the
    /// page outside the lock shared with the event consumer.
    pub(crate) fn published(&self) -> (u64, Arc<Config>, Arc<Rules>) {
        let running = self.lock();
        (
            self.reloads.load(Ordering::Relaxed),
            Arc::clone(&running.config),
            Arc::clone(&running.rules),
        )
    }

    /// Cumulative findings, including attempts that did not replace the rules.
    pub(crate) fn rule_health(&self) -> RuleHealth {
        self.lock().rule_health.clone()
    }

    /// Count events, not matching rules or gated health notifications.
    pub(crate) fn note_evaluation_exhausted(&self) {
        let mut running = self.lock();
        let count = &mut running.rule_health.evaluations_exhausted;
        *count = count.saturating_add(1);
    }

    /// Raise only new findings. Unresolved directories count without an alert.
    pub(crate) fn raise_home_health(&self, before: &RuleHealth, mut raise: impl FnMut(AgentAlert)) {
        let after = self.rule_health();
        if after.homes_dropped > before.homes_dropped {
            raise(AgentAlert::RuleHomesDropped);
        }
        if after.home_read_failures > before.home_read_failures {
            raise(AgentAlert::RuleHomesReadFailed);
        }
    }

    /// Loads, start included, that refused the configured pack
    /// (`rules.pack_refusals`): the daemon compares it around a reload to
    /// raise the pack health alert.
    pub fn pack_refusals(&self) -> u64 {
        self.pack_refusals.load(Ordering::Relaxed)
    }

    /// The counters `status` lists: `config.reloads` (reloads that
    /// applied a file), `config.reload_failures` (reloads refused),
    /// `config.last_reload_failed` (1 if the latest reload was refused, so
    /// the running configuration is not the file on disk) and
    /// `config.loaded_unix_s` (when the running configuration was last
    /// read, start included, in seconds since the Unix epoch); the running
    /// rule set's ([`Rules::counters`]), `rules.pack_refusals` (loads,
    /// start included, that refused the configured pack) and
    /// `rules.last_pack_refused` (1 if the latest load refused it: the
    /// agent does not run the configured pack).
    pub fn counters(&self) -> Vec<Counter> {
        self.pipeline_counters(&self.rules())
    }

    /// Sample pack version and content from the same publication across reloads.
    pub(crate) fn status_counters(&self) -> (Vec<Counter>, RuleHealth) {
        let (rules, mut health) = {
            let running = self.lock();
            (Arc::clone(&running.rules), running.rule_health.clone())
        };
        health.content = rules.content_counters();
        health.ip_quality = Some(rules.ip_quality(SystemTime::now()));
        (self.pipeline_counters(&rules), health)
    }

    fn pipeline_counters(&self, rules: &Rules) -> Vec<Counter> {
        [
            ("config.reloads", self.reloads.load(Ordering::Relaxed)),
            (
                "config.reload_failures",
                self.failures.load(Ordering::Relaxed),
            ),
            (
                "config.last_reload_failed",
                u64::from(self.last_failed.load(Ordering::Relaxed)),
            ),
            (
                "config.loaded_unix_s",
                self.loaded_unix_s.load(Ordering::Relaxed),
            ),
            (
                "rules.pack_refusals",
                self.pack_refusals.load(Ordering::Relaxed),
            ),
            (
                "rules.last_pack_refused",
                u64::from(self.last_pack_refused.load(Ordering::Relaxed)),
            ),
        ]
        .into_iter()
        .filter_map(|(name, value)| {
            Some(Counter {
                name: Ident::new(name).ok()?,
                value,
            })
        })
        .chain(rules.counters())
        .collect()
    }
}

/// What a reload did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The file was taken. `changes` lists every key that differs from the
    /// running configuration, applied or not.
    Reloaded {
        /// The keys that differed.
        changes: Vec<Change>,
    },
    /// Refused; nothing changed. The text was logged at error level.
    Refused(String),
}

/// The log record of one changed key: info for an applied change, warn
/// for one that needs a restart.
pub fn describe(change: &Change) -> (log::Level, String) {
    match change.reload {
        Reload::Applied => (
            log::Level::Info,
            format!(
                "reload: {} changed from {} to {}",
                change.key, change.old, change.new
            ),
        ),
        Reload::Restart => {
            let reason = RELOAD
                .iter()
                .find(|row| row.key == change.key)
                .map_or("", |row: &KeyReload| row.reason);
            (
                log::Level::Warn,
                format!(
                    "reload: change of {} needs a restart ({reason}); still using {}",
                    change.key, change.old
                ),
            )
        }
    }
}

/// Reloads the configuration of `state` from `loaded`, the result of
/// reading `path` now (module docs). `load_rules` loads the rule set for
/// the new configuration, given the running set; its `Err` refuses the
/// reload. `apply` makes the reloadable values of the new configuration
/// take effect; it must not fail.
pub fn reload(
    state: &ConfigState,
    path: &Path,
    loaded: Result<(Config, Origin), LoadError>,
    load_rules: impl FnOnce(&Config, &Rules) -> Result<Rules, rules::LoadError>,
    apply: impl FnOnce(&Config),
) -> Outcome {
    let (running, running_origin, running_rules) = {
        let running = state.lock();
        (
            Arc::clone(&running.config),
            running.origin,
            Arc::clone(&running.rules),
        )
    };
    let shown = logger::escape(&path.to_string_lossy());
    let (file, origin) = match loaded {
        Ok(loaded) => loaded,
        Err(e) => return state.refuse(e.to_string()),
    };
    if origin == Origin::Defaults && running_origin == Origin::File {
        return state.refuse(format!(
            "{shown}: the file was removed since it was read; restore it, or write an empty \
             file for the defaults"
        ));
    }
    let next = match running.reloaded(&file) {
        Ok(next) => next,
        Err(e) => return state.refuse(format!("{shown}: {e}")),
    };
    let rules = match load_rules(&next, &running_rules) {
        Ok(rules) => rules,
        Err(error) => {
            state.note_pack(error.pack_refused);
            error.home_diagnostics.record(&mut state.lock().rule_health);
            return state.refuse(error.reason);
        }
    };
    state.note_pack(rules.pack_refused());
    let changes = running.changes(&file);
    for change in &changes {
        let (level, line) = describe(change);
        log::log!(level, "{line}");
    }
    apply(&next);
    {
        let mut running = state.lock();
        rules.home_diagnostics().record(&mut running.rule_health);
        *running = Running {
            config: Arc::new(next),
            origin,
            rules: Arc::new(rules),
            rule_health: running.rule_health.clone(),
        };
        state.reloads.fetch_add(1, Ordering::Relaxed);
    }
    state.last_failed.store(false, Ordering::Relaxed);
    state.loaded_unix_s.store(now_unix_s(), Ordering::Relaxed);
    let restart = changes
        .iter()
        .filter(|c| c.reload == Reload::Restart)
        .count();
    log::info!(
        "configuration reloaded from {shown}: {} change(s) applied, {restart} need a restart",
        changes.len() - restart
    );
    Outcome::Reloaded { changes }
}

/// Reload requests between the `signals` thread and the main thread: at
/// most one pending (module docs, coalescing).
#[derive(Debug, Default)]
pub struct Requests(AtomicBool);

impl Requests {
    /// Notes a request. Returns whether none was pending, so the caller
    /// must wake the main thread; otherwise the pending one covers it.
    pub fn request(&self) -> bool {
        !self.0.swap(true, Ordering::AcqRel)
    }

    /// Takes the pending request, right before a reload starts. Returns
    /// whether there was one.
    pub fn take(&self) -> bool {
        self.0.swap(false, Ordering::AcqRel)
    }
}

#[cfg(all(test, feature = "preexec-lab"))]
#[test]
fn preexec_reload_gate_stays_closed_until_a_successful_publication() {
    let config =
        Config::from_toml_str("[response]\nmode = 'protect'\npre_exec_list = 'local-demo'")
            .unwrap();
    let state = ConfigState::new(config.clone(), Origin::File, Rules::empty());
    let attempt = |candidate| {
        reload(
            &state,
            Path::new("agent.toml"),
            Ok((config.clone(), Origin::File)),
            |_, _| candidate,
            |_| {},
        )
    };
    assert!(!state.last_reload_failed());
    for pack_refused in [true, false] {
        let refused = attempt(Err(rules::LoadError {
            reason: "invalid candidate".into(),
            pack_refused,
            home_diagnostics: rules::homes::Diagnostics::default(),
        }));
        assert!(matches!(refused, Outcome::Refused(_)));
        assert!(state.last_reload_failed());
        let (generation, running, _) = state.published();
        assert_eq!(generation, 0);
        assert_eq!(running.response().pre_exec_list, "local-demo");
    }
    let accepted = attempt(Ok(Rules::empty()));
    assert!(matches!(accepted, Outcome::Reloaded { .. }));
    assert_eq!(state.published().0, 1);
    assert!(!state.last_reload_failed());
}

#[cfg(all(test, feature = "preexec-lab"))]
#[test]
fn preexec_cache_is_per_agent_and_does_not_pin_a_publication() {
    let state = || ConfigState::new(Config::default(), Origin::File, Rules::empty());
    let agent = state();
    let cache = agent.preexec_cache();
    assert!(!Arc::ptr_eq(&cache, &state().preexec_cache()));
    let old = Arc::downgrade(&agent.rules());
    let next = Config::from_toml_str(
        "[response]\nmode = 'protect'\npre_exec_list = 'local-demo'\n\
         pre_exec_timeout_ms = 25\npre_exec_max_bytes = 512\n",
    )
    .unwrap();
    let outcome = reload(
        &agent,
        Path::new("agent.toml"),
        Ok((next, Origin::File)),
        |_, _| Ok(Rules::empty()),
        |_| {},
    );
    assert!(matches!(outcome, Outcome::Reloaded { .. }));
    assert!(old.upgrade().is_none());
    let (generation, config, rules) = agent.published();
    assert_eq!(generation, 1);
    let response = config.response();
    assert_eq!(response.mode, syte_common::Mode::Protect);
    assert_eq!(response.pre_exec_list, "local-demo");
    assert_eq!(response.pre_exec_timeout_ms, 25);
    assert_eq!(response.pre_exec_max_bytes, 512);
    assert!(matches!(agent.refuse("busy".into()), Outcome::Refused(_)));
    let (after, active, running) = agent.published();
    assert_eq!(after, generation);
    assert!(Arc::ptr_eq(&active, &config));
    assert!(Arc::ptr_eq(&running, &rules));
    assert!(Arc::ptr_eq(&cache, &agent.preexec_cache()));
}

#[cfg(test)]
mod tests;
