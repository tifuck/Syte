//! Opt-in network evidence behind the alert path: retained history on the
//! `alerts` thread ([`history`]) and audit detection on the consumer thread
//! ([`detect`]). Independent, opt-in caller-image baselines ([`baseline`])
//! use the same store thread, never the history journal or alert write slots.
//!
//! # Startup
//!
//! Call these on the main thread, in this order, before the pipeline starts
//! and also when every network opt-in is off, since a run without history
//! must clear what an earlier run kept:
//!
//! 1. [`AlertPath::connect_network`] on the path the live consumer will own,
//!    before it takes it. It returns the [`Hooks`] and a [`NetworkLink`].
//!    Hooks of disabled outputs are `None`. Without a store there is no path:
//!    use `Hooks::default()`, which reports the detector and the history as
//!    unavailable.
//! 2. `Network::start` with those hooks, only if monitoring is on.
//! 3. [`NetworkLink::connect`] with the started `Network`, then
//!    [`NetworkControl::reload`] with the startup configuration to load the
//!    approved indicators.
//!
//! # Scope changes
//!
//! Make them through [`NetworkControl`], **instead of** `Network::restrict`
//! and `Network::pause`: it changes the worker's scope and the policy of both
//! consumers in one step. [`NetworkControl::reload`] takes the configuration
//! of the accepted file, also when nothing in it changed, since a reload is
//! how the operator replaces indicators. It reads files for up to a second;
//! never call it from a sensor, the consumer or the control thread. A file
//! that is valid but whose rules are refused changes nothing, with one
//! exception: if it opts out of anything, call it then, before the rules are
//! read. That scope is new, so its indicators are loaded for it; their own
//! approval, not the refused rules, decides on them. `Network::set_udp_verified` stays with its owner:
//! consumers notice the new generation themselves.
//!
//! # Shutdown
//!
//! 1. Stop the pipeline's sensors, then flush the feed into the worker and
//!    the worker into both queues (`network::Feed::flush`), while the consumer
//!    still runs: facts take another way than events and arrive later.
//! 2. Close the event queue: the consumer finishes detection.
//! 3. [`AlertService::shutdown`]: retained history uses what the alerts left
//!    of the reserve.
//! 4. `network::Worker::shutdown`, last, because it revokes every ticket
//!    that is still queued. Stopping it earlier is safe and loses only those.
//!
//! Steps 1 and 2 end at [`others_deadline`], so the reserve stays with the
//! `alerts` thread. Step 4 only joins a thread that has nothing left to do.
//!
//! # Priority
//!
//! The history has its own bounded queues. The `alerts` thread serves them
//! only when no request is waiting, one batch at a time, never waits for
//! another writer and gives all its rows up before an alert is refused for
//! space: reported as lost, counted in `alerts.network_store_lost` and logged
//! once until a record is stored again. Detection takes evidence only while fewer than a quarter of
//! [`WRITES_MAX`] writes are queued, so process and file alerts, then scans,
//! keep their room. What is left behind is counted, never waited for.

use std::fmt;
use std::sync::MutexGuard;

use syte_common::{BootId, Config, NetworkCoverage, NetworkGaps};
use syte_engine::ioc::network::NetworkIndicators;
use syte_engine::network::NetworkLosses;

use super::*;
use crate::network::{HistoryRead, Hooks, Live, Network, OutputSample, RECORDS_MAX, Ticket};
use crate::network_sources::{NetworkSources, Scope, SourceError};

mod baseline;
pub(super) mod detect;
pub(super) mod history;

/// Live facts and questions between two polls of the consumer.
const LIVE_MAX: usize = 512;
/// History reads at once; the control loop answers `busy` beyond them.
const HISTORY_READS_MAX: usize = 4;

/// The lookup side of an approved publication, replaced in tests.
pub(super) trait Indicators: Send {
    fn expiries(&self) -> Option<(WallTime, WallTime)> {
        None
    }

    fn current(&mut self, now: Option<WallTime>)
    -> Result<Option<&NetworkIndicators>, SourceError>;
}

impl Indicators for NetworkSources {
    fn expiries(&self) -> Option<(WallTime, WallTime)> {
        self.indicator_expiries()
    }

    fn current(
        &mut self,
        now: Option<WallTime>,
    ) -> Result<Option<&NetworkIndicators>, SourceError> {
        self.indicators(now)
    }
}

pub(super) type Source = Option<Box<dyn Indicators>>;
type Load = fn(Scope, Option<WallTime>) -> (Result<usize, SourceError>, Source);

fn load(scope: Scope, now: Option<WallTime>) -> (Result<usize, SourceError>, Source) {
    let mut sources = NetworkSources::default();
    let lists = sources.reload(scope, now).indicators;
    let source = matches!(lists, Ok(1..)).then(|| Box::new(sources) as Box<dyn Indicators>);
    (lists, source)
}

/// Last load and subsequent withdrawals, not a claim about any particular
/// lookup. An old consumer cannot overwrite a replacement's check.
type IndicatorState = (&'static str, &'static str);
const LOADING: IndicatorState = ("unknown", "loading");
const LOADED: IndicatorState = ("unknown", "approved_lists_loaded");
const CURRENT: IndicatorState = ("live", "approved_lists_current");
const PARTIAL: IndicatorState = ("degraded", "some_lists_expired");
const ABSENT: IndicatorState = ("off", "no_approved_lists");
const WITHDRAWN: IndicatorState = ("unavailable", "source_withdrawn");

fn refusal(error: SourceError) -> IndicatorState {
    ("unavailable", error.indicator_reason())
}

struct Publication {
    epoch: u64,
    state: IndicatorState,
    expiries: Option<(WallTime, WallTime)>,
    // Shared by reload, detector and status. Never reset on replacement.
    latest: u64,
}

impl Publication {
    fn active(&self) -> bool {
        matches!(self.state, LOADED | CURRENT | PARTIAL)
    }

    fn withdraw(&mut self, state: IndicatorState) {
        if self.active() && self.state != state {
            self.state = state;
            log::warn!("approved network indicators: {}", state.1);
        }
    }

    fn clock(&mut self, now: WallTime) -> Option<WallTime> {
        if now.as_unix_nanos() == 0 || now.as_unix_nanos() < self.latest {
            let error = refusal(SourceError::Clock);
            if self.state == LOADING {
                self.state = error;
            } else {
                self.withdraw(error);
            }
            return None;
        }
        self.latest = now.as_unix_nanos();
        if let Some((first, last)) = self.expiries {
            if now >= last {
                self.withdraw(refusal(SourceError::Expired));
            } else if now >= first {
                self.withdraw(PARTIAL);
            }
        }
        Some(now)
    }
}

struct Watched {
    source: Box<dyn Indicators>,
    check: Arc<Mutex<Publication>>,
    epoch: u64,
}

impl Indicators for Watched {
    fn current(
        &mut self,
        now: Option<WallTime>,
    ) -> Result<Option<&NetworkIndicators>, SourceError> {
        let result = self.source.current(now);
        let mut check = self.check.lock().unwrap_or_else(PoisonError::into_inner);
        // An idle check or an unrelated operation can be first to see a
        // clock fault. A later valid clock cannot reapprove that publication.
        // Keep actual lookup errors for the detector's loss accounting.
        if check.epoch != self.epoch || !check.active() {
            return result.map(|_| None);
        }
        match &result {
            Err(error) => check.withdraw(refusal(*error)),
            Ok(None) => check.withdraw(WITHDRAWN),
            Ok(Some(_)) if now.is_none() => {
                check.withdraw(refusal(SourceError::Clock));
                return Err(SourceError::Clock);
            }
            Ok(Some(_)) if check.state == LOADED && check.expiries.is_some() => {
                check.state = CURRENT
            }
            Ok(Some(_)) => {}
        }
        result
    }
}

/// What both consumers may do now, always read together with the generation
/// it belongs to.
struct Policy {
    /// The opt-ins, without the host checks that `Network` adds.
    scope: NetworkCoverage,
    /// Rejects indicators loaded for an earlier policy.
    epoch: u64,
    /// Indicators the consumer has not taken yet; `Some(None)` revokes.
    offer: Option<Source>,
}

/// Shared by the control handle, the consumer and the `alerts` thread.
pub(super) struct Link {
    /// History or detection was on at startup. Neither can be added later.
    configured: bool,
    net: OnceLock<Network>,
    owner: Weak<Shared>,
    indicators: Arc<Mutex<Publication>>,
    policy: Mutex<Policy>,
    learning: baseline::Learning,
    stats: Stats,
}

impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link")
            .field("configured", &self.configured)
            .finish_non_exhaustive()
    }
}

// `status` has little room left for counters: one per loss a reader can act
// on, not one per cause.
#[derive(Default)]
struct Stats {
    stored: AtomicU64,
    /// Refused, expired in the queue, or given up for alert space.
    store_lost: AtomicU64,
    purge_failed: AtomicBool,
    /// Episodes without space beside the alerts, each logged once. Not in
    /// `status`: the records are in `store_lost`.
    cleared: AtomicU64,
    observed: AtomicU64,
    /// Expired or abandoned evidence, and lookups that could not tell.
    lost: AtomicU64,
    /// Every loss the detector counts.
    detector: AtomicU64,
    poll: AtomicU64,
}

fn add(counter: &AtomicU64, n: usize) {
    counter.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
}

impl Link {
    fn policy(&self) -> MutexGuard<'_, Policy> {
        self.policy.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The policy and the worker's generation, which only change together.
    /// 0 until the worker is connected, when no ticket exists.
    fn scope(&self) -> (NetworkCoverage, u64) {
        let policy = self.policy();
        let generation = self.net.get().map_or(0, Network::generation);
        (policy.scope.clone(), generation)
    }

    /// A UTC reading, or `None` if the clock went back since the last one:
    /// an expired approval must not become valid again.
    fn utc(&self) -> Option<WallTime> {
        self.indicators
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clock(health_clock().1)
    }

    /// Losses of the current scope, for the gaps of `network.list` pages.
    fn gaps(&self, delta: NetworkGaps) {
        if let Some(net) = self.net.get() {
            net.gaps(delta);
        }
    }

    fn store_lost(&self, n: usize) {
        if n != 0 {
            add(&self.stats.store_lost, n);
            self.gaps(NetworkGaps {
                store: u64::try_from(n).ok(),
                ..NetworkGaps::default()
            });
        }
    }

    fn missed(&self, n: usize) {
        if n != 0 {
            add(&self.stats.lost, n);
            self.gaps(NetworkGaps {
                queue: u64::try_from(n).ok(),
                ..NetworkGaps::default()
            });
        }
    }

    fn publish(&self, losses: NetworkLosses) {
        let NetworkLosses {
            invalid,
            stale,
            evicted,
            saturated,
            accounting,
            refused,
        } = losses;
        let total = [invalid, stale, evicted, saturated, accounting, refused]
            .into_iter()
            .fold(0, u64::saturating_add);
        self.stats.detector.store(total, Ordering::Relaxed);
        self.stats.poll.store(boot_ns(), Ordering::Release);
    }

    fn store_available(&self) -> bool {
        self.owner.upgrade().is_some_and(|s| {
            !s.unavailable
                && !s.stopping.load(Ordering::Acquire)
                && !s.failed.load(Ordering::Acquire)
        })
    }

    fn sample(&self) -> OutputSample {
        let state = {
            let mut check = self
                .indicators
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if check.active() || check.state == LOADING {
                check.clock(health_clock().1);
            }
            check.state
        };
        OutputSample {
            poll: self.stats.poll.load(Ordering::Acquire),
            lost: self.stats.detector.load(Ordering::Relaxed) != 0
                || self.stats.lost.load(Ordering::Relaxed) != 0,
            indicators: state,
            store_available: self.store_available(),
            purge_failed: self.stats.purge_failed.load(Ordering::Relaxed),
            store_lost: self.stats.store_lost.load(Ordering::Relaxed) != 0,
        }
    }

    #[cfg(test)]
    pub(super) fn cleared(&self) -> u64 {
        self.stats.cleared.load(Ordering::Relaxed)
    }

    /// The `alerts.network_*` counters; none unless history or detection was
    /// on at startup.
    pub(super) fn counters(&self) -> impl Iterator<Item = (&'static str, u64)> + use<> {
        let s = &self.stats;
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let counters = [
            ("alerts.network_stored", load(&s.stored)),
            ("alerts.network_store_lost", load(&s.store_lost)),
            ("alerts.network_observed", load(&s.observed)),
            (
                "alerts.network_lost",
                load(&s.lost).saturating_add(load(&s.detector)),
            ),
        ];
        self.configured.then_some(counters).into_iter().flatten()
    }
}

impl AlertStats {
    /// Opt-out stops reads at once, but an earlier run's rows can still await
    /// erasure. Keep the policy off and report the failed purge separately,
    /// including at startup when there is no network worker.
    pub(crate) fn include_network_purge<const N: usize>(
        &self,
        checks: &mut syte_common::List<syte_common::CoverageCheck, N>,
    ) {
        let Some(link) = self.shared.network.get() else {
            return;
        };
        let mut append = |label: &str, (state, reason): IndicatorState| {
            if checks.is_truncated() || checks.items().len() == N {
                return;
            }
            let (Ok(name), Ok(state), Ok(reason)) =
                (Ident::new(label), Ident::new(state), Ident::new(reason))
            else {
                return;
            };
            let check = syte_common::CoverageCheck {
                name,
                state,
                reason,
                required: false,
                last_success_age_s: None,
            };
            *checks = checks.items().iter().cloned().chain([check]).collect();
        };
        let policy = link.policy();
        if link.stats.purge_failed.load(Ordering::Relaxed)
            && (policy.scope.history_ms == 0 || policy.scope.paused)
        {
            append("network_purge", ("degraded", "history_purge_failed"));
        }
        if let Some(state) = link
            .learning
            .health(policy.scope.paused, link.store_available())
        {
            append("network_baselines", state);
        }
    }
}

/// The step between [`AlertPath::connect_network`] and the started worker.
pub struct NetworkLink {
    link: Arc<Link>,
    pub(super) load: Load,
}

impl NetworkLink {
    /// Connects the worker started with the hooks of the same call.
    pub fn connect(self, net: Network) -> NetworkControl {
        let _ = self.link.net.set(net.clone());
        let link = Arc::downgrade(&self.link);
        net.monitor_outputs(Box::new(move || link.upgrade().map(|l| l.sample())));
        NetworkControl {
            net,
            link: self.link,
            load: self.load,
        }
    }
}

/// The main thread's handle for scope changes (module docs).
pub struct NetworkControl {
    net: Network,
    link: Arc<Link>,
    load: Load,
}

impl NetworkControl {
    /// Whether the valid file withdraws learning even if it keeps detection
    /// and socket history. Check before accepting any replacement rules.
    pub(crate) fn narrows_baselines(&self, file: &Config) -> bool {
        !file.agent().network_baselines && self.link.learning.enabled.load(Ordering::Acquire)
    }

    /// Narrows both consumers and the worker to `file`, the configuration of
    /// the accepted file, and loads its indicators again. Returns how many
    /// lists are in force: 0 with detection off, paused or nothing approved.
    /// On an error there are none; the scope change stands.
    pub fn reload(&self, file: &Config) -> Result<usize, SourceError> {
        self.change(|scope| {
            self.net.restrict(file);
            let revoked = self.narrows_baselines(file);
            if scope.restrict(file) || revoked {
                self.link.learning.withdraw(revoked);
            }
        })
    }

    /// Pauses or resumes. Queued evidence, detector state and indicators
    /// are gone at once; a resume loads the indicators again, with the result
    /// of [`Self::reload`]. The history stays hidden for the rest of the run.
    pub fn pause(&self, paused: bool) -> Result<usize, SourceError> {
        self.change(|scope| {
            self.net.pause(paused);
            if paused {
                self.link.learning.withdraw(false);
            }
            scope.paused = paused;
        })
    }

    /// For logging changes only; a repeated successful load is not a recovery.
    pub(crate) fn indicator_state(&self) -> IndicatorState {
        match self
            .link
            .indicators
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state
        {
            CURRENT => LOADED,
            state => state,
        }
    }

    fn change(&self, update: impl FnOnce(&mut NetworkCoverage)) -> Result<usize, SourceError> {
        let check = Arc::clone(&self.link.indicators);
        let (allowed, epoch, replacing) = {
            let mut policy = self.link.policy();
            policy.epoch = policy.epoch.wrapping_add(1);
            let replacing = {
                let mut previous = check.lock().unwrap_or_else(PoisonError::into_inner);
                let replacing = previous.active() || previous.state == WITHDRAWN;
                previous.epoch = policy.epoch;
                previous.expiries = None;
                previous.state = LOADING;
                replacing
            };
            self.link.stats.poll.store(0, Ordering::Release);
            update(&mut policy.scope);
            policy.offer = Some(None);
            let scope = &policy.scope;
            let indicators = scope.detection && !scope.paused;
            let allowed = Scope {
                context: false,
                indicators,
                dns: indicators && scope.dns,
            };
            if !indicators {
                check.lock().unwrap_or_else(PoisonError::into_inner).state = ("off", "disabled");
                return Ok(0);
            }
            (allowed, policy.epoch, replacing)
        };
        let now = self.link.utc().ok_or(SourceError::Clock)?;
        let (lists, source) = (self.load)(allowed, Some(now));
        let mut policy = self.link.policy();
        if policy.epoch != epoch {
            return Err(SourceError::Changed);
        }
        let mut publication = check.lock().unwrap_or_else(PoisonError::into_inner);
        if publication.state != LOADING {
            return Err(SourceError::Clock);
        }
        let now = publication
            .clock(health_clock().1)
            .ok_or(SourceError::Clock)?;
        let (lists, source) = match (lists, source) {
            (Ok(n @ 1..), Some(source)) => (n, source),
            (Ok(0), _) => {
                publication.state = if replacing { WITHDRAWN } else { ABSENT };
                return Ok(0);
            }
            (result, _) => {
                let error = result.err().unwrap_or(SourceError::Io);
                publication.state = refusal(error);
                return Err(error);
            }
        };
        publication.expiries = source.expiries();
        if publication.expiries.is_some_and(|(_, last)| now >= last) {
            publication.state = refusal(SourceError::Expired);
            return Err(SourceError::Expired);
        }
        publication.state = LOADED;
        drop(publication);
        policy.offer = Some(Some(Box::new(Watched {
            source,
            check,
            epoch,
        })));
        Ok(lists)
    }
}

impl AlertPath {
    /// Connects the network outputs `config` turns on to this path and to the
    /// `alerts` thread (module docs). With history off it clears what an
    /// earlier run kept and does nothing else. `boot` is the event stamper's
    /// boot id. Works once; a second call or a stopped service is refused.
    pub fn connect_network(
        &mut self,
        boot: BootId,
        config: &Config,
    ) -> Result<(Hooks, NetworkLink), Refused> {
        if self.shared.stopping.load(Ordering::Acquire) {
            return Err(Refused::Stopped);
        }
        let scope = NetworkCoverage::from(config);
        let keep = scope.history_ms != 0;
        let detect = scope.detection;
        let (learning, baselines) =
            baseline::Learning::new(keep && detect && config.agent().network_baselines);
        let link = Arc::new(Link {
            learning,
            configured: keep || detect,
            net: OnceLock::new(),
            owner: Arc::downgrade(&self.shared),
            indicators: Arc::new(Mutex::new(Publication {
                epoch: 0,
                state: ("unknown", "not_loaded"),
                expiries: None,
                latest: 0,
            })),
            policy: Mutex::new(Policy {
                scope,
                epoch: 0,
                offer: None,
            }),
            stats: Stats::default(),
        });
        if self.shared.network.set(Arc::clone(&link)).is_err() {
            return Err(Refused::Busy);
        }
        let (records, stored) = mpsc::sync_channel(RECORDS_MAX);
        let (reads, asked) = mpsc::sync_channel(HISTORY_READS_MAX);
        let history = history::History::new(Arc::clone(&link), baselines, stored, asked);
        self.requests
            .try_send(Request::Network(Box::new(history)))
            .map_err(|e| match e {
                TrySendError::Full(_) => Refused::Busy,
                TrySendError::Disconnected(_) => Refused::Stopped,
            })?;
        let (live, observed) = mpsc::sync_channel(LIVE_MAX);
        if detect {
            let detection = detect::Detection::new(Arc::clone(&link), observed, boot);
            self.network = Some(Box::new(detection));
        }
        Ok((
            Hooks {
                detection: detect.then_some(live),
                store: keep.then_some(records),
                history: keep.then_some(reads),
            },
            NetworkLink { link, load },
        ))
    }
}

#[cfg(test)]
mod health_tests {
    use super::*;
    use crate::test_support::{TempDir, WAIT};

    struct Expires(bool);

    impl Indicators for Expires {
        fn current(
            &mut self,
            _: Option<WallTime>,
        ) -> Result<Option<&NetworkIndicators>, SourceError> {
            if std::mem::take(&mut self.0) {
                Err(SourceError::Expired)
            } else {
                Ok(None)
            }
        }
    }

    #[test]
    fn expiry_and_clock_faults_seen_between_lookups_latch_until_replacement() {
        use sha2::Digest;
        use syte_engine::ioc::network::Approval;
        let wall = WallTime::from_unix_nanos;
        struct Fixed(NetworkIndicators);
        impl Indicators for Fixed {
            fn current(
                &mut self,
                _: Option<WallTime>,
            ) -> Result<Option<&NetworkIndicators>, SourceError> {
                Ok(Some(&self.0))
            }
        }
        for (bad, reason) in [
            (0, "clock_unavailable"),
            (140, "clock_unavailable"),
            (300, "source_expired"),
        ] {
            let list = b"#ioc-list 1\n#type: ip\n#id: local-ip\n#source: in-house\n#license: MIT OR Apache-2.0\n#date: 1970-01-01\n192.0.2.1\n";
            let pin = Approval {
                sha256: syte_common::Sha256::from_bytes(sha2::Sha256::digest(list).into()),
                published: wall(100),
                expires: wall(300),
            };
            let index = NetworkIndicators::load(&[(list, pin)], Some(wall(110))).unwrap();
            let check = Arc::new(Mutex::new(Publication {
                epoch: 1,
                state: LOADED,
                expiries: Some((wall(200), wall(300))),
                latest: 110,
            }));
            let mut source = Watched {
                source: Box::new(Fixed(index)),
                check: Arc::clone(&check),
                epoch: 1,
            };
            let clock = |ns| check.lock().unwrap().clock(wall(ns));
            assert!(source.current(clock(150)).unwrap().is_some());
            assert_eq!(check.lock().unwrap().state, CURRENT);
            assert!(source.current(clock(200)).unwrap().is_some());
            assert_eq!(check.lock().unwrap().state, PARTIAL);
            let _ = clock(bad);
            assert_eq!(check.lock().unwrap().state, ("unavailable", reason));
            // Even a source that keeps offering the set cannot bring it back.
            assert!(source.current(clock(bad.max(220))).unwrap().is_none());
            assert_eq!(check.lock().unwrap().state, ("unavailable", reason));
        }
    }

    #[test]
    fn checks_follow_the_detector_and_the_current_approval_only() {
        let tmp = TempDir::new("indicator-checks");
        let (service, mut path) = AlertService::start(&tmp.path().join("state"), KEEP_ALL).unwrap();
        let config =
            Config::from_toml_str("agent.network_monitor = true\nagent.network_detection = true")
                .unwrap();
        let boot = BootId::from_bytes([3; 16]);
        let (hooks, link) = path.connect_network(boot, &config).unwrap();
        let (net, worker) = Network::start(boot, &config, hooks).unwrap();
        let mut control = link.connect(net.clone());
        let assert_check = |name: &str, expected: IndicatorState| {
            let page = net.page(Default::default()).unwrap();
            let check = page
                .coverage
                .checks
                .items()
                .iter()
                .find(|r| r.name.as_str() == name)
                .unwrap();
            assert_eq!((check.state.as_str(), check.reason.as_str()), expected);
            assert_eq!(check.last_success_age_s, None);
        };
        let source = |state| assert_check("network_indicators", state);
        let detection = |state| assert_check("network_detection", state);
        control.load = |_, _| (Ok(0), None);
        assert_eq!(control.reload(&config), Ok(0));
        source(ABSENT);
        detection(("unknown", "awaiting_detector"));
        let detector = path.network.as_mut().unwrap();
        detector.sync();
        detector.idle(health_clock().0);
        detection(("live", "detector_poll"));
        control.load = |_, _| (Ok(1), Some(Box::new(Expires(true))));
        assert_eq!(control.reload(&config), Ok(1));
        source(LOADED);
        let take = || control.link.policy().offer.take().unwrap().unwrap();
        let mut old = take();
        assert_eq!(control.reload(&config), Ok(1));
        assert_eq!(old.current(None).err(), Some(SourceError::Expired));
        source(LOADED);
        let mut current = take();
        assert_eq!(current.current(None).err(), Some(SourceError::Expired));
        assert!(current.current(None).unwrap().is_none());
        source(("unavailable", "source_expired"));
        // No event, lookup or status read is needed to notice the expiry.
        assert_eq!(control.reload(&config), Ok(1));
        detector.sync();
        detector.idle(health_clock().0);
        detector.idle(health_clock().0);
        source(("unavailable", "source_expired"));
        assert_eq!(control.link.stats.lost.load(Ordering::Relaxed), 0);
        assert_eq!(control.reload(&config), Ok(1));
        control.load = |_, _| (Ok(0), None);
        for _ in 0..2 {
            assert_eq!(control.reload(&config), Ok(0));
            source(WITHDRAWN);
        }
        control.load = |_, _| (Err(SourceError::Io), None);
        assert_eq!(control.reload(&config), Err(SourceError::Io));
        source(("unavailable", "source_unreadable"));
        control.load = |_, _| (Err(SourceError::Unsafe), None);
        assert_eq!(control.reload(&config), Err(SourceError::Unsafe));
        source(("unavailable", "source_refused"));
        control.link.missed(1);
        detection(("degraded", "loss_since_start"));
        assert_eq!(control.pause(true), Ok(0));
        source(("paused", "collection_paused"));
        assert_eq!(control.pause(false), Err(SourceError::Unsafe));
        drop(path);
        detection(("unavailable", "no_detector"));
        source(("unavailable", "no_detector"));
        assert_eq!(control.reload(&Config::default()), Ok(0));
        source(("off", "disabled"));
        assert!(service.shutdown(Instant::now() + WAIT));
        assert!(worker.shutdown(Instant::now() + WAIT));
    }
}
