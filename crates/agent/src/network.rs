//! Bounded, opt-in socket evidence. Independent of the event queue, sampled
//! holders and packet history. A worker is the only producer of records and
//! live detector inputs. Readers never replay either into the worker.

mod history;
mod journal;
mod traffic;

pub(crate) use history::PendingHistory;
pub use history::{HistoryRead, Retained};

use std::collections::VecDeque;
use std::io;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use syte_common::{
    BootId, Config, CoverageCheck, DnsEvidence, EventKey, FileId, Ident, List, MonoTime, NetPhase,
    NetworkCoverage, NetworkFact, NetworkGaps, NetworkPage, NetworkParams, NetworkRecord, Protocol,
    WallTime,
};

use self::journal::Journal;
use crate::alerts::health_clock;

const INBOX_MAX: usize = 256;
const SECOND: u64 = 1_000_000_000;
const LIVE_NS: u64 = 5 * SECOND;
const MEMORY_NS: u64 = 300 * SECOND;

/// Optional nonblocking outputs. A full channel loses only that output.
/// Supply channels only for consumers started in this run.
#[derive(Default)]
pub struct Hooks {
    /// Validated live inputs only. Never a page or a sampled socket.
    pub detection: Option<SyncSender<Live>>,
    /// Pending appends for the store owner. Never names or display context.
    pub store: Option<SyncSender<Ticket<NetworkRecord>>>,
    /// Asynchronous durable reads. Without this hook IPC serves only the
    /// current in-memory window and marks configured history unavailable.
    pub history: Option<SyncSender<HistoryRead>>,
}

/// One live observation, not a detector verdict or a response instruction.
pub enum Live {
    /// A socket operation or transition.
    Fact(Ticket<NetworkRecord>),
    /// A question or already matched answer from the DNS worker.
    Dns(Ticket<DnsEvidence>),
}

/// Queuing does not extend the lifetime of any observation. Rotation, expiry,
/// shutdown and scope changes invalidate outstanding tickets.
pub struct Ticket<T> {
    value: Weak<T>,
    permit: Permit,
}

impl<T: Clone> Ticket<T> {
    /// Consume once, just before processing. A missing value is a gap.
    pub fn take(self) -> Option<T> {
        self.permit
            .while_current(|| self.value.upgrade().map(|v| (*v).clone()))?
    }

    /// Network policy generation. Consumers discard their own state on change.
    pub fn generation(&self) -> u64 {
        self.permit.generation
    }
}

/// Revalidate before each nonblocking write, including partially sent lines.
#[derive(Clone)]
pub(crate) struct Permit {
    shared: Weak<Shared>,
    generation: u64,
    expires: u64,
    wall_expires: Option<u64>,
}

impl Permit {
    fn new(shared: &Arc<Shared>, scope: &Scope) -> Self {
        Self {
            shared: Arc::downgrade(shared),
            generation: scope.generation,
            expires: u64::MAX,
            wall_expires: None,
        }
    }

    pub(crate) fn while_current<T>(&self, f: impl FnOnce() -> T) -> Option<T> {
        let shared = self.shared.upgrade()?;
        let scope = shared.scope.read().ok()?;
        let (at, wall) = health_clock();
        if scope.stopped
            || scope.generation != self.generation
            || at.as_nanos() >= self.expires
            || self
                .wall_expires
                .is_some_and(|end| wall.as_unix_nanos() >= end)
        {
            return None;
        }
        Some(f())
    }
}

struct Scope {
    settings: NetworkCoverage,
    udp_verified: bool,
    restricted: bool,
    generation: u64,
    since: MonoTime,
    stopped: bool,
}

impl Scope {
    fn active(&self) -> bool {
        !self.stopped && self.settings.enabled && !self.settings.paused
    }

    fn udp(&self) -> bool {
        self.settings.udp && self.udp_verified
    }

    fn coverage(&self, hooks: &Hooks) -> NetworkCoverage {
        let mut result = self.settings.clone();
        result.udp = self.udp();
        result.dns &= result.udp;
        let check = |name, enabled: bool, ready: bool, reason| {
            let (state, reason) = if !enabled {
                ("off", "disabled")
            } else if result.paused {
                ("paused", "collection_paused")
            } else if !ready {
                ("unavailable", reason)
            } else {
                // A switch, a queue and past records are not a liveness check.
                ("unknown", "no_current_check")
            };
            Some(CoverageCheck {
                name: Ident::new(name).ok()?,
                state: Ident::new(state).ok()?,
                reason: Ident::new(reason).ok()?,
                required: false,
                last_success_age_s: None,
            })
        };
        result.checks = List::from_items(
            [
                check("network_monitor", result.enabled, true, ""),
                check(
                    "udp_monitor",
                    self.settings.udp,
                    result.udp,
                    "scope_unverified",
                ),
                check(
                    "dns_queries",
                    self.settings.dns,
                    result.dns,
                    "scope_unverified",
                ),
                check("network_accounting", result.accounting, true, ""),
                check(
                    "network_detection",
                    result.detection,
                    hooks.detection.is_some(),
                    "no_detector",
                ),
                check(
                    "network_history",
                    result.history_ms != 0,
                    hooks.store.is_some() && hooks.history.is_some(),
                    "store_incomplete",
                ),
            ]
            .into_iter()
            .flatten(),
        );
        result
    }
}

enum Input {
    Fact(NetworkFact, Option<EventKey>, Option<FileId>),
    Dns(DnsEvidence),
}

#[derive(Default)]
struct Inbox {
    pending: VecDeque<(u64, Input)>,
    gaps: NetworkGaps,
    stopped: bool,
}

struct Shared {
    boot: BootId,
    hooks: Hooks,
    scope: RwLock<Scope>,
    inbox: Mutex<Inbox>,
    wake: Condvar,
    journal: Mutex<Journal>,
    control: Mutex<Weak<crate::control::tap::Hub>>,
}

/// Cheaply cloned ingress and read handle. Keep the returned [`Worker`] alive.
#[derive(Clone)]
pub struct Network(Arc<Shared>);

impl Network {
    /// Start one consumer. The caller should omit this worker when monitoring
    /// is disabled. Even then, settings and verification are checked at ingress.
    pub fn start(boot: BootId, config: &Config, hooks: Hooks) -> io::Result<(Self, Worker)> {
        let network = Self::new(boot, config, hooks, health_clock().0);
        let (end, ended) = mpsc::channel::<()>();
        let worker = network.clone();
        let thread = thread::Builder::new()
            .name("network".into())
            .spawn(move || {
                let _end = end;
                if std::panic::catch_unwind(|| worker.run()).is_err() {
                    worker.stop();
                    log::error!("network worker stopped unexpectedly; socket evidence unavailable");
                }
            })?;
        Ok((
            network.clone(),
            Worker {
                network,
                ended,
                thread: Some(thread),
            },
        ))
    }

    fn new(boot: BootId, config: &Config, hooks: Hooks, since: MonoTime) -> Self {
        Self(Arc::new(Shared {
            boot,
            hooks,
            scope: RwLock::new(Scope {
                settings: NetworkCoverage::from(config),
                udp_verified: false,
                restricted: false,
                generation: 0,
                since,
                stopped: false,
            }),
            inbox: Mutex::default(),
            wake: Condvar::new(),
            journal: Mutex::default(),
            control: Mutex::default(),
        }))
    }

    /// Current network policy generation, also carried by pages and tickets.
    pub fn generation(&self) -> u64 {
        self.0
            .scope
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .generation
    }

    /// Intersect with the accepted **file**, not restart-pinned running values.
    /// Expanding an opt-in requires a new worker after restart.
    pub fn restrict(&self, file: &Config) -> bool {
        self.change(|s| {
            let changed = s.settings.restrict(file);
            s.restricted |= changed;
            changed
        })
    }

    /// Invalidate even queued evidence on pause. UDP needs fresh verification on resume.
    pub fn pause(&self, paused: bool) -> bool {
        self.change(|s| {
            if s.settings.paused == paused {
                return false;
            }
            s.settings.paused = paused;
            s.restricted = true;
            s.udp_verified = false;
            true
        })
    }

    /// Called by the scope owner after host and topology checks, and on loss of
    /// those checks. Configuration alone never admits UDP or DNS.
    pub fn set_udp_verified(&self, verified: bool) -> bool {
        self.change(|s| {
            if !s.active() || !s.settings.udp || s.udp_verified == verified {
                return false;
            }
            s.udp_verified = verified;
            s.restricted |= !verified;
            true
        })
    }

    fn stop(&self) {
        self.change(|s| {
            s.stopped = true;
            true
        });
    }

    fn change(&self, update: impl FnOnce(&mut Scope) -> bool) -> bool {
        let mut scope = self.0.scope.write().unwrap_or_else(PoisonError::into_inner);
        if scope.stopped || !update(&mut scope) {
            return false;
        }
        if let Some(next) = scope.generation.checked_add(1) {
            scope.generation = next;
        } else {
            scope.stopped = true;
        }
        scope.since = health_clock().0;
        let mut inbox = self.0.inbox.lock().unwrap_or_else(PoisonError::into_inner);
        inbox.stopped = scope.stopped;
        inbox.pending.clear();
        inbox.gaps = NetworkGaps::default();
        self.0
            .journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.0.wake.notify_one();
        // Even clients stalled on an earlier response must promptly discard
        // any unsent pages. Do not wait for the socket to become writable.
        if let Some(hub) = self
            .0
            .control
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade()
        {
            hub.waker().wake();
        }
        true
    }

    /// Submit one fresh sensor observation without waiting for queue space.
    pub fn try_send(&self, fact: NetworkFact) -> bool {
        self.try_linked(fact, None, None)
    }

    /// As [`Self::try_send`], with an actual citation and/or actor image
    /// verified at observation time. Never supply a later holder's image.
    pub fn try_linked(
        &self,
        fact: NetworkFact,
        event: Option<EventKey>,
        image: Option<FileId>,
    ) -> bool {
        self.enqueue(Input::Fact(fact, event, image))
    }

    /// Submit a question or a matched answer. Only the DNS worker may establish
    /// the requester; neither this worker nor a client joins by address.
    pub fn try_dns(&self, dns: DnsEvidence) -> bool {
        self.enqueue(Input::Dns(dns))
    }

    /// Report measured loss **increments**. Omitted counters remain unknown.
    /// Cursor loss is determined per request, not a cumulative counter.
    pub fn gaps(&self, mut delta: NetworkGaps) {
        let scope = self.0.scope.read().unwrap_or_else(PoisonError::into_inner);
        if scope.active() {
            if !scope.settings.dns || !scope.udp() {
                delta.dns = None;
            }
            if !scope.settings.accounting {
                delta.traffic = None;
            }
            if scope.settings.history_ms == 0 {
                delta.store = None;
            }
            let mut inbox = self.0.inbox.lock().unwrap_or_else(PoisonError::into_inner);
            merge(&mut inbox.gaps, delta);
        }
    }

    fn enqueue(&self, mut input: Input) -> bool {
        let scope = self.0.scope.read().unwrap_or_else(PoisonError::into_inner);
        if !scope.active() {
            return false;
        }
        let (at, wall) = health_clock();
        let valid = match &mut input {
            Input::Fact(f, event, image) => {
                if f.connection.protocol == Protocol::Udp && !scope.udp() {
                    return false;
                }
                let valid = f.valid();
                if !scope.settings.accounting {
                    if f.phase == NetPhase::Transfer {
                        return false;
                    }
                    f.traffic = None;
                }
                valid
                    && f.at >= scope.since
                    && f.started.is_none_or(|start| start >= scope.since)
                    && f.at <= at
                    && f.wall <= wall
                    && event.is_none_or(|e| e.boot_id == self.0.boot)
                    && image.is_none_or(|i| f.process.is_some() && i.object() != 0)
            }
            Input::Dns(d) => {
                if !scope.udp() || !scope.settings.dns {
                    return false;
                }
                d.at >= scope.since && d.valid_at(at)
            }
        };
        let mut inbox = self.0.inbox.lock().unwrap_or_else(PoisonError::into_inner);
        if !valid {
            bump(&mut inbox.gaps.invalid);
            return false;
        }
        if inbox.pending.len() >= INBOX_MAX {
            bump(&mut inbox.gaps.queue);
            return false;
        }
        inbox.pending.push_back((scope.generation, input));
        self.0.wake.notify_one();
        true
    }

    fn run(&self) {
        loop {
            let mut inbox = self.0.inbox.lock().unwrap_or_else(PoisonError::into_inner);
            if !inbox.stopped && inbox.pending.is_empty() {
                (inbox, _) = self
                    .0
                    .wake
                    .wait_timeout(inbox, Duration::from_secs(1))
                    .unwrap_or_else(PoisonError::into_inner);
            }
            if inbox.stopped {
                return;
            }
            let next = inbox.pending.pop_front();
            drop(inbox);
            self.consume(next, health_clock());
        }
    }

    fn consume(&self, next: Option<(u64, Input)>, now: (MonoTime, WallTime)) {
        let scope = self.0.scope.read().unwrap_or_else(PoisonError::into_inner);
        if !scope.active() {
            return;
        }
        let mut journal = self
            .0
            .journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        journal.expire(&scope, now);
        if let Some((generation, input)) = next
            && generation == scope.generation
        {
            journal.record(&self.0, &scope, input, now);
        }
    }

    /// Current in-memory window. No I/O or detector calls on this path.
    pub fn page(&self, params: NetworkParams) -> Option<NetworkPage> {
        self.snapshot(params, None).map(|(page, _)| page)
    }

    pub(crate) fn snapshot(
        &self,
        params: NetworkParams,
        history: Option<(u64, Retained)>,
    ) -> Option<(NetworkPage, Permit)> {
        let scope = self.0.scope.read().ok()?;
        if scope.stopped || !params.valid() {
            return None;
        }
        if let Some((generation, retained)) = &history {
            if *generation != scope.generation || !scope.active() || scope.settings.history_ms == 0
            {
                return None;
            }
            if scope.restricted
                && retained
                    .records
                    .items()
                    .iter()
                    .any(|r| r.boot_id != self.0.boot || r.fact.at < scope.since)
            {
                return None;
            }
        }
        let gaps = self.0.inbox.lock().ok()?.gaps;
        let mut journal = self.0.journal.lock().ok()?;
        journal.page(
            &self.0,
            &scope,
            params,
            gaps,
            health_clock(),
            history.map(|(_, rows)| rows),
        )
    }
}

fn bump(count: &mut Option<u64>) {
    *count = Some(count.unwrap_or(0).saturating_add(1));
}

fn merge(gaps: &mut NetworkGaps, delta: NetworkGaps) {
    for (dst, src) in [
        (&mut gaps.tracking, delta.tracking),
        (&mut gaps.ring, delta.ring),
        (&mut gaps.invalid, delta.invalid),
        (&mut gaps.queue, delta.queue),
        (&mut gaps.history, delta.history),
        (&mut gaps.traffic, delta.traffic),
        (&mut gaps.dns, delta.dns),
        (&mut gaps.store, delta.store),
    ] {
        if let Some(n) = src {
            *dst = Some(dst.unwrap_or(0).saturating_add(n));
        }
    }
}

/// Owns the worker's lifetime, independent of producer handles.
pub struct Worker {
    network: Network,
    ended: Receiver<()>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    /// Revoke access and stop, waiting at most until the daemon deadline.
    pub fn shutdown(mut self, deadline: Instant) -> bool {
        self.network.stop();
        let left = deadline.saturating_duration_since(Instant::now());
        if matches!(
            self.ended.recv_timeout(left),
            Err(RecvTimeoutError::Timeout)
        ) {
            return false;
        }
        self.thread.take().is_some_and(|t| t.join().is_ok())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.network.stop();
    }
}

#[cfg(test)]
mod tests;
