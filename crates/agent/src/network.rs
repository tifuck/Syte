//! Bounded, opt-in socket evidence. Independent of the event queue, sampled
//! holders and packet history. A worker is the only producer of records and
//! live detector inputs. Readers never replay either into the worker.

mod context;
mod feed;
mod health;
mod history;
mod journal;
mod traffic;

pub(crate) use feed::{Feed, Inputs, Sources, Tap, log_lists};
#[cfg(test)]
pub(crate) use health::SocketCounters;
pub(crate) use health::{AuthHealth, AuthStatus, OutputSample};
pub(crate) use history::PendingHistory;
pub use history::{HistoryRead, Retained};

use std::collections::VecDeque;
use std::io;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use syte_common::{
    BootId, Config, CoverageCheck, DnsEvidence, EventKey, FileId, Ident, List, MonoTime,
    NETWORK_ACTIVITY_NS, NETWORK_PAGE_SIZE, NetPhase, NetworkCoverage, NetworkFact, NetworkGaps,
    NetworkPage, NetworkParams, NetworkRecord, PacketPeer, PacketWindow, Protocol, WallTime,
};
use syte_engine::network::{ActivityLog, NetworkFinding};

use self::context::Context;
use self::health::Source;
use self::journal::Journal;
use crate::alerts::health_clock;
use crate::daemon::datagrams::Datagrams;

const INBOX_MAX: usize = 256;
/// Four store batches. Keep the last page available for transitions.
pub(crate) const RECORDS_MAX: usize = 256;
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
    // Count a pending UDP operation until taken, withdrawn or dropped.
    _udp_slot: Weak<()>,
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
    // Set only when names or peer context are part of the value.
    names: Option<u64>,
    context: Option<u64>,
    packet_epoch: Option<u64>,
    // A page check must not outlive consent or its source.
    auth: Option<AuthStatus>,
}

impl Permit {
    fn new(shared: &Arc<Shared>, scope: &Scope) -> Self {
        Self {
            shared: Arc::downgrade(shared),
            generation: scope.generation,
            expires: u64::MAX,
            wall_expires: None,
            names: scope.names,
            context: None,
            packet_epoch: None,
            auth: None,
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
                .auth
                .is_some_and(|status| scope.auth_status() != Some(status))
            || self
                .wall_expires
                .is_some_and(|end| wall.as_unix_nanos() >= end)
            || self
                .names
                .is_some_and(|epoch| shared.names_epoch() != Some(epoch))
            || self
                .context
                .is_some_and(|epoch| lock(&shared.context).epoch() != epoch)
            || self
                .packet_epoch
                .is_some_and(|epoch| lock(&shared.headers).epoch != epoch)
        {
            return None;
        }
        Some(f())
    }
}

/// The requested switches, including those represented only by a check on the wire.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Requested {
    coverage: NetworkCoverage,
    auth: bool,
    packets: bool,
}

impl From<&Config> for Requested {
    fn from(file: &Config) -> Self {
        Self {
            coverage: NetworkCoverage::from(file),
            auth: file.agent().network_auth,
            packets: file.agent().network_packets,
        }
    }
}

struct Scope {
    settings: NetworkCoverage,
    auth: Option<Arc<AuthHealth>>,
    packets: bool,
    // The last valid file, for reporting only. Never widens `settings`.
    requested: Requested,
    // The packet window that names in this view belong to ([`Names`]).
    names: Option<u64>,
    udp_verified: bool,
    restricted: bool,
    generation: u64,
    since: MonoTime,
    stopped: bool,
}

impl Scope {
    fn new(requested: Requested, since: MonoTime) -> Self {
        Self {
            settings: requested.coverage.clone(),
            auth: requested.auth.then(Arc::default),
            packets: requested.packets,
            requested,
            names: None,
            udp_verified: false,
            restricted: false,
            generation: 0,
            since,
            stopped: false,
        }
    }

    fn auth_status(&self) -> Option<AuthStatus> {
        self.auth
            .as_ref()
            .map(|health| health.status(self.since.as_nanos()))
    }

    fn active(&self) -> bool {
        !self.stopped && self.settings.enabled && !self.settings.paused
    }

    fn udp(&self) -> bool {
        self.settings.udp && self.udp_verified
    }

    fn for_names(&self, epoch: u64) -> Self {
        Self {
            settings: self.settings.clone(),
            auth: self.auth.clone(),
            requested: self.requested.clone(),
            names: Some(epoch),
            ..*self
        }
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
                    "network_indicators",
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

/// The effective opt-ins at one moment, before any source verification.
#[derive(Clone, Copy)]
struct Policy {
    generation: u64,
    active: bool,
    udp: bool,
    dns: bool,
    accounting: bool,
}

enum Input {
    Fact(NetworkFact, Option<EventKey>, Option<FileId>),
    Dns(DnsEvidence),
}

#[derive(Default)]
struct Inbox {
    pending: VecDeque<(u64, Input)>,
    gaps: NetworkGaps,
    // Report raw events on pages, but they never feed socket learning.
    raw_gaps: NetworkGaps,
    // Taken from `pending` and not yet recorded.
    busy: bool,
    // Last admission or validated history read on the boot clock, 0 if none.
    seen: [u64; Source::COUNT],
    history_error: Option<&'static str>,
    stopped: bool,
}

/// Names from one uninterrupted packet window. A pause or loss there revokes
/// them without discarding socket evidence, which has a source of its own.
struct Names {
    epoch: Option<u64>,
    since: MonoTime,
    journal: Journal,
}

/// Independent of UDP/DNS, socket history, and the event stream.
#[derive(Clone, Default)]
struct Headers {
    epoch: u64,
    window: Option<PacketWindow>,
}

impl Headers {
    fn clear(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.window = None;
    }
}

struct Shared {
    boot: BootId,
    hooks: Hooks,
    udp_slots: Arc<()>,
    scope: RwLock<Scope>,
    inbox: Mutex<Inbox>,
    wake: Condvar,
    journal: Mutex<Journal>,
    names: Mutex<Names>,
    // Unset for a caller that supplies its own names through `try_dns`.
    packets: OnceLock<Option<Arc<Datagrams>>>,
    headers: Mutex<Headers>,
    context: Mutex<Context>,
    activity: Mutex<Option<ActivityLog>>,
    health: Mutex<Option<(u64, health::Sample)>>,
    outputs: OnceLock<health::Outputs>,
    control: Mutex<Weak<crate::control::tap::Hub>>,
}

impl Shared {
    fn names_epoch(&self) -> Option<u64> {
        match self.packets.get() {
            None => Some(0),
            Some(source) => source.as_ref()?.dns_epoch(),
        }
    }

    /// The names of the current packet window, dropping any earlier ones.
    fn names(&self) -> MutexGuard<'_, Names> {
        let epoch = self.names_epoch();
        let mut names = lock(&self.names);
        if names.epoch != epoch {
            names.epoch = epoch;
            names.since = health_clock().0;
            names.journal.clear();
        }
        names
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Cheaply cloned ingress and read handle. Keep the returned [`Worker`] alive.
#[derive(Clone)]
pub struct Network(Arc<Shared>);

impl Network {
    /// Cumulative upstream losses within the current observation generation.
    pub(crate) fn upstream_loss_count(&self) -> u64 {
        let _scope = self.0.scope.read().unwrap_or_else(PoisonError::into_inner);
        let inbox = upstream_losses(lock(&self.0.inbox).gaps);
        inbox.saturating_add(lock(&self.0.journal).upstream_losses())
    }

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
        let activity = hooks.detection.as_ref().map(|_| ActivityLog::default());
        Self(Arc::new(Shared {
            boot,
            hooks,
            udp_slots: Arc::default(),
            scope: RwLock::new(Scope::new(Requested::from(config), since)),
            inbox: Mutex::default(),
            wake: Condvar::new(),
            journal: Mutex::default(),
            names: Mutex::new(Names {
                epoch: Some(0),
                since: MonoTime::from_nanos(0),
                journal: Journal::default(),
            }),
            packets: OnceLock::new(),
            headers: Mutex::default(),
            context: Mutex::default(),
            activity: Mutex::new(activity),
            health: Mutex::default(),
            outputs: OnceLock::new(),
            control: Mutex::default(),
        }))
    }

    fn policy(&self) -> Policy {
        let scope = self.0.scope.read().unwrap_or_else(PoisonError::into_inner);
        Policy {
            generation: scope.generation,
            active: scope.active(),
            udp: scope.settings.udp,
            dns: scope.settings.dns,
            accounting: scope.settings.accounting,
        }
    }

    /// Current network policy generation, also carried by pages and tickets.
    pub fn generation(&self) -> u64 {
        self.0
            .scope
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .generation
    }

    pub(crate) fn auth_health(&self) -> Option<Arc<AuthHealth>> {
        self.0.scope.read().ok()?.auth.clone()
    }

    /// Startup consent is never restored by a reload. Pauses also gate raw events.
    pub(crate) fn packets_enabled(&self) -> bool {
        self.packet_scope().is_some()
    }

    pub(crate) fn packet_scope(&self) -> Option<(u64, bool)> {
        let scope = self.0.scope.read().ok()?;
        (scope.active() && scope.packets).then_some((scope.generation, scope.udp()))
    }

    /// Hold the revocation barrier through a bounded, nonblocking drain only.
    pub(crate) fn while_packets<T>(&self, generation: u64, read: impl FnOnce() -> T) -> Option<T> {
        let scope = self.0.scope.read().ok()?;
        (scope.generation == generation && scope.active() && scope.packets).then(read)
    }

    /// Raw records retain their kernel BOOTTIME timestamp through stamping.
    /// The generation's exclusive lower bound rejects queued records even
    /// after an immediate pause/resume. Do not wait behind a policy change.
    pub(crate) fn deliver_raw(&self, at: MonoTime, send: impl FnOnce()) {
        // Consumer callbacks can acquire policy and read scope again.
        let allowed = self
            .0
            .scope
            .try_read()
            .is_ok_and(|s| s.active() && s.packets && at > s.since);
        if allowed {
            send();
        }
    }

    pub(crate) fn packet_failed(&self) {
        lock(&self.0.headers).clear();
    }

    /// Publish only an entire topology-verified batch from this policy generation.
    pub(crate) fn record_packets(
        &self,
        generation: u64,
        start: MonoTime,
        dropped: u64,
        partial: bool,
        batch: &[Option<PacketPeer>],
    ) -> bool {
        let Ok(scope) = self.0.scope.read() else {
            return false;
        };
        if scope.generation != generation || !scope.active() || !scope.packets {
            return false;
        }
        let mut headers = lock(&self.0.headers);
        let now = health_clock().0;
        if start < scope.since || start > now || now.as_nanos() - start.as_nanos() >= LIVE_NS {
            headers.clear();
            return false;
        }
        if headers
            .window
            .as_ref()
            .is_some_and(|w| now.as_nanos() >= w.expires())
        {
            headers.clear();
        }
        let window = headers.window.get_or_insert_with(|| PacketWindow {
            since: start,
            checked: now,
            partial,
            kernel_dropped: 0,
            rejected: 0,
            omitted: 0,
            peers: List::new(),
        });
        window.checked = now;
        window.kernel_dropped = window.kernel_dropped.saturating_add(dropped);
        let mut peers = window.peers.items().to_vec();
        for item in batch {
            let Some(&row) = item.as_ref().filter(|row| row.valid(scope.udp())) else {
                window.rejected = window.rejected.saturating_add(1);
                continue;
            };
            if let Some(group) = peers.iter_mut().find(|p| p.same_group(&row)) {
                if let Some(count) = group.count.checked_add(1) {
                    group.count = count;
                    continue;
                }
            } else if peers.len() < NETWORK_PAGE_SIZE {
                peers.push(PacketPeer { count: 1, ..row });
                continue;
            }
            window.omitted = window.omitted.saturating_add(1);
        }
        window.peers = List::from_items(peers);
        true
    }

    /// Whether [`Self::restrict`] would change anything.
    pub(crate) fn narrows(&self, file: &Config) -> bool {
        let scope = self.0.scope.read().unwrap_or_else(PoisonError::into_inner);
        !scope.stopped
            && ((scope.auth.is_some() && !file.agent().network_auth)
                || (scope.packets && !file.agent().network_packets)
                || scope.settings.clone().restrict(file))
    }

    /// Wait until everything submitted so far was recorded and handed to the
    /// hooks. Only useful once its producers stopped.
    fn settle(&self, deadline: Instant) -> bool {
        loop {
            {
                let inbox = lock(&self.0.inbox);
                if inbox.stopped || (inbox.pending.is_empty() && !inbox.busy) {
                    return true;
                }
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Intersect with the accepted **file**, not restart-pinned running values.
    /// Expanding an opt-in requires a new worker after restart. With a store,
    /// go through `alerts::NetworkControl`, which also tells the consumers.
    pub fn restrict(&self, file: &Config) -> bool {
        let mut revoked_auth = false;
        let mut revoked_packets = false;
        self.change(|s| {
            s.requested = Requested::from(file);
            // Authentication is not socket history. Revoke its page permits
            // and age without losing independently authorized records.
            revoked_auth = !s.requested.auth && s.auth.take().is_some();
            let changed = s.settings.restrict(file);
            s.restricted |= changed;
            revoked_packets = s.packets && !s.requested.packets;
            s.packets &= s.requested.packets;
            if revoked_packets && !changed {
                lock(&self.0.headers).clear();
            }
            changed
        }) || revoked_auth
            || revoked_packets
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
        inbox.raw_gaps = NetworkGaps::default();
        inbox.seen = Default::default();
        inbox.history_error = None;
        self.0
            .journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        lock(&self.0.names).journal.clear();
        lock(&self.0.headers).clear();
        lock(&self.0.context).revoke();
        if let Some(log) = lock(&self.0.activity).as_mut() {
            log.clear();
        }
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

    /// The detector owns the receiving end; its sender can outlive it.
    pub(crate) fn disconnect_detection(&self) {
        *lock(&self.0.activity) = None;
    }

    /// Withdraw findings from earlier scopes. For the current generation,
    /// let the log decide which findings remain for the alert path (`false`).
    pub(crate) fn activity(
        &self,
        generation: Option<u64>,
        finding: &NetworkFinding,
        image: Option<FileId>,
    ) -> bool {
        let scope = self.0.scope.read().unwrap_or_else(PoisonError::into_inner);
        if generation != Some(scope.generation) || !scope.active() || !scope.settings.detection {
            return true;
        }
        let mut activity = lock(&self.0.activity);
        let Some(log) = activity.as_mut() else {
            return true;
        };
        let (at, wall) = health_clock();
        log.push(finding, image, at, wall)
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

    /// As [`Self::try_dns`], only while the packet window that produced the
    /// row is still the current one.
    fn try_names(&self, epoch: u64, dns: DnsEvidence) -> bool {
        self.0.names_epoch() == Some(epoch) && self.try_dns(dns)
    }

    pub(crate) fn raw_gaps(&self, generation: u64, delta: NetworkGaps) {
        self.while_packets(generation, || {
            merge(&mut lock(&self.0.inbox).raw_gaps, delta)
        });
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
                if !scope.udp() || !scope.settings.dns || self.0.names_epoch().is_none() {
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
        for source in Source::of(&input).into_iter().flatten() {
            inbox.seen[source as usize] = at.as_nanos();
        }
        inbox.pending.push_back((scope.generation, input));
        self.0.wake.notify_one();
        true
    }

    fn run(&self) {
        loop {
            let mut inbox = self.0.inbox.lock().unwrap_or_else(PoisonError::into_inner);
            inbox.busy = false;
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
            inbox.busy = next.is_some();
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
        let next = next.filter(|(generation, _)| *generation == scope.generation);
        let name = match next {
            Some((_, Input::Dns(d))) => Some(d),
            Some((_, input)) => {
                journal.record(&self.0, &scope, input, now);
                None
            }
            None => None,
        };
        drop(journal);
        if !scope.settings.dns {
            return;
        }
        let mut names = self.0.names();
        let Some(epoch) = names.epoch else { return };
        let scope = scope.for_names(epoch);
        names.journal.expire(&scope, now);
        if let Some(d) = name {
            if d.at < names.since {
                // Queued before the packet window was replaced.
                bump(&mut lock(&self.0.inbox).gaps.dns);
            } else {
                names.journal.record(&self.0, &scope, Input::Dns(d), now);
            }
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
        let (gaps, mut seen) = {
            let inbox = self.0.inbox.lock().ok()?;
            let mut gaps = inbox.gaps;
            merge(&mut gaps, inbox.raw_gaps);
            (gaps, inbox.seen)
        };
        let mut journal = self.0.journal.lock().ok()?;
        let mut names = self.0.names();
        let headers = lock(&self.0.headers).clone();
        let now = health_clock();
        let read = history.is_some();
        let rows = history.map(|(_, rows)| rows);
        let (mut page, mut permit) = journal.page(&self.0, &scope, params, gaps, now, rows)?;
        drop(journal);
        if page.coverage.dns
            && let Some(epoch) = names.epoch
        {
            let (found, until) = names.journal.page(
                &self.0,
                &scope.for_names(epoch),
                NetworkParams::default(),
                NetworkGaps::default(),
                now,
                None,
            )?;
            merge(&mut page.gaps, found.gaps);
            if !found.dns.items().is_empty() {
                page.dns = found.dns;
                permit.names = until.names;
                permit.expires = permit.expires.min(until.expires);
            }
        }
        page.coverage.dns &= names.epoch.is_some();
        let names_since = names.since.as_nanos();
        drop(names);
        let mut sample = *lock(&self.0.health);
        if let Some((when, s)) = &mut sample {
            // A DNS opt-out, packet epoch change or stalled feed can precede
            // the next status sample. Do not carry caller proof across it.
            s.dns &= scope.settings.dns;
            s.capture &= page.coverage.dns;
            s.sends_complete &= *when >= names_since.max(scope.since.as_nanos())
                && now.0.as_nanos().saturating_sub(*when) <= LIVE_NS;
        }
        let mut health = sample.map(|(_, s)| health::checks(&s)).unwrap_or_default();
        if scope.active() {
            let mut context = lock(&self.0.context);
            context.attach(scope.generation, &mut page, &mut permit);
            health.push(context.health(scope.generation));
            drop(context);
            if scope.settings.detection
                && let Some(log) = lock(&self.0.activity).as_ref()
            {
                let rows = log.snapshot(now.0);
                if let Some(oldest) = rows.items().last() {
                    let end = oldest.at.as_nanos().saturating_add(NETWORK_ACTIVITY_NS);
                    permit.expires = permit.expires.min(end);
                }
                page.activity = Some(rows);
                page.gaps.activity = Some(log.losses());
            }
        }
        // The retained rows were validated by Journal::page. This dates a
        // successful read, never an append, prune or successful detection.
        if read {
            let mut inbox = lock(&self.0.inbox);
            inbox.history_error = None;
            inbox.seen[Source::History as usize] = now.0.as_nanos();
            seen[Source::History as usize] = now.0.as_nanos();
        }
        self.outputs(&scope, &mut health, &mut page, sample, read);
        headers.packet_health(
            &scope,
            &mut health,
            now.0.as_nanos(),
            Some((&mut page, &mut permit)),
        );
        permit.auth = scope.auth_status();
        if let Some(AuthStatus::Admitted(at)) = permit.auth
            && at <= now.0.as_nanos()
            && now.0.as_nanos() - at < LIVE_NS
        {
            permit.expires = permit.expires.min(at.saturating_add(LIVE_NS));
        }
        page.coverage.checks = health::overlay(
            &page.coverage,
            &scope.requested,
            permit.auth,
            &health,
            &seen,
            now.0.as_nanos(),
        );
        page.valid_for(&params).then_some((page, permit))
    }
}

fn bump(count: &mut Option<u64>) {
    *count = Some(count.unwrap_or(0).saturating_add(1));
}

fn upstream_losses(gaps: NetworkGaps) -> u64 {
    [gaps.ring, gaps.tracking, gaps.invalid, gaps.queue]
        .into_iter()
        .flatten()
        .fold(0, u64::saturating_add)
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
