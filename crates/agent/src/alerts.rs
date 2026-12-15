//! Alert persistence: the one owner of the local store, on its own thread,
//! and the bounded, non-blocking ways to reach it (P1.6.2).
//!
//! # Threads and ownership
//!
//! - The `alerts` thread owns the [`Store`]. It is the only code in the
//!   agent that touches the database: alert writes, dedupe updates and the
//!   control socket's reads and acknowledgements all run here, one at a
//!   time, in the order they were submitted. It blocks on its request
//!   channel while idle, so an idle agent uses no CPU.
//! - [`AlertPath`] lives on the consumer thread, next to the
//!   [`EventStamper`](antimalware_common::EventStamper). It owns the
//!   engine's [`Alerter`] and follows the engine's alert flow
//!   (`antimalware_engine::alert` module docs): stamp, then at once bind
//!   or abandon the ticket, then submit the alert with the update `bind`
//!   returned. It never waits: a full channel refuses the request, which is
//!   counted.
//! - [`AlertClient`] is for the control thread (P5.1.1): list, catch up by
//!   change, get one alert, acknowledge. The answer arrives through a
//!   callback on the `alerts` thread, so the control thread never waits on
//!   the disk either.
//!
//! No lock is held across a database call and no other thread waits for
//! one: everything else talks to the store through bounded channels.
//!
//! # Bounds
//!
//! One request channel of [`WRITES_MAX`] plus [`READS_MAX`] plus one
//! entries. Client requests in flight are capped at [`READS_MAX`], so a
//! client flood can never take the room alert writes need; writes may use
//! all of it. A write holds the alert and at most `ALERT_EVENTS_MAX` cited
//! events. The feedback channel back to the consumer holds at most
//! [`FEEDBACK_MAX`] keys.
//!
//! # Failures
//!
//! A refused alert write is counted and its key forgotten at once, so the
//! next match raises a full alert. A refused update is counted only: an
//! update carries the alert's whole count, so the next one makes up for it.
//! A store or update that fails on the `alerts` thread sends the alert's
//! key back on the feedback channel; [`AlertPath::alerter`] applies those
//! [`Alerter::forget`] calls before every match. If the feedback channel is
//! full the key is lost and counted: the next update of that alert fails
//! with "not found" and sends it again. The first failure after a success
//! is logged; later ones are only counted until a write succeeds again. No
//! failure is retried and nothing loops back into the event queue.
//!
//! # Health alerts
//!
//! A thread that notices an agent problem (the queue's `note_loss`) only
//! sets a flag in [`HealthFlags`]: one atomic store, no lock, no
//! allocation. [`AlertPath::poll_health`] turns set flags into
//! [`AgentAlert`]s on the consumer thread, at most once per
//! [`HEALTH_INTERVAL`] per kind; dedupe then merges them into one stored
//! alert per window. Health alerts never enter the event queue, so a full
//! queue cannot lose them or be filled by them.
//!
//! # Shutdown
//!
//! [`AlertService::shutdown`] runs after the pipeline has stopped. It
//! stores the requests already queued, at most one channel's worth, then
//! ends the thread; requests submitted after that are refused. A client
//! request still queued when the channel goes away gets
//! [`Refused::Stopped`].

use std::fmt;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use antimalware_common::{Counter, Event, EventKey, Ident, MonoTime, SensorEvent, User, WallTime};
use antimalware_engine::alert::{AgentAlert, AlertOutcome, AlertUpdate, Alerter, Raise};
use antimalware_store::{AlertDetail, AlertQuery, ChangeSeq, Store, StoredAlert};

/// Alert writes and updates the channel holds beyond the client requests.
/// shortcut: bounded by count, not bytes (an `Event` has no size estimate
/// yet); worst case 32 writes of 33 maximal events, about 40 MiB. Add a
/// byte bound once `Event` gets one.
pub const WRITES_MAX: usize = 32;

/// Client requests in flight at once, all clients together.
pub const READS_MAX: usize = 8;

/// Keys the `alerts` thread can hand back to the consumer for
/// [`Alerter::forget`] before it drains them.
pub const FEEDBACK_MAX: usize = 64;

/// The shortest time between two health alerts of one kind.
pub const HEALTH_INTERVAL: Duration = Duration::from_secs(1);

/// [`HEALTH_INTERVAL`] in nanoseconds.
const HEALTH_INTERVAL_NS: u64 = 1_000_000_000;

/// The request channel: writes, client requests and the stop request.
const CHANNEL_CAPACITY: usize = WRITES_MAX + READS_MAX + 1;

/// Every health alert kind [`HealthFlags`] can carry, in flag order.
const HEALTH_KINDS: [AgentAlert; 1] = [AgentAlert::QueueLoss];

/// A request of the control socket (P5.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientRequest {
    /// [`Store::list_alerts`].
    List(AlertQuery),
    /// [`Store::list_alert_changes`].
    Changes {
        /// Only changes after this position.
        after: Option<ChangeSeq>,
        /// Most alerts to return.
        limit: usize,
    },
    /// [`Store::get_alert`].
    Get(EventKey),
    /// [`Store::acknowledge_alert`].
    Acknowledge {
        /// The alert.
        alert: EventKey,
        /// The operator.
        by: User,
        /// When.
        at: WallTime,
    },
}

/// The store's answer to a [`ClientRequest`], in the same variant.
#[derive(Debug)]
pub enum ClientAnswer {
    /// Alerts newest first.
    List(antimalware_store::Result<Vec<StoredAlert>>),
    /// Alerts oldest change first.
    Changes(antimalware_store::Result<Vec<StoredAlert>>),
    /// One alert with its cited events, or `None`.
    Get(antimalware_store::Result<Option<AlertDetail>>),
    /// Whether this request acknowledged the alert.
    Acknowledge(antimalware_store::Result<bool>),
}

/// Why a request was not taken or not answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refused {
    /// Too many requests in flight: try again later (protocol `busy`).
    Busy,
    /// The service has stopped (protocol `unavailable`).
    Stopped,
}

/// Receives the answer to one client request, on the `alerts` thread
/// ([`AlertClient::request`]).
type AnswerFn = Box<dyn FnOnce(Result<ClientAnswer, Refused>) + Send>;

/// Health signals raised outside the consumer thread, for
/// [`AlertPath::poll_health`].
#[derive(Debug, Default)]
pub struct HealthFlags {
    raised: [AtomicBool; HEALTH_KINDS.len()],
}

impl HealthFlags {
    /// Marks `alert` as due. Never blocks or allocates; repeats before the
    /// next poll are one signal.
    pub fn raise(&self, alert: AgentAlert) {
        match HEALTH_KINDS.iter().position(|kind| *kind == alert) {
            Some(i) => self.raised[i].store(true, Ordering::Release),
            None => log::error!("health alert {} has no flag", alert.rule_id()),
        }
    }
}

/// Counters shared by the path, the clients and the `alerts` thread.
#[derive(Debug, Default)]
struct Shared {
    raised: AtomicU64,
    merged: AtomicU64,
    dedupe_evicted: AtomicU64,
    dedupe_full: AtomicU64,
    suppressed: AtomicU64,
    unstamped: AtomicU64,
    store_refused: AtomicU64,
    update_refused: AtomicU64,
    stored: AtomicU64,
    store_failed: AtomicU64,
    updated: AtomicU64,
    update_stale: AtomicU64,
    update_failed: AtomicU64,
    forget_lost: AtomicU64,
    reads: AtomicU64,
    read_refused: AtomicU64,
    reads_in_flight: AtomicUsize,
    stopping: AtomicBool,
    failed: AtomicBool,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// The reply slot of one client request. Dropped unanswered (the channel
/// went away), it answers [`Refused::Stopped`]; either way it frees its
/// place among the [`READS_MAX`].
struct Reply {
    answer: Option<AnswerFn>,
    shared: Arc<Shared>,
}

impl Reply {
    fn send(mut self, answer: Result<ClientAnswer, Refused>) {
        let f = self.answer.take();
        drop(self);
        if let Some(f) = f {
            f(answer);
        }
    }

    /// Frees the place without calling the callback: the caller learns of
    /// the refusal from the return value.
    fn disarm(mut self) {
        self.answer = None;
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.shared.reads_in_flight.fetch_sub(1, Ordering::AcqRel);
        if let Some(f) = self.answer.take() {
            f(Err(Refused::Stopped));
        }
    }
}

enum Request {
    Store {
        alert: Event,
        cited: Vec<Event>,
        then: Option<AlertUpdate>,
    },
    Update(AlertUpdate),
    Client(ClientRequest, Reply),
    Stop,
}

/// The consumer thread's side: the alerter and the bounded way to the
/// store.
pub struct AlertPath {
    alerter: Alerter,
    requests: SyncSender<Request>,
    forget: Receiver<EventKey>,
    health: Arc<HealthFlags>,
    /// No health poll before this monotonic time.
    next_health: u64,
    shared: Arc<Shared>,
}

impl fmt::Debug for AlertPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertPath")
            .field("dedupe_entries", &self.alerter.len())
            .finish_non_exhaustive()
    }
}

impl AlertPath {
    fn new(requests: SyncSender<Request>, forget: Receiver<EventKey>, shared: Arc<Shared>) -> Self {
        Self {
            alerter: Alerter::new(),
            requests,
            forget,
            health: Arc::default(),
            next_health: 0,
            shared,
        }
    }

    /// The flags to give the threads that raise health alerts.
    pub fn health_flags(&self) -> Arc<HealthFlags> {
        Arc::clone(&self.health)
    }

    /// The alerter, for a match ([`Alerter::rule_match`],
    /// [`Alerter::known_bad`]) or [`Alerter::set_allowlist`]. Applies the
    /// failures the `alerts` thread reported first.
    pub fn alerter(&mut self) -> &mut Alerter {
        while let Ok(key) = self.forget.try_recv() {
            self.alerter.forget(key);
        }
        &mut self.alerter
    }

    /// Carries out what the alerter decided for one match. `cited` are the
    /// events the alert cites that the caller still holds; `stamp` is the
    /// consumer's stamper. Never blocks.
    pub fn handle(
        &mut self,
        outcome: AlertOutcome,
        cited: Vec<Event>,
        stamp: impl FnOnce(SensorEvent) -> Option<Event>,
    ) {
        match outcome {
            AlertOutcome::Raise(raise) => {
                let Raise { event, ticket } = *raise;
                match stamp(event) {
                    Some(alert) => {
                        let key = alert.key();
                        let then = ticket.and_then(|ticket| self.alerter.bind(ticket, key));
                        let request = Request::Store { alert, cited, then };
                        if self.requests.try_send(request).is_err() {
                            self.alerter.forget(key);
                            bump(&self.shared.store_refused);
                        }
                    }
                    None => {
                        if let Some(ticket) = ticket {
                            self.alerter.abandon(ticket);
                        }
                        bump(&self.shared.unstamped);
                    }
                }
            }
            AlertOutcome::Update(update) => {
                if self.requests.try_send(Request::Update(update)).is_err() {
                    bump(&self.shared.update_refused);
                }
            }
            AlertOutcome::Merged => {}
            AlertOutcome::Suppressed(_) => bump(&self.shared.suppressed),
        }
        self.publish_dedupe();
    }

    /// Raises the health alerts flagged since the last poll, at `mono` and
    /// `wall` (the clocks of the events), unless one was raised less than
    /// [`HEALTH_INTERVAL`] before; flags stay set until then.
    pub fn poll_health(
        &mut self,
        mono: MonoTime,
        wall: WallTime,
        mut stamp: impl FnMut(SensorEvent) -> Option<Event>,
    ) {
        let now = mono.as_nanos();
        if now < self.next_health {
            return;
        }
        let health = Arc::clone(&self.health);
        let mut any = false;
        for (kind, flag) in HEALTH_KINDS.iter().zip(&health.raised) {
            if flag.swap(false, Ordering::AcqRel) {
                any = true;
                let outcome = self.alerter().agent(*kind, mono, wall);
                self.handle(outcome, Vec::new(), &mut stamp);
            }
        }
        if any {
            self.next_health = now.saturating_add(HEALTH_INTERVAL_NS);
        }
    }

    fn publish_dedupe(&self) {
        let counters = self.alerter.counters();
        let shared = &self.shared;
        shared.raised.store(counters.raised, Ordering::Relaxed);
        shared.merged.store(counters.merged, Ordering::Relaxed);
        shared
            .dedupe_evicted
            .store(counters.evicted, Ordering::Relaxed);
        shared
            .dedupe_full
            .store(counters.table_full, Ordering::Relaxed);
    }
}

/// The control thread's side (P5.1.1). Cheap to clone.
#[derive(Clone)]
pub struct AlertClient {
    requests: SyncSender<Request>,
    shared: Arc<Shared>,
}

impl fmt::Debug for AlertClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertClient").finish_non_exhaustive()
    }
}

impl AlertClient {
    /// Submits `request` without waiting. On `Ok`, `answer` is called
    /// exactly once on the `alerts` thread, with the store's answer or
    /// [`Refused::Stopped`]. On `Err`, it is never called. `answer` must
    /// not block: hand the answer to the control thread through its own
    /// bounded inbox and wake it.
    pub fn request(
        &self,
        request: ClientRequest,
        answer: impl FnOnce(Result<ClientAnswer, Refused>) + Send + 'static,
    ) -> Result<(), Refused> {
        let shared = &self.shared;
        if shared.stopping.load(Ordering::Acquire) {
            bump(&shared.read_refused);
            return Err(Refused::Stopped);
        }
        if shared.reads_in_flight.fetch_add(1, Ordering::AcqRel) >= READS_MAX {
            shared.reads_in_flight.fetch_sub(1, Ordering::AcqRel);
            bump(&shared.read_refused);
            return Err(Refused::Busy);
        }
        let reply = Reply {
            answer: Some(Box::new(answer)),
            shared: Arc::clone(shared),
        };
        match self.requests.try_send(Request::Client(request, reply)) {
            Ok(()) => {
                bump(&shared.reads);
                Ok(())
            }
            Err(e) => {
                let (refused, request) = match e {
                    TrySendError::Full(request) => (Refused::Busy, request),
                    TrySendError::Disconnected(request) => (Refused::Stopped, request),
                };
                if let Request::Client(_, reply) = request {
                    reply.disarm();
                }
                bump(&shared.read_refused);
                Err(refused)
            }
        }
    }
}

/// Reads the counters from any thread.
#[derive(Debug, Clone)]
pub struct AlertStats {
    shared: Arc<Shared>,
}

impl AlertStats {
    /// Whether the `alerts` thread panicked.
    pub fn failed(&self) -> bool {
        self.shared.failed.load(Ordering::Relaxed)
    }

    /// The counters of the `status` response, named `alerts.*`: the dedupe
    /// counters, then what happened to writes and client requests.
    pub fn counters(&self) -> Vec<Counter> {
        let s = &self.shared;
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        [
            ("alerts.raised", load(&s.raised)),
            ("alerts.merged", load(&s.merged)),
            ("alerts.dedupe_evicted", load(&s.dedupe_evicted)),
            ("alerts.dedupe_full", load(&s.dedupe_full)),
            ("alerts.suppressed", load(&s.suppressed)),
            ("alerts.unstamped", load(&s.unstamped)),
            ("alerts.store_refused", load(&s.store_refused)),
            ("alerts.update_refused", load(&s.update_refused)),
            ("alerts.stored", load(&s.stored)),
            ("alerts.store_failed", load(&s.store_failed)),
            ("alerts.updated", load(&s.updated)),
            ("alerts.update_stale", load(&s.update_stale)),
            ("alerts.update_failed", load(&s.update_failed)),
            ("alerts.forget_lost", load(&s.forget_lost)),
            ("alerts.reads", load(&s.reads)),
            ("alerts.read_refused", load(&s.read_refused)),
            ("alerts.failed", u64::from(self.failed())),
        ]
        .into_iter()
        .filter_map(|(name, value)| {
            Some(Counter {
                name: Ident::new(name).ok()?,
                value,
            })
        })
        .collect()
    }
}

/// The `alerts` thread's state.
struct Worker {
    store: Store,
    forget: SyncSender<EventKey>,
    shared: Arc<Shared>,
    /// Whether the last write failed (logging only).
    failing: bool,
}

impl Worker {
    fn run(&mut self, request: Request) {
        match request {
            Request::Store { alert, cited, then } => self.store(&alert, &cited, then),
            Request::Update(update) => self.update(update),
            Request::Client(request, reply) => reply.send(Ok(self.answer(request))),
            Request::Stop => {}
        }
    }

    fn store(&mut self, alert: &Event, cited: &[Event], then: Option<AlertUpdate>) {
        let key = alert.key();
        match self.store.store_alert(alert, cited) {
            Ok(_) => {
                bump(&self.shared.stored);
                self.succeeded();
                if let Some(update) = then {
                    self.update(update);
                }
            }
            Err(e) => {
                bump(&self.shared.store_failed);
                self.failed("storing", key, &e);
            }
        }
    }

    fn update(&mut self, update: AlertUpdate) {
        match self
            .store
            .update_alert(update.alert, update.count, update.last_seen)
        {
            Ok(Some(_)) => {
                bump(&self.shared.updated);
                self.succeeded();
            }
            Ok(None) => bump(&self.shared.update_stale),
            Err(e) => {
                bump(&self.shared.update_failed);
                self.failed("updating", update.alert, &e);
            }
        }
    }

    fn answer(&mut self, request: ClientRequest) -> ClientAnswer {
        match request {
            ClientRequest::List(query) => ClientAnswer::List(self.store.list_alerts(&query)),
            ClientRequest::Changes { after, limit } => {
                ClientAnswer::Changes(self.store.list_alert_changes(after, limit))
            }
            ClientRequest::Get(key) => ClientAnswer::Get(self.store.get_alert(key)),
            ClientRequest::Acknowledge { alert, by, at } => {
                ClientAnswer::Acknowledge(self.store.acknowledge_alert(alert, &by, at))
            }
        }
    }

    fn failed(&mut self, what: &str, key: EventKey, error: &antimalware_store::Error) {
        if !self.failing {
            log::error!(
                "alert store: {what} alert {key} failed: {error}; \
                 further failures are counted until a write succeeds"
            );
            self.failing = true;
        }
        if let Err(TrySendError::Full(_)) = self.forget.try_send(key) {
            bump(&self.shared.forget_lost);
        }
    }

    fn succeeded(&mut self) {
        if self.failing {
            log::info!("alert store: writes succeed again");
            self.failing = false;
        }
    }
}

/// The `alerts` thread's loop: until stopped or every sender is gone, then
/// at most one channel's worth of what is still queued.
fn serve(mut worker: Worker, requests: Receiver<Request>) {
    while let Ok(request) = requests.recv() {
        let stop = matches!(request, Request::Stop);
        worker.run(request);
        if stop || worker.shared.stopping.load(Ordering::Acquire) {
            break;
        }
    }
    for _ in 0..CHANNEL_CAPACITY {
        match requests.try_recv() {
            Ok(request) => worker.run(request),
            Err(_) => break,
        }
    }
}

/// The running `alerts` thread.
pub struct AlertService {
    thread: JoinHandle<()>,
    ended: Receiver<()>,
    requests: SyncSender<Request>,
    shared: Arc<Shared>,
}

impl fmt::Debug for AlertService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertService").finish_non_exhaustive()
    }
}

impl AlertService {
    /// Starts the `alerts` thread as the owner of `store`. Returns the
    /// service and the consumer's [`AlertPath`].
    pub fn start(store: Store) -> io::Result<(Self, AlertPath)> {
        let (requests, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
        let (forget, forgotten) = mpsc::sync_channel(FEEDBACK_MAX);
        let shared = Arc::new(Shared::default());
        let worker = Worker {
            store,
            forget,
            shared: Arc::clone(&shared),
            failing: false,
        };
        let on_panic = Arc::clone(&shared);
        let (ended_tx, ended) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("alerts".to_owned())
            .spawn(move || {
                let _ended = ended_tx;
                let run = panic::catch_unwind(AssertUnwindSafe(|| serve(worker, receiver)));
                if let Err(payload) = run {
                    let message = payload
                        .downcast_ref::<&str>()
                        .copied()
                        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                        .unwrap_or("panic without a message");
                    log::error!("alerts thread panicked: {message}; alerts are no longer stored");
                    on_panic.failed.store(true, Ordering::Relaxed);
                }
            })?;
        let path = AlertPath::new(requests.clone(), forgotten, Arc::clone(&shared));
        Ok((
            Self {
                thread,
                ended,
                requests,
                shared,
            },
            path,
        ))
    }

    /// A handle for the control thread.
    pub fn client(&self) -> AlertClient {
        AlertClient {
            requests: self.requests.clone(),
            shared: Arc::clone(&self.shared),
        }
    }

    /// A handle for the counters.
    pub fn stats(&self) -> AlertStats {
        AlertStats {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Refuses new client requests, stores what is queued and ends the
    /// thread, by `deadline`. Returns whether it ended; if not, it stays
    /// detached.
    pub fn shutdown(self, deadline: Instant) -> bool {
        let Self {
            thread,
            ended,
            requests,
            shared,
        } = self;
        shared.stopping.store(true, Ordering::Release);
        // Full means the thread is busy; it checks `stopping` after each
        // request.
        let _ = requests.try_send(Request::Stop);
        drop(requests);
        let left = deadline.saturating_duration_since(Instant::now());
        match ended.recv_timeout(left) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                // The closure catches panics, so join only returns Ok.
                let _ = thread.join();
                true
            }
            Err(RecvTimeoutError::Timeout) => {
                log::error!("alerts thread did not finish within the shutdown deadline");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests;
