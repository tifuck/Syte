//! Alert persistence: the one owner of the local store, on its own thread,
//! and the bounded, non-blocking ways to reach it (P1.6.2).
//!
//! # Threads and ownership
//!
//! - The `alerts` thread owns the [`Store`]. It is the only code in the
//!   agent that touches the database: alert writes, dedupe updates and the
//!   control socket's reads and acknowledgements all run here, one at a
//!   time, in the order they were submitted. It waits for a request or the
//!   next maintenance deadline. It runs no code it was handed: answers go
//!   out as values on bounded channels.
//! - [`AlertPath`] lives on the consumer thread, next to the
//!   [`EventStamper`](syte_common::EventStamper). It owns the
//!   engine's [`Alerter`] and follows the engine's alert flow
//!   (`syte_engine::alert` module docs): stamp, then at once bind
//!   or abandon the ticket, then submit the alert with the update `bind`
//!   returned. It never waits: a full channel refuses the request, which is
//!   counted.
//! - [`AlertClient`] is for the control thread (P5.1.1): page through
//!   alerts by change position, get one alert with its state, acknowledge
//!   one and read it back ([`ClientRequest`]). [`AlertClient::request`] returns a
//!   [`Pending`] answer at once; the `alerts` thread fills it and wakes the
//!   control thread through the control socket's `eventfd`
//!   ([`Waker`](crate::control::tap::Waker)), and the control thread takes
//!   it with [`Pending::try_take`]. The manual response worker instead
//!   uses `Pending::wait` with a deadline. Intent acknowledgements have no
//!   buffer: if the response worker is not waiting, the store owner cancels
//!   the intent. The control and consumer threads never wait on the disk.
//!
//! One state directory has one owner per process: [`AlertService::start`]
//! refuses a directory whose `alerts` thread has not ended, also one left
//! running after a shutdown deadline passed. No claim mutex is held across
//! a database call. Manual requests carry the state directory interlock,
//! never executable work.
//!
//! # Bounds
//!
//! One request channel of [`WRITES_MAX`] + [`READS_MAX`] + 3 entries.
//! One place is reserved for a manual finish, another for stop and one for
//! the single request that connects the network history. The
//! writer reserves the finish place before approving an intent. Only its
//! sequence can claim it until the finish and its answer are both dropped.
//! Writes and ordinary clients cannot take either reserve. An ordinary
//! request holds two places: one in the channel until it is taken (a
//! dropped [`Pending`] does not free it), and one answer place from
//! [`AlertClient::request`] until its [`Pending`] is dropped, answered or
//! not. So a stalled or vanished client holds at most [`READS_MAX`]
//! answers, each a page of at most [`CLIENT_PAGE_MAX`] alerts, one alert
//! with its cited events, one bounded page of actions or allowlist rows
//! plus one lookahead row, or one page of at most 100 incidents (or one
//! incident) with their alert keys, and never more channel room. Queued writes are
//! also capped at [`WRITE_BYTES_MAX`] estimated bytes ([`write_cost`]);
//! the bytes are given back once the write is done. The feedback channel
//! back to the consumer holds at most [`FEEDBACK_MAX`] keys.
//!
//! # Failures
//!
//! The consumer forgets a refused insert's dedupe key at once. After a
//! failed insert or an update of a missing alert, the writer sends the key
//! back. [`AlertPath::alerter`] applies [`Alerter::forget`] to received
//! keys before each match. A full feedback channel loses the key and counts
//! the loss. Other failed or refused updates keep the key: the next repeat
//! carries the cumulative count.
//!
//! The writer retries only the insert or update transaction, in place, on
//! selected transient SQLite or I/O errors. At most two retries may start
//! within one second for writes up to 2 MiB, never on capacity refusal or
//! during shutdown. Failed attempts count even if a retry succeeds. Nothing
//! loops back into the event queue.
//!
//! Delivery failures share one logged episode until a new alert or changed
//! repeat commits with no intervening failure. Reads, acknowledgements,
//! stale repeats and pruning cannot clear it. Known losses, including
//! refused writes and dropped live changes, survive recovery, not restart.
//! A loss need not mean a stored alert was lost.
//!
//! Manual audit finalization gets one immediate retry on database or I/O failure.
//! An unresolved manual outcome prevents further manual intents and is
//! reconciled when idle and at shutdown, never by repeating the effect.
//! With `preexec-lab`, one separate intent uses ordinary read capacity for
//! admission and an atomic outcome swept by the writer. An uncertain result
//! or failed finalization closes that slot for the rest of the run.
//!
//! # Live alert feed (P1.6.3)
//!
//! [`ClientRequest::Subscribe`] attaches an `alerts.tail` subscriber to
//! the control socket's hub ([`Hub::subscribe_alerts`]) and reads the
//! store's last change position in the same request: the live boundary
//! [`AlertFeed::live_after`]. This thread is the store's only writer, so
//! no change can fall between the two. After every committed change that
//! has subscribers (an alert stored, a repeat, which also reopens an
//! acknowledged alert, an acknowledgement that changed the alert) it reads
//! the alert back, encodes its `alert` line body once and hands it to
//! [`Hub::publish_alert`]: one item per change, never one for an update
//! that changed nothing or for an acknowledgement repeated. The hub never
//! waits on a subscriber: a full buffer drops the change and counts it for
//! `lost` (the `events.tail` policy). A drop degrades delivery without
//! undoing the committed write. If readback or encoding fails, the worker
//! counts `alerts.publish_failed` once and each subscriber loses one
//! change. Changes before the boundary
//! are not published: the control thread replays them from the store with
//! list pages (P1.6.3 step 3). Without subscribers nothing is read back.
//!
//! # Health alerts
//!
//! A thread that notices an agent problem only sets a flag in
//! [`HealthFlags`]: one atomic operation, no allocation.
//! [`AlertPath::poll_health`] turns set flags into [`AgentAlert`]s on the
//! consumer thread, reading the clock only when a flag is set. Each kind
//! has its own gate: queue loss, rule home input failures and evaluation
//! exhaustion at most once per [`HEALTH_INTERVAL`] each; pack, local
//! rule and sensor failures whenever set. A gated flag stays set
//! for a later poll, and [`AlertPath::poll_health`] says when its gate
//! opens, so the consumer stage waits on the queue at most that long
//! (`stage` module docs): a loss right before the queue goes idle is
//! still reported to the alert path. The gates run on the health clock
//! ([`health_clock`], `CLOCK_BOOTTIME`), so a suspend counts toward them;
//! the wait the stage derives is a relative duration on `Instant`,
//! which a suspend may stretch by at most one gate (the next poll then
//! finds the gate open). When the queue closes, the stage's last call raises
//! every flag still set, gates ignored ([`AlertPath::flush_health`]),
//! before the `alerts` thread stops. Health alerts bypass the event queue
//! but use the same dedupe, bounded write channel and store budget as other
//! alerts.
//!
//! # Allowlists (P1.6.5)
//!
//! The store is the only source of allowlist entries (ALLOWLISTS.md
//! section 9), so the `alerts` thread builds the engine's set and the
//! consumer only swaps it in:
//!
//! - [`AlertService::start`] removes the rows expired at start
//!   ([`Store::expire_allowlist_entries`], one `allowlist.expire` audit
//!   record each), reads the rest, validates each with [`Entry::parse`]
//!   and builds the [`Allowlist`], before the consumer runs, so the first
//!   match is already checked against it. A row the engine refuses is left
//!   out, counted (`alerts.allowlist_invalid`) and logged by id and reason,
//!   never by value, at most [`INVALID_LOGGED_MAX`] lines per build.
//!   The writer retains the same `Arc` for manual checks only after a
//!   complete, valid refresh. Until then forward requests are refused.
//! - A new set goes into one shared slot, replacing a set the consumer
//!   has not taken yet, and a flag is raised. [`AlertPath::alerter`]
//!   checks the flag before every match and takes the slot with
//!   `try_lock`, so the consumer never waits; at most three sets exist at
//!   once (the one in force, the one offered, the one being built).
//! - The thread wakes at the earliest stored expiry, at most
//!   [`EXPIRY_CHECK_MAX`] ahead so a wall clock set forward is noticed,
//!   removes what expired and rebuilds the set; with no expiring row it
//!   needs no expiry timer. A failed removal or read is counted
//!   (`alerts.allowlist_expire_failed`, `alerts.allowlist_load_failed`)
//!   and logged, and the whole refresh runs again after
//!   [`ALLOWLIST_RETRY`]. After a failed removal the set is still built
//!   from the rows read, the expired ones included; after a failed read
//!   the set in force stays (empty at start, so nothing is suppressed). A
//!   retry mends a passing failure (a lock, an I/O error); a store SQLite
//!   opened read-only refuses every write until the agent restarts.
//! - The engine checks each entry's expiry against the alert's wall
//!   time, so an expired entry never suppresses, however late its row is
//!   removed. Only the removal, its `allowlist.expire` audit record and
//!   the counters can lag: behind a failure until a retry succeeds, and
//!   behind a suspend, since the wake-ups are [`Instant`] deadlines that
//!   stop while suspended. After a resume the thread finishes the wait it
//!   had left, at most [`EXPIRY_CHECK_MAX`] or [`ALLOWLIST_RETRY`].
//! - A suppressed match is counted (`alerts.suppressed`) and nothing is
//!   stored. A later change to the entries (`ctl allowlist`, P5.1.5)
//!   runs on this thread and rebuilds the set the same way.
//!
//! # Incidents (P1.6.5)
//!
//! The `alerts` thread also owns the engine's [`Incidents`] tracker and
//! writes its changes (INCIDENTS.md sections 3 and 6), so grouping never
//! touches the consumer or the control thread:
//!
//! - [`AlertService::start`] first gives stored alerts that lost their
//!   incident one, at most [`INCIDENT_RECOVER_MAX`] per start
//!   ([`Store::recover_unlinked_alerts`]): an alert is linked again to
//!   the incident it opened, else it gets one of its own, closed as `recovered`
//!   (`alerts.incidents_restart_split`); which incident it joined is
//!   unknown, and a gap splits, never merges. Alerts left for the next
//!   start are `alerts.incidents_restart_unlinked`. Then it closes every
//!   incident the store still has open with reason `restart`
//!   ([`Store::close_open_incidents`]), before the thread takes its first
//!   request: the tracker starts empty, so nothing could join them. A
//!   failure of either is counted (`alerts.incidents_restart_failed`) and
//!   logged; alerts are stored all the same.
//! - Only a committed write reaches the tracker: [`Incidents::raised`]
//!   after an insert, [`Incidents::repeated`] after an update changed
//!   the stored alert, also the update `bind` returned,
//!   which runs right after its alert. Each change it returns is written
//!   with [`Store::record_incident`], after the alert change was
//!   published, in order behind any change still waiting. A failed or
//!   refused write, a stale update, a suppressed or merged match and a
//!   health alert reach no incident.
//! - While an incident is open or a change waits, the thread wakes every
//!   [`INCIDENT_CHECK`] and calls [`Incidents::expire`] on the health
//!   clock, so a quiet incident closes (`idle`, `span`) without a later
//!   alert, whether the thread is idle or busy: a due check runs before
//!   the next queued request is taken. With none open and nothing waiting
//!   it needs no incident timer. The check is an [`Instant`] deadline,
//!   which stops during a suspend; the health clock does not. After a
//!   resume an incident past its limit
//!   closes at the next check, at most [`INCIDENT_CHECK`] later, with
//!   that check's wall time.
//! - A failed incident write leaves the alert stored. The writer counts
//!   retryable failures (`alerts.incidents_record_failed`) and retries in
//!   order at the next change or check. At most [`INCIDENT_RETRY_MAX`]
//!   changes wait, oldest dropped first. A change is lost if its alert is
//!   gone, its age reaches five minutes, it exhausts [`INCIDENT_RETRY_MAX`]
//!   retries or it remains after the last try at shutdown. Each drop counts
//!   toward `alerts.incidents_record_lost` and delivery losses. A
//!   lost link is recovered at the next start as above; a lost close
//!   becomes `restart`, closed at that start.
//! - The tracker's [`IncidentCounters`] and the open incidents are reported
//!   as `alerts.incidents_*`. The tracker bounds its own state
//!   (INCIDENTS.md section 5).
//!
//! # Retention (P5.3.3)
//!
//! The `[store]` limits in `agent.toml` ([`retention`]) apply at alert
//! admission and between requests. Neither path prunes unacknowledged alerts.
//!
//! - [`Store::store_alert_bounded`] and [`Store::update_alert_bounded`]
//!   must leave 64 KiB of the live-page budget for acknowledgements. They
//!   can reclaim acknowledged alerts, least recently changed first, even
//!   before expiry. If bounded reclamation cannot make room, the transaction
//!   rolls back, including any removals or reopen. The first capacity refusal
//!   schedules a prune; further refusals do not until a bounded write commits.
//! - [`Store::prune_acknowledged`] runs at startup and normally every
//!   [`PRUNE_INTERVAL`]. Each call removes at most [`PRUNE_BATCH`] alerts
//!   by age and as many by size. Open incidents defer age removal only.
//!   After the transaction, incremental vacuum returns up to 1024 free
//!   pages. If more work remains, the next batch is scheduled after 100 ms.
//!   The next successful prune also counts committed admission removals once.
//! - Counters: `alerts.pruned` (by age), `alerts.pruned_capped`,
//!   `alerts.pruned_incidents`, `alerts.pruned_events`,
//!   `alerts.pruned_audit`, `alerts.prune_failed`, and
//!   `alerts.store_bytes`, the bytes in use at the last successful prune.
//!   `over_budget` reflects that measurement, not a refused write's projected
//!   size or disk usage. Consecutive runs reporting size removals raise
//!   `agent:store-capped` once through [`AlertService::connect_health`].
//!   A failed run degrades delivery and is retried after [`PRUNE_INTERVAL`].
//! - A repeat or pending incident link that names a reclaimed alert fails
//!   with "not found", handled as above.
//!
//! # Live content checks
//!
//! [`LiveRules`] hands `process.exec` to the `exec-ioc` worker for hashing
//! ([`exec_ioc`] module docs). The live scanner receives verified executable
//! descriptors for YARA and file events for content checks. Only the consumer
//! publishes matches, against the active lists and YARA generation, citing
//! the triggering event. `alerts.exec_ioc_*` counts the executable checks
//! and, by reason, the execs that were not checked.
//!
//! Manual scans share the writer but not the live event queue. Each wake
//! services live work first, then at most half of [`WRITES_MAX`] findings
//! in FIFO order while both the slot and byte counts are below half. The
//! rest stay in the original bounded inbox. An idle consumer polls again
//! after [`SCAN_POLL`]; it does not need another event or producer wake.
//!
//! # Live sequences
//!
//! [`LiveRules`] correlates each original event once. Partial sequences and
//! replay state never cross rule publications. `alerts.sequence_active`
//! counts partials; `alerts.sequence_evicted` and `alerts.sequence_barrier_evicted`
//! count partial and barrier evictions across publications. Only partial loss
//! shares the rate gate for exhausted rule evaluations.
//! Verified digests are optional evidence, never a prerequisite for matching.
//!
//! # First-seen executables (P3.6.1)
//!
//! [`AlertPath`] sets the rule signal `process.first_seen.exe` from the
//! executable paths of the store's `first_seen` table and sends unknown ones
//! here in batches, each one write request ([`first_seen`] module docs). A
//! rule that needs a new path matches after the store has committed it,
//! while at most half of [`WRITES_MAX`] is queued, so a burst of new paths
//! does not refuse its own alerts. `alerts.first_seen_*` counts the paths
//! and the execs without a statement.
//!
//! # Network evidence
//!
//! With the network opt-ins, [`AlertPath::connect_network`] adds retained
//! socket records to the `alerts` thread and audit detection to the live
//! consumer. The `network` module docs state the startup, scope change and
//! shutdown calls. Records are written only while no request waits, never
//! retried, and make way for alerts that need their space. For a TCP start
//! the separately approved indicators can add rule matches; the ordinary IP
//! lists match as without the opt-ins. `alerts.network_*` counts what was
//! observed and lost. Without the opt-ins none of this runs.
//!
//! # Shutdown
//!
//! [`AlertService::shutdown`] runs after the pipeline and the control
//! thread, which stop by [`others_deadline`]: [`SHUTDOWN_RESERVE`] of the
//! daemon's one deadline is kept for storing alerts, however slowly the
//! pipeline stops. It refuses new work except the exact outstanding
//! manual finish, drains queued requests and waits for that finish only
//! until the same deadline, never for its answer to be dropped. A thread still
//! busy then stays detached, keeps its claim on the state directory and
//! ends with the process. A client request still queued when the channel
//! goes away answers [`Refused::Stopped`].

use std::collections::VecDeque;
use std::fmt;
use std::fs::File;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, TryLockError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use syte_common::{
    ACTIONS_PAGE_SIZE, ALLOWLIST_PAGE_SIZE, AlertHistory, CheckScope, Counter, DeliveryHealth,
    Event, EventKey, EventPayload, EventStamper, FileId, Ident, MonoTime, RequestId, SensorEvent,
    Sha256, SharedBody, StoreConfig, User, WallTime,
};
use syte_engine::alert::{
    AgentAlert, AlertOutcome, AlertUpdate, Alerter, Cited, Context, KnownBad,
    Matched as RuleMatched, Raise, RuleMatch, Trigger, YaraMatch,
};
use syte_engine::allowlist::{Allowlist, Entry, EntryError, EntryId};
use syte_engine::incident::{Incident, IncidentChange, IncidentCounters, Incidents};
use syte_engine::ioc::IocSet;
use syte_engine::process_tree::ProcessTree;
use syte_engine::rules::{EvaluationScratch, EventMatches, SequenceMatches, SequenceState};
use syte_store::{
    ActionAuditRecord, AlertAuditRecord, AlertChangeQuery, AllowlistId, ChangeSeq, ConditionalAck,
    IncidentClose, IncidentRecord, ListedAlert, NewAllowlistEntry, Pruned, Retention, Store,
    StoredAlert, StoredAllowlistEntry, StoredIncident,
};

use crate::control::scan::{Finding, Inbox, Matched};
use crate::control::server::alert_item;
use crate::control::tap::{Hub, Subscription};
use crate::reload::ConfigState;
use crate::rules::Rules;
use crate::stage::Consumer;

mod exec_ioc;
use exec_ioc::{Checked, ExecIoc};
mod first_seen;
use first_seen::{Batch, FirstSeen, Held, Seen};
mod live;
mod network;
pub use network::{NetworkControl, NetworkLink};
#[cfg(feature = "preexec-lab")]
mod preexec;
#[cfg(feature = "preexec-lab")]
pub(crate) use preexec::PreExecPermit;

/// Alert writes and updates the channel holds at once; their bytes are
/// bounded too ([`WRITE_BYTES_MAX`]).
pub const WRITES_MAX: usize = 32;

/// Estimated bytes of queued alert writes, the alert and its cited
/// events together ([`write_cost`]): a few full alerts with 32 maximal
/// cited events each (about 1.3 MiB per alert).
pub const WRITE_BYTES_MAX: usize = 8 << 20;

// One in-flight write, still charged to the channel. Never queue copies
// behind later writes or sleep on the consumer. Age includes suspend.
const RETRY_MAX: usize = 2;
const RETRY_BYTES_MAX: usize = 2 << 20;
const RETRY_AGE: Duration = Duration::from_secs(1);
const RETRY_DELAY: Duration = Duration::from_millis(10);

/// How long an idle consumer waits to check for scan write capacity.
const SCAN_POLL: Duration = Duration::from_millis(5);

/// Ordinary client requests at once, excluding the reserved manual finish.
/// Each holds one channel place until the `alerts` thread takes it, and one answer
/// place until its [`Pending`] is dropped; both are capped.
pub const READS_MAX: usize = 4;

/// The part of the daemon's shutdown deadline kept for the `alerts`
/// thread: the pipeline and the control thread stop by
/// [`others_deadline`], the `alerts` thread by the full deadline.
pub const SHUTDOWN_RESERVE: Duration = Duration::from_secs(1);

/// Most alerts one list answer holds; a larger limit is lowered to it,
/// a limit of 0 raised to 1. Clients page with [`AlertPage::next`].
pub const CLIENT_PAGE_MAX: usize = 100;

/// Most audit records an alert's state carries: the latest ones
/// ([`AlertState::history_truncated`] says older ones exist).
pub const CLIENT_AUDIT_MAX: usize = 16;

/// Keys the `alerts` thread can hand back to the consumer for
/// [`Alerter::forget`] before it drains them.
pub const FEEDBACK_MAX: usize = 64;

/// The minimum interval per gated health kind, except at shutdown.
pub const HEALTH_INTERVAL: Duration = Duration::from_secs(1);

/// [`HEALTH_INTERVAL`] in nanoseconds.
const HEALTH_INTERVAL_NS: u64 = 1_000_000_000;

/// Allowlist rows the engine refused that one build logs one by one;
/// the rest are counted and summed up in one line.
const INVALID_LOGGED_MAX: usize = 8;

/// The longest the `alerts` thread waits before it checks allowlist
/// expiry again, so a wall clock set forward is noticed within it.
const EXPIRY_CHECK_MAX: Duration = Duration::from_secs(3600);

/// The wait before a failed allowlist refresh runs again.
const ALLOWLIST_RETRY: Duration = Duration::from_secs(60);

/// How often the `alerts` thread closes expired incidents while one is
/// open (module docs, incidents).
pub const INCIDENT_CHECK: Duration = Duration::from_secs(60);

/// Incident writes that failed and wait to be retried, oldest first; at
/// the limit the oldest is dropped (module docs, incidents).
pub const INCIDENT_RETRY_MAX: usize = 256;
const INCIDENT_RETRY_AGE: Duration = Duration::from_secs(300);

/// Alerts without an incident that one start gives one
/// ([`Store::recover_unlinked_alerts`]); the rest wait for the next start.
pub const INCIDENT_RECOVER_MAX: usize = 4096;

/// How often the `alerts` thread prunes the store when the last run left
/// nothing to do (module docs, retention).
pub const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// Alerts one prune run removes by age, and again by the size cap: a few
/// milliseconds of work (module docs, retention).
pub const PRUNE_BATCH: usize = 256;

/// Writes, ordinary clients, one manual finish and one stop request. The
/// channel has one more entry, for the only [`Request::Network`].
const CHANNEL_CAPACITY: usize = WRITES_MAX + READS_MAX + 2;

/// Not a SQLite sequence (positive signed integers only).
const FINISH_BUSY: u64 = u64::MAX;

/// Time between idle attempts to persist the single known outcome.
const FINISH_RETRY: Duration = Duration::from_secs(5);

/// Every health alert kind, in flag order.
const HEALTH_KINDS: [AgentAlert; AgentAlert::ALL.len()] = AgentAlert::ALL;

/// The shortest time between two health alerts of `kind` (module docs).
fn interval_ns(kind: AgentAlert) -> u64 {
    match kind {
        AgentAlert::QueueLoss
        | AgentAlert::RuleHomesDropped
        | AgentAlert::RuleHomesReadFailed
        | AgentAlert::RuleEvaluationExhausted => HEALTH_INTERVAL_NS,
        _ => 0,
    }
}

/// The deadline for the threads that stop before the `alerts` thread:
/// `deadline` minus [`SHUTDOWN_RESERVE`], or `deadline` itself if that
/// is not representable.
pub fn others_deadline(deadline: Instant) -> Instant {
    deadline.checked_sub(SHUTDOWN_RESERVE).unwrap_or(deadline)
}

/// The estimated bytes one alert write keeps alive: the alert, from its
/// sensor event before stamping plus the ids stamping adds, and every
/// cited event ([`Event::size_estimate`], no copies); saturating.
pub fn write_cost(alert: &SensorEvent, cited: &[Event]) -> usize {
    let ids = size_of::<Event>().saturating_sub(size_of::<SensorEvent>());
    cited.iter().map(Event::size_estimate).fold(
        alert.size_estimate().saturating_add(ids),
        usize::saturating_add,
    )
}

/// Takes `n` of the `max` places counted by `count`; `false`, with
/// nothing taken, if they are not free.
fn acquire(count: &AtomicUsize, n: usize, max: usize) -> bool {
    count
        .try_update(Ordering::AcqRel, Ordering::Acquire, |taken| {
            taken.checked_add(n).filter(|sum| *sum <= max)
        })
        .is_ok()
}

/// Gives back `n` places taken with [`acquire`]; never below zero.
fn release(count: &AtomicUsize, n: usize) {
    let _ = count.try_update(Ordering::AcqRel, Ordering::Acquire, |taken| {
        Some(taken.saturating_sub(n))
    });
}

/// The clocks of health alerts: `CLOCK_BOOTTIME` for `ts_mono_ns`, so the
/// rate gate and the dedupe window count time spent suspended; and the
/// wall clock. Health alerts order and dedupe with other events only if
/// every Linux sensor stamps `ts_mono_ns` on this same clock: the sensors
/// that do not exist yet must use it, or this function must follow their
/// choice (P1.3.1 decides it). The systemd notifications keep
/// `CLOCK_MONOTONIC` (`MONOTONIC_USEC`), and waits on the queue are
/// relative durations on `Instant` (module docs, health alerts).
pub fn health_clock() -> (MonoTime, WallTime) {
    let boot = boot_ns();
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    (MonoTime::from_nanos(boot), WallTime::from_unix_nanos(wall))
}

pub(crate) fn boot_ns() -> u64 {
    timespec_nanos(rustix::time::clock_gettime(rustix::time::ClockId::Boottime))
}

// The latest applicable check, not an assertion that every detector ran.
fn detector_success(rules: &Rules, scopes: &[CheckScope]) -> u64 {
    let at = boot_ns();
    for &scope in scopes {
        rules.record_success(scope, at);
    }
    rules.record_success(CheckScope::Detectors, at);
    at
}

/// A clock reading in nanoseconds; saturating, a negative part as 0.
fn timespec_nanos(t: rustix::time::Timespec) -> u64 {
    let secs = u64::try_from(t.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(t.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

/// A request of the control socket (P5.1.1). Each runs as one request
/// on the `alerts` thread: nothing else touches the store between its
/// steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientRequest {
    /// One page of alerts by change position
    /// ([`Store::list_alert_change_page`]): those whose latest change is
    /// after `after` (all without it), oldest change first, optionally of
    /// one acknowledgement state; at most `limit` (1 to
    /// [`CLIENT_PAGE_MAX`]).
    List {
        /// The previous page's [`AlertPage::next`]; `None` to start.
        after: Option<ChangeSeq>,
        /// Only acknowledged (`Some(true)`) or unacknowledged
        /// (`Some(false)`, reopened ones included) alerts.
        acknowledged: Option<bool>,
        /// Most alerts to return.
        limit: usize,
    },
    /// One allowlist page before an optional entry id, plus one lookahead row.
    Allowlist(Option<u64>),
    /// One action page before an optional audit sequence, plus one lookahead row.
    Actions(Option<u64>),
    /// One alert by its exact key, with its state ([`AlertState`]).
    Get(EventKey),
    /// Read the stored evidence and check the current allowlist. Pass
    /// `true` for kill-tree and suspend-tree to guard descendants too.
    ManualReview(EventKey, bool),
    /// Look up an original effect for recovery, by audit sequence.
    ManualReceipt(u64),
    /// Record a manual request from the response worker.
    ManualRecord {
        /// The worker fills the operator from authenticated peer credentials.
        log: Box<syte_store::ManualLog>,
        /// Required for a forward intent: recheck this open revision and
        /// the allowlist immediately before writing the intent.
        expected: Option<u64>,
    },
    /// Complete an intent after the response worker reports its outcome.
    ManualFinish {
        /// The intent's audit sequence.
        seq: u64,
        /// The result of the attempt.
        outcome: syte_common::ActionOutcome,
    },
    /// Acknowledges one alert by its exact key and reads its state back in
    /// the same request, so no repeat can reopen it in between.
    Acknowledge {
        /// The alert.
        alert: EventKey,
        /// Only if the alert is open at exactly this change position
        /// ([`Store::acknowledge_alert_if`]); `None` for the idempotent
        /// key-only form.
        expected: Option<ChangeSeq>,
        /// The operator: the control thread fills it from the peer
        /// credentials of the connection, never from the request line.
        by: User,
        /// When, on the wall clock.
        at: WallTime,
    },
    /// Attaches an `alerts.tail` subscriber for request `id` to the
    /// requester's hub (the one [`AlertService::client`] was given) and
    /// reads the live boundary in the same request ([`AlertFeed`]).
    Subscribe(RequestId),
    /// One page of incidents by change position
    /// ([`Store::list_incident_changes`]): at most `limit` (lowered to
    /// the store's page), each with its alert keys.
    Incidents {
        /// The previous page's last change position; `None` to start.
        after: Option<ChangeSeq>,
        /// Most incidents to return.
        limit: usize,
    },
    /// One incident by id with its alert keys.
    Incident(EventKey),
    /// Adds an allowlist entry after [`Entry::parse`] accepted it, then
    /// rebuilds the set in force (module docs, allowlists).
    AllowlistAdd {
        /// The scope name.
        scope: String,
        /// The value bytes.
        value: Vec<u8>,
        /// The rule it is narrowed to.
        rule: Option<Vec<u8>>,
        /// When it stops matching.
        expires: Option<WallTime>,
        /// Why.
        reason: String,
        /// The operator: from the peer credentials, never the request.
        by: User,
        /// When, on the agent's wall clock.
        at: WallTime,
    },
    /// Removes an allowlist entry by id, then rebuilds the set in force.
    AllowlistRemove {
        /// The entry.
        id: u64,
        /// The operator, as for `AllowlistAdd`.
        by: User,
        /// When.
        at: WallTime,
    },
}

impl ClientRequest {
    fn manual_intent(&self) -> bool {
        matches!(self, Self::ManualRecord { log, .. } if log.outcome.is_none())
    }
}

/// One page of [`ClientRequest::List`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertPage {
    /// The alerts, oldest change first, each with its reopened state.
    pub alerts: Vec<ListedAlert>,
    /// Where the next page starts ([`AlertChangePage::next`]): it moves
    /// past alerts the filter left out and never falls below `after`.
    pub next: ChangeSeq,
    /// The page was not full: every change up to the moment it was read
    /// is listed. A full page says nothing; ask again from `next`.
    pub exhausted: bool,
}

/// One alert and its state, read in one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertState {
    /// The alert: count, first and last seen, acknowledgement (the first
    /// one stays: acknowledging again changes nothing).
    pub alert: StoredAlert,
    /// The cited events the store holds, in evidence order.
    pub events: Vec<Event>,
    /// Unacknowledged after a repeat reached it while acknowledged.
    pub reopened: bool,
    /// The latest acknowledgement and reopen records, at most
    /// [`CLIENT_AUDIT_MAX`], oldest first by audit sequence.
    pub history: Vec<AlertAuditRecord>,
    /// Older records exist that `history` leaves out.
    pub history_truncated: bool,
}

/// What [`ClientRequest::Acknowledge`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acknowledged {
    /// This request acknowledged the alert; `false` if it already was
    /// (then the state shows the original operator and time).
    pub now: bool,
    /// The state right after, before any later request.
    pub state: AlertState,
}

/// The store's answer to a [`ClientRequest`], in the same variant. `Err`
/// is a store failure (database, I/O, a damaged row); an unknown alert key
/// is `Ok(None)`. Boxed where a whole event is held inline.
#[derive(Debug)]
pub enum ClientAnswer {
    /// The page.
    List(syte_store::Result<AlertPage>),
    /// Stored entries in descending id order.
    Allowlist(syte_store::Result<Vec<StoredAllowlistEntry>>),
    /// Public action metadata in descending sequence order.
    Actions(syte_store::Result<Vec<ActionAuditRecord>>),
    /// The alert's state, or `None` for an unknown key.
    Get(syte_store::Result<Option<Box<AlertState>>>),
    /// The acknowledgement and the state after it, or `None` for an
    /// unknown key.
    Acknowledge(syte_store::Result<Option<Box<Acknowledged>>>),
    /// The alert and whether an exemption applies or cannot be ruled out.
    ManualReview(syte_store::Result<Option<(Box<StoredAlert>, bool)>>),
    /// The original effect, if still available for recovery.
    ManualReceipt(syte_store::Result<Option<syte_common::ManualReceipt>>),
    /// Audit sequence of a recorded preview, refusal or intent.
    ManualRecord(syte_store::Result<u64>),
    /// Whether the intent was completed in the audit.
    ManualFinish(syte_store::Result<()>),
    /// A conditional acknowledgement or manual guard failed. Nothing
    /// was written; the response worker must audit a refusal separately.
    Stale,
    /// The new subscriber, or `None` for a client without a hub.
    Subscribe(syte_store::Result<Option<AlertFeed>>),
    /// Incidents, oldest change first.
    Incidents(syte_store::Result<Vec<StoredIncident>>),
    /// The incident, or `None` for an unknown id.
    Incident(syte_store::Result<Option<Box<StoredIncident>>>),
    /// The stored entry, or why it was refused (the engine's or the
    /// store's reason; never the value). Nothing was written then.
    AllowlistAdd(syte_store::Result<Result<Box<StoredAllowlistEntry>, String>>),
    /// The removed entry, or `None` for an unknown id.
    AllowlistRemove(syte_store::Result<Option<Box<StoredAllowlistEntry>>>),
}

/// An `alerts.tail` subscriber attached by the `alerts` thread
/// ([`ClientRequest::Subscribe`]). Every alert change committed after
/// `live_after` reaches its buffer, or its `lost` count, in change
/// order; no change at or before it does. Dropping it detaches the
/// subscriber and frees its buffer, also when its answer was never taken.
#[derive(Debug)]
pub struct AlertFeed {
    /// The subscriber's buffer in the hub.
    pub sub: Arc<Subscription>,
    /// The store's last change position when the subscriber attached:
    /// the `cursor` of `subscribed`.
    pub live_after: ChangeSeq,
    hub: Arc<Hub>,
}

impl Drop for AlertFeed {
    fn drop(&mut self) {
        self.hub.unsubscribe(&self.sub);
    }
}

/// Why a request was not taken or not answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refused {
    /// Too many requests in flight: try again later (protocol `busy`).
    Busy,
    /// The service has stopped (protocol `unavailable`).
    Stopped,
}

/// Why [`AlertService::start`] failed.
#[derive(Debug)]
pub enum StartError {
    /// An `alerts` thread of this process still owns the directory.
    Owned(PathBuf),
    /// The store did not open.
    Store(syte_store::Error),
    /// The thread did not start.
    Thread(io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Owned(dir) => write!(f, "{}: the store is already open", dir.display()),
            Self::Store(e) => write!(f, "{e}"),
            Self::Thread(e) => write!(f, "cannot start the alerts thread: {e}"),
        }
    }
}

impl std::error::Error for StartError {}

/// State directories with a live `alerts` thread in this process.
static OWNED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// This process's claim on one state directory, released on drop.
#[derive(Debug)]
struct Claim(PathBuf);

impl Claim {
    fn take(dir: &Path) -> Option<Self> {
        let mut owned = OWNED.lock().unwrap_or_else(PoisonError::into_inner);
        if owned.iter().any(|d| d == dir) {
            return None;
        }
        owned.push(dir.to_path_buf());
        Some(Self(dir.to_path_buf()))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut owned = OWNED.lock().unwrap_or_else(PoisonError::into_inner);
        owned.retain(|d| *d != self.0);
    }
}

/// Health signals raised outside the consumer thread, for
/// [`AlertPath::poll_health`].
#[derive(Debug, Default)]
pub struct HealthFlags {
    raised: [AtomicBool; HEALTH_KINDS.len()],
}

impl HealthFlags {
    /// Marks `alert` as due. Never blocks or allocates. Returns whether it
    /// was not due yet, so the caller wakes the consumer once per signal.
    pub fn raise(&self, alert: AgentAlert) -> bool {
        HEALTH_KINDS
            .iter()
            .position(|kind| *kind == alert)
            .and_then(|i| self.raised.get(i))
            .is_some_and(|flag| !flag.swap(true, Ordering::AcqRel))
    }
}

/// The store limits of the `[store]` section.
pub fn retention(config: &StoreConfig) -> Retention {
    Retention {
        max_age: Duration::from_millis(config.retention_ms.get()),
        audit_max_age: Duration::from_millis(config.audit_retention_ms.get()),
        max_bytes: config.max_bytes.get(),
    }
}

/// Limits that keep everything, for tests whose alerts carry fixed old
/// times.
#[cfg(test)]
pub(crate) const KEEP_ALL: Retention = Retention {
    max_age: Duration::MAX,
    audit_max_age: Duration::MAX,
    max_bytes: u64::MAX,
};

/// Raises one health alert kind; must not block.
type RaiseHealth = Box<dyn Fn(AgentAlert) + Send>;

/// How the `alerts` thread raises `agent:store-capped`: the hook
/// [`AlertService::connect_health`] sets, or, before it, a raise that
/// waits for it.
#[derive(Default)]
struct CapHealth {
    raise: Mutex<Option<RaiseHealth>>,
    pending: AtomicBool,
}

impl fmt::Debug for CapHealth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapHealth")
            .field("pending", &self.pending.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl CapHealth {
    fn connect(&self, raise: RaiseHealth) {
        let mut slot = self.raise.lock().unwrap_or_else(PoisonError::into_inner);
        if self.pending.swap(false, Ordering::AcqRel) {
            raise(AgentAlert::StoreCapped);
        }
        *slot = Some(raise);
    }

    fn raise(&self) {
        let slot = self.raise.lock().unwrap_or_else(PoisonError::into_inner);
        match &*slot {
            Some(raise) => raise(AgentAlert::StoreCapped),
            None => self.pending.store(true, Ordering::Release),
        }
    }
}

/// Run-local evidence. Only the storage worker may clear a failure. Every
/// failure advances the generation, even within an episode, so an older
/// in-flight commit cannot clear a newer loss from the consumer.
#[derive(Debug, Default)]
struct Delivery {
    /// Odd while degraded; saturation leaves it degraded.
    generation: AtomicU64,
    /// Concurrent failure publishers, bounded by the number of callers.
    publishing: AtomicUsize,
    episodes: AtomicU64,
    reported: AtomicU64,
    losses: AtomicU64,
    retries: AtomicU64,
    last_write_ns: AtomicU64,
    /// Last measured usage, not the projected size of a rolled-back write.
    over_budget: AtomicBool,
    /// Coalesce admission refusals until a bounded write succeeds.
    pressure: AtomicBool,
    scans: OnceLock<Arc<Inbox>>,
    scan_drops: AtomicU64,
}

impl Delivery {
    fn publish(&self, update: impl FnOnce()) {
        self.publishing.fetch_add(1, Ordering::Relaxed);
        update();
        self.publishing.fetch_sub(1, Ordering::Release);
    }

    fn failure(&self, lost: u64) {
        self.publish(|| self.record_failure(lost));
    }

    fn record_failure(&self, lost: u64) {
        if lost != 0 {
            let _ = self
                .losses
                .try_update(Ordering::Release, Ordering::Relaxed, |n| {
                    Some(n.saturating_add(lost))
                });
        }
        let previous = self
            .generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_add(1) | 1)
            });
        if previous.is_ok_and(|n| n & 1 == 0) {
            self.episodes.fetch_add(1, Ordering::Release);
        }
    }

    fn observe_scans(&self) {
        if let Some(inbox) = self.scans.get() {
            let total = inbox.dropped();
            if total <= self.scan_drops.load(Ordering::Acquire) {
                return;
            }
            self.publish(|| {
                let seen = self.scan_drops.fetch_max(total, Ordering::AcqRel);
                if total > seen {
                    self.record_failure(total - seen);
                }
            });
        }
    }

    fn abandon_scans(&self) {
        if let Some(inbox) = self.scans.get() {
            inbox.close();
            let abandoned = inbox.drain().len();
            if abandoned != 0 {
                self.failure(abandoned as u64);
            }
        }
    }

    // Logging may block on the journal. Only the daemon and store owner
    // call this, never a producer or a status reader.
    fn report(&self) {
        let episodes = self.episodes.load(Ordering::Acquire);
        let reported = self.reported.fetch_max(episodes, Ordering::AcqRel);
        for previous in reported..episodes {
            let reason = if self.over_budget.load(Ordering::Acquire) {
                "alert store above its live-byte cap"
            } else if self.pressure.load(Ordering::Acquire) {
                "alert write refused to preserve storage headroom"
            } else {
                "alerts or changes may be missing"
            };
            log::error!(
                "alert delivery degraded (episode {}): {reason}; check delivery and loss counters",
                previous + 1
            );
        }
    }

    fn before_write(&self) -> u64 {
        self.observe_scans();
        self.generation.load(Ordering::Acquire)
    }

    fn committed(&self, generation: u64) {
        self.last_write_ns
            .store(boot_ns().max(1), Ordering::Release);
        self.observe_scans();
        self.pressure.store(false, Ordering::Release);
        if generation & 1 == 0 || generation == u64::MAX {
            return;
        }
        self.report();
        if self
            .generation
            .compare_exchange(
                generation,
                generation + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            log::info!("alert delivery recovered after a committed write");
        }
    }

    // Losses and budget pressure can precede the generation change; the
    // episode follows it. Reject a partial publication or any transition
    // across the read, including a complete failure and recovery.
    fn begin_sample(&self) -> Option<u64> {
        // Account for outstanding scan drops before starting the sample.
        self.observe_scans();
        let generation = self.generation.load(Ordering::Acquire);
        (self.publishing.load(Ordering::Acquire) == 0).then_some(generation)
    }

    fn finish_sample(&self, generation: u64, sample: DeliveryHealth) -> Option<DeliveryHealth> {
        let idle = self.publishing.load(Ordering::Acquire) == 0;
        let current = self.generation.load(Ordering::Acquire);
        (idle && generation == current).then_some(sample)
    }

    fn snapshot(&self) -> DeliveryHealth {
        self.observe_scans();
        let last = self.last_write_ns.load(Ordering::Acquire);
        DeliveryHealth {
            degraded: self.generation.load(Ordering::Acquire) & 1 != 0,
            episodes: self.episodes.load(Ordering::Acquire),
            losses: self.losses.load(Ordering::Acquire),
            retries: self.retries.load(Ordering::Acquire),
            last_write_age_s: (last != 0).then(|| {
                let age = Duration::from_nanos(boot_ns().saturating_sub(last));
                u32::try_from(age.as_secs()).unwrap_or(u32::MAX)
            }),
            over_budget: self.over_budget.load(Ordering::Acquire),
        }
    }
}

/// Counters and limits shared by the path, the clients and the `alerts`
/// thread.
#[derive(Debug, Default)]
struct Shared {
    delivery: Delivery,
    unavailable: bool,
    raised: AtomicU64,
    merged: AtomicU64,
    dedupe_evicted: AtomicU64,
    dedupe_full: AtomicU64,
    sequence_active: AtomicU64,
    sequence_evicted: AtomicU64,
    sequence_barrier_evicted: AtomicU64,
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
    published: AtomicU64,
    publish_failed: AtomicU64,
    /// Entries in the last set built, and rows it left out.
    allowlist_entries: AtomicU64,
    allowlist_invalid: AtomicU64,
    allowlist_load_failed: AtomicU64,
    allowlist_expired: AtomicU64,
    allowlist_expire_failed: AtomicU64,
    /// The tracker's counters and open incidents, as of its last change.
    incidents_opened: AtomicU64,
    incidents_joined: AtomicU64,
    incidents_closed: AtomicU64,
    incidents_overflow: AtomicU64,
    incidents_open: AtomicU64,
    incidents_recorded: AtomicU64,
    incidents_record_failed: AtomicU64,
    /// Incident writes given up.
    incidents_record_lost: AtomicU64,
    incidents_restart_closed: AtomicU64,
    incidents_restart_failed: AtomicU64,
    /// Alerts without an incident the last start split off, and left.
    incidents_restart_split: AtomicU64,
    incidents_restart_unlinked: AtomicU64,
    /// What pruning removed, and the store's pages in use after the last
    /// run.
    pruned: AtomicU64,
    pruned_capped: AtomicU64,
    pruned_incidents: AtomicU64,
    pruned_events: AtomicU64,
    pruned_audit: AtomicU64,
    prune_failed: AtomicU64,
    store_bytes: AtomicU64,
    cap_health: CapHealth,
    exec_ioc: Arc<exec_ioc::Stats>,
    first_seen: Arc<first_seen::Stats>,
    live: Arc<live::Stats>,
    /// Set once by [`AlertPath::connect_network`].
    network: OnceLock<Arc<network::Link>>,
    /// The newest set the `alerts` thread built, until the consumer takes
    /// it; `allowlist_ready` is raised after it is put in.
    allowlist: Mutex<Option<Arc<Allowlist>>>,
    allowlist_ready: AtomicBool,
    writes_queued: AtomicUsize,
    write_bytes: AtomicUsize,
    /// Client requests in the channel, until the `alerts` thread takes
    /// them.
    reads_queued: AtomicUsize,
    /// Client requests whose [`Pending`] is not dropped yet.
    reads_held: AtomicUsize,
    /// Zero if free, FINISH_BUSY while recording or finishing, otherwise
    /// the one audit sequence whose completion has reserved the channel.
    finish: AtomicU64,
    /// A known outcome is still awaiting a durable store update.
    unresolved: AtomicBool,
    /// Published before stopping, so a late completion gets no extra time.
    shutdown_deadline: OnceLock<Instant>,
    stopping: AtomicBool,
    failed: AtomicBool,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl Shared {
    /// Offers the consumer a new allowlist set, replacing one it has not
    /// taken yet.
    fn offer_allowlist(&self, set: Arc<Allowlist>) {
        *self
            .allowlist
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(set);
        self.allowlist_ready.store(true, Ordering::Release);
    }
}

/// The queued finish and its Pending share this permit. Dropping either
/// side early cannot admit another finish or intent while the other lives.
#[derive(Debug)]
struct FinishSlot(Arc<Shared>);

impl FinishSlot {
    fn claim(shared: &Arc<Shared>, seq: u64) -> Option<Arc<Self>> {
        if seq == 0 || seq == FINISH_BUSY {
            return None;
        }
        // An idle slot permits an idempotent replay only during normal service.
        let owner = shared
            .finish
            .try_update(Ordering::AcqRel, Ordering::Acquire, |owner| {
                if shared.unresolved.load(Ordering::Acquire) {
                    return None;
                }
                if shared.stopping.load(Ordering::Acquire) {
                    let deadline = shared.shutdown_deadline.get()?;
                    return (owner == seq && Instant::now() < *deadline).then_some(FINISH_BUSY);
                }
                (owner == 0 || owner == seq).then_some(FINISH_BUSY)
            })
            .ok()?;
        let slot = Self(Arc::clone(shared));
        if owner == 0 && shared.stopping.load(Ordering::Acquire) {
            return None;
        }
        Some(Arc::new(slot))
    }
}

impl Drop for FinishSlot {
    fn drop(&mut self) {
        self.0.finish.store(0, Ordering::Release);
    }
}

/// One answer slot (a rendezvous for intents) and the control thread's wake-up.
struct Reply {
    answer: SyncSender<ClientAnswer>,
    wake: Option<Arc<Hub>>,
    queued_read: Option<Arc<Shared>>,
    _finish: Option<Arc<FinishSlot>>,
    // A synchronous timeout does not cancel the queued store operation.
    manual_guard: Option<Arc<File>>,
}

impl Drop for Reply {
    fn drop(&mut self) {
        // Also return the place on send failure or channel teardown.
        self.dequeue();
    }
}

impl Reply {
    fn dequeue(&mut self) {
        if let Some(shared) = self.queued_read.take() {
            release(&shared.reads_queued, 1);
        }
    }

    /// Never wait for a receiver, even for an intent acknowledgement.
    fn send(self, answer: ClientAnswer) -> bool {
        if self.answer.try_send(answer).is_err() {
            return false;
        }
        if let Some(hub) = &self.wake {
            hub.waker().wake();
        }
        true
    }
}

enum Request {
    Store {
        /// Boxed: channel slots are sized by the largest request.
        alert: Box<Event>,
        cited: Vec<Event>,
        then: Option<AlertUpdate>,
        /// Its [`write_cost`], taken from `write_bytes`.
        bytes: usize,
    },
    Update(AlertUpdate),
    FirstSeen {
        batch: Batch,
        /// Its [`Batch::cost`], taken from `write_bytes`.
        bytes: usize,
    },
    Client(ClientRequest, Reply),
    /// The receiving ends of the network history, not a write.
    Network(Box<network::history::History>),
    #[cfg(feature = "preexec-lab")]
    PreExec(Box<preexec::Submission>),
    Stop,
}

/// Holds one of the [`READS_MAX`] ordinary answer places until dropped,
/// or shares the dedicated manual finish place with the queued request.
#[derive(Debug)]
pub struct Pending {
    answer: Receiver<ClientAnswer>,
    shared: Arc<Shared>,
    finish: Option<Arc<FinishSlot>>,
}

impl Pending {
    /// The answer once it is there: `None` while it is not; then the
    /// store's answer, or [`Refused::Stopped`] if the service ended
    /// without answering. Take it once, then drop the `Pending`.
    pub fn try_take(&self) -> Option<Result<ClientAnswer, Refused>> {
        match self.answer.try_recv() {
            Ok(answer) => Some(Ok(answer)),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(Refused::Stopped)),
        }
    }

    /// Waits up to `timeout` on the response worker, never on the control
    /// thread. A timeout never authorizes an effect. An intent can still
    /// be recorded, but the writer cancels it if the handoff fails.
    pub(crate) fn wait(&self, timeout: Duration) -> Option<Result<ClientAnswer, Refused>> {
        match self.answer.recv_timeout(timeout) {
            Ok(answer) => Some(Ok(answer)),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => Some(Err(Refused::Stopped)),
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.finish.is_none() {
            release(&self.shared.reads_held, 1);
        }
    }
}

/// The consumer thread's side: the alerter and the bounded way to the
/// store.
pub struct AlertPath {
    alerter: Alerter,
    requests: SyncSender<Request>,
    forget: Receiver<EventKey>,
    /// Per health kind, no alert before this time on the health clock
    /// (`CLOCK_BOOTTIME`).
    next_health: [u64; HEALTH_KINDS.len()],
    /// [`WRITE_BYTES_MAX`]; smaller in tests.
    write_bytes_max: usize,
    /// Without a baseline until [`AlertService::start`] sets it.
    first_seen: FirstSeen,
    /// Set by [`Self::connect_network`], taken by [`LiveRules::new`].
    network: Option<Box<network::detect::Detection>>,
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
            next_health: [0; HEALTH_KINDS.len()],
            write_bytes_max: WRITE_BYTES_MAX,
            first_seen: FirstSeen::default(),
            network: None,
            shared,
        }
    }

    /// The alerter, for a match ([`Alerter::rule_match`],
    /// [`Alerter::known_bad`]). Applies the failures the `alerts` thread
    /// reported and the allowlist set it offered last first; never waits
    /// (module docs, allowlists).
    pub fn alerter(&mut self) -> &mut Alerter {
        while let Ok(key) = self.forget.try_recv() {
            self.alerter.forget(key);
        }
        if self.shared.allowlist_ready.swap(false, Ordering::AcqRel) {
            // On `WouldBlock` the `alerts` thread is offering a newer set
            // and raises the flag again once it is in.
            let offered = match self.shared.allowlist.try_lock() {
                Ok(mut slot) => slot.take(),
                Err(TryLockError::Poisoned(slot)) => slot.into_inner().take(),
                Err(TryLockError::WouldBlock) => None,
            };
            if let Some(set) = offered {
                self.alerter.set_allowlist(set);
            }
        }
        &mut self.alerter
    }

    /// Queues a write of `bytes` unless writes are at [`WRITES_MAX`] or
    /// their bytes would pass [`WRITE_BYTES_MAX`], or the service stops.
    /// Never blocks.
    fn submit(&self, request: Request, bytes: usize) -> bool {
        let shared = &self.shared;
        if shared.stopping.load(Ordering::Acquire) {
            return false;
        }
        if !acquire(&shared.writes_queued, 1, WRITES_MAX) {
            return false;
        }
        if !acquire(&shared.write_bytes, bytes, self.write_bytes_max) {
            release(&shared.writes_queued, 1);
            return false;
        }
        if self.requests.try_send(request).is_err() {
            release(&shared.writes_queued, 1);
            release(&shared.write_bytes, bytes);
            return false;
        }
        true
    }

    /// Whether fewer than `limit` writes, and as large a part of their
    /// bytes, are queued. A failed writer never frees its slots: let
    /// [`Self::submit`] count refusals then.
    fn has_room(&self, limit: usize) -> bool {
        let shared = &self.shared;
        shared.failed.load(Ordering::Acquire)
            || (shared.writes_queued.load(Ordering::Acquire) < limit
                && shared.write_bytes.load(Ordering::Acquire)
                    < self.write_bytes_max / WRITES_MAX * limit)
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
                let bytes = write_cost(&event, &cited);
                match stamp(event) {
                    Some(alert) => {
                        let key = alert.key();
                        let then = ticket.and_then(|ticket| self.alerter.bind(ticket, key));
                        let request = Request::Store {
                            alert: Box::new(alert),
                            cited,
                            then,
                            bytes,
                        };
                        if !self.submit(request, bytes) {
                            self.alerter.forget(key);
                            bump(&self.shared.store_refused);
                            self.shared.delivery.failure(1);
                        }
                    }
                    None => {
                        if let Some(ticket) = ticket {
                            self.alerter.abandon(ticket);
                        }
                        bump(&self.shared.unstamped);
                        self.shared.delivery.failure(1);
                    }
                }
            }
            AlertOutcome::Update(update) => {
                if !self.submit(Request::Update(update), 0) {
                    bump(&self.shared.update_refused);
                    self.shared.delivery.failure(1);
                }
            }
            AlertOutcome::Merged => {}
            AlertOutcome::Suppressed(_) => bump(&self.shared.suppressed),
        }
        self.publish_dedupe();
    }

    /// Raises a match of an on-demand scan (`control::scan`): no process,
    /// the scan's times, the file with its digest. Never blocks.
    pub(crate) fn scan_finding(
        &mut self,
        finding: &Finding,
        stamp: impl FnOnce(SensorEvent) -> Option<Event>,
    ) {
        let (mono, wall) = finding.at;
        let trigger = Trigger::Scan { mono, wall };
        let file_id = Some(finding.file_id);
        let outcome = match &finding.matched {
            Matched::Ioc(set) => {
                let Some(hit) = set.lookup_sha256(&finding.digest) else {
                    return;
                };
                self.alerter().known_bad(&KnownBad {
                    hit,
                    path: &finding.path,
                    file_id,
                    trigger,
                    context: Context::default(),
                })
            }
            Matched::Yara(hit) => self.alerter().yara(&YaraMatch {
                hit,
                digest: finding.digest,
                path: &finding.path,
                file_id,
                trigger,
                context: Context::default(),
            }),
        };
        self.handle(outcome, Vec::new(), stamp);
    }

    /// Raises an executable of a live process whose digest `ioc` has, with
    /// its exec event as trigger and evidence. Never blocks.
    fn exec_finding(
        &mut self,
        checked: Checked,
        ioc: &IocSet,
        stamp: impl FnOnce(SensorEvent) -> Option<Event>,
    ) {
        let Some(hit) = ioc.lookup_sha256(&checked.digest) else {
            return;
        };
        self.shared.exec_ioc.note_match();
        let outcome = self.alerter().known_bad(&KnownBad {
            hit,
            path: &checked.path,
            file_id: Some(checked.file_id),
            trigger: Trigger::Event(&checked.event),
            context: Context::default(),
        });
        let cited = if matches!(outcome, AlertOutcome::Raise(_)) {
            vec![checked.event]
        } else {
            Vec::new()
        };
        self.handle(outcome, cited, stamp);
    }

    /// Raises the matches of one evaluated event. Never blocks.
    fn rule_hits(
        &mut self,
        matches: &EventMatches<'_>,
        event: &Event,
        approval: Option<&network::detect::Approval<'_>>,
        stamper: &mut EventStamper,
    ) {
        for (_, hit) in matches.iter() {
            let mut outcome = self.alerter().rule_match(&hit);
            let cited = if let AlertOutcome::Raise(raise) = &mut outcome {
                if let Some(approval) = approval {
                    approval.annotate(hit.rule, &mut raise.event);
                }
                vec![event.clone()]
            } else {
                Vec::new()
            };
            self.handle(outcome, cited, |alert| stamper.stamp(alert));
        }
    }

    /// Moves the first-seen paths on and raises the matches of the new ones
    /// while there is room, or all of them with `last`. Never blocks.
    fn poll_first_seen(&mut self, stamper: &mut EventStamper, last: bool) {
        if self.first_seen.wait().is_none() {
            return;
        }
        let mut first_seen = std::mem::take(&mut self.first_seen);
        first_seen.poll(last, |batch| {
            let bytes = batch.cost();
            self.submit(Request::FirstSeen { batch, bytes }, bytes)
        });
        while last || self.shared.writes_queued.load(Ordering::Acquire) < WRITES_MAX / 2 {
            let Some(Held { rules, matches }) = first_seen.next_confirmed() else {
                break;
            };
            let hits = rules.generation().confirmed(&matches);
            self.rule_hits(&hits, matches.event(), None, stamper);
        }
        self.first_seen = first_seen;
    }

    /// Stores and raises the first-seen paths still on their way, for at
    /// most [`first_seen::FINISH_GRACE`]; the rest is counted.
    fn finish_first_seen(&mut self, stamper: &mut EventStamper, deadline: Instant) {
        self.poll_first_seen(stamper, true);
        while self.first_seen.wait().is_some() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
            self.poll_first_seen(stamper, true);
        }
        self.first_seen.abandon();
    }

    /// Raises the health alerts set in `flags` whose gate is open (module
    /// docs), at the time `now` returns; `now` is called only if a flag is
    /// set. A gated flag stays set; returns how long until the first gate
    /// of a set flag opens, so the caller polls again then, or `None`.
    pub fn poll_health(
        &mut self,
        flags: &HealthFlags,
        now: impl FnOnce() -> (MonoTime, WallTime),
        mut stamp: impl FnMut(SensorEvent) -> Option<Event>,
    ) -> Option<Duration> {
        self.raise_flagged(flags, now, &mut stamp, true)
    }

    /// Raises every health alert still set in `flags`, gates ignored: the
    /// consumer's last call when the queue closes, so a gated flag is not
    /// lost. Dedupe merges it into the stored alert of its kind, as any
    /// repeat. Returns nothing to wait for.
    pub fn flush_health(
        &mut self,
        flags: &HealthFlags,
        now: impl FnOnce() -> (MonoTime, WallTime),
        mut stamp: impl FnMut(SensorEvent) -> Option<Event>,
    ) {
        let _ = self.raise_flagged(flags, now, &mut stamp, false);
    }

    fn raise_flagged(
        &mut self,
        flags: &HealthFlags,
        now: impl FnOnce() -> (MonoTime, WallTime),
        mut stamp: impl FnMut(SensorEvent) -> Option<Event>,
        gated: bool,
    ) -> Option<Duration> {
        let mut now = Some(now);
        let mut clock = None;
        let mut retry: Option<u64> = None;
        for (i, kind) in HEALTH_KINDS.into_iter().enumerate() {
            let Some(flag) = flags.raised.get(i) else {
                continue;
            };
            if !flag.load(Ordering::Acquire) {
                continue;
            }
            let (mono, wall) = match (clock, now.take()) {
                (Some(read), _) => read,
                (None, Some(read)) => *clock.insert(read()),
                (None, None) => return None,
            };
            let next = self.next_health.get(i).copied().unwrap_or(0);
            if gated && mono.as_nanos() < next {
                let wait = next - mono.as_nanos();
                retry = Some(retry.map_or(wait, |r| r.min(wait)));
                continue;
            }
            if !flag.swap(false, Ordering::AcqRel) {
                continue;
            }
            if let Some(next) = self.next_health.get_mut(i) {
                *next = mono.as_nanos().saturating_add(interval_ns(kind));
            }
            let outcome = self.alerter().agent(kind, mono, wall);
            self.handle(outcome, Vec::new(), &mut stamp);
        }
        retry.map(Duration::from_nanos)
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

/// Without a store, keep only aggregate activity. The main thread drains
/// these counters so logging never holds up the consumer.
pub(crate) struct LocalActivity {
    matches: AtomicU64,
    exhausted: AtomicU64,
    pub(crate) stats: AlertStats,
}

impl LocalActivity {
    fn new() -> Self {
        let shared = Arc::new(Shared {
            unavailable: true,
            ..Shared::default()
        });
        shared.delivery.failure(0);
        Self {
            matches: AtomicU64::default(),
            exhausted: AtomicU64::default(),
            stats: AlertStats { shared },
        }
    }

    fn missed(&self, n: u64) {
        self.matches.fetch_add(n, Ordering::Relaxed);
        self.stats.shared.delivery.failure(n);
    }

    fn take(&self) -> Option<(u64, u64)> {
        let matches = self.matches.swap(0, Ordering::Relaxed);
        let exhausted = self.exhausted.swap(0, Ordering::Relaxed);
        (matches != 0 || exhausted != 0).then_some((matches, exhausted))
    }

    pub(crate) fn report(&self) {
        if let Some((matches, exhausted)) = self.take() {
            log::info!(
                "alert activity: {matches} rule matches without allowlist checks, \
                 {exhausted} events exhausted the work or sequence state budget; no alerts stored"
            );
        }
    }
}

/// Live matches use the observed tree and one published generation. The
/// evaluator excludes disabled rules; both audit and protect only report
/// here. Derived alerts go straight to the store, not back into evaluation.
pub(crate) struct LiveRules {
    state: Arc<ConfigState>,
    scratch: EvaluationScratch,
    sequences: SequenceState,
    publication: Weak<Rules>,
    exec_digests: VecDeque<(EventKey, FileId, Sha256)>,
    output: Result<AlertPath, Arc<LocalActivity>>,
    /// Matches of on-demand scans, raised on every wake.
    scans: Arc<Inbox>,
    exec: ExecIoc,
    live: live::Live,
    /// Opt-in network detection; never without a store.
    network: Option<Box<network::detect::Detection>>,
}

impl LiveRules {
    pub(crate) fn new(
        state: Arc<ConfigState>,
        path: Option<AlertPath>,
        scans: Arc<Inbox>,
    ) -> (Self, Option<Arc<LocalActivity>>) {
        let mut output = path.ok_or_else(|| Arc::new(LocalActivity::new()));
        let network = output.as_mut().ok().and_then(|path| path.network.take());
        let local = output.as_ref().err().cloned();
        let shared = match &output {
            Ok(path) => &path.shared,
            Err(local) => &local.stats.shared,
        };
        let _ = shared.delivery.scans.set(Arc::clone(&scans));
        let exec_stats = Arc::clone(&shared.exec_ioc);
        let live_stats = Arc::clone(&shared.live);
        let exec = ExecIoc::start(Arc::clone(&state), crate::probe::proc_root(), exec_stats);
        let live = live::Live::start(Arc::clone(&state), live_stats);
        (
            Self {
                state,
                scratch: EvaluationScratch::default(),
                sequences: SequenceState::default(),
                publication: Weak::new(),
                exec_digests: VecDeque::new(),
                output,
                scans,
                exec,
                live,
                network,
            },
            local,
        )
    }
}

impl LiveRules {
    fn delivery(&self) -> &Delivery {
        match &self.output {
            Ok(path) => &path.shared.delivery,
            Err(local) => &local.stats.shared.delivery,
        }
    }

    /// Bound work per turn even if the writer keeps up or every finding
    /// is suppressed. Never take a dedupe ticket for deferred work.
    fn raise_scans(&mut self, stamper: &mut EventStamper, last: bool) -> Option<Duration> {
        self.delivery().observe_scans();
        // Only after the last live and health writes may scans use all slots.
        let divisor = if last { 1 } else { 2 };
        let limit = WRITES_MAX / divisor;
        for _ in 0..limit {
            let ready = match &self.output {
                Ok(path) => {
                    let shared = &path.shared;
                    // A failed writer can never return its outstanding slots.
                    // Let submit count refusals rather than polling forever.
                    shared.failed.load(Ordering::Acquire)
                        || (shared.writes_queued.load(Ordering::Acquire) < limit
                            && shared.write_bytes.load(Ordering::Acquire)
                                < path.write_bytes_max / divisor)
                }
                Err(_) => true,
            };
            let (next, more) = self.scans.try_take(ready);
            let Some(finding) = next else {
                return more.then_some(SCAN_POLL);
            };
            match &mut self.output {
                Ok(path) => path.scan_finding(&finding, |alert| stamper.stamp(alert)),
                Err(local) => local.missed(1),
            }
            if !more {
                return None;
            }
        }
        Some(SCAN_POLL)
    }

    /// Signal a work or state budget loss once per event. Capacity evictions
    /// have their own counter, not part of the evaluation work counter.
    fn evaluation_loss(&self, flags: &HealthFlags, exhausted: bool) {
        if exhausted {
            self.state.note_evaluation_exhausted();
        }
        match &self.output {
            Ok(_) => {
                flags.raise(AgentAlert::RuleEvaluationExhausted);
            }
            Err(local) => bump(&local.exhausted),
        }
    }

    fn sync_publication(&mut self, rules: &Arc<Rules>) {
        // The weak reference prevents address reuse without retaining the pack.
        if self.publication.as_ptr() != Arc::as_ptr(rules) {
            self.sequences.clear();
            self.exec_digests.clear();
            self.publication = Arc::downgrade(rules);
        }
    }

    fn raise_network(&mut self, stamper: &mut EventStamper, last: bool) -> Option<Duration> {
        match (&mut self.network, &mut self.output) {
            (Some(network), Ok(path)) => {
                network.sync();
                network.turn(path, stamper, last)
            }
            _ => None,
        }
    }

    fn publish_sequences(&self) {
        if let Ok(path) = &self.output {
            let active = u64::try_from(self.sequences.len()).unwrap_or(u64::MAX);
            path.shared.sequence_active.store(active, Ordering::Relaxed);
            path.shared
                .sequence_evicted
                .store(self.sequences.evicted(), Ordering::Relaxed);
            path.shared
                .sequence_barrier_evicted
                .store(self.sequences.barrier_evicted(), Ordering::Relaxed);
        }
    }

    fn idle_sequences(&mut self, now: MonoTime) {
        self.sync_publication(&self.state.rules());
        self.sequences.expire(now);
        self.publish_sequences();
    }

    fn sequence_wait(&mut self) -> Option<Duration> {
        if self.sequences.is_empty() {
            self.exec_digests.clear();
            None
        } else {
            Some(HEALTH_INTERVAL)
        }
    }

    /// Context indexes digests by FileId alone. Enrich only the unambiguous
    /// exec in a pair; a later write may have reused the very same inode.
    fn sequence_digest(&self, earlier: &[Cited<'_>], last: &Event) -> Option<(FileId, Sha256)> {
        let [Cited::Event(exec)] = earlier else {
            return None;
        };
        if !matches!(exec.payload, EventPayload::ProcessExec(_)) {
            return None;
        }
        let id = exec.proc.as_ref()?.snapshot.as_ref()?.exe_id?;
        match &last.payload {
            EventPayload::NetConnect(_) => {}
            EventPayload::FileWriteClose(file) if file.id != Some(id) => {}
            EventPayload::FileRenameTo(file) if file.id != Some(id) => {}
            _ => return None,
        }
        self.exec_digests
            .iter()
            .find(|(key, file, _)| *key == exec.key() && *file == id)
            .map(|(_, _, digest)| (id, *digest))
    }

    fn sequence_hits(&mut self, matches: &SequenceMatches<'_>, stamper: &mut EventStamper) {
        matches.visit(|_, hit| {
            let RuleMatched::Sequence { earlier, last } = hit.matched else {
                return;
            };
            let digest = self.sequence_digest(earlier, last);
            let path = match &mut self.output {
                Ok(path) => path,
                Err(local) => return local.missed(1),
            };
            let outcome = path.alerter().rule_match(&RuleMatch {
                context: Context {
                    digests: digest.as_slice(),
                    ..hit.context
                },
                ..hit
            });
            let mut cited = Vec::new();
            if matches!(outcome, AlertOutcome::Raise(_)) {
                for citation in earlier {
                    if let Cited::Event(event) = *citation {
                        cited.push(event.clone());
                    }
                }
                cited.push(last.clone());
            }
            path.handle(outcome, cited, |alert| stamper.stamp(alert));
        });
    }

    /// Raises the finished exec checks that match the lists in force now;
    /// without a store they are only counted with the rule matches.
    fn raise_execs(&mut self, checks: Vec<Checked>, stamper: &mut EventStamper) {
        if checks.is_empty() {
            return;
        }
        let rules = self.state.rules();
        for mut checked in checks {
            self.live.submit_exec(&mut checked);
            if self.output.is_ok() && !self.sequences.is_empty() {
                if self.exec_digests.len() == exec_ioc::PENDING_MAX {
                    self.exec_digests.pop_front();
                }
                self.exec_digests
                    .push_back((checked.event.key(), checked.file_id, checked.digest));
            }
            match &mut self.output {
                Ok(path) => path.exec_finding(checked, rules.ioc(), |alert| stamper.stamp(alert)),
                Err(local) => {
                    if rules.ioc().lookup_sha256(&checked.digest).is_some() {
                        local.missed(1);
                    }
                }
            }
        }
        // Both output paths looked up every verified digest in this publication.
        if rules.ioc().sha256_len() != 0 {
            detector_success(&rules, &[CheckScope::IocSha256, CheckScope::ExecIocChecks]);
        }
    }

    /// Bind the ticket and submit its evidence before building the next match.
    fn live_match(
        &mut self,
        event: &Event,
        stamper: &mut EventStamper,
        build: impl FnOnce(&mut Alerter) -> AlertOutcome,
    ) {
        match &mut self.output {
            Ok(path) => {
                let outcome = build(path.alerter());
                let cited = if matches!(outcome, AlertOutcome::Raise(_)) {
                    vec![event.clone()]
                } else {
                    Vec::new()
                };
                path.handle(outcome, cited, |alert| stamper.stamp(alert));
            }
            Err(local) => local.missed(1),
        }
    }

    fn raise_live(&mut self, items: Vec<live::ResultItem>, stamper: &mut EventStamper) {
        let mut last_ioc = None;
        for item in items {
            let rules = self.state.rules();
            let event = &item.event;
            let trigger = Trigger::Event(event);
            let file_id = Some(item.file_id);
            let mut matched = false;
            // Exec IOC matches were already handled when the hash arrived.
            let check_ioc = item.check_ioc && rules.ioc().sha256_len() != 0;
            if check_ioc && let Some(hit) = rules.ioc().lookup_sha256(&item.digest) {
                matched = true;
                self.live_match(event, stamper, |alerter| {
                    alerter.known_bad(&KnownBad {
                        hit,
                        path: &item.path,
                        file_id,
                        trigger,
                        context: Context::default(),
                    })
                });
            }
            if let (Some(scanned), Some(active)) = (&item.yara, rules.yara())
                && Arc::ptr_eq(scanned, active)
            {
                for hit in &item.hits {
                    matched = true;
                    self.live_match(event, stamper, |alerter| {
                        alerter.yara(&YaraMatch {
                            hit,
                            digest: item.digest,
                            path: &item.path,
                            file_id,
                            trigger,
                            context: Context::default(),
                        })
                    });
                }
            }
            if !matched && let Some(previous) = item.previous {
                self.live_match(event, stamper, |alerter| {
                    alerter.integrity(event, &item.path, item.file_id, previous, item.digest)
                });
            }
            if check_ioc {
                last_ioc = Some(rules);
            }
        }
        // A reload can split this drain. Only date the last actual lookup.
        if let Some(rules) = last_ioc {
            detector_success(&rules, &[CheckScope::IocSha256, CheckScope::LiveFileChecks]);
        }
    }
}

impl LiveRules {
    fn evaluate(
        &mut self,
        event: Event,
        tree: Option<&ProcessTree>,
        flags: &HealthFlags,
        stamper: &mut EventStamper,
        network: &mut Option<Box<network::detect::Detection>>,
    ) {
        self.live.submit_file(&event);
        let rules = self.state.rules();
        self.exec.submit(&event, &rules);
        let Some(tree) = tree else { return };
        let seen = self
            .output
            .as_mut()
            .map_or(Seen::Unknown, |path| path.first_seen.look(&event));
        let known = (seen == Seen::Known).then_some(false);
        self.sync_publication(&rules);
        let generation = rules.generation();
        let evicted = self.sequences.evicted();
        let approved = network.as_mut().and_then(|n| n.indicators(&event));
        let mut approval = None;
        let (sequences, matches) = if let Some((indicators, now)) = approved {
            // The same two passes, and what the approved lists add.
            let hits = generation.network_matches(
                &event,
                tree,
                &mut self.scratch,
                &mut self.sequences,
                indicators,
                now,
            );
            if hits.approved_exhausted {
                self.evaluation_loss(flags, true);
            }
            approval = network::detect::Approval::new(hits.lookup, hits.ordinary, hits.added);
            (hits.sequences, hits.single)
        } else {
            let sequences =
                generation.correlate(&event, tree, &mut self.scratch, &mut self.sequences);
            let matches = generation.rule_matches_with(&event, tree, &mut self.scratch, known);
            (sequences, matches)
        };
        self.publish_sequences();
        let lost = self.sequences.evicted() != evicted;
        let held = match (&matches, seen) {
            (Ok(hits), Seen::Candidate) => {
                generation.first_seen_matches(hits, tree, &mut self.scratch)
            }
            _ => Ok(None),
        };
        let exhausted = sequences.is_err() || matches.is_err() || held.is_err();
        let mut checked_at = None;
        if exhausted || lost {
            self.evaluation_loss(flags, exhausted);
        } else if let (Ok(single), Ok(sequence)) = (&matches, &sequences)
            && (single.evaluated() || sequence.evaluated())
        {
            let at = detector_success(&rules, &[CheckScope::BehaviorRules]);
            if single.ip_checked() || sequence.ip_checked() {
                rules.record_success(CheckScope::IocIp, at);
            }
            checked_at = Some(at);
        }
        // A verified lookup can finish without a rule or a new store batch.
        if seen == Seen::Known
            && let Ok(path) = &self.output
        {
            let at = checked_at.unwrap_or_else(boot_ns);
            path.shared.first_seen.checked(at);
        }
        if let Ok(hits) = &sequences {
            self.sequence_hits(hits, stamper);
        }
        // Without its matches the path stays unknown, for a later exec.
        let Ok(matches) = matches else { return };
        let path = match &mut self.output {
            Ok(path) => path,
            Err(local) => {
                let count = matches.iter().len();
                if count != 0 {
                    local.missed(count as u64);
                }
                return;
            }
        };
        path.rule_hits(&matches, &event, approval.as_ref(), stamper);
        let direct = network::detect::listed(&matches);
        if seen == Seen::Candidate
            && let Ok(held) = held
        {
            let held = held.map(|matches| Held {
                rules: Arc::clone(&rules),
                matches,
            });
            path.first_seen.add(&event, held);
        }
        if direct && let Some(network) = network {
            network.reported(event.key());
        }
    }
}

impl Consumer for LiveRules {
    fn consume(&mut self, _event: Event) {}

    fn consume_stamped(
        &mut self,
        event: Event,
        tree: Option<&ProcessTree>,
        flags: &HealthFlags,
        stamper: &mut EventStamper,
    ) {
        // Its indicators stay borrowed while the matches are raised.
        let mut network = self.network.take();
        if let Some(network) = &mut network {
            network.sync();
            network.observe(&event);
        }
        self.evaluate(event, tree, flags, stamper, &mut network);
        self.network = network;
    }

    fn idle(&mut self) {
        // Health also runs between queued events. Only an empty queue lets
        // us advance beyond their timestamps to the current boot clock.
        if !self.sequences.is_empty() {
            self.idle_sequences(health_clock().0);
        }
        if let Some(network) = &mut self.network {
            network.idle(health_clock().0);
        }
    }

    fn health(&mut self, flags: &HealthFlags, stamper: &mut EventStamper) -> Option<Duration> {
        let items = self.live.drain();
        self.raise_live(items, stamper);
        let checks = self.exec.drain();
        self.raise_execs(checks, stamper);
        let (gate, seen) = match &mut self.output {
            Ok(path) => {
                path.poll_first_seen(stamper, false);
                (path.health(flags, stamper), path.first_seen.wait())
            }
            Err(_) => (None, None),
        };
        let network = self.raise_network(stamper, false);
        let scans = self.raise_scans(stamper, false);
        let sequences = self.sequence_wait();
        [
            gate,
            seen,
            network,
            scans,
            sequences,
            self.exec.wait(),
            self.live.wait(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn finish(&mut self, flags: &HealthFlags, stamper: &mut EventStamper) {
        // Seal admission before the last drain. A producer still finishing
        // a file must report a dropped finding, not a queued one.
        self.scans.close();
        let checks = self.exec.finish();
        let items = self.live.drain();
        self.raise_live(items, stamper);
        self.raise_execs(checks, stamper);
        let items = self.live.finish();
        self.raise_live(items, stamper);
        // Share the existing final first-seen grace. Only shutdown can
        // wait for the writer; account once for anything still pending.
        let deadline = Instant::now() + first_seen::FINISH_GRACE;
        if let Ok(path) = &mut self.output {
            path.finish_first_seen(stamper, deadline);
            path.finish(flags, stamper);
        }
        while let Some(wait) = self.raise_network(stamper, true) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                if let Some(network) = &mut self.network {
                    network.abandon();
                }
                break;
            }
            thread::sleep(wait.min(left));
        }
        while let Some(wait) = self.raise_scans(stamper, true) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.delivery().abandon_scans();
                break;
            }
            thread::sleep(wait.min(left));
        }
    }
}

impl Consumer for AlertPath {
    fn consume(&mut self, _event: Event) {}

    fn health(&mut self, flags: &HealthFlags, stamper: &mut EventStamper) -> Option<Duration> {
        self.poll_health(flags, health_clock, |e| stamper.stamp(e))
    }

    fn finish(&mut self, flags: &HealthFlags, stamper: &mut EventStamper) {
        self.flush_health(flags, health_clock, |e| stamper.stamp(e));
    }
}

/// The control thread's side (P5.1.1). Cheap to clone.
#[derive(Clone)]
pub struct AlertClient {
    requests: SyncSender<Request>,
    shared: Arc<Shared>,
    wake: Option<Arc<Hub>>,
    manual_guard: Option<Arc<File>>,
}

impl fmt::Debug for AlertClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertClient").finish_non_exhaustive()
    }
}

impl AlertClient {
    /// A per-operation handle. Its queued replies share the same flock.
    pub(crate) fn with_manual_guard(&self, guard: File) -> Self {
        Self {
            manual_guard: Some(Arc::new(guard)),
            ..self.clone()
        }
    }

    /// Submits `request` without waiting. On `Ok`, the answer arrives in
    /// the [`Pending`] and the hub's waker fires; on `Err` nothing was
    /// queued.
    pub fn request(&self, request: ClientRequest) -> Result<Pending, Refused> {
        let shared = &self.shared;
        let finish = if let ClientRequest::ManualFinish { seq, .. } = &request {
            let Some(slot) = FinishSlot::claim(shared, *seq) else {
                bump(&shared.read_refused);
                return Err(if shared.stopping.load(Ordering::Acquire) {
                    Refused::Stopped
                } else {
                    Refused::Busy
                });
            };
            Some(slot)
        } else {
            if shared.stopping.load(Ordering::Acquire) {
                bump(&shared.read_refused);
                return Err(Refused::Stopped);
            }
            if (request.manual_intent()
                && (shared.finish.load(Ordering::Acquire) != 0
                    || shared.unresolved.load(Ordering::Acquire)))
                || !acquire(&shared.reads_held, 1, READS_MAX)
            {
                bump(&shared.read_refused);
                return Err(Refused::Busy);
            }
            if !acquire(&shared.reads_queued, 1, READS_MAX) {
                release(&shared.reads_held, 1);
                bump(&shared.read_refused);
                return Err(Refused::Busy);
            }
            None
        };
        // From here the `Pending` gives back its answer place on drop.
        // An intent may only be acknowledged to a waiting response worker.
        // A buffered answer could outlive the caller's deadline and strand a claim.
        let (answer, receiver) = mpsc::sync_channel(usize::from(!request.manual_intent()));
        let pending = Pending {
            answer: receiver,
            shared: Arc::clone(shared),
            finish: finish.clone(),
        };
        let reply = Reply {
            answer,
            wake: self.wake.clone(),
            queued_read: finish.is_none().then(|| Arc::clone(shared)),
            _finish: finish,
            manual_guard: self.manual_guard.clone(),
        };
        match self.requests.try_send(Request::Client(request, reply)) {
            Ok(()) => {
                bump(&shared.reads);
                Ok(pending)
            }
            Err(e) => {
                bump(&shared.read_refused);
                Err(match e {
                    TrySendError::Full(_) => Refused::Busy,
                    TrySendError::Disconnected(_) => Refused::Stopped,
                })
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
    pub(crate) fn successes(&self, times: &mut syte_common::CheckTimes) {
        times.include(&self.shared.first_seen.successes);
    }

    /// Whether this run opened a store, independent of write success.
    pub fn available(&self) -> bool {
        !self.shared.unavailable
    }

    /// Live evidence for this run, even if SQLite did not open. Omit a
    /// racing sample rather than inventing an episode or a recovery.
    pub fn status_delivery(&self) -> Option<DeliveryHealth> {
        let delivery = &self.shared.delivery;
        let generation = delivery.begin_sample()?;
        delivery.finish_sample(generation, self.delivery())
    }

    fn delivery(&self) -> DeliveryHealth {
        self.shared.delivery.snapshot()
    }

    /// A timed-out consumer may still drain concurrently. Only findings
    /// this drain takes were abandoned; refusals are counted separately.
    pub(crate) fn abandon_scans(&self) {
        self.shared.delivery.abandon_scans();
    }

    pub(crate) fn report_delivery(&self) {
        self.shared.delivery.observe_scans();
        // The daemon reports an unavailable store at startup, before the
        // local match counters exist. That episode lasts until restart.
        if self.available() {
            self.shared.delivery.report();
        }
    }

    /// Whether the `alerts` thread panicked.
    pub fn failed(&self) -> bool {
        self.shared.failed.load(Ordering::Acquire)
    }

    /// The counters of the `status` response, named `alerts.*`: the dedupe
    /// counters, then what happened to writes and client requests.
    pub fn counters(&self) -> Vec<Counter> {
        if !self.available() {
            return Vec::new();
        }
        let s = &self.shared;
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        [
            ("alerts.raised", load(&s.raised)),
            ("alerts.merged", load(&s.merged)),
            ("alerts.dedupe_evicted", load(&s.dedupe_evicted)),
            ("alerts.dedupe_full", load(&s.dedupe_full)),
            ("alerts.sequence_active", load(&s.sequence_active)),
            ("alerts.sequence_evicted", load(&s.sequence_evicted)),
            (
                "alerts.sequence_barrier_evicted",
                load(&s.sequence_barrier_evicted),
            ),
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
            ("alerts.published", load(&s.published)),
            ("alerts.publish_failed", load(&s.publish_failed)),
            ("alerts.allowlist_entries", load(&s.allowlist_entries)),
            ("alerts.allowlist_invalid", load(&s.allowlist_invalid)),
            (
                "alerts.allowlist_load_failed",
                load(&s.allowlist_load_failed),
            ),
            ("alerts.allowlist_expired", load(&s.allowlist_expired)),
            (
                "alerts.allowlist_expire_failed",
                load(&s.allowlist_expire_failed),
            ),
            ("alerts.incidents_opened", load(&s.incidents_opened)),
            ("alerts.incidents_joined", load(&s.incidents_joined)),
            ("alerts.incidents_closed", load(&s.incidents_closed)),
            ("alerts.incidents_overflow", load(&s.incidents_overflow)),
            ("alerts.incidents_open", load(&s.incidents_open)),
            ("alerts.incidents_recorded", load(&s.incidents_recorded)),
            (
                "alerts.incidents_record_failed",
                load(&s.incidents_record_failed),
            ),
            (
                "alerts.incidents_record_lost",
                load(&s.incidents_record_lost),
            ),
            (
                "alerts.incidents_restart_closed",
                load(&s.incidents_restart_closed),
            ),
            (
                "alerts.incidents_restart_failed",
                load(&s.incidents_restart_failed),
            ),
            (
                "alerts.incidents_restart_split",
                load(&s.incidents_restart_split),
            ),
            (
                "alerts.incidents_restart_unlinked",
                load(&s.incidents_restart_unlinked),
            ),
            ("alerts.pruned", load(&s.pruned)),
            ("alerts.pruned_capped", load(&s.pruned_capped)),
            ("alerts.pruned_incidents", load(&s.pruned_incidents)),
            ("alerts.pruned_events", load(&s.pruned_events)),
            ("alerts.pruned_audit", load(&s.pruned_audit)),
            ("alerts.prune_failed", load(&s.prune_failed)),
            ("alerts.store_bytes", load(&s.store_bytes)),
            ("alerts.failed", u64::from(self.failed())),
        ]
        .into_iter()
        .chain(s.exec_ioc.counters())
        .chain(s.first_seen.counters())
        .chain(s.live.counters())
        .chain(s.network.get().into_iter().flat_map(|n| n.counters()))
        .filter_map(|(name, value)| {
            Some(Counter {
                name: Ident::new(name).ok()?,
                value,
            })
        })
        .collect()
    }
}

/// The `alerts.*` counters of `status`: `alerts.store_available` (1 while
/// a service runs, 0 when the store did not open), then the service's
/// ([`AlertStats::counters`]).
pub fn status_counters(stats: Option<&AlertStats>) -> Vec<Counter> {
    let available = Ident::new("alerts.store_available")
        .ok()
        .map(|name| Counter {
            name,
            value: u64::from(stats.is_some_and(AlertStats::available)),
        });
    available
        .into_iter()
        .chain(stats.map(AlertStats::counters).unwrap_or_default())
        .collect()
}

/// Only a delivered intent can be waiting for an executor. Once its
/// outcome is known, only the identical audit update can be retried.
enum ManualFlight {
    Awaiting(u64, Option<Arc<File>>),
    Unresolved {
        seq: u64,
        outcome: syte_common::ActionOutcome,
        retry_at: Instant,
        _guard: Option<Arc<File>>,
    },
}

/// Only transient database errors. In particular, a read-only handle, a
/// configured capacity refusal, bad evidence and a missing key cannot be
/// repaired by repeating the same operation on the same connection.
fn retryable(error: &syte_store::Error) -> bool {
    match error {
        syte_store::Error::Database(error) => error.sqlite_error().is_some_and(|code| {
            // SQLite primary codes BUSY, LOCKED, IOERR and FULL.
            matches!(code.extended_code.get() & 0xff, 5 | 6 | 10 | 13)
        }),
        syte_store::Error::Io { source, .. } => matches!(
            source.kind(),
            io::ErrorKind::Interrupted
                | io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::StorageFull
        ),
        _ => false,
    }
}

fn within_retry_budget(bytes: usize, age: Duration) -> bool {
    bytes <= RETRY_BYTES_MAX && age < RETRY_AGE
}

/// Retry only the transaction, never a request, publication, incident or
/// response action. An insert has a unique key and an update is monotonic.
/// Keep the original channel position and bytes until the final outcome.
/// The retry window limits starts, not the duration of a database call.
fn retry_write<T>(
    shared: &Shared,
    failures: &AtomicU64,
    bytes: usize,
    mut write: impl FnMut() -> syte_store::Result<T>,
) -> syte_store::Result<(T, u64)> {
    let start = boot_ns();
    let allowed = || {
        let age = Duration::from_nanos(boot_ns().saturating_sub(start));
        within_retry_budget(bytes, age) && !shared.stopping.load(Ordering::Acquire)
    };
    let delivery = &shared.delivery;
    let mut retries = 0;
    loop {
        let generation = delivery.before_write();
        let error = match write() {
            Ok(done) => return Ok((done, generation)),
            Err(error) => error,
        };
        bump(failures);
        if retries < RETRY_MAX && retryable(&error) && allowed() {
            delivery.failure(0);
            delivery.report();
            thread::sleep(RETRY_DELAY);
            if allowed() {
                retries += 1;
                delivery.retries.fetch_add(1, Ordering::Release);
                continue;
            }
        }
        delivery.failure(1);
        return Err(error);
    }
}

// Apart from the fixed record, the only allocation is a close reason
// from the tracker's closed vocabulary (at most eight bytes).
struct PendingIncident {
    record: IncidentRecord,
    alert: Option<EventKey>,
    queued_ns: u64,
    attempts: usize,
}

/// The `alerts` thread's state. `store` is declared before `_claim`, so
/// the database is closed before the directory is released.
struct Worker {
    store: Store,
    _claim: Claim,
    forget: SyncSender<EventKey>,
    shared: Arc<Shared>,
    /// Whether the last first-seen batch failed (logging only).
    first_seen_failing: bool,
    /// The hub of the `alerts.tail` subscribers, from the first
    /// [`ClientRequest::Subscribe`].
    feed: Option<Arc<Hub>>,
    /// Independent of the consumer taking its slot. Never retain a stale
    /// or partially validated set for manual forward requests.
    manual_allowlist: Option<Arc<Allowlist>>,
    /// At most one reserved manual outcome, independent of answer lifetimes.
    manual: Option<ManualFlight>,
    #[cfg(feature = "preexec-lab")]
    preexec: Option<preexec::Flight>,
    /// The earliest expiry of a stored allowlist row at the last build.
    next_expiry: Option<WallTime>,
    /// When to run [`Worker::refresh_allowlist`] next; `None` waits only
    /// for requests.
    refresh_at: Option<Instant>,
    /// The incident tracker, fed only after committed writes.
    incidents: Incidents,
    /// Whether the last incident write failed (logging only).
    incidents_failing: bool,
    /// Incident changes not written yet, oldest first, at most
    /// [`INCIDENT_RETRY_MAX`].
    incidents_retry: VecDeque<PendingIncident>,
    /// When to run [`Worker::expire_incidents`] next; `None` while no
    /// incident is open and no write waits.
    incidents_at: Option<Instant>,
    /// [`INCIDENT_CHECK`]; shorter in tests.
    incident_check: Duration,
    /// The clock of [`Incidents::expire`] and of pruning:
    /// [`health_clock`]; another in tests.
    clock: fn() -> (MonoTime, WallTime),
    /// The store limits.
    retention: Retention,
    /// When to run [`Worker::prune`] next; `None` only in tests.
    prune_at: Option<Instant>,
    /// Whether the last prune run failed, and whether it removed alerts by
    /// the cap (logging only).
    prune_failing: bool,
    capping: bool,
    /// Retained network records, from [`Request::Network`] until history is
    /// off and cleared.
    network: Option<Box<network::history::History>>,
}

/// Runs an alert write, once more if the only thing in its way was space
/// that retained network records can give up.
fn write_first<T>(
    store: &mut Store,
    network: Option<&mut network::history::History>,
    now: impl FnOnce() -> (MonoTime, WallTime),
    mut write: impl FnMut(&mut Store) -> syte_store::Result<T>,
) -> syte_store::Result<T> {
    match write(store) {
        Err(syte_store::Error::Capacity)
            if network.is_some_and(|n| n.yield_room(store, now().1)) =>
        {
            write(store)
        }
        result => result,
    }
}

impl Worker {
    fn run(&mut self, request: Request) {
        match request {
            Request::Store {
                alert,
                cited,
                then,
                bytes,
            } => {
                release(&self.shared.writes_queued, 1);
                self.store(&alert, &cited, then, bytes);
                drop((alert, cited));
                release(&self.shared.write_bytes, bytes);
            }
            Request::Update(update) => {
                release(&self.shared.writes_queued, 1);
                self.update(update);
            }
            Request::FirstSeen { batch, bytes } => {
                release(&self.shared.writes_queued, 1);
                self.record_first_seen(batch);
                release(&self.shared.write_bytes, bytes);
            }
            Request::Client(request, mut reply) => {
                reply.dequeue();
                let intent = request.manual_intent();
                let answer = self.answer(request, &reply);
                let pending = match &answer {
                    ClientAnswer::ManualRecord(Ok(seq)) if intent => Some(*seq),
                    _ => None,
                };
                let stopping = pending.is_some() && self.shared.stopping.load(Ordering::Acquire);
                if (stopping || !reply.send(answer))
                    && let Some(seq) = pending
                {
                    self.cancel_intent(seq);
                }
            }
            Request::Network(history) => self.network = Some(history),
            #[cfg(feature = "preexec-lab")]
            Request::PreExec(submission) => submission.run(self),
            Request::Stop => {}
        }
    }

    fn store(&mut self, alert: &Event, cited: &[Event], then: Option<AlertUpdate>, bytes: usize) {
        let key = alert.key();
        let s = &self.shared;
        let max_bytes = self.retention.max_bytes;
        let mut network = self.network.as_deref_mut();
        let result = retry_write(s, &s.store_failed, bytes, || {
            write_first(
                &mut self.store,
                network.as_deref_mut(),
                self.clock,
                |store| store.store_alert_bounded(alert, cited, max_bytes),
            )
        });
        let generation = match result {
            Ok((_, generation)) => generation,
            Err(error) => return self.write_failed(key, &error, false),
        };
        bump(&s.stored);
        if let Some(network) = &mut self.network {
            network.alert_stored();
        }
        self.publish(key);
        let changes = self.incidents.raised(alert);
        self.group(changes);
        self.shared.delivery.committed(generation);
        if let Some(update) = then {
            self.update(update);
        }
    }

    fn update(&mut self, update: AlertUpdate) {
        let max_bytes = self.retention.max_bytes;
        self.update_with(update, |store| {
            store.update_alert_bounded(update.alert, update.count, update.last_seen, max_bytes)
        });
    }

    fn update_with(
        &mut self,
        update: AlertUpdate,
        mut write: impl FnMut(&mut Store) -> syte_store::Result<Option<syte_store::AlertChange>>,
    ) {
        let s = &self.shared;
        let mut network = self.network.as_deref_mut();
        let result = retry_write(s, &s.update_failed, size_of::<AlertUpdate>(), || {
            write_first(
                &mut self.store,
                network.as_deref_mut(),
                self.clock,
                &mut write,
            )
        });
        match result {
            Ok((Some(_), generation)) => {
                bump(&s.updated);
                self.publish(update.alert);
                let changes = self.incidents.repeated(&update);
                self.group(changes);
                self.shared.delivery.committed(generation);
            }
            Ok((None, _)) => bump(&s.update_stale),
            Err(error) => self.write_failed(update.alert, &error, true),
        }
    }

    fn write_failed(&mut self, key: EventKey, error: &syte_store::Error, update: bool) {
        let delivery = &self.shared.delivery;
        let capacity = matches!(error, syte_store::Error::Capacity);
        if capacity && !delivery.pressure.swap(true, Ordering::AcqRel) {
            // Reclaim acknowledged rows for a future write, at most once
            // per pressure episode. Never loop on a pinned store.
            self.prune_at = Some(Instant::now());
        }
        delivery.report();
        if update && !matches!(error, syte_store::Error::NotFound(_)) {
            // A failed repeat is not evidence that the original is gone.
            // Keep its key so the next repeat supplies the cumulative count.
            return;
        }
        if self.forget.try_send(key).is_err() {
            bump(&self.shared.forget_lost);
            self.shared.delivery.failure(1);
        }
    }

    fn record_first_seen(&mut self, batch: Batch) {
        match batch.record(&mut self.store) {
            Ok(true) => {
                self.shared.first_seen.checked(boot_ns());
                if self.first_seen_failing {
                    log::info!("alert store: first-seen writes succeed again");
                    self.first_seen_failing = false;
                }
            }
            Ok(false) => {}
            Err(e) => {
                self.shared.delivery.failure(0);
                if !self.first_seen_failing {
                    log::debug!("alert store: recording first-seen executables failed: {e}");
                    self.first_seen_failing = true;
                }
            }
        }
    }

    fn answer(&mut self, request: ClientRequest, reply: &Reply) -> ClientAnswer {
        match request {
            ClientRequest::List {
                after,
                acknowledged,
                limit,
            } => {
                let limit = limit.clamp(1, CLIENT_PAGE_MAX);
                let query = AlertChangeQuery {
                    after,
                    acknowledged,
                    limit,
                };
                ClientAnswer::List(self.store.list_alert_change_page(&query).map(|page| {
                    AlertPage {
                        exhausted: page.alerts.len() < limit,
                        alerts: page.alerts,
                        next: page.next,
                    }
                }))
            }
            ClientRequest::Allowlist(before) => ClientAnswer::Allowlist(
                self.store
                    .list_allowlist_page(before, ALLOWLIST_PAGE_SIZE + 1),
            ),
            ClientRequest::Actions(before) => {
                ClientAnswer::Actions(self.store.list_action_audit(before, ACTIONS_PAGE_SIZE + 1))
            }
            ClientRequest::Get(key) => ClientAnswer::Get(self.state(key).map(|s| s.map(Box::new))),
            ClientRequest::ManualReview(key, tree) => {
                ClientAnswer::ManualReview(self.manual_review(key, tree))
            }
            ClientRequest::ManualReceipt(seq) => {
                ClientAnswer::ManualReceipt(self.store.manual_receipt(seq))
            }
            ClientRequest::ManualRecord { log, expected } => {
                self.record_manual(&log, expected, reply.manual_guard.clone())
            }
            ClientRequest::ManualFinish { seq, outcome } => {
                ClientAnswer::ManualFinish(self.finish_manual(seq, &outcome))
            }
            ClientRequest::Acknowledge {
                alert,
                expected: None,
                by,
                at,
            } => {
                let done = self.store.acknowledge_alert(alert, &by, at);
                ClientAnswer::Acknowledge(self.acknowledged(alert, done))
            }
            ClientRequest::Acknowledge {
                alert,
                expected: Some(expected),
                by,
                at,
            } => match self.store.acknowledge_alert_if(alert, expected, &by, at) {
                Ok(ConditionalAck::Stale) => ClientAnswer::Stale,
                Ok(ConditionalAck::Acknowledged) => {
                    ClientAnswer::Acknowledge(self.acknowledged(alert, Ok(true)))
                }
                Err(e) => ClientAnswer::Acknowledge(self.acknowledged(alert, Err(e))),
            },
            ClientRequest::Subscribe(id) => {
                ClientAnswer::Subscribe(self.subscribe(id, reply.wake.as_ref()))
            }
            ClientRequest::Incidents { after, limit } => {
                ClientAnswer::Incidents(self.store.list_incident_changes(after, limit))
            }
            ClientRequest::Incident(id) => {
                ClientAnswer::Incident(self.store.get_incident(id).map(|i| i.map(Box::new)))
            }
            ClientRequest::AllowlistAdd {
                scope,
                value,
                rule,
                expires,
                reason,
                by,
                at,
            } => {
                let checked =
                    Entry::parse(EntryId::new(0), &scope, &value, rule.as_deref(), expires);
                if let Err(e) = checked {
                    return ClientAnswer::AllowlistAdd(Ok(Err(format!("invalid entry: {e}"))));
                }
                let entry = NewAllowlistEntry {
                    scope: &scope,
                    value: &value,
                    rule: rule.as_deref(),
                    expires,
                    reason: &reason,
                };
                #[cfg(feature = "preexec-lab")]
                self.revoke_preexec();
                let added = match self.store.add_allowlist_entry(&entry, &by, at) {
                    Ok(id) => id,
                    Err(
                        e @ (syte_store::Error::InvalidAllowlistEntry(_)
                        | syte_store::Error::DuplicateAllowlistEntry(_)
                        | syte_store::Error::AllowlistFull),
                    ) => return ClientAnswer::AllowlistAdd(Ok(Err(e.to_string()))),
                    Err(e) => {
                        self.retry_allowlist();
                        return ClientAnswer::AllowlistAdd(Err(e));
                    }
                };
                log::info!(
                    "allowlist: entry {} ({scope}) added by uid {}",
                    added.get(),
                    by.id.map_or_else(|| "?".to_owned(), |id| id.to_string())
                );
                self.refresh_allowlist(at);
                ClientAnswer::AllowlistAdd(Ok(Ok(Box::new(StoredAllowlistEntry {
                    id: added,
                    scope,
                    value,
                    rule,
                    expires,
                    added: at,
                    added_by: by,
                    reason,
                }))))
            }
            ClientRequest::AllowlistRemove { id, by, at } => {
                #[cfg(feature = "preexec-lab")]
                self.revoke_preexec();
                let removed = self
                    .store
                    .remove_allowlist_entry(AllowlistId::new(id), &by, at);
                if let Ok(Some(entry)) = &removed {
                    log::info!(
                        "allowlist: entry {} ({}) removed by uid {}",
                        entry.id.get(),
                        entry.scope,
                        by.id.map_or_else(|| "?".to_owned(), |id| id.to_string())
                    );
                    self.refresh_allowlist(at);
                } else if removed.is_err() {
                    self.retry_allowlist();
                }
                ClientAnswer::AllowlistRemove(removed.map(|e| e.map(Box::new)))
            }
        }
    }

    /// Evaluate expiry at each operation, not at the last refresh. Descendants
    /// have no independently stored allowlist evidence.
    fn manual_blocked(&self, event: &Event, tree: bool) -> bool {
        let Some(set) = &self.manual_allowlist else {
            return true;
        };
        let now = (self.clock)().1;
        set.entries()
            .iter()
            .any(|entry| entry.is_live(now) && (tree || entry.blocks_manual(event)))
    }

    fn manual_review(
        &self,
        key: EventKey,
        tree: bool,
    ) -> syte_store::Result<Option<(Box<StoredAlert>, bool)>> {
        let Some(detail) = self.store.get_alert(key)? else {
            return Ok(None);
        };
        let alert = detail.alert;
        let blocked = alert.event.key() != key || self.manual_blocked(&alert.event, tree);
        Ok(Some((Box::new(alert), blocked)))
    }

    /// No receiver took the intent, so no effect can have started. Finalize
    /// before the next request, releasing any reserved recovery receipt.
    fn cancel_intent(&mut self, seq: u64) {
        use syte_common::{ActionOutcome, Guard, MessageText};

        let outcome = match Guard::from_name("handoff_cancelled") {
            Ok(guard) => ActionOutcome::Refused { guard },
            Err(_) => ActionOutcome::Failed {
                reason: MessageText::from("intent not delivered; no action taken"),
            },
        };
        let _ = self.finish_manual(seq, &outcome);
        // On failure the unresolved gate now owns the reservation.
        let _ = self
            .shared
            .finish
            .compare_exchange(seq, 0, Ordering::AcqRel, Ordering::Acquire);
    }

    fn finish_manual(
        &mut self,
        seq: u64,
        outcome: &syte_common::ActionOutcome,
    ) -> syte_store::Result<()> {
        let guard = match &self.manual {
            Some(ManualFlight::Awaiting(owner, guard)) if *owner == seq => guard,
            None if !self.shared.stopping.load(Ordering::Acquire) => {
                // Idle idempotent replay cannot create a new outstanding intent.
                return retry_finish(|| self.store.finish_manual(seq, outcome));
            }
            _ => return Err(syte_store::Error::Malformed("action_audit.manual")),
        };
        let result = retry_finish(|| self.store.finish_manual(seq, outcome));
        if let Err(e) = &result {
            self.shared.unresolved.store(true, Ordering::Release);
            self.manual = Some(ManualFlight::Unresolved {
                seq,
                outcome: outcome.clone(),
                retry_at: Instant::now() + FINISH_RETRY,
                _guard: guard.clone(),
            });
            log::error!("manual audit {seq}: finalization failed: {e}; further intents disabled");
        } else {
            self.manual = None;
        }
        result
    }

    /// One idempotent store update. No re-execution or inferred result.
    fn reconcile_manual(&mut self) {
        let Some(ManualFlight::Unresolved {
            seq,
            outcome,
            retry_at,
            ..
        }) = &mut self.manual
        else {
            return;
        };
        if self.store.finish_manual(*seq, outcome).is_err() {
            *retry_at = Instant::now() + FINISH_RETRY;
            return;
        }
        log::info!("manual audit {seq}: outcome persisted");
        self.manual = None;
        self.shared.unresolved.store(false, Ordering::Release);
    }

    /// The store has one writer: no acknowledgement, repeat or allowlist
    /// change can interleave this last check and the pending audit write.
    fn record_manual(
        &mut self,
        log: &syte_store::ManualLog,
        expected: Option<u64>,
        guard: Option<Arc<File>>,
    ) -> ClientAnswer {
        use syte_common::ManualAction;

        if log.outcome.is_none()
            && (log.dry_run
                || log.target.is_none()
                || !log.by.id.is_some_and(|uid| uid.is_superuser())
                || (!log.action.is_recovery() && expected.is_none()))
        {
            return ClientAnswer::Stale;
        }
        if let Some(revision) = expected {
            let tree = matches!(
                log.action,
                ManualAction::KillTree | ManualAction::SuspendTree
            );
            let Ok(Some((alert, false))) = self.manual_review(log.alert, tree) else {
                return ClientAnswer::Stale;
            };
            if revision == 0 || alert.changed.get() != revision || alert.acknowledged.is_some() {
                return ClientAnswer::Stale;
            }
        }
        // Admission may have raced a finish or another intent in the queue.
        // Claim before committing, then publish the exact sequence before
        // handing it off: the response worker may finish immediately.
        if log.outcome.is_none()
            && (self.shared.stopping.load(Ordering::Acquire)
                || self.manual.is_some()
                || self
                    .shared
                    .finish
                    .compare_exchange(0, FINISH_BUSY, Ordering::AcqRel, Ordering::Acquire)
                    .is_err())
        {
            return ClientAnswer::Stale;
        }
        let recorded = self.store.record_manual(log);
        if log.outcome.is_none() {
            let owner = recorded.as_ref().ok().copied();
            self.manual = owner.map(|seq| ManualFlight::Awaiting(seq, guard));
            self.shared
                .finish
                .store(owner.unwrap_or(0), Ordering::Release);
        }
        ClientAnswer::ManualRecord(recorded)
    }

    /// Attaches a subscriber to `hub`. Nothing else runs on the store
    /// between reading the last change and attaching, so the boundary is
    /// exact (module docs).
    fn subscribe(
        &mut self,
        id: RequestId,
        hub: Option<&Arc<Hub>>,
    ) -> syte_store::Result<Option<AlertFeed>> {
        let Some(hub) = hub else {
            return Ok(None);
        };
        let live_after = self.store.last_change()?;
        self.feed = Some(Arc::clone(hub));
        Ok(Some(AlertFeed {
            sub: hub.subscribe_alerts(id),
            live_after,
            hub: Arc::clone(hub),
        }))
    }

    /// Whether committed changes have subscribers to go to.
    fn publishing(&self) -> bool {
        self.feed
            .as_ref()
            .is_some_and(|hub| hub.alert_subscribers() > 0)
    }

    /// Publishes alert `key` as it is right after a committed change; reads
    /// it back only while there are subscribers.
    fn publish(&mut self, key: EventKey) {
        if !self.publishing() {
            return;
        }
        let listed = self.listed(key).ok().flatten();
        self.deliver(listed);
    }

    /// The alert and its reopened state, as a list shows them.
    fn listed(&self, key: EventKey) -> syte_store::Result<Option<(StoredAlert, bool)>> {
        let Some(detail) = self.store.get_alert(key)? else {
            return Ok(None);
        };
        let Some(history) = self.store.alert_history(key, 0)? else {
            return Ok(None);
        };
        Ok(Some((detail.alert, history.reopened)))
    }

    /// Hands one committed change to the subscribers, encoded once as an
    /// `alert` line body with an empty history (as `alerts.list` sends
    /// it); `None`, or a body that does not encode, reaches them as one
    /// dropped change each.
    fn deliver(&mut self, listed: Option<(StoredAlert, bool)>) {
        let Some(hub) = self.feed.clone() else {
            return;
        };
        let body = listed.and_then(|(alert, reopened)| {
            let item = alert_item(alert, reopened, AlertHistory::default()).ok()?;
            SharedBody::alert(&item).ok()
        });
        if body.is_some() {
            bump(&self.shared.published);
        } else {
            bump(&self.shared.publish_failed);
        }
        let lost = &hub.counters().alerts_lost;
        let before = lost.load(Ordering::Relaxed);
        hub.publish_alert(body.as_ref());
        // This worker alone publishes. An encoding failure already counts
        // against each subscriber, so do not count the same loss twice.
        let dropped = lost.load(Ordering::Relaxed).saturating_sub(before);
        if dropped != 0 || body.is_none() {
            self.shared.delivery.failure(dropped.max(1));
        }
    }

    /// One alert's state: two reads with nothing in between, since this
    /// thread is the store's only user.
    fn state(&self, key: EventKey) -> syte_store::Result<Option<AlertState>> {
        let Some(detail) = self.store.get_alert(key)? else {
            return Ok(None);
        };
        let Some(history) = self.store.alert_history(key, CLIENT_AUDIT_MAX)? else {
            return Ok(None);
        };
        Ok(Some(AlertState {
            alert: detail.alert,
            events: detail.events,
            reopened: history.reopened,
            history: history.records,
            history_truncated: history.truncated,
        }))
    }

    /// Reads back the state after acknowledgement `done` and publishes it
    /// if it changed the alert.
    fn acknowledged(
        &mut self,
        key: EventKey,
        done: syte_store::Result<bool>,
    ) -> syte_store::Result<Option<Box<Acknowledged>>> {
        let now = match done {
            Ok(now) => now,
            Err(syte_store::Error::NotFound(_)) => return Ok(None),
            Err(e) => {
                self.shared.delivery.failure(0);
                return Err(e);
            }
        };
        let state = self.state(key);
        // Only an acknowledgement that changed the alert took a position.
        if now && self.publishing() {
            let listed = state.as_ref().ok().and_then(Option::as_ref);
            self.deliver(listed.map(|s| (s.alert.clone(), s.reopened)));
        }
        Ok(state?.map(|state| Box::new(Acknowledged { now, state })))
    }

    /// Removes the allowlist rows expired at `now`, rebuilds the set from
    /// the rest, offers it to the consumer and plans the next run (module
    /// docs, allowlists).
    fn refresh_allowlist(&mut self, now: WallTime) {
        #[cfg(feature = "preexec-lab")]
        self.revoke_preexec();
        let expired = match self.store.expire_allowlist_entries(now) {
            Ok(ids) => {
                if !ids.is_empty() {
                    let n = u64::try_from(ids.len()).unwrap_or(u64::MAX);
                    self.shared
                        .allowlist_expired
                        .fetch_add(n, Ordering::Relaxed);
                    log::info!("allowlist: {} expired entries removed", ids.len());
                }
                true
            }
            Err(e) => {
                bump(&self.shared.allowlist_expire_failed);
                self.shared.delivery.failure(0);
                log::debug!("allowlist: removing expired entries failed: {e}");
                false
            }
        };
        if self.load_allowlist() && expired {
            self.refresh_at = self.next_expiry.map(|expires| {
                let left = expires.as_unix_nanos().saturating_sub(now.as_unix_nanos());
                Instant::now() + Duration::from_nanos(left).min(EXPIRY_CHECK_MAX)
            });
        } else {
            self.retry_allowlist();
        }
    }

    fn retry_allowlist(&mut self) {
        self.manual_allowlist = None;
        self.refresh_at = Some(Instant::now() + ALLOWLIST_RETRY);
    }

    /// Builds the engine's set from every stored row and offers it;
    /// `false`, keeping the set in force, if the rows cannot be read or
    /// the set is refused.
    fn load_allowlist(&mut self) -> bool {
        self.manual_allowlist = None;
        let rows = match allowlist_rows(&self.store, syte_store::ALLOWLIST_ENTRIES_MAX) {
            Ok(rows) => rows,
            Err(e) => {
                bump(&self.shared.allowlist_load_failed);
                log::error!("allowlist: reading entries failed: {e}; the set in force stays");
                return false;
            }
        };
        self.next_expiry = rows.iter().filter_map(|row| row.expires).min();
        let mut invalid = 0_usize;
        let entries: Vec<Entry> = rows
            .iter()
            .filter_map(|row| match parse_entry(row) {
                Ok(entry) => Some(entry),
                Err(e) => {
                    if invalid < INVALID_LOGGED_MAX {
                        log::warn!("allowlist: entry {} ignored: {e}", row.id.get());
                    }
                    invalid += 1;
                    None
                }
            })
            .collect();
        if invalid > INVALID_LOGGED_MAX {
            log::warn!(
                "allowlist: {} more invalid entries ignored",
                invalid - INVALID_LOGGED_MAX
            );
        }
        let count = entries.len();
        match Allowlist::new(entries) {
            Ok(set) => {
                let set = Arc::new(set);
                if invalid == 0 {
                    self.manual_allowlist = Some(Arc::clone(&set));
                }
                self.shared.offer_allowlist(set);
                let gauge = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
                let shared = &self.shared;
                shared
                    .allowlist_entries
                    .store(gauge(count), Ordering::Relaxed);
                shared
                    .allowlist_invalid
                    .store(gauge(invalid), Ordering::Relaxed);
                true
            }
            Err(e) => {
                bump(&self.shared.allowlist_load_failed);
                log::error!("allowlist: {e}; the set in force stays");
                false
            }
        }
    }

    /// Gives alerts that lost their incident one, then closes the
    /// incidents the store still has open: the tracker starts empty, so
    /// nothing can join them (module docs, incidents).
    fn recover_incidents(&mut self, now: WallTime) {
        match self
            .store
            .recover_unlinked_alerts(now, INCIDENT_RECOVER_MAX)
        {
            Ok(done) => {
                let s = &self.shared;
                let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
                s.incidents_restart_split
                    .store(count(done.split), Ordering::Relaxed);
                s.incidents_restart_unlinked
                    .store(count(done.left), Ordering::Relaxed);
                if done.linked > 0 {
                    log::info!(
                        "incidents: {} alerts linked again to the incident they opened",
                        done.linked
                    );
                }
                if done.split > 0 {
                    log::warn!(
                        "incidents: {} alerts had lost their incident; each now has one \
                         of its own, closed as {}",
                        done.split,
                        syte_store::RECOVERED_REASON
                    );
                }
                if done.left > 0 {
                    log::warn!(
                        "incidents: {} more alerts without an incident wait for the next start",
                        done.left
                    );
                }
            }
            Err(e) => {
                bump(&self.shared.incidents_restart_failed);
                self.shared.delivery.failure(0);
                log::debug!(
                    "incidents: recovering alerts without an incident failed: {e}; they stay \
                     without one"
                );
            }
        }
        match self.store.close_open_incidents(now) {
            Ok(closed) => {
                let n = u64::try_from(closed).unwrap_or(u64::MAX);
                self.shared
                    .incidents_restart_closed
                    .fetch_add(n, Ordering::Relaxed);
                if closed > 0 {
                    log::info!("incidents: {closed} left open by the last run closed");
                }
            }
            Err(e) => {
                bump(&self.shared.incidents_restart_failed);
                self.shared.delivery.failure(0);
                log::debug!("incidents: closing those left open failed: {e}; they stay open");
            }
        }
    }

    /// Closes the incidents expired at the clock's time and writes the
    /// changes.
    fn expire_incidents(&mut self) {
        let (mono, wall) = (self.clock)();
        let changes = self.incidents.expire(mono, wall);
        self.incidents_at = None;
        self.group(changes);
    }

    /// Queues the tracker's changes behind those waiting, writes them in
    /// order, reports the counters and plans the next expiry run.
    fn group(&mut self, changes: Vec<IncidentChange>) {
        let queued_ns = (self.clock)().0.as_nanos();
        let mut blocked = false;
        for change in &changes {
            // One raise can close every open incident and add a link. Drain
            // before eviction, but stop at the first retryable failure.
            if !blocked && self.incidents_retry.len() == INCIDENT_RETRY_MAX {
                self.write_incidents();
                blocked = !self.incidents_retry.is_empty();
            }
            if self.incidents_retry.len() == INCIDENT_RETRY_MAX {
                self.incidents_retry.pop_front();
                bump(&self.shared.incidents_record_lost);
                self.shared.delivery.failure(1);
            }
            self.incidents_retry.push_back(PendingIncident {
                record: incident_record(&change.incident),
                alert: change.alert,
                queued_ns,
                attempts: 0,
            });
        }
        if !blocked {
            self.write_incidents();
        }
        let IncidentCounters {
            opened,
            joined,
            closed,
            overflow,
        } = self.incidents.counters();
        let s = &self.shared;
        s.incidents_opened.store(opened, Ordering::Relaxed);
        s.incidents_joined.store(joined, Ordering::Relaxed);
        s.incidents_closed.store(closed, Ordering::Relaxed);
        s.incidents_overflow.store(overflow, Ordering::Relaxed);
        let open = u64::try_from(self.incidents.len()).unwrap_or(u64::MAX);
        s.incidents_open.store(open, Ordering::Relaxed);
        if self.incidents.is_empty() && self.incidents_retry.is_empty() {
            self.incidents_at = None;
        } else if self.incidents_at.is_none() {
            self.incidents_at = Some(Instant::now() + self.incident_check);
        }
    }

    /// Writes the waiting incident changes in order until one fails; the
    /// rest wait for the next change or check. A change whose alert is gone
    /// can never be written and is dropped.
    fn write_incidents(&mut self) {
        let s = &self.shared;
        while let Some(change) = self.incidents_retry.front_mut() {
            let now = (self.clock)().0.as_nanos();
            let age = Duration::from_nanos(now.saturating_sub(change.queued_ns));
            if age >= INCIDENT_RETRY_AGE || change.attempts > INCIDENT_RETRY_MAX {
                bump(&s.incidents_record_lost);
                s.delivery.failure(1);
                self.incidents_retry.pop_front();
                continue;
            }
            if change.attempts > 0 {
                s.delivery.retries.fetch_add(1, Ordering::Release);
            }
            change.attempts += 1;
            match self.store.record_incident(&change.record, change.alert) {
                Ok(_) => bump(&s.incidents_recorded),
                Err(syte_store::Error::NotFound(_)) => {
                    bump(&s.incidents_record_lost);
                    s.delivery.failure(1);
                }
                Err(e) => {
                    bump(&s.incidents_record_failed);
                    s.delivery.failure(0);
                    if !self.incidents_failing {
                        log::debug!("incidents: recording failed: {e}; retry pending");
                        self.incidents_failing = true;
                    }
                    return;
                }
            }
            self.incidents_retry.pop_front();
        }
        self.incidents_failing = false;
    }

    /// The last try for incident changes still waiting when the thread
    /// stops; what is left is lost and counted, and the next start gives
    /// its alerts an incident ([`Worker::recover_incidents`]).
    fn finish_incidents(&mut self) {
        if self.incidents_retry.is_empty() {
            return;
        }
        self.write_incidents();
        let lost = self.incidents_retry.len();
        if lost > 0 {
            self.incidents_retry.clear();
            let lost = u64::try_from(lost).unwrap_or(u64::MAX);
            self.shared
                .incidents_record_lost
                .fetch_add(lost, Ordering::Relaxed);
            self.shared.delivery.failure(lost);
            log::debug!(
                "incidents: {lost} incident changes were not written before the stop; \
                 the next start recovers their alerts"
            );
        }
    }

    /// Removes network records that are due, before the next request.
    fn maintain_network(&mut self) {
        if let Some(network) = &mut self.network
            && !network.maintain(&mut self.store, (self.clock)().1, self.retention.max_bytes)
        {
            self.network = None;
        }
    }

    /// The network history's turn: no request waits.
    fn turn_network(&mut self) {
        if let Some(network) = &mut self.network {
            network.turn(&mut self.store, self.clock, self.retention.max_bytes);
        }
    }

    /// One bounded batch. Even when more work remains, yield to requests
    /// and avoid a tight loop on an idle, over-budget store.
    fn prune(&mut self) {
        let now = (self.clock)().1;
        let more = match self
            .store
            .prune_acknowledged(&self.retention, now, PRUNE_BATCH)
        {
            Ok(done) => {
                self.pruned(&done);
                done.more
            }
            Err(e) => {
                bump(&self.shared.prune_failed);
                self.shared.delivery.failure(0);
                if !self.prune_failing {
                    log::debug!(
                        "alert store: pruning failed: {e}; it is retried and further failures \
                         are counted until a run succeeds"
                    );
                    self.prune_failing = true;
                }
                false
            }
        };
        let wait = if more {
            Duration::from_millis(100)
        } else {
            PRUNE_INTERVAL
        };
        self.prune_at = Some(Instant::now() + wait);
    }

    fn pruned(&mut self, done: &Pruned) {
        let s = &self.shared;
        let add = |counter: &AtomicU64, n: usize| {
            counter.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
        };
        add(&s.pruned, done.expired);
        add(&s.pruned_capped, done.capped);
        add(&s.pruned_incidents, done.incidents);
        add(&s.pruned_events, done.events);
        add(&s.pruned_audit, done.audit);
        s.store_bytes.store(done.bytes, Ordering::Relaxed);
        if self.prune_failing {
            log::info!("alert store: pruning succeeds again");
            self.prune_failing = false;
        }
        let over_budget = done.bytes > self.retention.max_bytes;
        if over_budget {
            s.delivery.publish(|| {
                s.delivery.over_budget.store(true, Ordering::Release);
                s.delivery.record_failure(0);
            });
        } else {
            s.delivery.over_budget.store(false, Ordering::Release);
        }
        if done.capped > 0 && !self.capping {
            log::info!(
                "alert store: reclaiming acknowledged alerts at the size cap of {} bytes",
                self.retention.max_bytes
            );
            s.cap_health.raise();
        }
        self.capping = done.capped > 0;
    }
}

/// Only the identical, idempotent store update may be retried, never an
/// intent or an effect. No backoff or wait on the response worker.
fn retry_finish(mut write: impl FnMut() -> syte_store::Result<()>) -> syte_store::Result<()> {
    match write() {
        Err(syte_store::Error::Database(_) | syte_store::Error::Io { .. }) => write(),
        result => result,
    }
}

/// The store's form of a tracker incident.
fn incident_record(incident: &Incident) -> IncidentRecord {
    IncidentRecord {
        id: incident.id.get(),
        severity: incident.severity,
        first_seen: incident.first_seen,
        last_seen: incident.last_seen,
        root: incident.root,
        session: incident.session,
        closed: incident.closed.map(|closed| IncidentClose {
            at: closed.at,
            reason: closed.reason.as_str().to_owned(),
        }),
    }
}

/// The bulk list silently caps at the store limit. Use validated pages
/// and require a short final page, including after an exactly full set.
fn allowlist_rows(store: &Store, limit: usize) -> syte_store::Result<Vec<StoredAllowlistEntry>> {
    use syte_store::ALLOWLIST_PAGE_MAX;

    let mut rows = Vec::new();
    let mut before = None;
    loop {
        let page = store.list_allowlist_page(before, ALLOWLIST_PAGE_MAX)?;
        if page.len() > limit - rows.len() {
            return Err(syte_store::Error::AllowlistFull);
        }
        let complete = page.len() < ALLOWLIST_PAGE_MAX;
        before = page.last().map(|row| row.id.get());
        rows.extend(page);
        if complete {
            rows.reverse();
            return Ok(rows);
        }
    }
}

/// A stored row as the engine validates it.
fn parse_entry(row: &StoredAllowlistEntry) -> Result<Entry, EntryError> {
    Entry::parse(
        EntryId::new(row.id.get()),
        &row.scope,
        &row.value,
        row.rule.as_deref(),
        row.expires,
    )
}

/// The `alerts` thread's loop: until stopped or every sender is gone, then
/// at most one channel's worth of what is still queued. Allowlist
/// refreshes and incident expiry run when due, between requests.
fn serve(mut worker: Worker, requests: Receiver<Request>) {
    loop {
        if worker.refresh_at.is_some_and(|at| at <= Instant::now()) {
            worker.refresh_allowlist(health_clock().1);
        }
        if worker.incidents_at.is_some_and(|at| at <= Instant::now()) {
            worker.expire_incidents();
        }
        worker.maintain_network();
        if worker.prune_at.is_some_and(|at| at <= Instant::now()) {
            worker.prune();
        }
        let retry = match worker.manual {
            Some(ManualFlight::Unresolved { retry_at, .. }) => Some(retry_at),
            _ => None,
        };
        let wake = [
            worker.refresh_at,
            worker.incidents_at,
            worker.prune_at,
            worker.network.as_ref().map(|network| network.wake()),
            retry,
            #[cfg(feature = "preexec-lab")]
            worker.sweep_preexec(Instant::now()),
        ]
        .into_iter()
        .flatten()
        .min();
        let request = match wake {
            Some(at) => match requests.recv_timeout(at.saturating_duration_since(Instant::now())) {
                Ok(request) => request,
                Err(RecvTimeoutError::Timeout) => {
                    // Queued reads win over reconciliation, even when due.
                    if retry.is_some_and(|at| at <= Instant::now()) {
                        worker.reconcile_manual();
                    }
                    worker.turn_network();
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => break,
            },
            None => match requests.recv() {
                Ok(request) => request,
                Err(_) => break,
            },
        };
        let stop = matches!(request, Request::Stop);
        worker.run(request);
        if stop || worker.shared.stopping.load(Ordering::Acquire) {
            break;
        }
    }
    worker.shared.stopping.store(true, Ordering::Release);
    let deadline = worker.shared.shutdown_deadline.get().copied();
    #[cfg(feature = "preexec-lab")]
    if deadline.is_none_or(|end| Instant::now() < end) {
        // Waiting for a manual finish can consume the entire drain budget.
        let _ = worker.sweep_preexec(Instant::now());
    }
    for _ in 0..CHANNEL_CAPACITY {
        match requests.try_recv() {
            Ok(request) => worker.run(request),
            Err(TryRecvError::Empty) => {
                let Some(ManualFlight::Awaiting(..)) = worker.manual else {
                    break;
                };
                let Some(end) = deadline else {
                    break;
                };
                let left = end.saturating_duration_since(Instant::now());
                let Ok(request) = requests.recv_timeout(left) else {
                    break;
                };
                worker.run(request);
            }
            Err(TryRecvError::Disconnected) => break,
        }
    }
    if deadline.is_none_or(|end| Instant::now() < end) {
        worker.reconcile_manual();
        #[cfg(feature = "preexec-lab")]
        let _ = worker.sweep_preexec(Instant::now());
    }
    match worker.manual {
        Some(ManualFlight::Awaiting(seq, _)) => {
            log::error!("manual audit {seq}: no outcome received before shutdown");
        }
        Some(ManualFlight::Unresolved { seq, .. }) => {
            log::error!("manual audit {seq}: outcome not persisted before shutdown");
        }
        None => {}
    }
    // Admission is closed. A completed answer may still be held by its
    // client, but it cannot leave the writer waiting for another finish.
    worker.shared.finish.store(0, Ordering::Release);
    worker.finish_incidents();
    if let Some(mut network) = worker.network.take() {
        let max_bytes = worker.retention.max_bytes;
        network.finish(&mut worker.store, worker.clock, max_bytes, deadline);
    }
    worker.shared.delivery.report();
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
    /// Opens the store in the state directory `dir`, builds the allowlist
    /// set from it, closes the incidents left open and starts the `alerts` thread as its only owner,
    /// which keeps the store within `retention` (module docs, retention).
    /// Returns the service and the consumer's [`AlertPath`]. Refuses a
    /// directory this process already owns (module docs).
    pub fn start(dir: &Path, retention: Retention) -> Result<(Self, AlertPath), StartError> {
        let claim = Claim::take(dir).ok_or_else(|| StartError::Owned(dir.to_path_buf()))?;
        let store = Store::open(dir).map_err(StartError::Store)?;
        let (requests, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY + 1);
        let (forget, forgotten) = mpsc::sync_channel(FEEDBACK_MAX);
        let shared = Arc::new(Shared::default());
        let first_seen = FirstSeen::load(&store, Arc::clone(&shared.first_seen));
        let mut worker = Worker {
            store,
            _claim: claim,
            forget,
            shared: Arc::clone(&shared),
            first_seen_failing: false,
            feed: None,
            manual_allowlist: None,
            manual: None,
            #[cfg(feature = "preexec-lab")]
            preexec: None,
            next_expiry: None,
            refresh_at: None,
            incidents: Incidents::new(),
            incidents_failing: false,
            incidents_retry: VecDeque::new(),
            incidents_at: None,
            incident_check: INCIDENT_CHECK,
            clock: health_clock,
            retention,
            prune_at: Some(Instant::now()),
            prune_failing: false,
            capping: false,
            network: None,
        };
        worker.refresh_allowlist(health_clock().1);
        worker.recover_incidents(health_clock().1);
        let on_panic = Arc::clone(&shared);
        let (ended_tx, ended) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("alerts".to_owned())
            .spawn(move || {
                // Dropped last: the store and the claim go first.
                let _ended = ended_tx;
                let run = panic::catch_unwind(AssertUnwindSafe(|| serve(worker, receiver)));
                if let Err(payload) = run {
                    let message = payload
                        .downcast_ref::<&str>()
                        .copied()
                        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                        .unwrap_or("panic without a message");
                    log::error!("alerts thread panicked: {message}; alerts are no longer stored");
                    on_panic.delivery.failure(0);
                    on_panic.failed.store(true, Ordering::Release);
                }
            })
            .map_err(StartError::Thread)?;
        let mut path = AlertPath::new(requests.clone(), forgotten, Arc::clone(&shared));
        path.first_seen = first_seen;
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

    /// A handle for the control thread; answers wake `wake`'s control
    /// thread.
    pub fn client(&self, wake: Option<Arc<Hub>>) -> AlertClient {
        AlertClient {
            requests: self.requests.clone(),
            shared: Arc::clone(&self.shared),
            wake,
            manual_guard: None,
        }
    }

    /// Where `agent:store-capped` goes: `raise` is called on the `alerts`
    /// thread, at once for a raise that waited. It must not block.
    pub fn connect_health(&self, raise: impl Fn(AgentAlert) + Send + 'static) {
        self.shared.cap_health.connect(Box::new(raise));
    }

    /// A handle for the counters.
    pub fn stats(&self) -> AlertStats {
        AlertStats {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Refuses new work, drains queued requests and accepts only an already
    /// reserved finish by `deadline`. Returns whether the thread ended;
    /// otherwise it stays detached and keeps the directory claimed.
    pub fn shutdown(self, deadline: Instant) -> bool {
        let Self {
            thread,
            ended,
            requests,
            shared,
        } = self;
        let _ = shared.shutdown_deadline.set(deadline);
        shared.stopping.store(true, Ordering::Release);
        // Writes and client requests never take the last entry, so this
        // fits unless a request raced the flag; the thread then checks
        // `stopping` after its next request.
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
