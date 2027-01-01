//! The control thread: the `poll(2)` loop, the clients and the requests.
//!
//! The rules it enforces are in the `control` module docs. This module
//! adds how a request is answered:
//!
//! - Every line is decoded with [`RequestLine::decode`]; a line that does
//!   not decode is answered with [`RequestError::response`]. A `malformed`
//!   answer (no readable header, or a line over the limit) is the last
//!   line on the connection.
//! - Before it is served, a request's [`RequestType::role`] is checked
//!   against the connection's [`Access`]; a request the role does not
//!   allow gets `permission_denied`, is logged at warn with the peer's uid
//!   and pid (at most once per [`DENIED_LOG_INTERVAL`] per connection) and
//!   the connection stays usable.
//! - `status` is answered from the pipeline's counters
//!   ([`PipelineStats::snapshot`]), the control socket's own
//!   ([`control_counters`]) and the reload counters
//!   ([`ConfigState::counters`]).
//! - `events.tail` takes the connection over: its first line is
//!   `subscribed` with the agent's boot id and the subscription's first
//!   event id ([`Subscription::next_event_id`]); lines the client sent
//!   after it are discarded, and so is anything it sends later.
//! - `allowlist.list`, `actions.list`, `incidents.list`,
//!   `incidents.show`, `alerts.list`, `alerts.get` and `alerts.ack` are
//!   served by the
//!   `alerts` thread ([`AlertClient`]): the request goes out without
//!   waiting, the connection reads no further request, and its answer is
//!   taken with [`Pending::try_take`] when the `alerts` thread wakes the
//!   loop. Without an alert store (it did not open, or stopped) they get
//!   `unavailable` ([`STORE_UNAVAILABLE`]); a full `alerts` queue gives
//!   `busy`, an unknown alert `not_found`, a store failure `internal`.
//!   `alerts.list` asks for [`LIST_CHUNK_ROWS`] alerts at a time and asks
//!   for the next chunk only once the last one is written and the
//!   connection's buffer is below [`OUT_SOFT_MAX_BYTES`]; each chunk must
//!   advance the change position or the answer ends with `internal`. A
//!   later chunk refused as `busy` is asked again after [`CHUNK_RETRY`]
//!   (a loop deadline), with nothing written meanwhile, until
//!   `Limits::store_timeout` after the first refusal. A peer gone
//!   (`POLLHUP`) while its alert request waits closes the connection.
//!   `alerts.ack` names the operator by the uid of the peer credentials
//!   (no user database lookup in the loop) and the time from the agent's
//!   clock, never from the request, and is never asked again. With
//!   `if_cursor` and `if_agent_boot_id` it is conditional: a cursor this
//!   agent did not make is `invalid_request`, another running boot id is
//!   `stale` ([`STALE_AGENT`]) without a store request, and the store
//!   acknowledges only an alert open at exactly that change position, in
//!   its write transaction; otherwise `stale` ([`STALE_REVISION`]) with
//!   nothing written, audited or published. Never retried without the
//!   condition.
//! - `alerts.tail` (P1.6.3) asks the `alerts` thread to attach a
//!   subscriber ([`ClientRequest::Subscribe`]), which reads the live
//!   boundary in the same step, and sends `subscribed` with it. With
//!   `since` it then replays the changes after `since` up to the boundary
//!   in list chunks, under the rules of `alerts.list` (soft buffer limit,
//!   `busy` retry, `store_timeout`); a row whose latest change is past
//!   the boundary ends the replay, since the subscriber's buffer holds that
//!   change or its `lost` count. Live changes wait in the subscriber's
//!   bounded buffer meanwhile. Then the connection streams that buffer as
//!   `events.tail` does, `lost` and `too_slow` included; an overflow that
//!   began during the replay counts toward `too_slow` from going live
//!   ([`Client::overflowing_since`]). Without an alert store it gets
//!   `unavailable`, as when the store has no hub to reach the subscribers
//!   ([`FEED_UNAVAILABLE`]). A `since` past the boundary is
//!   not a position of this store: `invalid_request`
//!   ([`FUTURE_CURSOR`]) instead of `subscribed`, and the subscriber is
//!   detached; `since` equal to the boundary is valid (nothing to replay).
//! - Lines without an id are [`ConnectionError`]s only: `malformed` for a
//!   line without a readable header or id, `busy` for a connection over
//!   the limit. Every other line carries its request's id.
//! - A connection's peer credentials are read with `SO_PEERCRED` into a
//!   structure that allows any pid ([`peer_credentials`]), not with
//!   rustix's `socket_peercred`, whose `Pid` cannot hold the pid 0 the
//!   kernel reports for a peer outside the agent's pid namespace
//!   (`docs/research/2026-12-15-initial-pid-time-namespaces.md`). An
//!   answer of the wrong length, a pid of 0 or below, or a failed call
//!   closes the connection before any role decision; every other peer
//!   gets the role [`access::decide`] gives it.
//!
//! - `allowlist.add` and `allowlist.remove` (change role, P5.1.9) go
//!   to the `alerts` thread like the reads: the operator is the peer's
//!   uid and the time the agent's clock, never the request; the entry is
//!   checked with the engine's `Entry::parse` before the store writes it
//!   and the set in force is rebuilt at once. A refused entry is
//!   `invalid_request` with the engine's or the store's reason, an
//!   unknown id `not_found`.
//! - `rules.set`, `rules.reset` and `config.reload` (change role) go
//!   to the main thread through the policy desk (`policy` module docs):
//!   the connection reads no further request until the answer, waits at
//!   most [`POLICY_WAIT`], then gets `busy` saying the outcome is
//!   unknown. Another change in progress is `busy`; without a desk the
//!   answer is `unavailable`.
//! - `network.list` reads one bounded network page. Disabled runs return
//!   only policy; a missing requested worker is unavailable. Check scope
//!   and expiry before writing any buffered evidence to a slow client.
//! - `observations` is answered from the sampler ([`Observer`]): the
//!   cached sample, or after the refresh it starts or one already
//!   running, waiting without reading further requests at most until
//!   that refresh's deadline ([`DEADLINE`](super::observe::DEADLINE)
//!   from its start, so an overdue refresh is not waited for); then the
//!   cached sample marked stale, or `unavailable`
//!   ([`OBSERVATIONS_UNAVAILABLE`]) without one or without a sampler.
//! - `respond` requires both change access and a uid 0 peer with a
//!   visible pid. The worker wakes the loop with one answer. Neither
//!   a lost connection nor an answer timeout retries the action.
//! - `scan` (change role, P3.3.8) goes to the `scan` worker
//!   ([`Scanner`]): a path that is cut, not absolute or with a NUL
//!   byte is `invalid_request`; a scan already
//!   running is `busy`. The connection reads no further request until
//!   the answer, waiting at most the scan's time limit plus
//!   [`ANSWER_GRACE`](super::scan::ANSWER_GRACE), then `busy`. The
//!   `scan_file` lines are written while the connection's buffer is below
//!   [`OUT_SOFT_MAX_BYTES`], then the `scan` summary and `end`. Without a
//!   scanner the answer is `unavailable`.
//!
//! Requests on one connection are answered in order: each answer is
//! appended to the connection's buffer before the next line is read, and a
//! subscription's lines start only after the answers before it are sent.

mod network;

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, ErrorKind, IoSlice, Read, Write};
use std::mem;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use syte_common::limits::{LINE_MAX_BYTES, PAGE_MAX_ITEMS, REQUEST_LINE_MAX_BYTES};
use syte_common::{
    ACTIONS_PAGE_SIZE, ALLOWLIST_PAGE_SIZE, Acknowledged, ActionAllowlist, ActionRow, ActionsPage,
    ActorKind, AlertAudit, AlertHistory, AlertItem, AlertState, AlertsListParams, AllowlistChanged,
    AllowlistPage, AllowlistRow, AuditAction, BootId, Capability, ConnectionError, Counter, Cursor,
    End, EndReason, ErrorBody, ErrorCode, Event, HostId, INCIDENTS_PAGE_SIZE, Ident,
    IncidentClosed, IncidentDetail, IncidentRow, IncidentsListParams, IncidentsPage, LineHead,
    LineSplitter, List, Lost, MessageText, NameText, PageSize, ParseError, PathText, PublicConfig,
    Request, RequestError, RequestId, RequestLine, RequestType, RespondParams, RespondResult,
    Response, ResponseLine, Role, SCHEMA_VERSION, ScanFile, ScanSummary, Status, Subscribed, Text,
    User, UserId,
};
use syte_store::{
    ActionAuditRecord, AlertAuditRecord, AuditedAction, ChangeSeq, ListedAlert, StoredAlert,
    StoredAllowlistEntry, StoredIncident,
};

use super::access::{self, Access, Peer};
use super::manual::Manual;
use super::observe::{Observer, Ticket};
use super::scan::{ANSWER_GRACE, Scanner};
use super::socket::ControlSocket;
use super::tap::{Hub, Item, Subscription};
use super::{Limits, MAX_CLIENTS, MAX_REQUESTS_PER_SECOND, OUT_SOFT_MAX_BYTES, PRIVILEGED_RESERVE};
use crate::alerts::{
    self, AlertClient, AlertFeed, AlertStats, ClientAnswer, ClientRequest, Pending, Refused,
};
use crate::network::{Network, PendingHistory, Permit};
use crate::pipeline::PipelineStats;
use crate::policy::{Desk, POLICY_WAIT, PolicyAnswer, PolicyRequest};
use crate::reload::ConfigState;
use crate::service::watchdog::{Heartbeat, Watch, Watched};

/// The shortest time between two warnings about denied requests on one
/// connection, and about refused connections overall.
pub const DENIED_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Bytes read from one client per turn of the loop.
const READ_CHUNK: usize = 16 << 10;

/// Request lines served for one client per turn of the loop.
const LINES_PER_TURN: usize = 32;

/// Stream items written to one subscriber per turn of the loop.
const ITEMS_PER_TURN: usize = 256;

/// Connections accepted per turn of the loop.
const ACCEPTS_PER_TURN: usize = 16;

/// How long accepting pauses after `accept(2)` fails for another reason
/// than "nothing pending" (for example out of file descriptors), so a
/// connection the kernel keeps pending cannot make the loop spin.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);

/// The message of `invalid_request` for `alerts.tail` with a `since`
/// past the store's last change. Retrying the same cursor cannot help.
pub const FUTURE_CURSOR: &str = "the cursor is past the last change of this alert store (from \
     another store, or one reset since): list the alerts from the start with alerts.list and \
     tail from a cursor it returns; do not retry this cursor";

/// The message of `unavailable` for `alerts.tail` when the alert store
/// has no way to reach this control socket's subscribers.
pub const FEED_UNAVAILABLE: &str =
    "live alerts are not available: the alert store is not connected to the control socket";

/// The message of `unavailable` for `alerts.list`, `alerts.get` and
/// `alerts.ack` when there is no alert store: it did not open at start,
/// or the `alerts` thread has stopped. The agent's log says why.
pub const STORE_UNAVAILABLE: &str =
    "the alert store is not available: it did not open or has stopped; see the agent's log";

/// The message of `unavailable` for `observations` without a sample.
pub const OBSERVATIONS_UNAVAILABLE: &str = "no observation sample is available: the sampler is \
     not running (the agent is not in the initial pid and time namespaces, or it is stopping) \
     or has not completed a sample yet; retry after a few seconds";

/// The message of `stale` for a conditional `alerts.ack` reviewed on
/// another agent run.
pub const STALE_AGENT: &str = "the agent restarted since this alert was reviewed: nothing was \
     acknowledged; review the alert again with alerts.get before deciding";

/// The message of `stale` for a conditional `alerts.ack` whose alert is no
/// longer open at the reviewed change position.
pub const STALE_REVISION: &str = "the alert changed since it was reviewed (repeated, reopened or \
     acknowledged): nothing was acknowledged; review it again with alerts.get before deciding";

/// The most bytes of alert lines one `alerts.list` chunk can encode to:
/// with [`LIST_CHUNK_ROWS`] it bounds what one list answer holds at a
/// time, whatever its page size.
pub const LIST_CHUNK_BYTES: usize = 4 << 20;

/// Alerts per `alerts.list` chunk: [`LIST_CHUNK_BYTES`] over the longest
/// line one alert can encode to ([`LINE_MAX_BYTES`]), at least 1. This
/// bounds the encoded lines (wire size); the decoded alerts held meanwhile
/// are bounded by the same text limits but are not measured.
pub const LIST_CHUNK_ROWS: usize = at_least_one(LIST_CHUNK_BYTES / LINE_MAX_BYTES);

const fn at_least_one(n: usize) -> usize {
    if n == 0 { 1 } else { n }
}

/// The control socket's own counters, for `status`.
#[derive(Debug, Default)]
pub struct Counters {
    accepted: AtomicU64,
    rejected: AtomicU64,
    served: AtomicU64,
    invalid: AtomicU64,
    denied: AtomicU64,
    unavailable: AtomicU64,
    timeouts: AtomicU64,
    store_timeouts: AtomicU64,
    too_slow: AtomicU64,
    panics: AtomicU64,
    successes: syte_common::CheckHistory,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// The control socket's counters as `status` lists them, after the
/// pipeline's: `control.clients` and `control.subscribers` (now),
/// `control.accepted`, `control.rejected` (over the client limit),
/// `control.requests.served`, `control.requests.invalid` (did not
/// decode, or an unknown or future cursor), `control.requests.denied`,
/// `control.requests.unavailable` (alert requests without an alert
/// store, `observations` without a sample), `control.timeouts` (connections
/// closed by a timeout), `control.alerts.store_timeouts` (alert requests
/// the `alerts` thread did not answer within `store_timeout`; their
/// connections are closed), `control.subscribers.too_slow` (dropped with
/// `end` reason `too_slow`), `control.events.encoded`,
/// `control.events.lost` (events dropped for full subscribers),
/// `control.alerts.lost` (alert changes dropped for `alerts.tail`
/// subscribers),
/// `control.buffered_bytes` (subscriber buffers now),
/// `control.buffered_high_water` and `control.panics`.
pub fn control_counters(hub: &Hub, counters: &Counters, clients: usize) -> Vec<Counter> {
    let size = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
    let tap = hub.counters();
    [
        ("control.clients", size(clients)),
        ("control.accepted", load(&counters.accepted)),
        ("control.rejected", load(&counters.rejected)),
        ("control.requests.served", load(&counters.served)),
        ("control.requests.invalid", load(&counters.invalid)),
        ("control.requests.denied", load(&counters.denied)),
        ("control.requests.unavailable", load(&counters.unavailable)),
        ("control.timeouts", load(&counters.timeouts)),
        (
            "control.alerts.store_timeouts",
            load(&counters.store_timeouts),
        ),
        ("control.subscribers", size(hub.subscribers())),
        ("control.subscribers.too_slow", load(&counters.too_slow)),
        ("control.events.encoded", load(&tap.encoded)),
        ("control.events.lost", load(&tap.lost)),
        ("control.alerts.lost", load(&tap.alerts_lost)),
        ("control.buffered_bytes", size(hub.buffered_bytes())),
        (
            "control.buffered_high_water",
            size(tap.high_water.load(Ordering::Relaxed)),
        ),
        ("control.panics", load(&counters.panics)),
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

/// What `status` reports besides the counters.
#[derive(Debug, Clone)]
pub struct StatusSource {
    /// The pipeline's counters.
    pub stats: PipelineStats,
    /// This host.
    pub host_id: HostId,
    /// This agent run.
    pub boot_id: BootId,
    /// When the agent started, on the monotonic clock.
    pub started: Instant,
    /// The running configuration and its reload counters.
    pub config: Arc<ConfigState>,
    /// Delivery evidence, including local counters when the store did not open.
    pub alerts: Option<AlertStats>,
    /// The startup probe's results (`probe::Host::capabilities`).
    pub capabilities: Vec<Capability>,
    /// The `observations` sampler; `None` when it did not start.
    pub observer: Option<Arc<Observer>>,
    /// The way to the main thread for policy changes; `None` without
    /// one (`unavailable`).
    pub policy: Option<Arc<Desk>>,
    /// The `scan` worker; `None` when it did not start.
    pub scanner: Option<Arc<Scanner>>,
}

impl StatusSource {
    fn public_config(&self) -> PublicConfig {
        let (generation, config, _) = self.config.published();
        let configured_mode = config.response().mode;
        PublicConfig {
            boot_id: self.boot_id,
            generation,
            configured_mode,
            effective_mode: crate::rules::runtime_mode(configured_mode),
            enforcement_supported: false,
            log_level: config.agent().log_level,
            queue_capacity: config.pipeline().queue_capacity.get(),
            queue_bytes: config.pipeline().queue_bytes.get(),
            client_buffer_bytes: config.control().client_buffer_bytes.get(),
            capabilities: List::from_items(self.capabilities.iter().cloned()),
        }
    }

    /// The `status` body now; the capabilities are those found at
    /// startup.
    pub fn status(&self, hub: &Hub, counters: &Counters, clients: usize) -> Status {
        self.status_with_network(hub, counters, clients, None)
    }

    fn status_with_network(
        &self,
        hub: &Hub,
        counters: &Counters,
        clients: usize,
        network: Option<&Network>,
    ) -> Status {
        let snapshot = self.stats.snapshot();
        let mut pipeline = snapshot.counters();
        pipeline.extend(control_counters(hub, counters, clients));
        // A just-finished scan may predate this publication, never postdate it.
        let (last_scan, last_success) = self
            .scanner
            .as_deref()
            .map(Scanner::status_snapshot)
            .unwrap_or_default();
        let (config, health, mut coverage, mut times) = self.config.status_with_successes();
        self.stats.successes(&mut times);
        times.include(&counters.successes);
        if let Some(alerts) = &self.alerts {
            alerts.successes(&mut times);
        }
        pipeline.extend(config);
        pipeline.extend(alerts::status_counters(self.alerts.as_ref()));
        coverage.delivery = self.alerts.as_ref().and_then(AlertStats::status_delivery);
        coverage.last_scan = last_scan;
        let last_scan_age_s = last_success
            .filter(|(generation, _)| *generation == coverage.generation)
            .map(|(_, age_s)| age_s);
        let observation_age_s = self
            .observer
            .as_deref()
            .and_then(Observer::last_success_age_s);
        let watches = self.stats.watch_ages();
        let mut status = Status {
            agent_version: NameText::from(env!("CARGO_PKG_VERSION")),
            schema_version: SCHEMA_VERSION,
            host_id: self.host_id,
            boot_id: self.boot_id,
            uptime_ns: u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX),
            sensors: List::from_items(snapshot.sensor_statuses()),
            pipeline: List::from_items(pipeline),
            capabilities: List::from_items(self.capabilities.iter().cloned()),
            rule_health: Some(Box::new(health)),
            coverage: None,
        };
        coverage.observe_with_successes(
            &status,
            |name| match name {
                "scanner" => self.scanner.as_deref().is_some_and(Scanner::healthy),
                "observer" => self.observer.as_deref().is_some_and(Observer::healthy),
                _ => snapshot
                    .sensors
                    .iter()
                    .any(|s| s.counters.name.as_str() == name && s.covers()),
            },
            last_scan_age_s,
            observation_age_s,
            watches,
            (&times, alerts::boot_ns()),
        );
        if let Some(net) = network
            && !coverage.checks.is_truncated()
        {
            coverage.checks = List::from_items(
                coverage
                    .checks
                    .items()
                    .iter()
                    .cloned()
                    .chain(net.output_checks()),
            );
        }
        if let Some(alerts) = &self.alerts {
            alerts.include_network_purge(&mut coverage.checks);
        }
        status.coverage = Some(Box::new(coverage));
        status
    }
}

/// Bytes waiting to be written to a client.
enum Chunk {
    /// An answer encoded for this client.
    Owned(Vec<u8>),
    /// Scope may change while the answer waits for socket space.
    Network(Vec<u8>, Permit),
    /// A subscriber's head and a shared event body.
    Shared(Arc<[u8]>, Arc<[u8]>),
}

impl Chunk {
    fn len(&self) -> usize {
        match self {
            Self::Owned(bytes) | Self::Network(bytes, _) => bytes.len(),
            Self::Shared(head, body) => head.len() + body.len(),
        }
    }

    /// The bytes from `off` on, as at most two slices.
    fn slices(&self, off: usize) -> [IoSlice<'_>; 2] {
        fn tail(bytes: &[u8], off: usize) -> &[u8] {
            bytes.get(off..).unwrap_or_default()
        }
        match self {
            Self::Owned(bytes) | Self::Network(bytes, _) => {
                [IoSlice::new(tail(bytes, off)), IoSlice::new(&[])]
            }
            Self::Shared(head, body) if off < head.len() => {
                [IoSlice::new(tail(head, off)), IoSlice::new(body)]
            }
            Self::Shared(head, body) => [
                IoSlice::new(&[]),
                IoSlice::new(tail(body, off - head.len())),
            ],
        }
    }
}

// Longer than the manual worker's ten-second budget. Losing its answer
// does not prove that the action had no effect.
const MANUAL_WAIT: Duration = Duration::from_secs(15);
const MANUAL_UNKNOWN: &str =
    "manual response outcome unknown; review the action audit before trying again";

/// What a connection is doing.
enum Mode {
    /// Answering requests.
    Requests,
    /// Streaming `events.tail`.
    Subscribed(Arc<Subscription>),
    /// Answering an alert request served by the `alerts` thread.
    Alerts(Box<AlertOp>),
    /// Waiting for the sample in flight for `observations`, at most
    /// until its deadline.
    Observe {
        id: RequestId,
        ticket: u64,
        until: Instant,
    },
    /// Waiting for the low-priority network history reader.
    Network {
        id: RequestId,
        pending: PendingHistory,
        until: Instant,
    },
    /// Waiting for the main thread's answer to a policy change.
    Policy {
        id: RequestId,
        ticket: u64,
        asked: Instant,
    },
    /// A single `respond` answer, or its deadline.
    Manual {
        id: RequestId,
        answer: Receiver<Result<RespondResult, (ErrorCode, String)>>,
        until: Instant,
    },
    /// Waiting for a `scan`, then writing its lines.
    Scan(Box<ScanOp>),
    /// Writing its last lines, then closing.
    Closing,
}

/// A store request the `alerts` thread serves in steps. The connection reads no other
/// request until its last line is buffered, so answers stay in order.
struct AlertOp {
    id: RequestId,
    /// The answer waited for; dropped once taken, or with the connection.
    pending: Option<Pending>,
    /// When `pending` was asked for: it expires [`Limits::store_timeout`]
    /// later. Writing to the client does not count.
    asked: Instant,
    /// A later `alerts.list` chunk was refused as `busy` at this time:
    /// the list waits (nothing for it is written meanwhile) and asks
    /// again at `retry_at`, until [`Limits::store_timeout`] after this.
    busy_since: Option<Instant>,
    /// When to ask again for the refused chunk.
    retry_at: Option<Instant>,
    work: AlertWork,
}

/// How long a list whose next chunk was refused as `busy` waits before it
/// asks again: a deadline of the loop, not a spin.
pub const CHUNK_RETRY: Duration = Duration::from_millis(25);

enum AlertWork {
    Allowlist,
    /// `allowlist.add` or `allowlist.remove`.
    AllowlistChange,
    Actions,
    /// `incidents.list`: the `since` asked for and the page size.
    Incidents {
        since: Option<Cursor>,
        limit: usize,
    },
    Incident,
    List(ListOp),
    /// `alerts.get`: the cited events still to write after the alert.
    Get(VecDeque<Event>),
    Ack,
    /// `alerts.tail` until it is live.
    Tail(TailOp),
}

/// The state of one `alerts.tail` until it is live: its subscriber and
/// the replay of the changes after `since` up to the live boundary.
struct TailOp {
    /// `since`, checked.
    since: Option<ChangeSeq>,
    /// The subscriber, once the `alerts` thread attached it; dropping it
    /// detaches it.
    feed: Option<AlertFeed>,
    /// Where the next replay chunk starts.
    after: ChangeSeq,
    /// Changes still to send.
    rows: VecDeque<ListedAlert>,
    /// Every change up to the boundary is read.
    done: bool,
}

/// The state of one `alerts.list` answer.
struct ListOp {
    acknowledged: Option<bool>,
    /// The last taken chunk's `next`: where the next chunk starts, and the
    /// `end` cursor.
    after: Option<ChangeSeq>,
    /// Alerts still to send.
    left: usize,
    /// The chunk being written.
    rows: VecDeque<ListedAlert>,
    /// The last chunk was not full: nothing more matched when it was read.
    exhausted: bool,
}

/// One `scan` answer: the ticket until the report arrives, then the lines
/// still to write.
struct ScanOp {
    id: RequestId,
    pending: Option<(Arc<Scanner>, u64)>,
    /// The longest the connection waits for the report.
    until: Instant,
    /// The lines still to write and the summary, once the scan finished.
    report: Option<(VecDeque<ScanFile>, ScanSummary)>,
}

impl Drop for ScanOp {
    fn drop(&mut self) {
        if let Some((scanner, ticket)) = &self.pending {
            scanner.abandon(*ticket);
        }
    }
}

/// What the loop shares with every client it serves.
struct Ctx<'a> {
    hub: &'a Arc<Hub>,
    /// The `alerts` thread; `None` without an alert store.
    alerts: Option<&'a AlertClient>,
    manual: Option<&'a Manual>,
    network: Option<&'a Network>,
    status: &'a StatusSource,
    counters: &'a Counters,
    limits: &'a Limits,
    clients: usize,
}

/// One connection.
struct Client {
    stream: UnixStream,
    peer: Peer,
    access: Access,
    splitter: LineSplitter,
    /// Complete lines may wait in the splitter: read no more until they
    /// are popped.
    lines_pending: bool,
    read_closed: bool,
    partial_since: Option<Instant>,
    last_activity: Instant,
    /// Keep stream identity with the line: the mode can change before the last byte.
    out: VecDeque<(Chunk, Option<syte_common::CheckScope>)>,
    completed_stream: Option<syte_common::CheckScope>,
    out_off: usize,
    out_bytes: usize,
    /// When the oldest unwritten byte started waiting, or the last write
    /// progress.
    write_wait_since: Instant,
    mode: Mode,
    window_start: Instant,
    window_requests: u32,
    denied: u64,
    denied_logged: Option<Instant>,
    /// The last pull did not find the subscription empty, so no wake-up
    /// is due for what it still holds: pull again once the write buffer
    /// is empty.
    more_stream: bool,
    /// The `alerts.tail` subscriber of [`Mode::Subscribed`]; detached when
    /// dropped with the connection.
    feed: Option<AlertFeed>,
    /// When the `alerts.tail` went live: its sustained overflow counts
    /// from then at the earliest ([`Client::overflowing_since`]).
    live_since: Option<Instant>,
    done: bool,
}

impl Client {
    fn new(stream: UnixStream, peer: Peer, access: Access, now: Instant) -> Self {
        Self {
            stream,
            peer,
            access,
            splitter: LineSplitter::new(REQUEST_LINE_MAX_BYTES),
            lines_pending: false,
            read_closed: false,
            partial_since: None,
            last_activity: now,
            out: VecDeque::new(),
            completed_stream: None,
            out_off: 0,
            out_bytes: 0,
            write_wait_since: now,
            mode: Mode::Requests,
            window_start: now,
            window_requests: 0,
            denied: 0,
            denied_logged: None,
            more_stream: false,
            feed: None,
            live_since: None,
            done: false,
        }
    }

    fn push(&mut self, chunk: Chunk, now: Instant) {
        self.enqueue(chunk, None, now);
    }

    fn enqueue(&mut self, chunk: Chunk, stream: Option<syte_common::CheckScope>, now: Instant) {
        if self.out.is_empty() {
            self.write_wait_since = now;
        }
        self.out_bytes += chunk.len();
        self.out.push_back((chunk, stream));
    }

    fn respond(&mut self, line: &ResponseLine, now: Instant) {
        let bytes = line.encode().or_else(|e| {
            let id = line.id.ok_or(e)?;
            error_line(
                id,
                ErrorCode::Internal,
                "the answer does not fit in one line",
            )
            .encode()
        });
        if let Ok(bytes) = bytes {
            self.push(Chunk::Owned(bytes), now);
        }
    }

    fn rate_paused(&self, now: Instant) -> bool {
        self.window_requests >= MAX_REQUESTS_PER_SECOND
            && now < self.window_start + Duration::from_secs(1)
    }

    /// Whether the loop should come back at once.
    fn busy(&self, now: Instant) -> bool {
        match &self.mode {
            Mode::Requests => {
                self.lines_pending && self.out_bytes < OUT_SOFT_MAX_BYTES && !self.rate_paused(now)
            }
            Mode::Subscribed(_) => self.more_stream && self.out.is_empty(),
            Mode::Alerts(op) => {
                op.pending.is_none() && op.retry_at.is_none() && self.out_bytes < OUT_SOFT_MAX_BYTES
            }
            Mode::Scan(op) => op.report.is_some() && self.out_bytes < OUT_SOFT_MAX_BYTES,
            Mode::Observe { .. }
            | Mode::Network { .. }
            | Mode::Policy { .. }
            | Mode::Manual { .. }
            | Mode::Closing => false,
        }
    }

    fn interest(&self) -> PollFlags {
        let mut flags = PollFlags::empty();
        let wants_input = match self.mode {
            Mode::Requests => !self.lines_pending,
            Mode::Subscribed(_) => true,
            Mode::Alerts(_)
            | Mode::Observe { .. }
            | Mode::Network { .. }
            | Mode::Policy { .. }
            | Mode::Manual { .. }
            | Mode::Scan(_)
            | Mode::Closing => false,
        };
        if wants_input && !self.read_closed {
            flags |= PollFlags::IN;
        }
        if !self.out.is_empty() {
            flags |= PollFlags::OUT;
        }
        flags
    }

    /// When the loop must look at this client again without an event.
    fn deadline(&self, hub: &Hub, limits: &Limits) -> Option<Instant> {
        let writing = (!self.out.is_empty()).then(|| self.write_wait_since + limits.write_timeout);
        match &self.mode {
            Mode::Requests => {
                let partial = self.partial_since.map(|t| t + limits.request_timeout);
                let idle = (self.out.is_empty() && !self.lines_pending)
                    .then(|| self.last_activity + limits.idle_timeout);
                let paused = (self.lines_pending
                    && self.window_requests >= MAX_REQUESTS_PER_SECOND)
                    .then(|| self.window_start + Duration::from_secs(1));
                [writing, partial, idle, paused].into_iter().flatten().min()
            }
            Mode::Subscribed(sub) => self
                .overflowing_since(hub, sub)
                .map(|since| since + limits.too_slow_after),
            Mode::Alerts(op) => {
                let store = op.pending.as_ref().map(|_| op.asked + limits.store_timeout);
                let busy = op.busy_since.map(|since| since + limits.store_timeout);
                [writing, store, op.retry_at, busy]
                    .into_iter()
                    .flatten()
                    .min()
            }
            Mode::Observe { until, .. }
            | Mode::Network { until, .. }
            | Mode::Manual { until, .. } => [writing, Some(*until)].into_iter().flatten().min(),
            Mode::Policy { asked, .. } => [writing, Some(*asked + POLICY_WAIT)]
                .into_iter()
                .flatten()
                .min(),
            Mode::Scan(op) => [writing, op.report.is_none().then_some(op.until)]
                .into_iter()
                .flatten()
                .min(),
            Mode::Closing => writing,
        }
    }

    fn service(&mut self, revents: PollFlags, ctx: &Ctx<'_>, now: Instant) {
        if ctx.network.is_some() && self.out.iter().any(|(chunk, _)| {
            matches!(chunk, Chunk::Network(_, permit) if permit.while_current(|| ()).is_none())
        }) {
            self.out.clear();
            self.done = true;
            return;
        }
        if revents.intersects(PollFlags::ERR | PollFlags::NVAL) {
            self.done = true;
            return;
        }
        // POLLHUP on a unix stream: the peer can neither send nor read any
        // more (a half-close by the peer is EOF on read, not POLLHUP). An
        // alert answer can no longer be delivered, and POLLHUP is reported
        // without being asked for, so waiting on would make the loop spin:
        // close, which drops the `Pending`.
        if revents.contains(PollFlags::HUP)
            && matches!(
                self.mode,
                Mode::Alerts(_)
                    | Mode::Observe { .. }
                    | Mode::Network { .. }
                    | Mode::Policy { .. }
                    | Mode::Manual { .. }
                    | Mode::Scan(_)
            )
        {
            self.done = true;
            return;
        }
        if revents.intersects(PollFlags::IN | PollFlags::HUP) {
            self.read(now);
        }
        for _ in 0..2 {
            self.process(ctx, now);
            self.step_alerts(ctx, now);
            self.step_observe(ctx, now);
            self.step_network(ctx, now);
            self.step_policy(ctx, now);
            self.step_manual(ctx, now);
            self.step_scan(ctx, now);
            self.pull(ctx.hub, now);
            self.flush_batch(ctx.counters, now);
            if self.done {
                return;
            }
        }
        self.check(ctx, now);
    }

    fn read(&mut self, now: Instant) {
        if self.read_closed || self.lines_pending {
            return;
        }
        let mut buf = [0u8; READ_CHUNK];
        match (&self.stream).read(&mut buf) {
            Ok(0) => self.read_closed = true,
            Ok(n) => {
                if matches!(
                    self.mode,
                    Mode::Requests
                        | Mode::Alerts(_)
                        | Mode::Observe { .. }
                        | Mode::Network { .. }
                        | Mode::Policy { .. }
                        | Mode::Manual { .. }
                        | Mode::Scan(_)
                ) {
                    self.splitter.push(buf.get(..n).unwrap_or_default());
                    self.lines_pending = true;
                    self.last_activity = now;
                    if self.splitter.has_partial() {
                        self.partial_since.get_or_insert(now);
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(_) => self.done = true,
        }
    }

    fn process(&mut self, ctx: &Ctx<'_>, now: Instant) {
        if now >= self.window_start + Duration::from_secs(1) {
            self.window_start = now;
            self.window_requests = 0;
        }
        for _ in 0..LINES_PER_TURN {
            if !matches!(self.mode, Mode::Requests)
                || !self.lines_pending
                || self.out_bytes >= OUT_SOFT_MAX_BYTES
                || self.rate_paused(now)
            {
                return;
            }
            let decoded = match self.splitter.pop() {
                None => {
                    self.lines_pending = false;
                    return;
                }
                Some(Err(error)) => Err(RequestError { id: None, error }),
                Some(Ok(line)) => RequestLine::decode(line),
            };
            self.partial_since = self.splitter.has_partial().then_some(now);
            self.last_activity = now;
            self.window_requests += 1;
            self.handle(decoded, ctx, now);
        }
    }

    fn handle(&mut self, decoded: Result<RequestLine, RequestError>, ctx: &Ctx<'_>, now: Instant) {
        let line = match decoded {
            Ok(line) => line,
            Err(error) => {
                bump(&ctx.counters.invalid);
                self.respond(&error.response(), now);
                if error.code() == ErrorCode::Malformed {
                    self.close_after_writing();
                }
                return;
            }
        };
        let ty = line.request.request_type();
        // Full access also covers the agent's own uid, even when unprivileged.
        if !self.access.allows(ty.role())
            || (ty == RequestType::Respond && (self.peer.uid != 0 || self.peer.pid == 0))
        {
            bump(&ctx.counters.denied);
            self.note_denied(ty, now);
            let message = format!(
                "permission denied: `{}` needs {}",
                ty.as_str(),
                role_text(ty.role())
            );
            self.respond(
                &error_line(line.id, ErrorCode::PermissionDenied, &message),
                now,
            );
            return;
        }
        let reply = |response| ResponseLine {
            id: Some(line.id),
            response,
        };
        match line.request {
            Request::Status(_) => {
                bump(&ctx.counters.served);
                let status =
                    ctx.status
                        .status_with_network(ctx.hub, ctx.counters, ctx.clients, ctx.network);
                self.respond(&reply(Response::Status(status)), now);
            }
            Request::RulesList(params) => {
                bump(&ctx.counters.served);
                let (generation, _, rules) = ctx.status.config.published();
                let offset = params.offset.unwrap_or_default();
                let page = rules.page(ctx.status.boot_id, generation, offset);
                self.respond(&reply(Response::Rules(page)), now);
            }
            Request::ConfigShow(_) => {
                bump(&ctx.counters.served);
                self.respond(&reply(Response::Config(ctx.status.public_config())), now);
            }
            Request::ProcessesList(_) => {
                bump(&ctx.counters.served);
                let head = LineHead::new(line.id);
                if let Some(body) = ctx.hub.processes().filter(|b| b.fits(&head)) {
                    self.push(
                        Chunk::Shared(Arc::clone(head.bytes()), Arc::clone(body.bytes())),
                        now,
                    );
                } else {
                    self.internal(line.id, "cannot encode the process list", now);
                }
            }
            Request::NetworkList(params) => self.start_network(line.id, params, ctx, now),
            Request::Observations(_) => {
                let Some(observer) = ctx.status.observer.as_deref() else {
                    self.observation(line.id, None, ctx, now);
                    return;
                };
                bump(&ctx.counters.served);
                match observer.request(now) {
                    Ticket::Ready => self.observation(line.id, observer.current(false), ctx, now),
                    Ticket::Late => self.observation(line.id, observer.current(true), ctx, now),
                    Ticket::Wait { finished, until } => {
                        self.mode = Mode::Observe {
                            id: line.id,
                            ticket: finished,
                            until,
                        };
                    }
                }
            }
            Request::EventsTail(params) => {
                bump(&ctx.counters.served);
                let sub = ctx.hub.subscribe(line.id, params.kinds);
                let ack = Subscribed {
                    boot_id: ctx.status.boot_id,
                    next_event_id: Some(sub.next_event_id()),
                    cursor: None,
                };
                self.respond(
                    &ResponseLine {
                        id: Some(line.id),
                        response: Response::Subscribed(ack),
                    },
                    now,
                );
                self.mode = Mode::Subscribed(sub);
                self.splitter = LineSplitter::new(REQUEST_LINE_MAX_BYTES);
                self.lines_pending = false;
                self.partial_since = None;
            }
            Request::AllowlistList(params) => self.start_alerts(
                line.id,
                AlertWork::Allowlist,
                ClientRequest::Allowlist(params.before),
                ctx,
                now,
            ),
            Request::ActionsList(params) => self.start_alerts(
                line.id,
                AlertWork::Actions,
                ClientRequest::Actions(params.before),
                ctx,
                now,
            ),
            Request::AlertsList(params) => self.start_list(line.id, params, ctx, now),
            Request::AllowlistAdd(params) => {
                let reason = whole(&params.reason);
                let rule = match &params.rule {
                    Some(rule) => match whole(rule) {
                        Some(rule) => Some(rule.as_bytes().to_vec()),
                        None => {
                            self.invalid(line.id, "the rule id must be UTF-8 and whole", ctx, now);
                            return;
                        }
                    },
                    None => None,
                };
                let Some(reason) = reason.filter(|r| !r.trim().is_empty()) else {
                    self.invalid(
                        line.id,
                        "a reason is required: 1 to 512 bytes of text",
                        ctx,
                        now,
                    );
                    return;
                };
                if params.value.is_truncated() || params.value.is_empty() {
                    self.invalid(line.id, "the value must be whole and not empty", ctx, now);
                    return;
                }
                let request = ClientRequest::AllowlistAdd {
                    scope: params.scope.as_str().to_owned(),
                    value: params.value.as_bytes().to_vec(),
                    rule,
                    expires: params.expires,
                    reason: reason.to_owned(),
                    by: operator(&self.peer),
                    at: alerts::health_clock().1,
                };
                self.start_alerts(line.id, AlertWork::AllowlistChange, request, ctx, now);
            }
            Request::AllowlistRemove(params) => {
                let request = ClientRequest::AllowlistRemove {
                    id: params.id,
                    by: operator(&self.peer),
                    at: alerts::health_clock().1,
                };
                self.start_alerts(line.id, AlertWork::AllowlistChange, request, ctx, now);
            }
            Request::RulesSet(params) => {
                if params.mode.is_none() && params.severity.is_none() {
                    self.invalid(line.id, "rules.set needs a mode or a severity", ctx, now);
                    return;
                }
                let Some(rule) = whole(&params.rule) else {
                    self.invalid(line.id, "the rule id must be UTF-8 and whole", ctx, now);
                    return;
                };
                let request = PolicyRequest::RulesSet {
                    rule: rule.to_owned(),
                    mode: params.mode,
                    severity: params.severity,
                    by: self.peer.uid,
                };
                self.start_policy(line.id, request, ctx, now);
            }
            Request::RulesReset(params) => {
                let Some(rule) = whole(&params.rule) else {
                    self.invalid(line.id, "the rule id must be UTF-8 and whole", ctx, now);
                    return;
                };
                let request = PolicyRequest::RulesReset {
                    rule: rule.to_owned(),
                    by: self.peer.uid,
                };
                self.start_policy(line.id, request, ctx, now);
            }
            Request::ConfigReload(_) => {
                let request = PolicyRequest::Reload { by: self.peer.uid };
                self.start_policy(line.id, request, ctx, now);
            }
            Request::Respond(params) => self.start_manual(line.id, params, ctx, now),
            Request::Scan(params) => self.start_scan(line.id, &params.path, ctx, now),
            Request::IncidentsList(params) => self.start_incidents(line.id, params, ctx, now),
            Request::IncidentsShow(params) => self.start_alerts(
                line.id,
                AlertWork::Incident,
                ClientRequest::Incident(params.incident),
                ctx,
                now,
            ),
            Request::AlertsGet(params) => self.start_alerts(
                line.id,
                AlertWork::Get(VecDeque::new()),
                ClientRequest::Get(params.alert),
                ctx,
                now,
            ),
            Request::AlertsAck(params) => {
                let mut expected = None;
                if let Some(condition) = &params.condition {
                    let Some(seq) = self.since(line.id, Some(&condition.cursor), ctx, now) else {
                        return;
                    };
                    // Another run's review: its store positions are not
                    // this run's to compare. No store request.
                    if condition.agent_boot_id != ctx.status.boot_id {
                        bump(&ctx.counters.served);
                        self.respond(&error_line(line.id, ErrorCode::Stale, STALE_AGENT), now);
                        return;
                    }
                    expected = seq;
                }
                let request = ClientRequest::Acknowledge {
                    alert: params.alert,
                    expected,
                    by: operator(&self.peer),
                    at: alerts::health_clock().1,
                };
                self.start_alerts(line.id, AlertWork::Ack, request, ctx, now);
            }
            Request::AlertsTail(params) => {
                let Some(since) = self.since(line.id, params.since.as_ref(), ctx, now) else {
                    return;
                };
                let tail = TailOp {
                    since,
                    feed: None,
                    after: ChangeSeq::new(0),
                    rows: VecDeque::new(),
                    done: false,
                };
                let request = ClientRequest::Subscribe(line.id);
                self.start_alerts(line.id, AlertWork::Tail(tail), request, ctx, now);
            }
        }
    }

    fn note_denied(&mut self, ty: RequestType, now: Instant) {
        self.denied += 1;
        let due = self
            .denied_logged
            .is_none_or(|at| now.duration_since(at) >= DENIED_LOG_INTERVAL);
        if due {
            self.denied_logged = Some(now);
            log::warn!(
                "control socket: denied `{}` to uid {} pid {} ({} denied on this connection)",
                ty.as_str(),
                self.peer.uid,
                self.peer.pid,
                self.denied
            );
        }
    }

    fn close_after_writing(&mut self) {
        self.mode = Mode::Closing;
        self.lines_pending = false;
        self.partial_since = None;
    }

    /// Moves stream items into the write buffer while the socket takes
    /// them, at most [`ITEMS_PER_TURN`]. Only an empty subscription
    /// re-arms the tap's wake-up ([`Hub::pop`]); until then
    /// `more_stream` keeps the loop coming back.
    fn pull(&mut self, hub: &Hub, now: Instant) {
        let Mode::Subscribed(sub) = &self.mode else {
            return;
        };
        let sub = Arc::clone(sub);
        self.more_stream = true;
        for _ in 0..ITEMS_PER_TURN {
            if !self.out.is_empty() {
                return;
            }
            match hub.pop(&sub) {
                Some(item) => self.push_item(&sub, item, now),
                None => {
                    self.more_stream = false;
                    return;
                }
            }
            self.flush(now);
        }
    }

    fn push_item(&mut self, sub: &Subscription, item: Item, now: Instant) {
        match item {
            Item::Event(body) => {
                let scope = if self.feed.is_some() {
                    syte_common::CheckScope::AlertStream
                } else {
                    syte_common::CheckScope::EventStream
                };
                self.enqueue(
                    Chunk::Shared(Arc::clone(sub.head().bytes()), Arc::clone(body.bytes())),
                    Some(scope),
                    now,
                );
            }
            Item::Lost(count) => self.respond(
                &ResponseLine {
                    id: Some(sub.id()),
                    response: Response::Lost(Lost { count }),
                },
                now,
            ),
        }
    }

    /// A batch carries at most one subscription's data. Read the clock once,
    /// even when `pull` flushed each item separately or a later write failed.
    fn flush_batch(&mut self, counters: &Counters, now: Instant) {
        self.flush(now);
        if let Some(scope) = self.completed_stream.take() {
            counters.successes.record(scope, alerts::boot_ns());
        }
    }

    fn flush(&mut self, now: Instant) {
        while let Some((front, _)) = self.out.front() {
            let slices = front.slices(self.out_off);
            let write = || (&self.stream).write_vectored(&slices);
            let result = match front {
                Chunk::Network(_, permit) => {
                    let Some(result) = permit.while_current(write) else {
                        // A prefix may already be on the wire. Do not finish a
                        // revoked line or append an error to that prefix.
                        self.out.clear();
                        self.done = true;
                        return;
                    };
                    result
                }
                _ => write(),
            };
            match result {
                Ok(0) => {
                    self.done = true;
                    return;
                }
                Ok(n) => {
                    self.advance(n);
                    self.write_wait_since = now;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => {
                    self.done = true;
                    return;
                }
            }
        }
    }

    fn advance(&mut self, mut written: usize) {
        while let Some((front, stream)) = self.out.front() {
            let left = front.len() - self.out_off;
            if written < left {
                self.out_off += written;
                return;
            }
            written -= left;
            self.out_bytes -= front.len();
            self.completed_stream = stream.or(self.completed_stream);
            self.out.pop_front();
            self.out_off = 0;
        }
    }

    /// Applies the deadlines and ends finished connections.
    fn check(&mut self, ctx: &Ctx<'_>, now: Instant) {
        let limits = ctx.limits;
        let write_stalled =
            !self.out.is_empty() && now >= self.write_wait_since + limits.write_timeout;
        match &self.mode {
            Mode::Requests => {
                if write_stalled {
                    self.time_out(ctx, "answers not read");
                } else if self.read_closed && self.out.is_empty() && !self.lines_pending {
                    self.done = true;
                } else if self
                    .partial_since
                    .is_some_and(|since| now >= since + limits.request_timeout)
                {
                    self.time_out(ctx, "request line not finished");
                } else if self.out.is_empty()
                    && !self.lines_pending
                    && now >= self.last_activity + limits.idle_timeout
                {
                    self.time_out(ctx, "idle");
                }
            }
            Mode::Subscribed(sub) => {
                if self.read_closed {
                    self.done = true;
                } else if self
                    .overflowing_since(ctx.hub, sub)
                    .is_some_and(|since| now >= since + limits.too_slow_after)
                {
                    let sub = Arc::clone(sub);
                    ctx.hub.unsubscribe(&sub);
                    bump(&ctx.counters.too_slow);
                    log::info!(
                        "control socket: dropped a subscriber that read too slowly (uid {} pid {})",
                        self.peer.uid,
                        self.peer.pid
                    );
                    self.respond(&end_line(sub.id(), EndReason::TooSlow), now);
                    self.close_after_writing();
                    self.flush_batch(ctx.counters, now);
                }
            }
            Mode::Alerts(op) => {
                let id = op.id;
                let ack = matches!(op.work, AlertWork::Ack);
                let expired = (op.pending.is_some() && now >= op.asked + limits.store_timeout)
                    || op
                        .busy_since
                        .is_some_and(|since| now >= since + limits.store_timeout);
                if write_stalled {
                    self.time_out(ctx, "answers not read");
                } else if expired {
                    self.store_timed_out(id, ack, ctx, now);
                }
            }
            Mode::Observe { .. }
            | Mode::Network { .. }
            | Mode::Policy { .. }
            | Mode::Manual { .. }
            | Mode::Scan(_) => {
                if write_stalled {
                    self.time_out(ctx, "answers not read");
                }
            }
            Mode::Closing => {
                if self.out.is_empty() {
                    self.done = true;
                } else if write_stalled {
                    self.time_out(ctx, "last lines not read");
                }
            }
        }
    }

    fn time_out(&mut self, ctx: &Ctx<'_>, why: &str) {
        bump(&ctx.counters.timeouts);
        log::debug!(
            "control socket: closed the connection of uid {} pid {}: {why}",
            self.peer.uid,
            self.peer.pid
        );
        self.done = true;
    }

    /// At shutdown: a subscriber gets what is buffered and `end` with
    /// reason `shutdown`, an alert answer is cut short with the same `end`
    /// after its lines so far (its `Pending` is dropped). Pending single-line
    /// reads are dropped without `end`; then the connection only writes.
    fn shut_down(&mut self, hub: &Hub, now: Instant) {
        match std::mem::replace(&mut self.mode, Mode::Closing) {
            Mode::Subscribed(sub) => {
                for item in hub.take_all(&sub) {
                    self.push_item(&sub, item, now);
                }
                self.respond(&end_line(sub.id(), EndReason::Shutdown), now);
            }
            Mode::Alerts(op) => match op.work {
                AlertWork::Allowlist
                | AlertWork::AllowlistChange
                | AlertWork::Actions
                | AlertWork::Incidents { .. }
                | AlertWork::Incident => {}
                AlertWork::List(_) | AlertWork::Get(_) | AlertWork::Ack | AlertWork::Tail(_) => {
                    self.respond(&end_line(op.id, EndReason::Shutdown), now);
                }
            },
            Mode::Manual { id, .. } => {
                self.respond(&error_line(id, ErrorCode::Unavailable, MANUAL_UNKNOWN), now);
            }
            Mode::Scan(op) => self.respond(&end_line(op.id, EndReason::Shutdown), now),
            Mode::Observe { .. }
            | Mode::Network { .. }
            | Mode::Policy { .. }
            | Mode::Requests
            | Mode::Closing => {}
        }
        self.lines_pending = false;
    }

    /// Since when `sub`'s buffer has been full for this connection. An
    /// `alerts.tail` buffer can fill while its replay is written, so its
    /// overflow counts from going live at the earliest; the buffered
    /// changes and the `lost` count stay as they are.
    fn overflowing_since(&self, hub: &Hub, sub: &Subscription) -> Option<Instant> {
        let since = hub.overflowing_since(sub)?;
        Some(self.live_since.map_or(since, |live| since.max(live)))
    }

    /// Frees what the connection holds in the hub.
    fn release(&mut self, hub: &Hub) {
        if let Mode::Subscribed(sub) = std::mem::replace(&mut self.mode, Mode::Closing) {
            hub.unsubscribe(&sub);
        }
    }
}

/// Policy changes (module docs).
impl Client {
    fn invalid(&mut self, id: RequestId, message: &str, ctx: &Ctx<'_>, now: Instant) {
        bump(&ctx.counters.invalid);
        self.respond(&error_line(id, ErrorCode::InvalidRequest, message), now);
    }

    /// Puts `request` on the policy desk and waits in [`Mode::Policy`].
    fn start_policy(&mut self, id: RequestId, request: PolicyRequest, ctx: &Ctx<'_>, now: Instant) {
        let Some(desk) = ctx.status.policy.as_deref() else {
            bump(&ctx.counters.unavailable);
            let message = "policy changes are not available in this agent";
            self.respond(&error_line(id, ErrorCode::Unavailable, message), now);
            return;
        };
        let Some(ticket) = desk.submit(request) else {
            let message = "another policy change is in progress; try again";
            self.respond(&error_line(id, ErrorCode::Busy, message), now);
            return;
        };
        bump(&ctx.counters.served);
        self.mode = Mode::Policy {
            id,
            ticket,
            asked: now,
        };
    }

    /// Answers the waiting policy change once the main thread did, or
    /// after [`POLICY_WAIT`] with `busy` (outcome unknown).
    fn step_policy(&mut self, ctx: &Ctx<'_>, now: Instant) {
        let Mode::Policy { id, ticket, asked } = self.mode else {
            return;
        };
        let Some(desk) = ctx.status.policy.as_deref() else {
            return;
        };
        let answer: Option<PolicyAnswer> = desk.answer(ticket);
        let line = match answer {
            Some(Ok(changed)) => ResponseLine {
                id: Some(id),
                response: Response::Policy(changed),
            },
            Some(Err((code, message))) => {
                if code == ErrorCode::InvalidRequest {
                    bump(&ctx.counters.invalid);
                }
                error_line(id, code, &message)
            }
            None if now >= asked + POLICY_WAIT => {
                desk.abandon(ticket);
                error_line(
                    id,
                    ErrorCode::Busy,
                    "the policy change did not finish in time: whether it was applied is                      unknown; check rules list and config show before trying again",
                )
            }
            None => return,
        };
        self.mode = Mode::Requests;
        self.respond(&line, now);
    }
}

/// `respond` (module docs).
impl Client {
    fn start_manual(&mut self, id: RequestId, params: RespondParams, ctx: &Ctx<'_>, now: Instant) {
        let Some(manual) = ctx.manual else {
            bump(&ctx.counters.unavailable);
            let message = "manual response is not available in this agent";
            self.respond(&error_line(id, ErrorCode::Unavailable, message), now);
            return;
        };
        let Some(answer) =
            manual
                .connected(&self.stream)
                .request(params, self.peer.uid, self.peer.pid)
        else {
            let message = "another manual response is in progress";
            self.respond(&error_line(id, ErrorCode::Busy, message), now);
            return;
        };
        bump(&ctx.counters.served);
        self.mode = Mode::Manual {
            id,
            answer,
            until: now + MANUAL_WAIT,
        };
    }

    fn step_manual(&mut self, ctx: &Ctx<'_>, now: Instant) {
        let Mode::Manual { id, answer, until } = &self.mode else {
            return;
        };
        let id = *id;
        let line = if now >= *until {
            error_line(id, ErrorCode::Busy, MANUAL_UNKNOWN)
        } else {
            match answer.try_recv() {
                Ok(Ok(result)) => ResponseLine {
                    id: Some(id),
                    response: Response::Respond(result),
                },
                Ok(Err((code, message))) => {
                    if code == ErrorCode::InvalidRequest {
                        bump(&ctx.counters.invalid);
                    }
                    error_line(id, code, &message)
                }
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => {
                    bump(&ctx.counters.unavailable);
                    error_line(id, ErrorCode::Unavailable, MANUAL_UNKNOWN)
                }
            }
        };
        self.mode = Mode::Requests;
        self.respond(&line, now);
    }
}

/// `scan` (module docs).
impl Client {
    /// Checks the path and starts the scan, waiting in [`Mode::Scan`].
    fn start_scan(&mut self, id: RequestId, path: &PathText, ctx: &Ctx<'_>, now: Instant) {
        let Some(scanner) = ctx.status.scanner.as_ref() else {
            bump(&ctx.counters.unavailable);
            let message = "scans are not available in this agent";
            self.respond(&error_line(id, ErrorCode::Unavailable, message), now);
            return;
        };
        let bytes = path.as_bytes();
        if path.is_truncated() || bytes.first() != Some(&b'/') || bytes.contains(&0) {
            let message = "the path must be absolute, whole and without a NUL byte";
            self.invalid(id, message, ctx, now);
            return;
        }
        let Some(ticket) = scanner.request(PathBuf::from(OsStr::from_bytes(bytes))) else {
            let message = "another scan is in progress; try again when it is done";
            self.respond(&error_line(id, ErrorCode::Busy, message), now);
            return;
        };
        bump(&ctx.counters.served);
        let until = now + scanner.bounds().total_timeout + ANSWER_GRACE;
        self.mode = Mode::Scan(Box::new(ScanOp {
            id,
            pending: Some((Arc::clone(scanner), ticket)),
            until,
            report: None,
        }));
    }

    /// Takes the report once the scan finished, then writes its lines
    /// while the buffer is below [`OUT_SOFT_MAX_BYTES`].
    fn step_scan(&mut self, ctx: &Ctx<'_>, now: Instant) {
        let Mode::Scan(op) = &mut self.mode else {
            return;
        };
        let id = op.id;
        if let Some((scanner, ticket)) = &op.pending {
            let Some(answer) = scanner.take(*ticket) else {
                if now >= op.until {
                    self.mode = Mode::Requests;
                    let message = "the scan did not finish in time; try again when it is done";
                    self.respond(&error_line(id, ErrorCode::Busy, message), now);
                }
                return;
            };
            op.pending = None;
            match answer {
                Ok(report) => op.report = Some((report.files.into(), report.summary)),
                Err((code, message)) => {
                    if code == ErrorCode::InvalidRequest {
                        bump(&ctx.counters.invalid);
                    }
                    self.mode = Mode::Requests;
                    self.respond(&error_line(id, code, &message), now);
                    return;
                }
            }
        }
        while self.out_bytes < OUT_SOFT_MAX_BYTES {
            let Mode::Scan(op) = &mut self.mode else {
                return;
            };
            let Some((files, summary)) = &mut op.report else {
                return;
            };
            let response = match files.pop_front() {
                Some(file) => Response::ScanFile(Box::new(file)),
                None => Response::Scan(Box::new(summary.clone())),
            };
            let last = matches!(response, Response::Scan(_));
            self.respond(
                &ResponseLine {
                    id: Some(id),
                    response,
                },
                now,
            );
            if last {
                self.mode = Mode::Requests;
                self.respond(&end_line(id, EndReason::Complete), now);
                return;
            }
        }
    }
}

/// `observations` (module docs).
impl Client {
    /// Answers the waiting `observations` once its refresh finished or
    /// its deadline passed.
    fn step_observe(&mut self, ctx: &Ctx<'_>, now: Instant) {
        let Mode::Observe { id, ticket, until } = self.mode else {
            return;
        };
        let Some(observer) = ctx.status.observer.as_deref() else {
            return;
        };
        let finished = observer.finished_since(ticket);
        if !finished && now < until {
            return;
        }
        self.mode = Mode::Requests;
        self.observation(id, observer.current(!finished), ctx, now);
    }

    fn observation(
        &mut self,
        id: RequestId,
        sample: Option<syte_common::ObservationSample>,
        ctx: &Ctx<'_>,
        now: Instant,
    ) {
        match sample {
            Some(sample) => self.respond(
                &ResponseLine {
                    id: Some(id),
                    response: Response::Observations(Box::new(sample)),
                },
                now,
            ),
            None => {
                bump(&ctx.counters.unavailable);
                self.respond(
                    &error_line(id, ErrorCode::Unavailable, OBSERVATIONS_UNAVAILABLE),
                    now,
                );
            }
        }
    }
}

/// Alert requests (module docs).
impl Client {
    /// Sends `request` to the `alerts` thread and waits for its answer
    /// in [`Mode::Alerts`]; `unavailable` without an alert store.
    fn start_alerts(
        &mut self,
        id: RequestId,
        work: AlertWork,
        request: ClientRequest,
        ctx: &Ctx<'_>,
        now: Instant,
    ) {
        let Some(client) = ctx.alerts else {
            bump(&ctx.counters.unavailable);
            self.respond(
                &error_line(id, ErrorCode::Unavailable, STORE_UNAVAILABLE),
                now,
            );
            return;
        };
        match client.request(request) {
            Ok(pending) => {
                bump(&ctx.counters.served);
                self.mode = Mode::Alerts(Box::new(AlertOp {
                    id,
                    pending: Some(pending),
                    asked: now,
                    busy_since: None,
                    retry_at: None,
                    work,
                }));
            }
            Err(refused) => self.refused(id, refused, ctx, now),
        }
    }

    /// The change position of `since`; `None`, with `invalid_request`
    /// answered, for a cursor this agent did not make.
    fn since(
        &mut self,
        id: RequestId,
        since: Option<&Cursor>,
        ctx: &Ctx<'_>,
        now: Instant,
    ) -> Option<Option<ChangeSeq>> {
        let Some(cursor) = since else {
            return Some(None);
        };
        let seq = change_seq(cursor);
        if seq.is_none() {
            bump(&ctx.counters.invalid);
            self.respond(
                &error_line(
                    id,
                    ErrorCode::InvalidRequest,
                    "unknown cursor: pass back a cursor this agent sent",
                ),
                now,
            );
            return None;
        }
        Some(seq)
    }

    fn start_list(&mut self, id: RequestId, params: AlertsListParams, ctx: &Ctx<'_>, now: Instant) {
        let Some(after) = self.since(id, params.since.as_ref(), ctx, now) else {
            return;
        };
        let left = params.limit.map_or(PAGE_MAX_ITEMS, PageSize::get);
        let left = usize::try_from(left).unwrap_or(usize::MAX);
        let request = ClientRequest::List {
            after,
            acknowledged: params.acknowledged,
            limit: left.min(LIST_CHUNK_ROWS),
        };
        let list = ListOp {
            acknowledged: params.acknowledged,
            after,
            left,
            rows: VecDeque::new(),
            exhausted: false,
        };
        self.start_alerts(id, AlertWork::List(list), request, ctx, now);
    }

    fn start_incidents(
        &mut self,
        id: RequestId,
        params: IncidentsListParams,
        ctx: &Ctx<'_>,
        now: Instant,
    ) {
        let Some(after) = self.since(id, params.since.as_ref(), ctx, now) else {
            return;
        };
        let limit = params.limit.map_or(INCIDENTS_PAGE_SIZE, |l| {
            usize::try_from(l.get()).unwrap_or(usize::MAX)
        });
        let limit = limit.min(INCIDENTS_PAGE_SIZE);
        let work = AlertWork::Incidents {
            since: params.since,
            limit,
        };
        let request = ClientRequest::Incidents { after, limit };
        self.start_alerts(id, work, request, ctx, now);
    }

    /// The answer to a request the `alerts` thread did not take or did
    /// not answer.
    fn refused(&mut self, id: RequestId, refused: Refused, ctx: &Ctx<'_>, now: Instant) {
        let (code, message) = match refused {
            Refused::Busy => (
                ErrorCode::Busy,
                "the alert store has too many requests; try again",
            ),
            Refused::Stopped => {
                bump(&ctx.counters.unavailable);
                (ErrorCode::Unavailable, STORE_UNAVAILABLE)
            }
        };
        self.respond(&error_line(id, code, message), now);
    }

    /// The `alerts` thread did not answer in time: `busy`, after any lines
    /// already buffered, then the connection closes and the answer place
    /// is given back (dropping the `Pending`). Nothing is retried; for an
    /// acknowledgement the outcome is unknown and said so.
    fn store_timed_out(&mut self, id: RequestId, ack: bool, ctx: &Ctx<'_>, now: Instant) {
        bump(&ctx.counters.store_timeouts);
        log::warn!(
            "control socket: the alert store did not answer request {id} of uid {} pid {} \
             within {:?}; connection closed",
            self.peer.uid,
            self.peer.pid,
            ctx.limits.store_timeout
        );
        let message = if ack {
            "the alert store did not answer in time: whether the alert is acknowledged is \
             unknown, and a repeat may have reopened it since; look at it with alerts.get \
             (ctl alerts show) and review its state and history before deciding"
        } else {
            "the alert store did not answer in time; try again"
        };
        self.respond(&error_line(id, ErrorCode::Busy, message), now);
        self.close_after_writing();
    }

    fn internal(&mut self, id: RequestId, message: &str, now: Instant) {
        self.respond(&error_line(id, ErrorCode::Internal, message), now);
    }

    /// Buffers `line`; if it does not fit in one line, the request's
    /// `internal` error instead, and `false`: the answer ends there.
    fn emit(
        &mut self,
        line: &ResponseLine,
        stream: Option<syte_common::CheckScope>,
        now: Instant,
    ) -> bool {
        match line.encode() {
            Ok(bytes) => {
                self.enqueue(Chunk::Owned(bytes), stream, now);
                true
            }
            Err(_) => {
                if let Some(id) = line.id {
                    self.internal(id, "the answer does not fit in one line", now);
                }
                false
            }
        }
    }

    fn emit_item(
        &mut self,
        id: RequestId,
        item: Result<AlertItem, ParseError>,
        stream: Option<syte_common::CheckScope>,
        now: Instant,
    ) -> bool {
        match item {
            Ok(item) => self.emit(
                &ResponseLine {
                    id: Some(id),
                    response: Response::Alert(Box::new(item)),
                },
                stream,
                now,
            ),
            Err(_) => {
                self.internal(id, "the alert's change position has no cursor", now);
                false
            }
        }
    }

    /// Moves the alert request on: takes its answer if it is there,
    /// writes what fits, asks for the next chunk.
    fn step_alerts(&mut self, ctx: &Ctx<'_>, now: Instant) {
        if !matches!(self.mode, Mode::Alerts(_)) {
            return;
        }
        let Mode::Alerts(op) = std::mem::replace(&mut self.mode, Mode::Requests) else {
            return;
        };
        if let Some(op) = self.advance_alerts(op, ctx, now) {
            self.mode = Mode::Alerts(op);
        }
    }

    /// One step of `op`; `None` once its last line is buffered.
    fn advance_alerts(
        &mut self,
        mut op: Box<AlertOp>,
        ctx: &Ctx<'_>,
        now: Instant,
    ) -> Option<Box<AlertOp>> {
        let id = op.id;
        if op.retry_at.is_some_and(|at| now < at) {
            return Some(op);
        }
        op.retry_at = None;
        if let Some(pending) = op.pending.take() {
            let Some(answer) = pending.try_take() else {
                op.pending = Some(pending);
                return Some(op);
            };
            // Gives back its answer place at once.
            drop(pending);
            let answer = match answer {
                Ok(answer) => answer,
                Err(refused) => {
                    self.refused(id, refused, ctx, now);
                    return None;
                }
            };
            if !self.take_answer(&mut op, answer, ctx, now) {
                return None;
            }
        }
        match &mut op.work {
            AlertWork::List(list) => {
                while self.out_bytes < OUT_SOFT_MAX_BYTES {
                    let Some(ListedAlert { alert, reopened }) = list.rows.pop_front() else {
                        break;
                    };
                    list.left = list.left.saturating_sub(1);
                    let item = alert_item(alert, reopened, AlertHistory::default());
                    if !self.emit_item(id, item, None, now) {
                        return None;
                    }
                }
                if !list.rows.is_empty() || self.out_bytes >= OUT_SOFT_MAX_BYTES {
                    return Some(op);
                }
                if list.left == 0 || list.exhausted {
                    let Ok(cursor) = list.after.map(change_cursor).transpose() else {
                        self.internal(id, "the alert's change position has no cursor", now);
                        return None;
                    };
                    self.respond(
                        &ResponseLine {
                            id: Some(id),
                            response: Response::End(End {
                                reason: EndReason::Complete,
                                cursor,
                            }),
                        },
                        now,
                    );
                    return None;
                }
                let request = ClientRequest::List {
                    after: list.after,
                    acknowledged: list.acknowledged,
                    limit: list.left.min(LIST_CHUNK_ROWS),
                };
                self.ask_next(op, request, ctx, now)
            }
            AlertWork::Tail(tail) => {
                while self.out_bytes < OUT_SOFT_MAX_BYTES {
                    let Some(ListedAlert { alert, reopened }) = tail.rows.pop_front() else {
                        break;
                    };
                    let item = alert_item(alert, reopened, AlertHistory::default());
                    let stream = Some(syte_common::CheckScope::AlertStream);
                    if !self.emit_item(id, item, stream, now) {
                        return None;
                    }
                }
                if !tail.rows.is_empty() || self.out_bytes >= OUT_SOFT_MAX_BYTES {
                    return Some(op);
                }
                if tail.done {
                    let Some(feed) = tail.feed.take() else {
                        self.internal(id, "the alert subscriber is not attached", now);
                        return None;
                    };
                    self.go_live(feed, now);
                    return None;
                }
                let request = ClientRequest::List {
                    after: Some(tail.after),
                    acknowledged: None,
                    limit: LIST_CHUNK_ROWS,
                };
                self.ask_next(op, request, ctx, now)
            }
            AlertWork::Get(events) => {
                while self.out_bytes < OUT_SOFT_MAX_BYTES {
                    let Some(event) = events.pop_front() else {
                        self.respond(&end_line(id, EndReason::Complete), now);
                        return None;
                    };
                    let line = ResponseLine {
                        id: Some(id),
                        response: Response::Event(Box::new(event)),
                    };
                    if !self.emit(&line, None, now) {
                        return None;
                    }
                }
                Some(op)
            }
            // Answered in full by `take_answer`.
            AlertWork::Ack
            | AlertWork::Allowlist
            | AlertWork::AllowlistChange
            | AlertWork::Actions
            | AlertWork::Incidents { .. }
            | AlertWork::Incident => None,
        }
    }

    /// Asks the `alerts` thread for the next chunk of a list or a replay.
    fn ask_next(
        &mut self,
        mut op: Box<AlertOp>,
        request: ClientRequest,
        ctx: &Ctx<'_>,
        now: Instant,
    ) -> Option<Box<AlertOp>> {
        let id = op.id;
        let Some(client) = ctx.alerts else {
            self.refused(id, Refused::Stopped, ctx, now);
            return None;
        };
        match client.request(request) {
            Ok(pending) => {
                op.pending = Some(pending);
                op.asked = now;
                op.busy_since = None;
                Some(op)
            }
            // Lines were sent already: wait for room instead of ending a
            // partial answer; `check` ends it with `busy` if the room does
            // not come in time. Only chunks: nothing is written meanwhile
            // and nothing repeats.
            Err(Refused::Busy) => {
                op.busy_since.get_or_insert(now);
                op.retry_at = Some(now + CHUNK_RETRY);
                Some(op)
            }
            Err(refused) => {
                self.refused(id, refused, ctx, now);
                None
            }
        }
    }

    /// The replay of `alerts.tail` is sent: from now on the connection
    /// streams the subscriber's buffer, and lines the client sends are
    /// discarded. `more_stream` makes the loop pull at once: changes
    /// buffered during the replay woke it before.
    fn go_live(&mut self, feed: AlertFeed, now: Instant) {
        self.mode = Mode::Subscribed(Arc::clone(&feed.sub));
        self.feed = Some(feed);
        self.live_since = Some(now);
        self.splitter = LineSplitter::new(REQUEST_LINE_MAX_BYTES);
        self.lines_pending = false;
        self.partial_since = None;
        self.more_stream = true;
    }

    fn records(&mut self, id: RequestId, response: Result<Response, ParseError>, now: Instant) {
        match response {
            Ok(response) => self.respond(
                &ResponseLine {
                    id: Some(id),
                    response,
                },
                now,
            ),
            Err(_) => self.internal(id, "the stored records cannot be shown", now),
        }
    }

    /// Applies the `alerts` thread's answer to `op`; `false` once the
    /// answer is complete or failed.
    fn take_answer(
        &mut self,
        op: &mut AlertOp,
        answer: ClientAnswer,
        ctx: &Ctx<'_>,
        now: Instant,
    ) -> bool {
        let id = op.id;
        let removed = matches!(answer, ClientAnswer::AllowlistRemove(_));
        match (answer, &mut op.work) {
            (ClientAnswer::Subscribe(Ok(Some(feed))), AlertWork::Tail(tail))
                if tail.feed.is_none() =>
            {
                // Past the last committed change: not a position of this
                // store (another one, or one reset since). Refused before
                // `subscribed`; dropping the feed detaches the subscriber.
                if tail.since.is_some_and(|since| since > feed.live_after) {
                    bump(&ctx.counters.invalid);
                    self.respond(
                        &error_line(id, ErrorCode::InvalidRequest, FUTURE_CURSOR),
                        now,
                    );
                    return false;
                }
                let Ok(cursor) = change_cursor(feed.live_after) else {
                    self.internal(id, "the alert's change position has no cursor", now);
                    return false;
                };
                let ack = Subscribed {
                    boot_id: ctx.status.boot_id,
                    next_event_id: None,
                    cursor: Some(cursor),
                };
                self.respond(
                    &ResponseLine {
                        id: Some(id),
                        response: Response::Subscribed(ack),
                    },
                    now,
                );
                tail.after = tail.since.unwrap_or(feed.live_after);
                tail.done = tail.after >= feed.live_after;
                tail.feed = Some(feed);
                true
            }
            (ClientAnswer::Subscribe(Ok(None)), AlertWork::Tail(_)) => {
                bump(&ctx.counters.unavailable);
                self.respond(
                    &error_line(id, ErrorCode::Unavailable, FEED_UNAVAILABLE),
                    now,
                );
                false
            }
            (ClientAnswer::List(Ok(page)), AlertWork::Tail(tail)) => {
                let Some(live_after) = tail.feed.as_ref().map(|feed| feed.live_after) else {
                    self.internal(id, "the alert store answered another request", now);
                    return false;
                };
                if !page.exhausted && (page.next <= tail.after || page.alerts.is_empty()) {
                    self.internal(id, "the alert replay did not advance", now);
                    return false;
                }
                if page.alerts.len() > LIST_CHUNK_ROWS {
                    self.internal(id, "the alert store sent more alerts than asked for", now);
                    return false;
                }
                let mut rows = page.alerts;
                // Changed again after the boundary: the subscriber's buffer
                // holds that change or counts it lost.
                if let Some(past) = rows.iter().position(|row| row.alert.changed > live_after) {
                    rows.truncate(past);
                    tail.done = true;
                }
                tail.done |= page.exhausted || page.next >= live_after;
                tail.after = page.next;
                tail.rows = rows.into();
                true
            }
            (ClientAnswer::Allowlist(Ok(mut rows)), AlertWork::Allowlist) => {
                let next_before = trim_page(&mut rows, ALLOWLIST_PAGE_SIZE, |row| row.id.get());
                let entries = rows.into_iter().map(|row| allowlist_row(row, self.access));
                let response = entries.collect::<Result<_, _>>().map(|entries| {
                    Response::Allowlist(AllowlistPage {
                        boot_id: ctx.status.boot_id,
                        next_before,
                        entries,
                    })
                });
                self.records(id, response, now);
                false
            }
            (ClientAnswer::Actions(Ok(mut rows)), AlertWork::Actions) => {
                let next_before = trim_page(&mut rows, ACTIONS_PAGE_SIZE, |row| row.seq);
                let actions = rows.into_iter().map(action_row).collect::<Result<_, _>>();
                let response = actions.map(|actions| {
                    Response::Actions(ActionsPage {
                        boot_id: ctx.status.boot_id,
                        next_before,
                        actions,
                    })
                });
                self.records(id, response, now);
                false
            }
            (ClientAnswer::List(Ok(page)), AlertWork::List(list)) => {
                let advanced = list.after.is_none_or(|after| page.next > after);
                if !page.exhausted && (!advanced || page.alerts.is_empty()) {
                    self.internal(id, "the alert list did not advance", now);
                    return false;
                }
                if page.alerts.len() > list.left {
                    self.internal(id, "the alert store sent more alerts than asked for", now);
                    return false;
                }
                list.after = Some(page.next);
                list.exhausted = page.exhausted;
                list.rows = page.alerts.into();
                true
            }
            (ClientAnswer::Get(Ok(Some(state))), AlertWork::Get(events)) => {
                let records: Option<Vec<AlertAudit>> = state.history.iter().map(audit).collect();
                let history = records
                    .and_then(|records| AlertHistory::latest(records, state.history_truncated));
                let Some(history) = history else {
                    self.internal(id, "the alert's audit records cannot be shown", now);
                    return false;
                };
                let state = *state;
                *events = state.events.into();
                let item = alert_item(state.alert, state.reopened, history);
                self.emit_item(id, item, None, now)
            }
            (ClientAnswer::Acknowledge(Ok(Some(done))), AlertWork::Ack) => {
                let done = *done;
                if done.now {
                    log::info!(
                        "control socket: alert {} acknowledged by uid {}",
                        done.state.alert.event.key(),
                        self.peer.uid
                    );
                }
                let state = done.state;
                let item = alert_item(state.alert, state.reopened, AlertHistory::default());
                if self.emit_item(id, item, None, now) {
                    self.respond(&end_line(id, EndReason::Complete), now);
                }
                false
            }
            (ClientAnswer::Stale, AlertWork::Ack) => {
                self.respond(&error_line(id, ErrorCode::Stale, STALE_REVISION), now);
                false
            }
            (ClientAnswer::Incidents(Ok(rows)), AlertWork::Incidents { since, limit }) => {
                if rows.len() > *limit {
                    self.internal(
                        id,
                        "the alert store sent more incidents than asked for",
                        now,
                    );
                    return false;
                }
                let more = rows.len() == *limit;
                let incidents = rows.iter().map(incident_row).collect::<Result<Vec<_>, _>>();
                let response = incidents.map(|incidents| {
                    let cursor = incidents.last().map(|r| r.cursor.clone());
                    Response::Incidents(IncidentsPage {
                        boot_id: ctx.status.boot_id,
                        cursor: cursor.or_else(|| since.take()),
                        more,
                        incidents: List::from_items(incidents),
                    })
                });
                self.records(id, response, now);
                false
            }
            (ClientAnswer::Incident(Ok(Some(stored))), AlertWork::Incident) => {
                let response = incident_row(&stored).map(|incident| {
                    Response::Incident(Box::new(IncidentDetail {
                        boot_id: ctx.status.boot_id,
                        incident,
                        alerts: List::from_items(stored.alerts),
                    }))
                });
                self.records(id, response, now);
                false
            }
            (ClientAnswer::AllowlistAdd(Ok(Err(why))), AlertWork::AllowlistChange) => {
                bump(&ctx.counters.invalid);
                self.respond(&error_line(id, ErrorCode::InvalidRequest, &why), now);
                false
            }
            (
                ClientAnswer::AllowlistAdd(Ok(Ok(entry)))
                | ClientAnswer::AllowlistRemove(Ok(Some(entry))),
                AlertWork::AllowlistChange,
            ) => {
                let response = allowlist_row(*entry, self.access).map(|entry| {
                    Response::AllowlistChanged(Box::new(AllowlistChanged {
                        boot_id: ctx.status.boot_id,
                        removed,
                        entry,
                    }))
                });
                self.records(id, response, now);
                false
            }
            (ClientAnswer::AllowlistRemove(Ok(None)), _) => {
                self.respond(
                    &error_line(id, ErrorCode::NotFound, "no allowlist entry has this id"),
                    now,
                );
                false
            }
            (ClientAnswer::Incident(Ok(None)), _) => {
                self.respond(
                    &error_line(
                        id,
                        ErrorCode::NotFound,
                        "no incident with this id is stored",
                    ),
                    now,
                );
                false
            }
            (ClientAnswer::Get(Ok(None)) | ClientAnswer::Acknowledge(Ok(None)), _) => {
                self.respond(
                    &error_line(id, ErrorCode::NotFound, "no alert with this key is stored"),
                    now,
                );
                false
            }
            (
                ClientAnswer::List(Err(e))
                | ClientAnswer::Allowlist(Err(e))
                | ClientAnswer::Actions(Err(e))
                | ClientAnswer::Get(Err(e))
                | ClientAnswer::Acknowledge(Err(e))
                | ClientAnswer::Subscribe(Err(e))
                | ClientAnswer::Incidents(Err(e))
                | ClientAnswer::Incident(Err(e))
                | ClientAnswer::AllowlistAdd(Err(e))
                | ClientAnswer::AllowlistRemove(Err(e)),
                _,
            ) => {
                log::error!("control socket: alert request failed: {e}");
                self.internal(id, "the alert store failed; see the agent's log", now);
                false
            }
            _ => {
                self.internal(id, "the alert store answered another request", now);
                false
            }
        }
    }
}

/// A text from a request as UTF-8, or `None` if it is not or was cut.
fn whole<const N: usize>(text: &Text<N>) -> Option<&str> {
    text.as_str().filter(|_| !text.is_truncated())
}

/// Discard the lookahead row. Resume strictly before the last visible row.
fn trim_page<T>(rows: &mut Vec<T>, size: usize, key: impl FnOnce(&T) -> u64) -> Option<u64> {
    if rows.len() <= size {
        return None;
    }
    rows.truncate(size);
    rows.last().map(key)
}

fn allowlist_row(
    mut row: StoredAllowlistEntry,
    access: Access,
) -> Result<AllowlistRow, ParseError> {
    let reason = if access.is_privileged() {
        MessageText::from(row.reason.as_str())
    } else {
        row.added_by.name = None;
        MessageText::from("[redacted]")
    };
    Ok(AllowlistRow {
        id: row.id.get(),
        scope: Ident::new(&row.scope)?,
        value: Text::from_bytes(&row.value),
        rule: row.rule.as_deref().map(NameText::from_bytes),
        expires: row.expires,
        added: row.added,
        added_by: row.added_by,
        reason,
    })
}

/// An incident as the protocol shows it, with its alert count only.
fn incident_row(stored: &StoredIncident) -> Result<IncidentRow, ParseError> {
    let incident = &stored.incident;
    let closed = match &incident.closed {
        Some(close) => Some(IncidentClosed {
            at: close.at,
            reason: Ident::new(&close.reason)?,
        }),
        None => None,
    };
    Ok(IncidentRow {
        id: incident.id,
        cursor: change_cursor(stored.changed)?,
        severity: incident.severity,
        first_seen: incident.first_seen,
        last_seen: incident.last_seen,
        root: incident.root,
        session: incident.session,
        closed,
        alert_count: u64::try_from(stored.alerts.len()).unwrap_or(u64::MAX),
    })
}

fn action_row(row: ActionAuditRecord) -> Result<ActionRow, ParseError> {
    let manual_name;
    let (name, alert, entry) = match row.action {
        AuditedAction::Acknowledge(key) => ("alert.acknowledge", Some(key), None),
        AuditedAction::Reopen(key) => ("alert.reopen", Some(key), None),
        AuditedAction::AllowlistAdd(entry) => ("allowlist.add", None, Some(entry)),
        AuditedAction::AllowlistRemove(entry) => ("allowlist.remove", None, Some(entry)),
        AuditedAction::AllowlistExpire(entry) => ("allowlist.expire", None, Some(entry)),
        AuditedAction::Response { kind, alert } => (kind.as_str(), alert, None),
        AuditedAction::Manual { action, alert } => {
            manual_name = format!("manual.{}", action.as_str());
            (manual_name.as_str(), Some(alert), None)
        }
    };
    let allowlist = match entry {
        Some(entry) => Some(ActionAllowlist {
            id: entry.id.get(),
            scope: Ident::new(entry.scope)?,
        }),
        None => None,
    };
    Ok(ActionRow {
        seq: row.seq,
        at: row.at,
        action: AuditAction::from_name(name)?,
        actor: ActorKind::from_name(row.actor_kind)?,
        outcome: Ident::new(row.outcome)?,
        dry_run: row.dry_run,
        alert,
        allowlist,
    })
}

/// The cursor of change position `seq`: `c` and the decimal number.
fn change_cursor(seq: ChangeSeq) -> Result<Cursor, ParseError> {
    Cursor::new(&format!("c{}", seq.get()))
}

/// The change position of a cursor this agent made; `None` for any other.
fn change_seq(cursor: &Cursor) -> Option<ChangeSeq> {
    let digits = cursor.as_str().strip_prefix('c')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().map(ChangeSeq::new)
}

/// An `alert` line's body: the alert, its cursor and its state. The
/// `alerts` thread makes the bodies of `alerts.tail` with it too.
pub(crate) fn alert_item(
    alert: StoredAlert,
    reopened: bool,
    history: AlertHistory,
) -> Result<AlertItem, ParseError> {
    Ok(AlertItem {
        cursor: change_cursor(alert.changed)?,
        state: Some(AlertState {
            acknowledged: alert.acknowledged.as_ref().map(|ack| Acknowledged {
                at: ack.at,
                by: ack.by.clone(),
            }),
            reopened,
            history,
        }),
        alert: alert.event,
    })
}

/// One audit record as the protocol shows it; `None` for a name that is
/// not a valid action or actor name.
fn audit(record: &AlertAuditRecord) -> Option<AlertAudit> {
    Some(AlertAudit {
        at: record.at,
        action: AuditAction::from_name(&record.action).ok()?,
        actor: ActorKind::from_name(&record.actor_kind).ok()?,
        user: record.actor_user.clone(),
    })
}

/// The operator of an acknowledgement: the peer's uid from the kernel's
/// credentials of the connection, nothing from the request. No name: the
/// poll loop does not read the user database for it.
fn operator(peer: &Peer) -> User {
    User {
        id: Some(UserId::from_uid(peer.uid)),
        name: None,
    }
}

fn role_text(role: Role) -> &'static str {
    match role {
        Role::Read => "read access (root or the admin group)",
        Role::Change => "root (uid 0)",
    }
}

/// An `error` line for request `id`; id-less lines are
/// [`ConnectionError`]s.
fn error_line(id: RequestId, code: ErrorCode, message: &str) -> ResponseLine {
    ResponseLine {
        id: Some(id),
        response: Response::Error(ErrorBody {
            code,
            message: MessageText::from(message),
        }),
    }
}

fn end_line(id: RequestId, reason: EndReason) -> ResponseLine {
    ResponseLine {
        id: Some(id),
        response: Response::End(End {
            reason,
            cursor: None,
        }),
    }
}

/// The line a connection over the client limit gets before it is closed:
/// `busy`, without an id.
pub fn busy_line() -> ResponseLine {
    ConnectionError::TooManyClients { max: MAX_CLIENTS }.response()
}

/// Whether a new connection fits: [`MAX_CLIENTS`] in all, of which
/// [`PRIVILEGED_RESERVE`] only for privileged peers.
pub fn admits(clients: usize, unprivileged: usize, access: Access) -> bool {
    clients < MAX_CLIENTS
        && (access.is_privileged() || unprivileged < MAX_CLIENTS - PRIVILEGED_RESERVE)
}

fn timespec(d: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(d.subsec_nanos()),
    }
}

/// `struct ucred` of `SO_PEERCRED` (`socket(7)`, `unix(7)`), with a pid
/// that may be 0.
#[repr(C)]
#[derive(Debug, Default)]
struct Ucred {
    pid: libc::pid_t,
    uid: libc::uid_t,
    gid: libc::gid_t,
}

/// The peer of `stream`, from `SO_PEERCRED` (module docs): checked by
/// [`checked_peer`].
// An FFI call (the other is `probe::features`): rustix's `socket_peercred` turns a pid of
// 0 into an invalid `NonZeroI32` (module docs), std's `peer_cred` is not
// stable.
#[allow(unsafe_code)]
fn peer_credentials(stream: &UnixStream) -> io::Result<Peer> {
    let mut cred = Ucred::default();
    let size = mem::size_of::<Ucred>();
    let mut len = libc::socklen_t::try_from(size).map_err(io::Error::other)?;
    // SAFETY: the descriptor is open for the call (`stream` is borrowed);
    // `cred` is a writable `repr(C)` `struct ucred` of `len` bytes, and
    // `len` a writable `socklen_t`. The kernel writes at most `len` bytes
    // and stores the length it wrote in `len`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let len = usize::try_from(len).map_err(io::Error::other)?;
    checked_peer(&cred, len, size)
}

/// The [`Peer`] of an `SO_PEERCRED` answer of `len` bytes, where `size`
/// were asked for. Refused: any other length, and a pid of 0 (a peer the
/// agent's pid namespace cannot see) or below.
fn checked_peer(cred: &Ucred, len: usize, size: usize) -> io::Result<Peer> {
    if len != size {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("SO_PEERCRED answered {len} bytes, not {size}"),
        ));
    }
    let Some(pid) = u32::try_from(cred.pid).ok().filter(|&pid| pid != 0) else {
        let message = format!(
            "peer pid {} is no pid in the agent's pid namespace",
            cred.pid
        );
        return Err(io::Error::new(ErrorKind::InvalidData, message));
    };
    Ok(Peer {
        pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// When the shutdown must be done by, once requested.
type StopRequest = Arc<Mutex<Option<Instant>>>;

struct Server {
    socket: Option<ControlSocket>,
    hub: Arc<Hub>,
    alerts: Option<AlertClient>,
    manual: Option<Arc<Manual>>,
    network: Option<Network>,
    status: StatusSource,
    limits: Limits,
    counters: Counters,
    clients: Vec<Client>,
    euid: u32,
    admin_gid: Option<u32>,
    stop: StopRequest,
    accept_paused_until: Option<Instant>,
    reject_logged: Option<Instant>,
    beat: Arc<Heartbeat>,
}

impl Server {
    fn stop_requested(&self) -> Option<Instant> {
        *self.stop.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn run(&mut self) {
        loop {
            let now = Instant::now();
            let accepting =
                self.socket.is_some() && self.accept_paused_until.is_none_or(|until| now >= until);
            let timeout = if self.clients.iter().any(|c| c.busy(now)) {
                Some(Duration::ZERO)
            } else {
                self.clients
                    .iter()
                    .filter_map(|c| c.deadline(&self.hub, &self.limits))
                    .chain(self.accept_paused_until)
                    .min()
                    .map(|at| at.saturating_duration_since(now))
            };
            let (woken, incoming, revents) = match self.wait(accepting, timeout) {
                Ok(ready) => ready,
                Err(e) => {
                    log::error!("control socket: poll failed: {e}; closing the socket");
                    return;
                }
            };
            self.beat.beat();
            if woken {
                self.hub.waker().reset();
            }
            if let Some(deadline) = self.stop_requested() {
                self.shutdown(deadline);
                return;
            }
            let now = Instant::now();
            if self.accept_paused_until.is_some_and(|until| now >= until) {
                self.accept_paused_until = None;
            }
            self.serve(&revents, now);
            if incoming {
                self.accept(now);
            }
        }
    }

    /// Waits for the sockets; returns whether the waker fired, whether a
    /// connection is pending and each client's events.
    fn wait(
        &self,
        accepting: bool,
        timeout: Option<Duration>,
    ) -> io::Result<(bool, bool, Vec<PollFlags>)> {
        let mut fds = Vec::with_capacity(2 + self.clients.len());
        fds.push(PollFd::new(self.hub.waker(), PollFlags::IN));
        let listener = self.socket.as_ref().filter(|_| accepting);
        if let Some(socket) = listener {
            fds.push(PollFd::new(socket.listener(), PollFlags::IN));
        }
        for client in &self.clients {
            fds.push(PollFd::new(&client.stream, client.interest()));
        }
        let timeout = timeout.map(timespec);
        match poll(&mut fds, timeout.as_ref()) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
        let mut revents = fds.iter().map(PollFd::revents);
        let woken = revents.next().is_some_and(|r| !r.is_empty());
        let incoming = listener.is_some() && revents.next().is_some_and(|r| !r.is_empty());
        Ok((woken, incoming, revents.collect()))
    }

    fn serve(&mut self, revents: &[PollFlags], now: Instant) {
        let Self {
            clients,
            hub,
            alerts,
            manual,
            network,
            status,
            counters,
            limits,
            ..
        } = self;
        let ctx = Ctx {
            hub,
            alerts: alerts.as_ref(),
            manual: manual.as_deref(),
            network: network.as_ref(),
            status: &*status,
            counters: &*counters,
            limits: &*limits,
            clients: clients.len(),
        };
        for (i, client) in clients.iter_mut().enumerate() {
            let events = revents.get(i).copied().unwrap_or(PollFlags::empty());
            let served =
                panic::catch_unwind(AssertUnwindSafe(|| client.service(events, &ctx, now)));
            if served.is_err() {
                bump(&ctx.counters.panics);
                log::error!(
                    "control socket: panic while serving uid {} pid {}; connection closed",
                    client.peer.uid,
                    client.peer.pid
                );
                client.done = true;
            }
        }
        clients.retain_mut(|client| {
            if client.done {
                client.release(hub);
            }
            !client.done
        });
    }

    fn accept(&mut self, now: Instant) {
        for _ in 0..ACCEPTS_PER_TURN {
            let Some(socket) = &self.socket else {
                return;
            };
            match socket.listener().accept() {
                Ok((stream, _)) => self.admit(stream, now),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    log::warn!("control socket: accept failed: {e}; pausing for {ACCEPT_PAUSE:?}");
                    self.accept_paused_until = Some(now + ACCEPT_PAUSE);
                    return;
                }
            }
        }
    }

    fn admit(&mut self, stream: UnixStream, now: Instant) {
        if stream.set_nonblocking(true).is_err() {
            return;
        }
        let peer = match peer_credentials(&stream) {
            Ok(peer) => peer,
            Err(e) => {
                log::warn!("control socket: no peer credentials: {e}; connection closed");
                return;
            }
        };
        let access = access::decide(peer, self.euid, self.admin_gid, access::is_member_on_host);
        let unprivileged = self
            .clients
            .iter()
            .filter(|c| !c.access.is_privileged())
            .count();
        if !admits(self.clients.len(), unprivileged, access) {
            bump(&self.counters.rejected);
            if let Ok(line) = busy_line().encode() {
                let _ = (&stream).write(&line);
            }
            let due = self
                .reject_logged
                .is_none_or(|at| now.duration_since(at) >= DENIED_LOG_INTERVAL);
            if due {
                self.reject_logged = Some(now);
                log::warn!(
                    "control socket: refused a connection of uid {} pid {}: {} clients connected",
                    peer.uid,
                    peer.pid,
                    self.clients.len()
                );
            }
            return;
        }
        bump(&self.counters.accepted);
        log::debug!(
            "control socket: connection of uid {} pid {} ({access:?})",
            peer.uid,
            peer.pid
        );
        self.clients.push(Client::new(stream, peer, access, now));
    }

    /// Removes the socket file, sends subscribers what they have and
    /// `end` with reason `shutdown`, flushes every connection until
    /// `deadline` and closes them.
    fn shutdown(&mut self, deadline: Instant) {
        if let Some(socket) = self.socket.take() {
            socket.remove();
        }
        let now = Instant::now();
        for client in &mut self.clients {
            client.shut_down(&self.hub, now);
        }
        loop {
            for client in &mut self.clients {
                client.flush_batch(&self.counters, Instant::now());
            }
            self.clients.retain(|c| !c.done && !c.out.is_empty());
            let left = deadline.saturating_duration_since(Instant::now());
            if self.clients.is_empty() || left.is_zero() {
                break;
            }
            let mut fds: Vec<PollFd<'_>> = self
                .clients
                .iter()
                .map(|c| PollFd::new(&c.stream, PollFlags::OUT))
                .collect();
            let timeout = timespec(left);
            match poll(&mut fds, Some(&timeout)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(_) => break,
            }
        }
        self.clients.clear();
        self.hub.close_all();
    }

    /// After a panic of the loop: close everything without waiting.
    fn abandon(&mut self) {
        if let Some(socket) = self.socket.take() {
            socket.remove();
        }
        self.clients.clear();
        self.hub.close_all();
    }
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("clients", &self.clients.len())
            .finish_non_exhaustive()
    }
}

/// The running control thread.
pub struct ControlServer {
    thread: JoinHandle<()>,
    ended: Receiver<()>,
    stop: StopRequest,
    hub: Arc<Hub>,
    beat: Arc<Heartbeat>,
}

impl fmt::Debug for ControlServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlServer").finish_non_exhaustive()
    }
}

impl ControlServer {
    /// Starts the `control` thread on `socket`. The socket's group
    /// ([`ControlSocket::group`]) is the admin group for role decisions;
    /// `euid` is the agent's effective uid. `alerts` serves the alert
    /// requests (its answers should wake `hub`); `None` without an alert
    /// store.
    pub fn start(
        socket: ControlSocket,
        hub: Arc<Hub>,
        alerts: Option<AlertClient>,
        status: StatusSource,
        limits: Limits,
        euid: u32,
    ) -> io::Result<Self> {
        Self::start_with_manual(socket, hub, alerts, None, status, limits, euid)
    }

    /// Only the daemon can supply a manual worker after its startup checks.
    pub(crate) fn start_with_manual(
        socket: ControlSocket,
        hub: Arc<Hub>,
        alerts: Option<AlertClient>,
        manual: Option<Arc<Manual>>,
        status: StatusSource,
        limits: Limits,
        euid: u32,
    ) -> io::Result<Self> {
        Self::start_with_workers(socket, hub, alerts, (manual, None), status, limits, euid)
    }

    /// Supply the manual and network workers independently after startup checks.
    pub(crate) fn start_with_workers(
        socket: ControlSocket,
        hub: Arc<Hub>,
        alerts: Option<AlertClient>,
        (manual, network): (Option<Arc<Manual>>, Option<Network>),
        status: StatusSource,
        limits: Limits,
        euid: u32,
    ) -> io::Result<Self> {
        let stop: StopRequest = Arc::new(Mutex::new(None));
        let beat = Arc::new(Heartbeat::new());
        let mut server = Server {
            admin_gid: socket.group(),
            socket: Some(socket),
            hub: Arc::clone(&hub),
            alerts,
            manual,
            network,
            status,
            limits,
            counters: Counters::default(),
            clients: Vec::new(),
            euid,
            stop: Arc::clone(&stop),
            accept_paused_until: None,
            reject_logged: None,
            beat: Arc::clone(&beat),
        };
        let (ended_tx, ended) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("control".to_owned())
            .spawn(move || {
                let _ended = ended_tx;
                let run = panic::catch_unwind(AssertUnwindSafe(|| server.run()));
                if run.is_err() {
                    log::error!(
                        "control socket: the control thread panicked; the socket is closed, \
                         protection goes on"
                    );
                    bump(&server.counters.panics);
                }
                server.abandon();
                server.beat.end();
            })?;
        Ok(Self {
            thread,
            ended,
            stop,
            hub,
            beat,
        })
    }

    /// The control thread for the watchdog.
    pub fn watch(&self) -> ControlWatch {
        ControlWatch {
            hub: Arc::clone(&self.hub),
            beat: Arc::clone(&self.beat),
        }
    }

    /// Asks the thread to shut down (module docs of `control`) and waits
    /// until it ends or `deadline` passes. Returns whether it ended.
    pub fn shutdown(self, deadline: Instant) -> bool {
        *self.stop.lock().unwrap_or_else(PoisonError::into_inner) = Some(deadline);
        self.hub.waker().wake();
        let left = deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(100);
        match self.ended.recv_timeout(left) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                let _ = self.thread.join();
                true
            }
            Err(RecvTimeoutError::Timeout) => {
                log::error!("control thread did not finish within the shutdown deadline");
                false
            }
        }
    }
}

/// The control thread as the watchdog sees it: it beats every time
/// `poll(2)` returns, and the poke writes its `eventfd`. After a panic of
/// its loop it has ended, which is not a stall: protection goes on without
/// the socket (ADR-0016).
#[derive(Debug)]
pub struct ControlWatch {
    hub: Arc<Hub>,
    beat: Arc<Heartbeat>,
}

impl Watch for ControlWatch {
    fn poke(&self) {
        self.hub.waker().wake();
    }

    fn sample(&self, out: &mut Vec<Watched>) {
        out.push(Watched::new("control", self.beat.progress()));
    }
}

#[cfg(test)]
#[test]
fn status_distinguishes_unstarted_workers_and_refused_policy_from_live_settings() {
    use syte_common::{Config, EventStamper};
    use syte_trusted_files::config_file::Origin;

    use crate::pipeline::{Pipeline, SHUTDOWN_DEADLINE};
    use crate::rules::Rules;
    use crate::stage::CountingConsumer;

    let boot_id = BootId::from_bytes([3; 16]);
    let host_id = HostId::from_bytes([4; 16]);
    let pipeline = Pipeline::start(
        1024,
        Vec::new(),
        EventStamper::new(boot_id, host_id),
        Box::new(CountingConsumer::new()),
        Box::new(|| {}),
    )
    .unwrap();
    let config = Config::from_toml_str("[agent]\nudp_monitor = true").unwrap();
    let source = StatusSource {
        stats: pipeline.stats(),
        host_id,
        boot_id,
        started: Instant::now(),
        config: Arc::new(ConfigState::new(config, Origin::File, Rules::empty())),
        alerts: None,
        capabilities: vec![],
        observer: None,
        policy: None,
        scanner: None,
    };
    source.config.refuse("invalid candidate".into());
    let hub = Hub::new(1 << 20, 1 << 22).unwrap();
    let status = source.status(&hub, &Counters::default(), 1);
    assert!(
        pipeline
            .shutdown(Instant::now() + SHUTDOWN_DEADLINE)
            .is_clean()
    );
    assert!(!status.health_problems().is_empty());
    let coverage = status.coverage.unwrap();
    assert_eq!(coverage.generation, 0);
    assert!(coverage.requested.udp_monitor && coverage.running.udp_monitor);
    assert!(coverage.delivery.is_none());
    assert!(coverage.last_scan.is_none());
    assert!(!coverage.checks.is_truncated());
    for (key, state) in [
        ("configuration", "stale"),
        ("scan_worker", "unavailable"),
        ("store", "unavailable"),
        ("delivery", "unavailable"),
        ("detectors", "unavailable"),
        ("udp_monitor", "unknown"),
        ("dns_queries", "off"),
    ] {
        assert!(
            coverage
                .checks
                .items()
                .iter()
                .any(|check| check.name.as_str() == key && check.state.as_str() == state),
            "{key}"
        );
    }
}

#[cfg(test)]
#[test]
fn production_status_has_room_for_opt_ins_and_detects_stopped_workers() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use sha2::Digest;
    use syte_common::limits::STATUS_COUNTERS_MAX;
    use syte_common::{Config, EventStamper, Sha256};
    use syte_trusted_files::config_file::Origin;

    use crate::alerts::{AlertService, KEEP_ALL};
    use crate::pipeline::{Pipeline, SHUTDOWN_DEADLINE};
    use crate::probe::features::Features;
    use crate::probe::{Host, Namespaces, NsState};
    use crate::stage::CountingConsumer;
    use crate::stage::lineage::Lineage;
    use crate::test_support::TempDir;

    let tmp = TempDir::new("coverage-shape");
    let pack = tmp.path().join("pack");
    for name in ["", "behavior", "behavior/execution", "yara"] {
        let dir = pack.join(name);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut manifest = String::from(
        "#pack-manifest 1\n#pack: default\n#version: 1\n#min_agent: 0.0.0\n\
         #created: 2026-12-13\n#format_behavior: 1\n#format_yara: 1\n\n",
    );
    for (name, text) in [
        (
            "behavior/execution/LNX-EXEC-0001.yaml",
            "format: 1\nid: LNX-EXEC-0001\ntitle: T\ndescription: D\n\
             false_positives: [none known]\nseverity: low\nconfidence: low\nevent: process.exec\n",
        ),
        ("yara/check.yar", "rule demo { condition: false }"),
    ] {
        let digest = Sha256::from_bytes(sha2::Sha256::digest(text.as_bytes()).into());
        manifest.push_str(&format!("{digest} {} {name}\n", text.len()));
        fs::write(pack.join(name), text).unwrap();
        fs::set_permissions(pack.join(name), fs::Permissions::from_mode(0o644)).unwrap();
    }
    let path = pack.join("pack.manifest");
    fs::write(&path, manifest).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    let config = Config::from_toml_str(&format!(
        "[agent]\nudp_monitor = true\ndns_queries = true\nscan_downloads = true\n\
         watch_user_persistence = true\nnetwork_monitor = true\n\
         network_accounting = true\nnetwork_detection = true\nnetwork_auth = true\n\
         [store]\nnetwork_history_ms = 60000\n[rules]\npackaged_dir = {pack:?}\nlocal_dir = {:?}",
        tmp.path().join("local")
    ))
    .unwrap();
    let rules = crate::rules::load(&config, None, &tmp.path().join("passwd")).unwrap();
    assert!(rules.pack().is_some());
    let opted_in = config.clone();
    let config = Arc::new(ConfigState::new(config, Origin::File, rules));
    let host = Host {
        namespaces: Namespaces {
            pid: NsState::Initial,
            time: NsState::Initial,
        },
        features: Features::all_available(),
    };
    let registered = crate::sensors::with_embedded_object(&host);
    let boot_id = BootId::from_bytes([3; 16]);
    let host_id = HostId::from_bytes([4; 16]);
    let mut pipeline = Pipeline::start(
        1024,
        vec![],
        EventStamper::new(boot_id, host_id),
        Box::new(CountingConsumer::new()),
        Box::new(|| {}),
    )
    .unwrap();
    // Only the counter sources, never the sensors or kernel programs.
    for counters in registered.counters {
        pipeline.add_counters(counters);
    }
    pipeline.add_counters(Lineage::new(registered.health.seed.clone()).stats());
    for counters in crate::daemon::optional_counters() {
        pipeline.add_counters(counters);
    }
    let (service, mut path) = AlertService::start(&tmp.path().join("state"), KEEP_ALL).unwrap();
    let (hooks, link) = path.connect_network(boot_id, &opted_in).unwrap();
    let (net, worker) = Network::start(boot_id, &opted_in, hooks).unwrap();
    let _control = link.connect(net.clone());
    let hub = Arc::new(Hub::new(1 << 20, 1 << 22).unwrap());
    let (observer, observe_thread) = Observer::start(Arc::clone(&hub), tmp.path().into()).unwrap();
    let (scanner, scan_thread) = Scanner::start(
        Arc::clone(&config),
        Arc::clone(&hub),
        boot_id,
        Default::default(),
        None,
    )
    .unwrap();
    let source = StatusSource {
        stats: pipeline.stats(),
        host_id,
        boot_id,
        started: Instant::now(),
        config,
        alerts: Some(service.stats()),
        capabilities: host.capabilities(registered.requires),
        observer: Some(observer),
        policy: None,
        scanner: Some(scanner),
    };
    let status = source.status_with_network(&hub, &Counters::default(), 1, Some(&net));
    let deadline = Instant::now() + SHUTDOWN_DEADLINE;
    assert!(observe_thread.shutdown(deadline));
    assert!(scan_thread.shutdown(deadline));
    let stopped = source.status_with_network(&hub, &Counters::default(), 1, Some(&net));
    drop(path);
    assert!(service.shutdown(deadline));
    assert!(worker.shutdown(deadline));
    assert!(pipeline.shutdown(deadline).is_clean());
    assert!(!status.pipeline.is_truncated());
    // Every opt-in of the largest build, with room for a few more. Merge or
    // drop counters before this fails; clients reject a truncated list.
    const LAB: usize = 12;
    const ROOM: usize = 12;
    let lab = status
        .pipeline
        .items()
        .iter()
        .filter(|c| c.name.as_str().starts_with("preexec."))
        .count();
    let expected = if cfg!(feature = "preexec-lab") {
        LAB
    } else {
        0
    };
    assert_eq!(lab, expected);
    let largest = status.pipeline.items().len() - lab + LAB;
    assert!(largest + ROOM <= STATUS_COUNTERS_MAX, "{largest}");
    let unique: std::collections::HashSet<_> =
        status.pipeline.items().iter().map(|c| &c.name).collect();
    assert_eq!(unique.len(), status.pipeline.items().len());
    for key in [
        "sensor.process.records.no_key",
        "sensor.process.fork.records.no_key",
        "sensor.process.exit.records.no_key",
        "sensor.process.records.unknown_kind",
        "sensor.process.exit.last_thread_unknown",
        "tree.evicted",
        "tree.seeds_rejected",
        "network.udp.active",
        "network.dns.enabled",
        "network.dns.lost",
        "network.socket.lost",
        "network.udp.stats_failed",
        "alerts.network_stored",
        "alerts.network_store_lost",
        "network.socket.udp_excluded",
        "alerts.network_lost",
        "sensor.file.lost.overflow",
        "sensor.home.lost.overflow",
    ] {
        assert!(
            status
                .pipeline
                .items()
                .iter()
                .any(|c| c.name.as_str() == key),
            "{key}"
        );
    }
    for key in [
        "alerts.store_available",
        "rules.active",
        "yara.public_rules",
    ] {
        assert!(
            status
                .pipeline
                .items()
                .iter()
                .any(|c| c.name.as_str() == key && c.value == 1),
            "{key}"
        );
    }
    for (report, expected) in [(&status, "live"), (&stopped, "unavailable")] {
        let coverage = report.coverage.as_ref().unwrap();
        assert!(!coverage.checks.is_truncated());
        for name in [
            "network_monitor",
            "network_detection",
            "network_indicators",
            "network_auth",
            "network_history",
        ] {
            assert_eq!(
                coverage
                    .checks
                    .items()
                    .iter()
                    .filter(|r| r.name.as_str() == name)
                    .count(),
                1
            );
        }
        assert!(coverage.running.scan_downloads && coverage.running.watch_user_persistence);
        assert!(coverage.running.udp_monitor && coverage.running.dns_queries);
        for name in ["scan_worker", "observations"] {
            assert!(
                coverage
                    .checks
                    .items()
                    .iter()
                    .any(|c| c.name.as_str() == name && c.state.as_str() == expected)
            );
        }
    }
    let line = ResponseLine {
        id: Some(RequestId::new(1)),
        response: Response::Status(status),
    };
    let wire = line.encode().unwrap();
    assert_eq!(
        ResponseLine::decode(&wire),
        Ok(syte_common::Decoded::Message(line))
    );
}

#[cfg(test)]
mod tests;
