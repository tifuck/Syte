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
//! - `alerts.list`, `alerts.get` and `alerts.tail` need the alert store,
//!   which is not wired into the agent yet (P1.6.1): they get
//!   `unavailable` with a message that says so, and the connection stays
//!   usable.
//! - Lines without an id are [`ConnectionError`]s only: `malformed` for a
//!   line without a readable header or id, `busy` for a connection over
//!   the limit. Every other line carries its request's id.
//!
//! Requests on one connection are answered in order: each answer is
//! appended to the connection's buffer before the next line is read, and a
//! subscription's lines start only after the answers before it are sent.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, ErrorKind, IoSlice, Read, Write};
use std::os::unix::net::UnixStream;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use antimalware_common::limits::REQUEST_LINE_MAX_BYTES;
use antimalware_common::{
    BootId, ConnectionError, Counter, End, EndReason, ErrorBody, ErrorCode, HostId, Ident,
    LineSplitter, List, Lost, MessageText, NameText, Request, RequestError, RequestId, RequestLine,
    RequestType, Response, ResponseLine, Role, SCHEMA_VERSION, Status, Subscribed,
};
use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::access::{self, Access, Peer};
use super::socket::ControlSocket;
use super::tap::{Hub, Item, Subscription};
use super::{Limits, MAX_CLIENTS, MAX_REQUESTS_PER_SECOND, OUT_SOFT_MAX_BYTES, PRIVILEGED_RESERVE};
use crate::alerts::{self, AlertStats};
use crate::pipeline::PipelineStats;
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

/// The message of `unavailable` for the alert requests until P1.6.1.
pub const ALERTS_UNAVAILABLE: &str =
    "not available yet: this agent does not serve stored alerts over the socket";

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
    too_slow: AtomicU64,
    panics: AtomicU64,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// The control socket's counters as `status` lists them, after the
/// pipeline's: `control.clients` and `control.subscribers` (now),
/// `control.accepted`, `control.rejected` (over the client limit),
/// `control.requests.served`, `control.requests.invalid` (did not
/// decode), `control.requests.denied`, `control.requests.unavailable`
/// (alert requests before P1.6.1), `control.timeouts` (connections
/// closed by a timeout), `control.subscribers.too_slow` (dropped with
/// `end` reason `too_slow`), `control.events.encoded`,
/// `control.events.lost` (dropped for full subscribers),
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
        ("control.subscribers", size(hub.subscribers())),
        ("control.subscribers.too_slow", load(&counters.too_slow)),
        ("control.events.encoded", load(&tap.encoded)),
        ("control.events.lost", load(&tap.lost)),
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
    /// The alert service's counters; `None` when the store did not open.
    pub alerts: Option<AlertStats>,
}

impl StatusSource {
    /// The `status` body now. Capabilities stay empty until the probe
    /// (P1.4.3).
    pub fn status(&self, hub: &Hub, counters: &Counters, clients: usize) -> Status {
        let snapshot = self.stats.snapshot();
        let mut pipeline = snapshot.counters();
        pipeline.extend(control_counters(hub, counters, clients));
        pipeline.extend(self.config.counters());
        pipeline.extend(alerts::status_counters(self.alerts.as_ref()));
        Status {
            agent_version: NameText::from(env!("CARGO_PKG_VERSION")),
            schema_version: SCHEMA_VERSION,
            host_id: self.host_id,
            boot_id: self.boot_id,
            uptime_ns: u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX),
            sensors: List::from_items(snapshot.sensor_statuses()),
            pipeline: List::from_items(pipeline),
            capabilities: List::new(),
        }
    }
}

/// Bytes waiting to be written to a client.
enum Chunk {
    /// An answer encoded for this client.
    Owned(Vec<u8>),
    /// A subscriber's head and a shared event body.
    Shared(Arc<[u8]>, Arc<[u8]>),
}

impl Chunk {
    fn len(&self) -> usize {
        match self {
            Self::Owned(bytes) => bytes.len(),
            Self::Shared(head, body) => head.len() + body.len(),
        }
    }

    /// The bytes from `off` on, as at most two slices.
    fn slices(&self, off: usize) -> [IoSlice<'_>; 2] {
        fn tail(bytes: &[u8], off: usize) -> &[u8] {
            bytes.get(off..).unwrap_or_default()
        }
        match self {
            Self::Owned(bytes) => [IoSlice::new(tail(bytes, off)), IoSlice::new(&[])],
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

/// What a connection is doing.
enum Mode {
    /// Answering requests.
    Requests,
    /// Streaming `events.tail`.
    Subscribed(Arc<Subscription>),
    /// Writing its last lines, then closing.
    Closing,
}

/// What the loop shares with every client it serves.
struct Ctx<'a> {
    hub: &'a Hub,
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
    out: VecDeque<Chunk>,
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
            out_off: 0,
            out_bytes: 0,
            write_wait_since: now,
            mode: Mode::Requests,
            window_start: now,
            window_requests: 0,
            denied: 0,
            denied_logged: None,
            more_stream: false,
            done: false,
        }
    }

    fn push(&mut self, chunk: Chunk, now: Instant) {
        if self.out.is_empty() {
            self.write_wait_since = now;
        }
        self.out_bytes += chunk.len();
        self.out.push_back(chunk);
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
        match self.mode {
            Mode::Requests => {
                self.lines_pending && self.out_bytes < OUT_SOFT_MAX_BYTES && !self.rate_paused(now)
            }
            Mode::Subscribed(_) => self.more_stream && self.out.is_empty(),
            Mode::Closing => false,
        }
    }

    fn interest(&self) -> PollFlags {
        let mut flags = PollFlags::empty();
        let wants_input = match self.mode {
            Mode::Requests => !self.lines_pending,
            Mode::Subscribed(_) => true,
            Mode::Closing => false,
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
            Mode::Subscribed(sub) => hub
                .overflowing_since(sub)
                .map(|since| since + limits.too_slow_after),
            Mode::Closing => writing,
        }
    }

    fn service(&mut self, revents: PollFlags, ctx: &Ctx<'_>, now: Instant) {
        if revents.intersects(PollFlags::ERR | PollFlags::NVAL) {
            self.done = true;
            return;
        }
        if revents.intersects(PollFlags::IN | PollFlags::HUP) {
            self.read(now);
        }
        for _ in 0..2 {
            self.process(ctx, now);
            self.pull(ctx.hub, now);
            self.flush(now);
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
                if matches!(self.mode, Mode::Requests) {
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
        if !self.access.allows(ty.role()) {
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
        match line.request {
            Request::Status(_) => {
                bump(&ctx.counters.served);
                let status = ctx.status.status(ctx.hub, ctx.counters, ctx.clients);
                self.respond(
                    &ResponseLine {
                        id: Some(line.id),
                        response: Response::Status(status),
                    },
                    now,
                );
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
            Request::AlertsList(_)
            | Request::AlertsGet(_)
            | Request::AlertsTail(_)
            | Request::AlertsAck(_) => {
                bump(&ctx.counters.unavailable);
                self.respond(
                    &error_line(line.id, ErrorCode::Unavailable, ALERTS_UNAVAILABLE),
                    now,
                );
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
            Item::Event(body) => self.push(
                Chunk::Shared(Arc::clone(sub.head().bytes()), Arc::clone(body.bytes())),
                now,
            ),
            Item::Lost(count) => self.respond(
                &ResponseLine {
                    id: Some(sub.id()),
                    response: Response::Lost(Lost { count }),
                },
                now,
            ),
        }
    }

    fn flush(&mut self, now: Instant) {
        while let Some(front) = self.out.front() {
            let slices = front.slices(self.out_off);
            match (&self.stream).write_vectored(&slices) {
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
        while let Some(front) = self.out.front() {
            let left = front.len() - self.out_off;
            if written < left {
                self.out_off += written;
                return;
            }
            written -= left;
            self.out_bytes -= front.len();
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
                } else if ctx
                    .hub
                    .overflowing_since(sub)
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
                    self.flush(now);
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

    /// Frees what the connection holds in the hub.
    fn release(&mut self, hub: &Hub) {
        if let Mode::Subscribed(sub) = std::mem::replace(&mut self.mode, Mode::Closing) {
            hub.unsubscribe(&sub);
        }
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

/// When the shutdown must be done by, once requested.
type StopRequest = Arc<Mutex<Option<Instant>>>;

struct Server {
    socket: Option<ControlSocket>,
    hub: Arc<Hub>,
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
            status,
            counters,
            limits,
            ..
        } = self;
        let ctx = Ctx {
            hub,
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
        let cred = match rustix::net::sockopt::socket_peercred(&stream) {
            Ok(cred) => cred,
            Err(e) => {
                log::warn!("control socket: no peer credentials: {e}; connection closed");
                return;
            }
        };
        let peer = Peer {
            pid: u32::try_from(cred.pid.as_raw_nonzero().get()).unwrap_or(0),
            uid: cred.uid.as_raw(),
            gid: cred.gid.as_raw(),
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
            match std::mem::replace(&mut client.mode, Mode::Closing) {
                Mode::Subscribed(sub) => {
                    for item in self.hub.take_all(&sub) {
                        client.push_item(&sub, item, now);
                    }
                    client.respond(&end_line(sub.id(), EndReason::Shutdown), now);
                }
                Mode::Requests | Mode::Closing => {}
            }
            client.lines_pending = false;
        }
        loop {
            for client in &mut self.clients {
                client.flush(Instant::now());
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
    /// `euid` is the agent's effective uid.
    pub fn start(
        socket: ControlSocket,
        hub: Arc<Hub>,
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
mod tests;
