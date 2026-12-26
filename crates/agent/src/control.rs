//! The control socket: a unix socket that speaks the protocol of
//! `crates/common` (crate docs, section "Control socket") to `ctl`, the
//! session helper and the desktop app.
//!
//! # Threads (ADR-0020)
//!
//! One thread, `control`, runs a `poll(2)` loop over the listening socket,
//! every client socket (non-blocking) and an `eventfd` that wakes it. It
//! sleeps until a socket is ready, the nearest client deadline passes or
//! the `eventfd` fires; it never polls on a timer, so an idle agent with
//! clients attached uses no CPU. The pipeline's consumer thread reaches
//! it only through the [`tap`]: a short lock and an `eventfd` write.
//!
//! # Modules
//!
//! - [`socket`]: the socket file: directory checks, stale socket, bind
//!   sequence, owner, group and mode, removal.
//! - [`access`]: peer credentials, the role decision, the group database.
//! - [`tap`]: the `events.tail` fan-out and its per-subscriber buffers.
//! - [`observe`]: the `observations` sampler and its worker thread.
//! - [`scan`]: the on-demand `scan` worker thread.
//! - `manual`: the single-flight worker for root's `respond` requests.
//! - [`server`]: the loop, the clients, the requests, `status`.
//!
//! # Limits
//!
//! Any local process that can open the socket may send anything
//! (THREAT-MODEL.md). Per connection:
//!
//! - At most [`MAX_CLIENTS`] connections at once, of which
//!   [`PRIVILEGED_RESERVE`] only for uid 0 (and the agent's own user), so
//!   members of the admin group cannot lock root's `ctl` out. A connection
//!   over the limit is accepted, gets one `error` line (code `busy`, no
//!   id, "too many clients") and is closed: the client learns why and that
//!   it may retry, instead of seeing a bare reset, and the slot is free
//!   again at once.
//! - Request lines go through a `LineSplitter` of
//!   [`REQUEST_LINE_MAX_BYTES`](syte_common::limits::REQUEST_LINE_MAX_BYTES);
//!   an over-long line is `malformed` (no id) and closes the connection, as
//!   the protocol says. Reading stops while unanswered lines are buffered,
//!   so the splitter never holds more than one line plus one read.
//! - A line started and not finished within [`Limits::request_timeout`],
//!   or no request for [`Limits::idle_timeout`] while nothing is pending,
//!   closes the connection. Subscriptions are exempt from the idle timeout.
//! - Answers wait in a per-connection buffer; above [`OUT_SOFT_MAX_BYTES`]
//!   the server stops reading requests until the client reads. Answers
//!   that make no write progress for [`Limits::write_timeout`] close the
//!   connection: a client that sends requests and never reads holds
//!   neither a thread nor more than one answer beyond that buffer.
//! - An alert request waits at most [`Limits::store_timeout`] for each
//!   answer of the `alerts` thread (time spent writing to a slow client
//!   does not count). Then the request gets `busy` (for `alerts.ack`: the
//!   outcome is unknown, never reported as failed), the connection is
//!   closed after its buffered lines and the answer place is given back;
//!   nothing is retried.
//! - At most [`MAX_REQUESTS_PER_SECOND`] requests per connection; above
//!   that the server stops reading from it until the next second.
//! - Panics while serving a client are caught, counted
//!   (`control.panics`) and close that connection only. A panic of the
//!   loop itself closes the socket; the pipeline keeps running
//!   (ADR-0016).
//!
//! # Subscribers (`events.tail`)
//!
//! Each subscriber has a buffer of at most `control.client_buffer_bytes`
//! of encoded lines (all subscribers together at most
//! [`SUBSCRIBERS_MAX_BYTES`]). The slow-subscriber policy (kept by P1.4.7
//! for `events.tail` and `alerts.tail`, ADR-0016): when the buffer is full the newest event is dropped
//! for that subscriber and counted; once there is room again, one `lost`
//! line with the count goes out before the next event, and the stream
//! goes on. A subscriber whose buffer stays full for
//! [`Limits::too_slow_after`] without taking one event is sent `end`
//! with reason `too_slow` and dropped. Memory per connection is therefore
//! bounded by the buffer, one line being written and one request line.
//!
//! # Shutdown
//!
//! The socket file is removed first, so new clients see "not running".
//! Subscribers get what is buffered and `end` with reason `shutdown`, and
//! every connection gets its pending answers, if they can be written
//! before the shutdown deadline; then every connection is closed.

pub mod access;
pub(crate) mod manual;
pub mod observe;
pub mod scan;
pub mod server;
pub mod socket;
pub mod tap;

use std::time::Duration;

/// The most connections at once. The expected clients are a few `ctl`
/// runs, one session helper per logged-in user and a desktop app: single
/// digits, tens at most. With the default `client_buffer_bytes` (2 MiB)
/// the subscriber buffers of all connections stay within
/// [`SUBSCRIBERS_MAX_BYTES`].
pub const MAX_CLIENTS: usize = 16;

/// Connections only uid 0 and the agent's own user can take: the admin
/// group gets at most `MAX_CLIENTS - PRIVILEGED_RESERVE`.
pub const PRIVILEGED_RESERVE: usize = 4;

/// The most bytes buffered for all subscribers together, whatever
/// `control.client_buffer_bytes` says: 32 MiB, about a fifth of the
/// 150 MB memory budget (PLAN.md section 8).
pub const SUBSCRIBERS_MAX_BYTES: usize = 32 << 20;

/// Answers buffered for one connection above which the server reads no
/// more of its requests until it reads its answers.
pub const OUT_SOFT_MAX_BYTES: usize = 64 << 10;

/// The most requests one connection may send per second.
pub const MAX_REQUESTS_PER_SECOND: u32 = 200;

/// Pending connections the kernel queues before the control thread
/// accepts them.
pub const BACKLOG: i32 = 16;

/// The timeouts of the control socket. Production uses
/// [`Limits::default`]; integration tests shorten them through the
/// test hooks (`test_hooks`, debug builds with the `test-hooks` feature
/// only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The longest a request line may take from its first byte to its
    /// newline. Default 10 s: a client writes a request at once.
    pub request_timeout: Duration,
    /// The longest a connection may stay without a request while nothing
    /// is pending for it. Default 60 s.
    pub idle_timeout: Duration,
    /// The longest an answer may wait without the client reading any of
    /// it. Default 10 s.
    pub write_timeout: Duration,
    /// How long a subscriber's buffer may stay full before it is dropped
    /// with `end` reason `too_slow`. Default 30 s: long enough for a
    /// terminal paused by the user to resume with a `lost` count instead.
    pub too_slow_after: Duration,
    /// The longest an alert request waits for one answer of the `alerts`
    /// thread. Default 5 s: below `ctl`'s 10 s, so a client learns why.
    pub store_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(10),
            too_slow_after: Duration::from_secs(30),
            store_timeout: Duration::from_secs(5),
        }
    }
}
