//! The sensor boundary: what the pipeline (P1.4.2) needs from a sensor of
//! any platform, and what a sensor gets from the pipeline.
//!
//! This module defines types and traits only. It spawns no threads, picks
//! no channel or async runtime and does no I/O: the pipeline implements
//! [`EventSink`] over its own queues and runs each [`Sensor`] on a thread
//! of its choice.
//!
//! # Threads
//!
//! A sensor runs on a dedicated OS thread (OVERVIEW.md, process and thread
//! model): [`Sensor::run`] polls its source until stop is requested and
//! never waits on analysis. The pipeline moves a `Box<dyn Sensor>` onto
//! that thread, so [`Sensor`] is `Send`; only that thread touches it, so it
//! need not be `Sync`. One [`EventSink`] serves every sensor thread at once,
//! so it is `Send + Sync`; [`SensorCounters`] and [`StopSignal`] are atomics
//! the pipeline shares with the sensor thread (for example in an `Arc`).
//!
//! # Delivery and back-pressure
//!
//! A sensor builds a [`SensorEvent`] and hands it to
//! [`SensorContext::emit`], which calls [`EventSink::try_send`] once. The
//! sink never blocks: it takes the event, or answers
//! [`SendError::Full`] and the event is dropped and counted, or
//! [`SendError::Closed`] and the sensor returns. Which event a full queue
//! gives up is the sink's choice: OVERVIEW.md asks for the oldest event of
//! the lowest [`Priority`](crate::Priority) first, never an alert; the
//! priority of each kind is in the kind table ([`EventKind::priority`]).
//!
//! # Envelope completion
//!
//! A sensor does not build a full [`Event`]. It sets what it knows: the
//! timestamps, the process and the payload. The pipeline completes the
//! envelope with [`EventStamper::stamp`], which adds the boot and host ids
//! and the event id from the agent's one counter (P1.2.1). Rules:
//!
//! - Event ids follow the order of `stamp` calls, which the pipeline makes
//!   from one place; that is not the order things happened across sensors.
//! - The sensor stamps both timestamps, from the source's own record of the
//!   occurrence where it has one (a kernel event time), else when it reads
//!   the record. `ts_mono_ns` orders events; `ts_wall` is for display. Every
//!   sensor of a platform reads the same clocks (Linux: P1.3.1). The
//!   pipeline never changes them.
//!
//! # Lifecycle and errors
//!
//! The pipeline creates a sensor, reads its [`name`](Sensor::name) and
//! [`kinds`](Sensor::kinds), and calls [`run`](Sensor::run) on the sensor's
//! thread. `run` sets up its source, emits events until
//! [`SensorContext::stop_requested`] is true or the sink is closed, releases
//! the source and returns `Ok(())`. It checks for stop at least once per
//! poll timeout and never blocks without one, so shutdown is bounded; the
//! longest wait allowed is decided in P1.4.2. A sensor that cannot start,
//! or loses its source while running, returns a [`SensorError`]: its kinds
//! are then not covered, which the pipeline records for `ctl status` next
//! to the capability probe (P1.4.3). Whether and when the pipeline restarts
//! a sensor is decided in P1.4.2.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{
    BootId, Event, EventId, EventKind, EventPayload, HostId, Ident, MessageText, MonoTime, Payload,
    ProcessRef, SensorStatus, WallTime,
};

/// What a sensor emits: an event without the ids the pipeline assigns
/// (`event_id`, `boot_id`, `host_id`). [`EventStamper::stamp`] makes it an
/// [`Event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorEvent {
    /// When it happened, on the platform's monotonic clock.
    pub ts_mono_ns: MonoTime,
    /// When it happened, on the wall clock.
    pub ts_wall: WallTime,
    /// The process it is about, if any.
    pub proc: Option<ProcessRef>,
    /// Kind-specific data; decides the kind.
    pub payload: EventPayload,
}

impl SensorEvent {
    /// The event kind, taken from the payload.
    pub fn kind(&self) -> EventKind {
        self.payload.kind()
    }
}

/// Completes sensor events into [`Event`]s: the boot and host ids of this
/// agent run and event ids from one counter.
///
/// Ids start at 0 and grow by one per call, so within one boot id a larger
/// id was stamped later. The pipeline keeps one stamper and calls it from
/// one place (it takes `&mut self`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventStamper {
    boot_id: BootId,
    host_id: HostId,
    next: Option<u64>,
}

impl EventStamper {
    /// A stamper for one agent run, whose first event id is 0.
    pub const fn new(boot_id: BootId, host_id: HostId) -> Self {
        Self {
            boot_id,
            host_id,
            next: Some(0),
        }
    }

    /// The event with the next event id, or `None` once every `u64` id was
    /// used (centuries at any real rate); the agent then needs a new boot
    /// id.
    pub fn stamp(&mut self, event: SensorEvent) -> Option<Event> {
        let id = self.next?;
        self.next = id.checked_add(1);
        Some(Event {
            event_id: EventId::new(id),
            boot_id: self.boot_id,
            host_id: self.host_id,
            ts_mono_ns: event.ts_mono_ns,
            ts_wall: event.ts_wall,
            proc: event.proc,
            payload: event.payload,
        })
    }
}

/// Why a sink did not take an event. The event is dropped either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SendError {
    /// The queue is full and the event was not worth more than what it
    /// holds. The sensor counts the drop and goes on.
    Full,
    /// The pipeline is shutting down. The sensor returns from
    /// [`Sensor::run`].
    Closed,
}

/// Where sensors deliver events: the pipeline's bounded queues (P1.4.2).
///
/// `Send + Sync` because every sensor thread holds it at once.
pub trait EventSink: Send + Sync {
    /// Offers one event without blocking: never waits for space, only for a
    /// short uncontended lock if the implementation has one. To make room,
    /// the sink may drop an older, lower-priority event it holds and count
    /// that itself.
    fn try_send(&self, event: SensorEvent) -> Result<(), SendError>;
}

/// One sensor's counters (LINUX-SENSORS.md, overhead rules): records seen,
/// filtered out, sent on and dropped. Shared between the sensor thread and
/// the pipeline; relaxed atomics, since they are statistics.
///
/// [`SensorContext::emit`] counts `sent` and `dropped`; the sensor counts
/// `seen` and `filtered` itself, one per raw record of its source.
#[derive(Debug, Default)]
pub struct SensorCounters {
    seen: AtomicU64,
    filtered: AtomicU64,
    sent: AtomicU64,
    dropped: AtomicU64,
}

impl SensorCounters {
    /// All counters at zero.
    pub const fn new() -> Self {
        Self {
            seen: AtomicU64::new(0),
            filtered: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    /// The counters as `ctl status` shows them, under the sensor's name.
    pub fn status(&self, name: Ident) -> SensorStatus {
        SensorStatus {
            name,
            seen: self.seen.load(Ordering::Relaxed),
            filtered: self.filtered.load(Ordering::Relaxed),
            sent: self.sent.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

/// Asks a running sensor to stop. Set once by the pipeline, read by the
/// sensor between polls.
#[derive(Debug, Default)]
pub struct StopSignal(AtomicBool);

impl StopSignal {
    /// Not requested yet.
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Requests the stop. Idempotent.
    pub fn request(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether the stop was requested.
    pub fn is_requested(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// What [`Sensor::run`] gets from the pipeline: the sink, the sensor's
/// counters and the stop signal.
#[derive(Clone, Copy)]
pub struct SensorContext<'a> {
    sink: &'a dyn EventSink,
    counters: &'a SensorCounters,
    stop: &'a StopSignal,
}

impl fmt::Debug for SensorContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SensorContext")
            .field("counters", self.counters)
            .field("stop", self.stop)
            .finish_non_exhaustive()
    }
}

impl<'a> SensorContext<'a> {
    /// A context for one sensor.
    pub const fn new(
        sink: &'a dyn EventSink,
        counters: &'a SensorCounters,
        stop: &'a StopSignal,
    ) -> Self {
        Self {
            sink,
            counters,
            stop,
        }
    }

    /// Sends `event` to the sink and counts it as sent, or as dropped when
    /// the sink did not take it. Returns `false` when the sink is closed:
    /// `run` should then return `Ok(())`.
    pub fn emit(&self, event: SensorEvent) -> bool {
        let (counter, open) = match self.sink.try_send(event) {
            Ok(()) => (&self.counters.sent, true),
            Err(SendError::Full) => (&self.counters.dropped, true),
            Err(SendError::Closed) => (&self.counters.dropped, false),
        };
        counter.fetch_add(1, Ordering::Relaxed);
        open
    }

    /// Counts `records` raw records read from the source.
    pub fn seen(&self, records: u64) {
        self.counters.seen.fetch_add(records, Ordering::Relaxed);
    }

    /// Counts `records` raw records the sensor's own filters discarded.
    pub fn filtered(&self, records: u64) {
        self.counters.filtered.fetch_add(records, Ordering::Relaxed);
    }

    /// Whether the pipeline asked the sensor to stop.
    pub fn stop_requested(&self) -> bool {
        self.stop.is_requested()
    }
}

/// Why a sensor stopped without being asked to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SensorError {
    /// A capability the sensor needs is missing, named as the capability
    /// probe names it (P1.4.3): the sensor did not start, or stopped when
    /// the capability went away.
    Unavailable(Ident),
    /// The source could not be set up or failed while running. The reason
    /// is for people (a bounded message; it may quote a system error).
    Failed(MessageText),
}

impl fmt::Display for SensorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(capability) => write!(f, "missing capability {capability}"),
            Self::Failed(reason) => write!(f, "sensor failed: {reason}"),
        }
    }
}

impl std::error::Error for SensorError {}

/// A source of events on one platform: the process sensor, the file sensor
/// and so on (P1.3.1, P2.x on Linux; P8.1.2 Windows; P9.1.3 macOS).
///
/// Object safe: the pipeline holds sensors of different types as
/// `Box<dyn Sensor>`. The module docs give the threading, delivery,
/// timestamp and shutdown rules.
pub trait Sensor: Send {
    /// A stable name for counters and `ctl status`, for example `process`.
    fn name(&self) -> &Ident;

    /// The event kinds this sensor can emit with its current backend. The
    /// pipeline reports these kinds as not covered when the sensor fails.
    fn kinds(&self) -> &[EventKind];

    /// Runs the sensor on the calling thread until stop is requested or the
    /// sink is closed (then `Ok(())`), or until it fails.
    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError>;
}
