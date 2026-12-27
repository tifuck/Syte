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

use crate::heap::HeapSize;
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

    /// An upper-bound estimate, in bytes, of the memory this event keeps
    /// alive: its inline size plus the heap it owns, a shared process
    /// snapshot counted in full. Allocator overhead is not included. Cheap:
    /// no allocation, one visit per field and list item; saturates instead
    /// of overflowing. The rules are in `heap.rs`.
    pub fn size_estimate(&self) -> usize {
        size_of::<Self>().saturating_add(self.heap_size())
    }
}

impl Event {
    /// [`SensorEvent::size_estimate`] for a stamped event: its inline size
    /// plus the heap it owns, by the same rules, without copying it. The
    /// same event estimates larger by the ids the stamper adds.
    pub fn size_estimate(&self) -> usize {
        size_of::<Self>().saturating_add(self.heap_size())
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
/// [`SensorContext::try_emit`] and [`SensorContext::emit`] count `sent` and
/// `dropped`; the sensor counts `seen` and `filtered` per raw record.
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
        self.try_emit(event) != Err(SendError::Closed)
    }

    /// Offers `event` once and counts it as sent or dropped. Only `Ok(())`
    /// means the sink admitted it; the queue may still evict it later.
    pub fn try_emit(&self, event: SensorEvent) -> Result<(), SendError> {
        let result = self.sink.try_send(event);
        let counter = if result.is_ok() {
            &self.counters.sent
        } else {
            &self.counters.dropped
        };
        counter.fetch_add(1, Ordering::Relaxed);
        result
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

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::thread;
    use std::time::Duration;

    use super::*;
    use crate::{Exit, ProcessKey};

    /// A bounded queue standing in for the pipeline's.
    struct MockSink {
        queue: Mutex<VecDeque<SensorEvent>>,
        capacity: usize,
        closed: AtomicBool,
    }

    impl MockSink {
        fn new(capacity: usize) -> Self {
            Self {
                queue: Mutex::new(VecDeque::new()),
                capacity,
                closed: AtomicBool::new(false),
            }
        }

        fn drain(&self) -> Vec<SensorEvent> {
            self.queue.lock().unwrap().drain(..).collect()
        }
    }

    impl EventSink for MockSink {
        fn try_send(&self, event: SensorEvent) -> Result<(), SendError> {
            if self.closed.load(Ordering::Acquire) {
                return Err(SendError::Closed);
            }
            let mut queue = self.queue.lock().unwrap();
            if queue.len() == self.capacity {
                return Err(SendError::Full);
            }
            queue.push_back(event);
            Ok(())
        }
    }

    fn exit_event(n: u32) -> SensorEvent {
        SensorEvent {
            ts_mono_ns: MonoTime::from_nanos(u64::from(n) * 10),
            ts_wall: WallTime::from_unix_nanos(u64::from(n) * 20),
            proc: Some(ProcessRef::new(ProcessKey::new(n, 1))),
            payload: EventPayload::ProcessExit(Exit {
                code: Some(n),
                signal: None,
            }),
        }
    }

    /// Reads `records` records, filters every third, emits the rest, then
    /// idles until stopped.
    struct ScriptedSensor {
        name: Ident,
        records: u32,
    }

    impl Sensor for ScriptedSensor {
        fn name(&self) -> &Ident {
            &self.name
        }

        fn kinds(&self) -> &[EventKind] {
            &[EventKind::ProcessExit]
        }

        fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
            for n in 0..self.records {
                ctx.seen(1);
                if n % 3 == 2 {
                    ctx.filtered(1);
                } else if !ctx.emit(exit_event(n)) {
                    return Ok(());
                }
            }
            while !ctx.stop_requested() {
                thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        }
    }

    /// Cannot start: a capability is missing.
    struct MissingCapabilitySensor {
        name: Ident,
    }

    impl Sensor for MissingCapabilitySensor {
        fn name(&self) -> &Ident {
            &self.name
        }

        fn kinds(&self) -> &[EventKind] {
            &[EventKind::FileCreate, EventKind::FileDelete]
        }

        fn run(&mut self, _ctx: SensorContext<'_>) -> Result<(), SensorError> {
            Err(SensorError::Unavailable(Ident::new("btf").unwrap()))
        }
    }

    fn ident(name: &str) -> Ident {
        Ident::new(name).unwrap()
    }

    fn stamper() -> EventStamper {
        EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16]))
    }

    #[test]
    fn a_sensor_drops_and_counts_on_back_pressure_and_stops_on_request() {
        let sink = MockSink::new(3);
        let counters = SensorCounters::new();
        let stop = StopSignal::new();
        let mut sensor: Box<dyn Sensor> = Box::new(ScriptedSensor {
            name: ident("process"),
            records: 7,
        });
        let result = thread::scope(|scope| {
            let ctx = SensorContext::new(&sink, &counters, &stop);
            let running = scope.spawn(move || sensor.run(ctx));
            while counters.status(ident("process")).seen < 7 {
                thread::sleep(Duration::from_millis(1));
            }
            assert!(!running.is_finished(), "runs until asked to stop");
            stop.request();
            running.join().unwrap()
        });
        assert_eq!(result, Ok(()));
        // 7 records: 2 filtered, 5 emitted into a queue of 3.
        assert_eq!(
            counters.status(ident("process")),
            SensorStatus {
                name: ident("process"),
                seen: 7,
                filtered: 2,
                sent: 3,
                dropped: 2,
            }
        );

        let queued = sink.drain();
        let mut stamper = stamper();
        let events: Vec<Event> = queued
            .iter()
            .map(|e| stamper.stamp(e.clone()).unwrap())
            .collect();
        let ids: Vec<u64> = events.iter().map(|e| e.event_id.get()).collect();
        assert_eq!(ids, [0, 1, 2]);
        for (event, sent) in events.iter().zip(&queued) {
            assert_eq!(event.boot_id, BootId::from_bytes([1; 16]));
            assert_eq!(event.host_id, HostId::from_bytes([2; 16]));
            assert_eq!(event.ts_mono_ns, sent.ts_mono_ns);
            assert_eq!(event.ts_wall, sent.ts_wall);
            assert_eq!(event.proc, sent.proc);
            assert_eq!(event.payload, sent.payload);
            assert_eq!(event.kind(), sent.kind());
        }
        let codes: Vec<_> = events
            .iter()
            .map(|e| match &e.payload {
                EventPayload::ProcessExit(exit) => exit.code,
                _ => None,
            })
            .collect();
        assert_eq!(codes, [Some(0), Some(1), Some(3)], "emission order kept");
        assert_eq!(stamper.stamp(exit_event(9)).unwrap().event_id.get(), 3);
    }

    #[test]
    fn admission_and_back_pressure_are_distinct_while_the_sink_is_open() {
        let sink = MockSink::new(1);
        let counters = SensorCounters::new();
        let stop = StopSignal::new();
        let ctx = SensorContext::new(&sink, &counters, &stop);
        assert_eq!(ctx.try_emit(exit_event(1)), Ok(()));
        assert_eq!(ctx.try_emit(exit_event(2)), Err(SendError::Full));
        assert!(ctx.emit(exit_event(3)));
        sink.closed.store(true, Ordering::Release);
        assert_eq!(ctx.try_emit(exit_event(4)), Err(SendError::Closed));
        assert!(!ctx.emit(exit_event(5)));
        assert_eq!(sink.drain(), [exit_event(1)]);
        let status = counters.status(ident("process"));
        assert_eq!((status.sent, status.dropped), (1, 4));
    }

    #[test]
    fn a_closed_sink_ends_the_run() {
        let sink = MockSink::new(10);
        sink.closed.store(true, Ordering::Release);
        let counters = SensorCounters::new();
        let stop = StopSignal::new();
        let mut sensor = ScriptedSensor {
            name: ident("process"),
            records: 5,
        };
        let ctx = SensorContext::new(&sink, &counters, &stop);
        assert_eq!(sensor.run(ctx), Ok(()));
        let status = counters.status(ident("process"));
        assert_eq!((status.seen, status.sent, status.dropped), (1, 0, 1));
        assert!(!stop.is_requested());
    }

    #[test]
    fn different_sensors_run_side_by_side_as_trait_objects() {
        let mut sensors: Vec<Box<dyn Sensor>> = vec![
            Box::new(ScriptedSensor {
                name: ident("process"),
                records: 2,
            }),
            Box::new(MissingCapabilitySensor {
                name: ident("file"),
            }),
        ];
        let names: Vec<_> = sensors.iter().map(|s| s.name().to_string()).collect();
        assert_eq!(names, ["process", "file"]);
        assert_eq!(
            sensors[1].kinds(),
            [EventKind::FileCreate, EventKind::FileDelete]
        );

        let sink = MockSink::new(10);
        let counters = [SensorCounters::new(), SensorCounters::new()];
        let stop = StopSignal::new();
        stop.request();
        let results: Vec<_> = thread::scope(|scope| {
            let running: Vec<_> = sensors
                .iter_mut()
                .zip(&counters)
                .map(|(sensor, counters)| {
                    let ctx = SensorContext::new(&sink, counters, &stop);
                    scope.spawn(move || sensor.run(ctx))
                })
                .collect();
            running.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(
            results,
            [Ok(()), Err(SensorError::Unavailable(ident("btf")))]
        );
        assert_eq!(counters[0].status(ident("process")).sent, 2);
        assert_eq!(sink.drain().len(), 2);
        assert_eq!(
            results[1].as_ref().unwrap_err().to_string(),
            "missing capability btf"
        );
        assert_eq!(
            SensorError::Failed(MessageText::from("ring buffer gone")).to_string(),
            "sensor failed: ring buffer gone"
        );
    }

    #[test]
    fn a_stamped_event_estimates_its_heap_like_the_sensor_event() {
        let snapshot = crate::ProcessSnapshot {
            exe: Some(crate::PathText::from_bytes(&[b'p'; 300])),
            ..crate::ProcessSnapshot::default()
        };
        let sensor = SensorEvent {
            proc: Some(ProcessRef::with_snapshot(
                ProcessKey::new(7, 1),
                std::sync::Arc::new(snapshot),
            )),
            ..exit_event(7)
        };
        let ids = size_of::<Event>() - size_of::<SensorEvent>();
        let expected = sensor.size_estimate() + ids;
        assert!(sensor.size_estimate() > size_of::<SensorEvent>() + 300);
        let event = stamper().stamp(sensor).unwrap();
        assert_eq!(event.size_estimate(), expected);
        let bare = stamper().stamp(exit_event(7)).unwrap();
        assert_eq!(
            event.size_estimate() - bare.size_estimate(),
            expected - (exit_event(7).size_estimate() + ids),
            "the snapshot's heap counts the same in both"
        );
    }

    #[test]
    fn the_stamper_never_reuses_an_id() {
        let mut stamper = EventStamper {
            next: Some(u64::MAX - 1),
            ..stamper()
        };
        let a = stamper.stamp(exit_event(1)).unwrap();
        let b = stamper.stamp(exit_event(2)).unwrap();
        assert_eq!(
            (a.event_id.get(), b.event_id.get()),
            (u64::MAX - 1, u64::MAX)
        );
        assert_eq!(stamper.stamp(exit_event(3)), None);
        assert_eq!(stamper.stamp(exit_event(4)), None);
    }
}
