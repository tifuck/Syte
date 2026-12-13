//! The bounded event queue between the sensor threads and the consumer
//! thread: one queue for every sensor, holding at most `capacity` events.
//!
//! # Structure
//!
//! One FIFO ring ([`VecDeque`]) per [`Priority`] class under one mutex,
//! with one length bound shared by the four rings. Every event gets a
//! sequence number when it is accepted. Both operations are O(1): taking
//! the oldest event compares the heads of four rings, evicting takes the
//! front of the lowest non-empty ring. Nothing scans the queue.
//!
//! # Order
//!
//! The consumer receives events in arrival order (smallest sequence number
//! first), whatever their priority. Priority decides what a full queue
//! gives up, not what leaves first. Arrival order keeps causal order within
//! one sensor (a fork before the child's exec, an exec before its exit,
//! before a credential change of the new program), which the process tree
//! needs; event ids are stamped in this order, so they follow arrival.
//! Taking high priorities first would let a `process.exit` overtake the
//! `process.fork` it ends. The latency cost: an event waits behind at most
//! the events queued before it, at most `capacity`. Below saturation the
//! queue is near empty and an event leaves at once; under a flood the
//! queue is full of low-value events, which are the ones evicted, so a
//! high-priority event is never lost to them. Alerts raised by the engine
//! do not travel through this queue: they come out of the consumer and go
//! to response, store and outputs (OVERVIEW.md, data flow), so an alert
//! never waits behind a sensor flood.
//!
//! # Drop policy
//!
//! When the queue is full and an event of priority `p` arrives, let `q` be
//! the lowest class that holds an event:
//!
//! - `q < p`: the oldest event of class `q` is evicted and the new event
//!   is accepted.
//! - `q == p` and `p` is not [`Priority::Alert`] (tie rule): the oldest
//!   event of that class is evicted and the new event is accepted, so a
//!   flood of one class keeps its newest events.
//! - otherwise (`q > p`, or a queue full of alerts and another alert): the
//!   new event is refused with [`SendError::Full`].
//!
//! An [`Priority::Alert`] event is therefore never evicted.
//!
//! # Counters and attribution
//!
//! A sensor's own counters ([`SensorCounters`](antimalware_common::SensorCounters))
//! count an accepted event as `sent` and a refused one as `dropped`.
//! Evictions happen after the sensor counted the event as sent: each queued
//! event carries the index of the sensor that emitted it, and the queue
//! adds an eviction to that sensor's `evicted` counter. The queue's own
//! counters (`accepted`, `refused`, `evicted`, `consumed`, the current and
//! high-water length) are relaxed atomics, read without the lock by
//! [`Queue::snapshot`]. They are statistics, not a consistent cut; once no
//! thread sends or pops, `accepted == consumed + evicted + length`.
//!
//! # Health
//!
//! Every lost event (refused or evicted) marks the queue as losing for
//! [`HEALTH_WINDOW`]; [`QueueSnapshot::losing`] reports it. The first loss
//! after a quiet window, and then at most one per window, writes a warn
//! record with the count lost since the previous one. The alert model
//! (P3.2.1) replaces that record with an agent health alert raised from
//! the same place (`Queue::note_loss`).
//!
//! # Memory
//!
//! The bound counts events, not bytes. A queued event is a ring slot (368
//! bytes: a 352-byte [`SensorEvent`] plus sequence number and sensor index,
//! measured on x86-64) and the heap its payload holds. Typical events are
//! about 1 KiB in all, so the default capacity (16384) holds about 16 MiB, a
//! tenth of the 150 MB budget (PLAN.md section 8).
//!
//! Worst cases: rings grow on demand, doubling, and a ring that empties
//! shrinks back to [`SHRINK_ABOVE`] slots; a ring that never empties keeps
//! its largest size. Slots alone are then at most four rings of
//! `capacity` (rounded up to a power of two) slots: 23 MiB at the default,
//! 368 MiB at the maximum (262144). The payload heap is at most capacity
//! times the largest event the common limits allow: an exec event with a
//! full command line (8 KiB), environment values and paths (4 KiB each)
//! holds tens of KiB, so a queue full of maximal events exceeds the budget
//! even at the default. A byte bound needs a size estimate per event from
//! `crates/common` (left open).

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use antimalware_common::{Counter, EventSink, Ident, Priority, SendError, SensorEvent};

use crate::service::watchdog::Heartbeat;

/// How long one lost event keeps the queue in the losing state, and the
/// shortest time between two loss warnings.
pub const HEALTH_WINDOW: Duration = Duration::from_secs(10);

/// The number of priority classes.
const CLASSES: usize = 4;

/// A ring that empties with more slots than this shrinks to this many.
pub const SHRINK_ABOVE: usize = 4096;

/// The ring of a priority, lowest first.
const fn class(priority: Priority) -> usize {
    match priority {
        Priority::Low => 0,
        Priority::Normal => 1,
        Priority::High => 2,
        Priority::Alert => 3,
    }
}

/// The ring of [`Priority::Alert`]: never evicted.
const ALERT: usize = class(Priority::Alert);

/// One queued event.
struct Entry {
    seq: u64,
    source: usize,
    event: SensorEvent,
}

/// The state behind the lock.
struct Inner {
    rings: [VecDeque<Entry>; CLASSES],
    len: usize,
    next_seq: u64,
    closed: bool,
}

impl Inner {
    /// Removes and returns the oldest event of any class.
    fn pop_oldest(&mut self) -> Option<Entry> {
        let ring = self
            .rings
            .iter()
            .enumerate()
            .filter_map(|(i, ring)| ring.front().map(|e| (e.seq, i)))
            .min()
            .map(|(_, i)| i)?;
        let ring = self.rings.get_mut(ring)?;
        let entry = ring.pop_front()?;
        if ring.is_empty() && ring.capacity() > SHRINK_ABOVE {
            ring.shrink_to(SHRINK_ABOVE);
        }
        self.len -= 1;
        Some(entry)
    }
}

/// The bounded queue. Share it in an [`Arc`]; sensors send through a
/// [`QueueSink`] each, one consumer thread calls [`pop`](Queue::pop).
pub struct Queue {
    inner: Mutex<Inner>,
    ready: Condvar,
    consumer: Heartbeat,
    capacity: usize,
    evicted_by_source: Box<[AtomicU64]>,
    length: AtomicUsize,
    high_water: AtomicUsize,
    accepted: AtomicU64,
    refused: AtomicU64,
    evicted: AtomicU64,
    consumed: AtomicU64,
    health: Health,
}

impl fmt::Debug for Queue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Queue")
            .field("capacity", &self.capacity)
            .field("snapshot", &self.snapshot())
            .finish_non_exhaustive()
    }
}

impl Queue {
    /// An empty queue for at most `capacity` events (at least 1) from
    /// `sources` sensors, numbered from 0.
    pub fn new(capacity: usize, sources: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                rings: Default::default(),
                len: 0,
                next_seq: 0,
                closed: false,
            }),
            ready: Condvar::new(),
            consumer: Heartbeat::new(),
            capacity: capacity.max(1),
            evicted_by_source: (0..sources).map(|_| AtomicU64::new(0)).collect(),
            length: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            accepted: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            consumed: AtomicU64::new(0),
            health: Health::new(),
        }
    }

    /// The sink for sensor number `source`, or `None` if the queue was not
    /// made for that many sensors.
    pub fn sink(self: &Arc<Self>, source: usize) -> Option<QueueSink> {
        (source < self.evicted_by_source.len()).then(|| QueueSink {
            queue: Arc::clone(self),
            source,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // The state stays consistent if a holder panicked: every change
        // under the lock is completed before anything can panic.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Offers one event from sensor `source` under the drop policy. Never
    /// waits for space.
    pub fn try_send(&self, source: usize, event: SensorEvent) -> Result<(), SendError> {
        let incoming = class(event.kind().priority());
        let mut inner = self.lock();
        if inner.closed {
            return Err(SendError::Closed);
        }
        let mut victim = None;
        if inner.len >= self.capacity {
            let lowest = inner.rings.iter().position(|ring| !ring.is_empty());
            match lowest {
                Some(q) if q < incoming || (q == incoming && q != ALERT) => {
                    victim = inner.rings.get_mut(q).and_then(VecDeque::pop_front);
                    inner.len -= usize::from(victim.is_some());
                }
                _ => {
                    drop(inner);
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    self.note_loss();
                    return Err(SendError::Full);
                }
            }
        }
        let seq = inner.next_seq;
        inner.next_seq += 1;
        if let Some(ring) = inner.rings.get_mut(incoming) {
            ring.push_back(Entry { seq, source, event });
        }
        inner.len += 1;
        let len = inner.len;
        self.length.store(len, Ordering::Relaxed);
        drop(inner);

        self.accepted.fetch_add(1, Ordering::Relaxed);
        self.high_water.fetch_max(len, Ordering::Relaxed);
        if len == 1 {
            // The consumer only waits on an empty queue.
            self.ready.notify_one();
        }
        if let Some(victim) = victim {
            // Drop the evicted payload outside the lock.
            if let Some(count) = self.evicted_by_source.get(victim.source) {
                count.fetch_add(1, Ordering::Relaxed);
            }
            self.evicted.fetch_add(1, Ordering::Relaxed);
            drop(victim);
            self.note_loss();
        }
        Ok(())
    }

    /// Takes the oldest event and the index of the sensor that sent it,
    /// waiting on a condition variable while the queue is empty. Returns
    /// `None` once the queue is closed and empty. Every event and every
    /// wake-up beats the consumer's heartbeat ([`Queue::consumer`]).
    pub fn pop(&self) -> Option<(usize, SensorEvent)> {
        let mut inner = self.lock();
        loop {
            if let Some(entry) = inner.pop_oldest() {
                self.length.store(inner.len, Ordering::Relaxed);
                drop(inner);
                self.consumed.fetch_add(1, Ordering::Relaxed);
                self.consumer.beat();
                return Some((entry.source, entry.event));
            }
            if inner.closed {
                return None;
            }
            inner = self
                .ready
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
            self.consumer.beat();
        }
    }

    /// Wakes a consumer waiting in [`pop`](Queue::pop), so an idle but
    /// healthy consumer beats its heartbeat (the watchdog's poke). Taking
    /// the lock first means the consumer is either waiting or has not yet
    /// checked the queue, so the notification is not lost.
    pub fn probe(&self) {
        drop(self.lock());
        self.ready.notify_one();
    }

    /// The consumer's heartbeat: beaten by [`pop`](Queue::pop), ended by
    /// the consumer stage when its thread ends.
    pub fn consumer(&self) -> &Heartbeat {
        &self.consumer
    }

    /// Closes the queue: senders get [`SendError::Closed`] from now on, and
    /// [`pop`](Queue::pop) returns what is left, then `None`. Wakes the
    /// consumer. Idempotent.
    pub fn close(&self) {
        self.lock().closed = true;
        self.ready.notify_all();
    }

    /// The most events the queue holds.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The events queued now.
    pub fn len(&self) -> usize {
        self.length.load(Ordering::Relaxed)
    }

    /// Whether no event is queued now.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The counters, read without the lock. Cheap; any thread.
    pub fn snapshot(&self) -> QueueSnapshot {
        QueueSnapshot {
            capacity: self.capacity,
            length: self.length.load(Ordering::Relaxed),
            high_water: self.high_water.load(Ordering::Relaxed),
            accepted: self.accepted.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            evicted: self.evicted.load(Ordering::Relaxed),
            consumed: self.consumed.load(Ordering::Relaxed),
            losing: self.health.losing(),
            evicted_by_source: self
                .evicted_by_source
                .iter()
                .map(|c| c.load(Ordering::Relaxed))
                .collect(),
        }
    }

    /// Records one lost event for the health signal: marks the queue as
    /// losing and writes a rate-limited warning. The alert model (P3.2.1)
    /// raises its health alert here.
    fn note_loss(&self) {
        let lost = || self.refused.load(Ordering::Relaxed) + self.evicted.load(Ordering::Relaxed);
        if let Some(since) = self.health.loss(lost) {
            log::warn!(
                "event queue full: {since} events lost since the last warning, {} in total \
                 (capacity {})",
                lost(),
                self.capacity
            );
        }
    }
}

/// The loss state: when the last loss was and when the next warning may be
/// written, in nanoseconds since the queue was made (0: never).
struct Health {
    start: Instant,
    last_loss: AtomicU64,
    next_warning: AtomicU64,
    lost_at_warning: AtomicU64,
}

impl Health {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            last_loss: AtomicU64::new(0),
            next_warning: AtomicU64::new(0),
            lost_at_warning: AtomicU64::new(0),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_nanos())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    fn window() -> u64 {
        u64::try_from(HEALTH_WINDOW.as_nanos()).unwrap_or(u64::MAX)
    }

    /// Records a loss. Returns the count lost since the previous warning
    /// when one is due; exactly one caller per window gets it.
    fn loss(&self, lost: impl Fn() -> u64) -> Option<u64> {
        let now = self.now();
        self.last_loss.store(now, Ordering::Relaxed);
        let due = self.next_warning.load(Ordering::Relaxed);
        if now < due {
            return None;
        }
        let next = now.saturating_add(Self::window());
        self.next_warning
            .compare_exchange(due, next, Ordering::Relaxed, Ordering::Relaxed)
            .ok()?;
        let total = lost();
        Some(total.saturating_sub(self.lost_at_warning.swap(total, Ordering::Relaxed)))
    }

    fn losing(&self) -> bool {
        let last = self.last_loss.load(Ordering::Relaxed);
        last != 0 && self.now().saturating_sub(last) < Self::window()
    }
}

/// One sensor's handle on the queue: the [`EventSink`] its
/// [`SensorContext`](antimalware_common::SensorContext) sends to.
#[derive(Clone)]
pub struct QueueSink {
    queue: Arc<Queue>,
    source: usize,
}

impl fmt::Debug for QueueSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueSink")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl EventSink for QueueSink {
    fn try_send(&self, event: SensorEvent) -> Result<(), SendError> {
        self.queue.try_send(self.source, event)
    }
}

/// The queue's counters at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueSnapshot {
    /// The most events the queue holds.
    pub capacity: usize,
    /// Events queued now.
    pub length: usize,
    /// The most events queued at once since start.
    pub high_water: usize,
    /// Events accepted (each also counted `sent` by its sensor).
    pub accepted: u64,
    /// Events refused because the queue was full (each also counted
    /// `dropped` by its sensor).
    pub refused: u64,
    /// Accepted events given up later to make room.
    pub evicted: u64,
    /// Events taken by the consumer.
    pub consumed: u64,
    /// Whether an event was lost within the last [`HEALTH_WINDOW`].
    pub losing: bool,
    /// Evictions per sensor, by sensor index.
    pub evicted_by_source: Vec<u64>,
}

impl QueueSnapshot {
    /// The pipeline counters of the `status` response, by name:
    /// `queue.capacity`, `queue.length`, `queue.high_water`,
    /// `queue.accepted`, `queue.refused`, `queue.evicted`,
    /// `queue.consumed` and `queue.losing` (1 or 0).
    pub fn counters(&self) -> Vec<Counter> {
        let to_u64 = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        [
            ("queue.capacity", to_u64(self.capacity)),
            ("queue.length", to_u64(self.length)),
            ("queue.high_water", to_u64(self.high_water)),
            ("queue.accepted", self.accepted),
            ("queue.refused", self.refused),
            ("queue.evicted", self.evicted),
            ("queue.consumed", self.consumed),
            ("queue.losing", u64::from(self.losing)),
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

#[cfg(test)]
mod tests;
