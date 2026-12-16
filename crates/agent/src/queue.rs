//! The bounded event queue between the sensor threads and the consumer
//! thread: one queue for every sensor, holding at most `capacity` events
//! and at most `budget` bytes of their size estimates.
//!
//! # Structure
//!
//! One FIFO ring ([`VecDeque`]) per [`Priority`] class under one mutex,
//! with one length bound and one byte bound shared by the four rings.
//! Every event gets a sequence number when it is accepted, and is charged
//! its [`SensorEvent::size_estimate`], computed once before the lock is
//! taken. Entries are boxed, so a ring slot is one pointer. Taking the
//! oldest event compares the heads of four rings, evicting takes the front
//! of the lowest non-empty ring: both O(1). A send that must make room for
//! bytes may evict several events, one O(1) step each. Nothing scans the
//! queue.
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
//! An event fits when the queue holds fewer than `capacity` events and
//! its size is at most the budget minus the bytes queued. When an event of
//! priority `p` does not fit, let `q` be the lowest class that holds an
//! event:
//!
//! - `q < p`: the oldest event of class `q` is evicted.
//! - `q == p` and `p` is not [`Priority::Alert`] (tie rule): the oldest
//!   event of that class is evicted, so a flood of one class keeps its
//!   newest events.
//! - otherwise (`q > p`, or only alerts are left and another alert
//!   arrives): the new event is refused with [`SendError::Full`].
//!
//! This repeats until the event fits; then it is accepted. For the count
//! bound one eviction is always enough; for the byte bound several may be
//! needed. Before evicting anything, the queue checks in O(1), from its
//! per-class lengths and bytes, that evicting every event the rule allows
//! would make room. If not, the event is refused and nothing is evicted:
//! no event is given up for nothing. So an event larger than the whole
//! budget is refused at once, and an event that needs the room of events
//! it may not evict is refused with the queue untouched.
//!
//! An [`Priority::Alert`] event is therefore never evicted; alerts that
//! fill either bound make the queue refuse further alerts.
//!
//! # Counters and attribution
//!
//! A sensor's own counters ([`SensorCounters`](antimalware_common::SensorCounters))
//! count an accepted event as `sent` and a refused one as `dropped`.
//! Evictions happen after the sensor counted the event as sent: each queued
//! event carries the index of the sensor that emitted it, and the queue
//! adds an eviction to that sensor's `evicted` counter. The queue's own
//! counters (`accepted`, `refused`, `evicted`, `consumed`, the current and
//! high-water length, and the same in bytes, plus `bytes_full`: sends that
//! found the byte budget exceeded) are relaxed atomics, read without the
//! lock by [`Queue::snapshot`]. They are statistics, not a consistent cut;
//! once no thread sends or pops, `accepted == consumed + evicted + length`
//! and `bytes_accepted == bytes_consumed + bytes_evicted + bytes`.
//!
//! # Health
//!
//! Every lost event (refused or evicted) marks the queue as losing for
//! [`HEALTH_WINDOW`]; [`QueueSnapshot::losing`] reports it. The first loss
//! after a quiet window, and then at most one per window, writes a warn
//! record with the count lost since the previous one. Every loss also
//! raises the `agent:queue-loss` health flag ([`Queue::raise_health`]):
//! the queue holds the agent's [`HealthFlags`], and a flag that was not
//! set yet wakes the consumer, which raises the health alert
//! (`alerts` module docs). Health alerts never enter the queue.
//!
//! # Memory
//!
//! What the queue holds is bounded by both keys:
//!
//! - Event bytes: at most `budget` bytes of size estimates
//!   (`pipeline.queue_bytes`, default 24 MiB, at most 256 MiB). The
//!   estimate includes the event's inline size, which lives in its boxed
//!   entry. It counts a shared process snapshot in full per event, so under
//!   normal load a typical event is estimated at 0.7 to 1.2 KiB and the
//!   count bound binds first (16384 such events take 11 to 20 MiB).
//! - Entry headers (sequence number, sensor index, size: 24 bytes per
//!   queued event), not estimated: 384 KiB at the default capacity, 6 MiB at
//!   the maximum (262144).
//! - Ring slots: one pointer each. A ring grows by doubling only when full,
//!   and its length is at most `capacity`, so it has fewer than
//!   `2 * capacity` slots; a ring that empties shrinks back to
//!   [`SHRINK_ABOVE`] slots. At most 64 bytes per event of capacity: 1 MiB
//!   at the default, 16 MiB at the maximum.
//! - Allocator overhead, not in the estimate. Measured (release build,
//!   glibc, four senders, consumer stalled, default keys): a flood of
//!   maximal exec events (38 KiB estimate each) grew the process by 1.25
//!   times the budget (30 MiB); a flood of events of 256 one-byte
//!   arguments, the worst shape, by 2.1 times (50 MiB).
//!
//! At the defaults the queue's worst case is therefore about 52 MiB (24
//! MiB times 2.1, plus 1.4 MiB of headers and slots), a third of the 150 MB
//! budget (PLAN.md section 8), and about 32 MiB for floods of large events.
//! Before the byte bound the same maximal-event flood took 602 MiB. At the
//! maximum of both keys the worst case is about 560 MiB (256 MiB times
//! 2.1, plus 22 MiB): beyond the typical budget, which an operator who
//! raises both keys chooses.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use antimalware_common::{Counter, EventSink, Ident, Priority, QueueBytes, SendError, SensorEvent};
use antimalware_engine::alert::AgentAlert;

use crate::alerts::HealthFlags;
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

/// One queued event, boxed so that a ring slot is one pointer.
struct Entry {
    seq: u64,
    source: usize,
    /// The event's size estimate, charged against the byte budget.
    size: usize,
    event: SensorEvent,
}

/// The state behind the lock.
struct Inner {
    rings: [VecDeque<Box<Entry>>; CLASSES],
    len: usize,
    /// The sum of the queued events' sizes.
    bytes: usize,
    /// The same sum per ring.
    class_bytes: [usize; CLASSES],
    next_seq: u64,
    closed: bool,
    /// A health flag or startup work arrived since the consumer last looked.
    woken: bool,
}

impl Inner {
    /// Removes and returns the oldest event of any class.
    fn pop_oldest(&mut self) -> Option<Box<Entry>> {
        let ring = self
            .rings
            .iter()
            .enumerate()
            .filter_map(|(i, ring)| ring.front().map(|e| (e.seq, i)))
            .min()
            .map(|(_, i)| i)?;
        self.pop_front(ring)
    }

    /// Removes and returns the oldest event of ring `class`.
    fn pop_front(&mut self, class: usize) -> Option<Box<Entry>> {
        let ring = self.rings.get_mut(class)?;
        let entry = ring.pop_front()?;
        if ring.is_empty() && ring.capacity() > SHRINK_ABOVE {
            ring.shrink_to(SHRINK_ABOVE);
        }
        self.len -= 1;
        self.bytes -= entry.size;
        if let Some(bytes) = self.class_bytes.get_mut(class) {
            *bytes -= entry.size;
        }
        Some(entry)
    }

    /// Makes room for an event of ring `incoming` and `size` bytes within
    /// `capacity` events and `budget` bytes, by the drop policy: evicts
    /// the oldest event of the lowest ring, which must be below
    /// `incoming` or equal to it and not the alert ring, until the event
    /// fits. Returns the evicted events, or `None` with nothing evicted
    /// when evicting every event the policy allows would not make room.
    /// The check is O(1); the loop takes one O(1) step per evicted event.
    fn make_room(
        &mut self,
        incoming: usize,
        size: usize,
        capacity: usize,
        budget: usize,
    ) -> Option<Vec<Entry>> {
        let fits =
            |len: usize, bytes: usize| len < capacity && size <= budget.saturating_sub(bytes);
        let evictable = if incoming == ALERT {
            ALERT
        } else {
            incoming + 1
        };
        let rings = self.rings.get(..evictable)?;
        let evictable_len: usize = rings.iter().map(VecDeque::len).sum();
        let evictable_bytes: usize = self.class_bytes.get(..evictable)?.iter().sum();
        if !fits(self.len - evictable_len, self.bytes - evictable_bytes) {
            return None;
        }
        let mut victims = Vec::new();
        while !fits(self.len, self.bytes) {
            // Some evictable event is left, so the lowest ring holding an
            // event is an evictable one.
            let lowest = self.rings.iter().position(|ring| !ring.is_empty())?;
            victims.push(*self.pop_front(lowest)?);
        }
        Some(victims)
    }

    /// The ring slots allocated, all rings together.
    #[cfg(test)]
    fn slots(&self) -> usize {
        self.rings.iter().map(VecDeque::capacity).sum()
    }
}

/// The bounded queue. Share it in an [`Arc`]; sensors send through a
/// [`QueueSink`] each, one consumer thread calls [`pop`](Queue::pop).
pub struct Queue {
    inner: Mutex<Inner>,
    ready: Condvar,
    consumer: Heartbeat,
    capacity: usize,
    budget: usize,
    evicted_by_source: Box<[AtomicU64]>,
    length: AtomicUsize,
    high_water: AtomicUsize,
    accepted: AtomicU64,
    refused: AtomicU64,
    evicted: AtomicU64,
    consumed: AtomicU64,
    bytes: AtomicUsize,
    bytes_high_water: AtomicUsize,
    bytes_accepted: AtomicU64,
    bytes_evicted: AtomicU64,
    bytes_consumed: AtomicU64,
    bytes_full: AtomicU64,
    health: Health,
    signals: HealthFlags,
}

/// What [`Queue::take`] returns.
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "returned and matched at once, never stored; boxing would add an allocation per event"
)]
pub enum Taken {
    /// The oldest event and the index of the sensor that sent it.
    Event(usize, SensorEvent),
    /// Health or startup work is pending, or a deadline passed.
    Wake,
}

impl fmt::Debug for Queue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Queue")
            .field("capacity", &self.capacity)
            .field("budget", &self.budget)
            .field("snapshot", &self.snapshot())
            .finish_non_exhaustive()
    }
}

impl Queue {
    /// An empty queue for at most `capacity` events (at least 1) and the
    /// default byte budget ([`QueueBytes::DEFAULT`]) from `sources`
    /// sensors, numbered from 0.
    pub fn new(capacity: usize, sources: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                rings: Default::default(),
                len: 0,
                bytes: 0,
                class_bytes: [0; CLASSES],
                next_seq: 0,
                closed: false,
                woken: false,
            }),
            ready: Condvar::new(),
            consumer: Heartbeat::new(),
            capacity: capacity.max(1),
            budget: default_budget(),
            evicted_by_source: (0..sources).map(|_| AtomicU64::new(0)).collect(),
            length: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            accepted: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            consumed: AtomicU64::new(0),
            bytes: AtomicUsize::new(0),
            bytes_high_water: AtomicUsize::new(0),
            bytes_accepted: AtomicU64::new(0),
            bytes_evicted: AtomicU64::new(0),
            bytes_consumed: AtomicU64::new(0),
            bytes_full: AtomicU64::new(0),
            health: Health::new(),
            signals: HealthFlags::default(),
        }
    }

    /// An empty queue for at most `capacity` events (at least 1) and at
    /// most `budget` bytes of size estimates (at least 1) from `sources`
    /// sensors, numbered from 0.
    pub fn with_budget(capacity: usize, budget: usize, sources: usize) -> Self {
        Self {
            budget: budget.max(1),
            ..Self::new(capacity, sources)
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
        let size = event.size_estimate();
        let mut entry = Box::new(Entry {
            seq: 0,
            source,
            size,
            event,
        });
        let mut inner = self.lock();
        if inner.closed {
            return Err(SendError::Closed);
        }
        let over_bytes = size > self.budget.saturating_sub(inner.bytes);
        let victims = if inner.len >= self.capacity || over_bytes {
            match inner.make_room(incoming, size, self.capacity, self.budget) {
                Some(victims) => victims,
                None => {
                    drop(inner);
                    self.bytes_full
                        .fetch_add(u64::from(over_bytes), Ordering::Relaxed);
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    self.note_loss();
                    return Err(SendError::Full);
                }
            }
        } else {
            Vec::new()
        };
        entry.seq = inner.next_seq;
        inner.next_seq += 1;
        if let Some(ring) = inner.rings.get_mut(incoming) {
            ring.push_back(entry);
        }
        if let Some(bytes) = inner.class_bytes.get_mut(incoming) {
            *bytes += size;
        }
        inner.len += 1;
        inner.bytes += size;
        let (len, bytes) = (inner.len, inner.bytes);
        self.length.store(len, Ordering::Relaxed);
        self.bytes.store(bytes, Ordering::Relaxed);
        drop(inner);

        self.accepted.fetch_add(1, Ordering::Relaxed);
        self.bytes_accepted
            .fetch_add(to_u64(size), Ordering::Relaxed);
        self.bytes_full
            .fetch_add(u64::from(over_bytes), Ordering::Relaxed);
        self.high_water.fetch_max(len, Ordering::Relaxed);
        self.bytes_high_water.fetch_max(bytes, Ordering::Relaxed);
        if len == 1 {
            // The consumer only waits on an empty queue.
            self.ready.notify_one();
        }
        if !victims.is_empty() {
            // Drop the evicted payloads outside the lock.
            let mut evicted_bytes = 0;
            for victim in &victims {
                if let Some(count) = self.evicted_by_source.get(victim.source) {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                evicted_bytes += to_u64(victim.size);
            }
            self.evicted
                .fetch_add(to_u64(victims.len()), Ordering::Relaxed);
            self.bytes_evicted
                .fetch_add(evicted_bytes, Ordering::Relaxed);
            drop(victims);
            self.note_loss();
        }
        Ok(())
    }

    /// Takes the oldest event and the index of the sensor that sent it,
    /// waiting on a condition variable while the queue is empty. Returns
    /// `None` once the queue is closed and empty. Every event and every
    /// wake-up beats the consumer's heartbeat ([`Queue::consumer`]).
    pub fn pop(&self) -> Option<(usize, SensorEvent)> {
        loop {
            if let Taken::Event(source, event) = self.take(None)? {
                return Some((source, event));
            }
        }
    }

    /// [`pop`](Queue::pop) that also returns [`Taken::Wake`] once after
    /// health or startup work arrived, when no event is queued, and when
    /// `until` passes with nothing queued: the consumer stage's loop, so
    /// flags raised while it waits are handled at once and gated ones when
    /// their gate opens.
    pub fn take(&self, until: Option<Instant>) -> Option<Taken> {
        let mut inner = self.lock();
        loop {
            if let Some(entry) = inner.pop_oldest() {
                self.length.store(inner.len, Ordering::Relaxed);
                self.bytes.store(inner.bytes, Ordering::Relaxed);
                drop(inner);
                self.consumed.fetch_add(1, Ordering::Relaxed);
                self.bytes_consumed
                    .fetch_add(to_u64(entry.size), Ordering::Relaxed);
                self.consumer.beat();
                let Entry { source, event, .. } = *entry;
                return Some(Taken::Event(source, event));
            }
            if inner.woken {
                inner.woken = false;
                return Some(Taken::Wake);
            }
            if inner.closed {
                return None;
            }
            inner = match until {
                None => self
                    .ready
                    .wait(inner)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(until) => {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Some(Taken::Wake);
                    }
                    self.ready
                        .wait_timeout(inner, left)
                        .map_or_else(|e| e.into_inner().0, |(inner, _)| inner)
                }
            };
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

    /// Raises the health flag of `alert`. If it was not set, wakes the
    /// consumer; under the lock, like [`probe`](Queue::probe), so the
    /// wake-up is not lost. Never waits beyond the short queue lock.
    pub fn raise_health(&self, alert: AgentAlert) {
        if self.signals.raise(alert) {
            self.wake();
        }
    }

    /// Latch work even if the consumer has not entered its first wait yet.
    pub(crate) fn wake(&self) {
        self.lock().woken = true;
        self.ready.notify_one();
    }

    /// The health flags, for the consumer.
    pub fn health_flags(&self) -> &HealthFlags {
        &self.signals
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

    /// The most bytes of size estimates the queue holds.
    pub fn budget(&self) -> usize {
        self.budget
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
            budget: self.budget,
            bytes: self.bytes.load(Ordering::Relaxed),
            bytes_high_water: self.bytes_high_water.load(Ordering::Relaxed),
            bytes_accepted: self.bytes_accepted.load(Ordering::Relaxed),
            bytes_evicted: self.bytes_evicted.load(Ordering::Relaxed),
            bytes_consumed: self.bytes_consumed.load(Ordering::Relaxed),
            bytes_full: self.bytes_full.load(Ordering::Relaxed),
            losing: self.health.losing(),
            evicted_by_source: self
                .evicted_by_source
                .iter()
                .map(|c| c.load(Ordering::Relaxed))
                .collect(),
        }
    }

    /// The ring slots allocated now, all rings together.
    #[cfg(test)]
    fn slots(&self) -> usize {
        self.lock().slots()
    }

    /// Records one lost event for the health signal: marks the queue as
    /// losing, writes a rate-limited warning and raises the queue-loss
    /// health flag. Called with the lock released.
    fn note_loss(&self) {
        self.raise_health(AgentAlert::QueueLoss);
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
    /// The most bytes of size estimates the queue holds.
    pub budget: usize,
    /// Bytes of size estimates queued now.
    pub bytes: usize,
    /// The most bytes queued at once since start.
    pub bytes_high_water: usize,
    /// Bytes of the events accepted.
    pub bytes_accepted: u64,
    /// Bytes of the events evicted.
    pub bytes_evicted: u64,
    /// Bytes of the events consumed.
    pub bytes_consumed: u64,
    /// Sends that found the byte budget exceeded: each evicted events to
    /// make room or was refused (also counted in `evicted` or `refused`).
    pub bytes_full: u64,
    /// Whether an event was lost within the last [`HEALTH_WINDOW`].
    pub losing: bool,
    /// Evictions per sensor, by sensor index.
    pub evicted_by_source: Vec<u64>,
}

impl QueueSnapshot {
    /// The pipeline counters of the `status` response, by name:
    /// `queue.capacity`, `queue.length`, `queue.high_water`,
    /// `queue.accepted`, `queue.refused`, `queue.evicted`,
    /// `queue.consumed`, `queue.losing` (1 or 0), then the byte counters
    /// `queue.bytes_budget`, `queue.bytes`, `queue.bytes_high_water`,
    /// `queue.bytes_accepted`, `queue.bytes_evicted`,
    /// `queue.bytes_consumed` and `queue.bytes_full`.
    pub fn counters(&self) -> Vec<Counter> {
        [
            ("queue.capacity", to_u64(self.capacity)),
            ("queue.length", to_u64(self.length)),
            ("queue.high_water", to_u64(self.high_water)),
            ("queue.accepted", self.accepted),
            ("queue.refused", self.refused),
            ("queue.evicted", self.evicted),
            ("queue.consumed", self.consumed),
            ("queue.losing", u64::from(self.losing)),
            ("queue.bytes_budget", to_u64(self.budget)),
            ("queue.bytes", to_u64(self.bytes)),
            ("queue.bytes_high_water", to_u64(self.bytes_high_water)),
            ("queue.bytes_accepted", self.bytes_accepted),
            ("queue.bytes_evicted", self.bytes_evicted),
            ("queue.bytes_consumed", self.bytes_consumed),
            ("queue.bytes_full", self.bytes_full),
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

/// The byte budget of an empty configuration file
/// ([`QueueBytes::DEFAULT`]).
pub fn default_budget() -> usize {
    usize::try_from(QueueBytes::DEFAULT.get()).unwrap_or(usize::MAX)
}

/// A count or size as a counter value.
fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
