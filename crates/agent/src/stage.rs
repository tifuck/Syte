//! The consumer stage: one thread takes events from the queue in arrival
//! order, stamps them and hands each to a [`Consumer`].
//!
//! # Stamping
//!
//! This thread is the one place events get their ids: it owns the
//! [`EventStamper`] and stamps each event as it leaves the queue, so event
//! ids grow in consumer order with no gaps from the queue's evictions
//! (refused and evicted events never get an id). If the stamper runs out
//! of ids ([`EventStamper::stamp`] returns `None`, after 2^64 events), the
//! event is discarded, counted as `consumer.unstamped` and logged once.
//!
//! # The consumer boundary
//!
//! [`Consumer::consume_stamped`] runs on the consumer thread for every event. It
//! must return quickly: no blocking I/O, no lock held by a client, no
//! waiting on a client (ADR-0016). Work that can block (store writes,
//! outputs, the `events.tail` tap of P1.4.4) goes behind its own bounded
//! buffer that drops and counts when full. While `consume` runs the queue
//! keeps accepting events, and when it fills it evicts by the drop policy,
//! so a slow consumer costs events, never stalls a sensor.
//!
//! The boundary is synchronous and runtime-free (ADR-0020).
//!
//! # Health alerts
//!
//! After every event, and whenever the queue wakes the thread for a
//! raised health flag ([`Taken::Wake`]), the stage calls
//! [`Consumer::health`] with the queue's [`HealthFlags`] and the
//! stamper, so health alerts get ids from the same counter and are raised
//! also while no event arrives. When a set flag is gated,
//! [`Consumer::health`] says how long until its gate opens and the next
//! wait on the queue's condition variable lasts at most that long. The
//! daemon also bounds this wait while exits need idle reclamation.
//! [`Consumer::idle`] handles wakes without advancing the event id.
//! Once the queue is closed and drained, [`Consumer::finish`] raises
//! what is still set, gates ignored, so a loss right before shutdown is
//! not lost; the pipeline's shutdown deadline covers it.
//!
//! # Composition
//!
//! The daemon runs one [`Observed`] consumer. It updates the process
//! tree, shows the event to [`Observer`]s by reference (`events.tail`),
//! then passes the event and a borrow of that tree to the live rule
//! evaluator, with or without a store. Observers follow the same rule as
//! consumers: return quickly, never block.
//!
//! # Waiting and failure
//!
//! The thread blocks on the queue's condition variable while it is empty.
//! It ends when the queue is closed and drained. A panic in the consumer
//! ends the stage: it is logged and `on_failure` is called, which the
//! daemon turns into a shutdown (the agent cannot protect without its
//! consumer; systemd restarts it).

use std::fmt;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use syte_common::{Counter, Event, EventStamper, Ident};
use syte_engine::process_tree::ProcessTree;

use crate::alerts::{HealthFlags, health_clock};
use crate::queue::{Queue, Taken};

pub(crate) mod lineage;
use lineage::Lineage;

// Bound the gap between samples even if the queue never empties.
const CONSUMER_BATCH: usize = 64;

/// Receives every stamped event, in order, on the consumer thread.
///
/// Implementations must not block for long (module docs).
pub trait Consumer: Send {
    /// Takes one event.
    fn consume(&mut self, event: Event);

    /// Takes one event with its already updated lineage. Consumers which
    /// do not evaluate rules need only implement [`Self::consume`].
    fn consume_with_tree(&mut self, event: Event, _tree: &ProcessTree) {
        self.consume(event);
    }

    /// Live delivery. The stage lends its flags and stamper so derived
    /// alerts take their own ids without entering the sensor queue.
    fn consume_stamped(
        &mut self,
        event: Event,
        tree: Option<&ProcessTree>,
        _flags: &HealthFlags,
        _stamper: &mut EventStamper,
    ) {
        match tree {
            Some(tree) => self.consume_with_tree(event, tree),
            None => self.consume(event),
        }
    }

    /// Called by the stage after a nonempty batch of successful
    /// [`Self::consume_stamped`] returns, never on a wake or a failed stamp.
    fn batch_consumed(&mut self) {}

    /// Called on a queue wake without an event, before [`Self::health`].
    fn idle(&mut self) {}

    /// Raises the health alerts set in `flags`, stamping them with
    /// `stamper` (module docs). Returns how long until the next health
    /// gate or idle maintenance deadline, or `None`. Same rule: never
    /// block. The default does nothing.
    fn health(&mut self, _flags: &HealthFlags, _stamper: &mut EventStamper) -> Option<Duration> {
        None
    }

    /// Called once when the queue is closed and drained, before the stage
    /// ends: raise the health alerts still set in `flags`, gates ignored
    /// (module docs). Same rule: never block. The default does nothing.
    fn finish(&mut self, _flags: &HealthFlags, _stamper: &mut EventStamper) {}
}

impl<F: FnMut(Event) + Send> Consumer for F {
    fn consume(&mut self, event: Event) {
        self(event);
    }
}

/// Sees every stamped event by reference, on the consumer thread, before
/// the final consumer takes it. Same rule as [`Consumer`]: never block.
pub trait Observer: Send {
    /// Looks at one event.
    fn observe(&mut self, event: &Event);
}

/// A consumer that shows each event to its observers, in the order they
/// were added, then hands it to `consumer`.
pub struct Observed<C> {
    observers: Vec<Box<dyn Observer>>,
    lineage: Option<Lineage>,
    consumer: C,
}

impl<C> fmt::Debug for Observed<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Observed")
            .field("observers", &self.observers.len())
            .finish_non_exhaustive()
    }
}

impl<C: Consumer> Observed<C> {
    /// `consumer` with no observers yet.
    pub fn new(consumer: C) -> Self {
        Self {
            observers: Vec::new(),
            lineage: None,
            consumer,
        }
    }

    pub(crate) fn with_lineage(mut self, lineage: Lineage) -> Self {
        self.lineage = Some(lineage);
        self
    }

    /// Adds an observer after the ones already added.
    pub fn with(mut self, observer: Box<dyn Observer>) -> Self {
        self.observers.push(observer);
        self
    }

    fn observe(&mut self, event: &Event) {
        if let Some(lineage) = &mut self.lineage {
            lineage.observe(event);
        }
        for observer in &mut self.observers {
            observer.observe(event);
        }
    }
}

impl<C: Consumer> Consumer for Observed<C> {
    fn consume(&mut self, event: Event) {
        self.observe(&event);
        match &self.lineage {
            Some(lineage) => self.consumer.consume_with_tree(event, &lineage.tree),
            None => self.consumer.consume(event),
        }
    }

    fn consume_stamped(
        &mut self,
        event: Event,
        tree: Option<&ProcessTree>,
        flags: &HealthFlags,
        stamper: &mut EventStamper,
    ) {
        self.observe(&event);
        let tree = self.lineage.as_ref().map(|l| &l.tree).or(tree);
        self.consumer.consume_stamped(event, tree, flags, stamper);
    }

    fn batch_consumed(&mut self) {
        self.consumer.batch_consumed();
        if let Some(lineage) = &self.lineage {
            lineage.batch_consumed();
        }
    }

    fn idle(&mut self) {
        if let Some(lineage) = &mut self.lineage {
            lineage.idle(health_clock().0);
        }
        self.consumer.idle();
    }

    fn health(&mut self, flags: &HealthFlags, stamper: &mut EventStamper) -> Option<Duration> {
        if let Some(lineage) = &mut self.lineage {
            lineage.seed_batch();
        }
        let wait = self.consumer.health(flags, stamper);
        self.lineage.as_mut().map_or(wait, |tree| tree.wait(wait))
    }

    fn finish(&mut self, flags: &HealthFlags, stamper: &mut EventStamper) {
        if let Some(lineage) = &mut self.lineage {
            lineage.finish();
        }
        self.consumer.finish(flags, stamper);
    }
}

/// A consumer that only counts.
#[derive(Debug, Clone, Default)]
pub struct CountingConsumer {
    count: Arc<AtomicU64>,
}

impl CountingConsumer {
    /// A consumer at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Events consumed so far, through any clone.
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
}

impl Consumer for CountingConsumer {
    fn consume(&mut self, _event: Event) {
        self.count.fetch_add(1, Ordering::Relaxed);
    }
}

impl Observer for CountingConsumer {
    fn observe(&mut self, _event: &Event) {
        self.count.fetch_add(1, Ordering::Relaxed);
    }
}

/// The stage's own counters.
#[derive(Debug, Default)]
struct StageCounters {
    unstamped: AtomicU64,
    failed: AtomicBool,
}

/// The running consumer thread.
pub struct ConsumerStage {
    thread: JoinHandle<()>,
    ended: Receiver<()>,
    counters: Arc<StageCounters>,
}

impl fmt::Debug for ConsumerStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumerStage").finish_non_exhaustive()
    }
}

impl ConsumerStage {
    /// Starts the thread `consumer`. `on_failure` is called once if the
    /// consumer panics.
    pub fn start(
        queue: &Arc<Queue>,
        mut stamper: EventStamper,
        mut consumer: Box<dyn Consumer>,
        on_failure: Box<dyn FnOnce() + Send>,
    ) -> io::Result<Self> {
        let queue = Arc::clone(queue);
        let counters = Arc::new(StageCounters::default());
        let shared = Arc::clone(&counters);
        let (ended_tx, ended) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("consumer".to_owned())
            .spawn(move || {
                let _ended = ended_tx;
                let run = panic::catch_unwind(AssertUnwindSafe(|| {
                    let mut retry = None;
                    let mut batch = 0;
                    while let Some(taken) = queue.take(retry) {
                        if let Taken::Event(_, event) = taken {
                            match stamper.stamp(event) {
                                Some(event) => {
                                    consumer.consume_stamped(
                                        event,
                                        None,
                                        queue.health_flags(),
                                        &mut stamper,
                                    );
                                    batch += 1;
                                    if batch == CONSUMER_BATCH || queue.is_empty() {
                                        consumer.batch_consumed();
                                        batch = 0;
                                    }
                                }
                                None => {
                                    if shared.unstamped.fetch_add(1, Ordering::Relaxed) == 0 {
                                        log::error!(
                                            "event ids exhausted; events are discarded until \
                                             the agent restarts with a new boot id"
                                        );
                                    }
                                }
                            }
                        } else {
                            consumer.idle();
                        }
                        retry = consumer
                            .health(queue.health_flags(), &mut stamper)
                            .and_then(|wait| Instant::now().checked_add(wait));
                    }
                    consumer.finish(queue.health_flags(), &mut stamper);
                }));
                queue.consumer().end();
                if let Err(payload) = run {
                    let message = payload
                        .downcast_ref::<&str>()
                        .copied()
                        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                        .unwrap_or("panic without a message");
                    log::error!("consumer panicked: {message}");
                    shared.failed.store(true, Ordering::Relaxed);
                    on_failure();
                }
            })?;
        Ok(Self {
            thread,
            ended,
            counters,
        })
    }

    /// A handle for the stage's counters from another thread.
    pub fn stats(&self) -> StageStats {
        StageStats {
            counters: Arc::clone(&self.counters),
        }
    }

    /// Waits until the thread ends (the queue must be closed for that) or
    /// `deadline` passes. Returns whether it ended; if not, it stays
    /// detached.
    pub fn join(self, deadline: Instant) -> bool {
        let left = deadline.saturating_duration_since(Instant::now());
        match self.ended.recv_timeout(left) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                // The closure catches panics, so join only returns Ok.
                let _ = self.thread.join();
                true
            }
            Err(RecvTimeoutError::Timeout) => {
                log::error!("consumer did not finish within the shutdown deadline");
                false
            }
        }
    }
}

/// Reads the consumer stage's counters from any thread.
#[derive(Debug, Clone)]
pub struct StageStats {
    counters: Arc<StageCounters>,
}

impl StageStats {
    /// Whether the consumer panicked.
    pub fn failed(&self) -> bool {
        self.counters.failed.load(Ordering::Relaxed)
    }

    /// The counters of the `status` response: `consumer.unstamped` and
    /// `consumer.failed` (1 or 0).
    pub fn counters(&self) -> Vec<Counter> {
        [
            (
                "consumer.unstamped",
                self.counters.unstamped.load(Ordering::Relaxed),
            ),
            ("consumer.failed", u64::from(self.failed())),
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
mod tests {
    use std::sync::Mutex;

    use syte_common::{BootId, HostId, Priority};

    use super::*;
    use crate::test_support;

    struct Log(Arc<Mutex<Vec<(char, u32)>>>, char);

    impl Observer for Log {
        fn observe(&mut self, event: &Event) {
            self.0
                .lock()
                .unwrap()
                .push((self.1, test_support::tag_of(event)));
        }
    }

    impl Consumer for Log {
        fn consume(&mut self, event: Event) {
            self.0
                .lock()
                .unwrap()
                .push((self.1, test_support::tag_of(&event)));
        }
    }

    /// Records the calls the stage makes.
    struct Calls(mpsc::Sender<&'static str>);

    impl Consumer for Calls {
        fn consume(&mut self, _event: Event) {
            let _ = self.0.send("consume");
        }

        fn idle(&mut self) {
            let _ = self.0.send("idle");
        }

        fn health(
            &mut self,
            _flags: &HealthFlags,
            _stamper: &mut EventStamper,
        ) -> Option<Duration> {
            let _ = self.0.send("health");
            None
        }

        fn finish(&mut self, _flags: &HealthFlags, _stamper: &mut EventStamper) {
            let _ = self.0.send("finish");
        }
    }

    #[test]
    fn the_stage_finishes_once_after_the_queue_closes() {
        let queue = Arc::new(Queue::new(4, 1));
        let (tx, rx) = mpsc::channel();
        let stage = ConsumerStage::start(
            &queue,
            EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16])),
            Box::new(Observed::new(Calls(tx))),
            Box::new(|| panic!("the consumer must not fail")),
        )
        .unwrap();
        queue
            .try_send(0, test_support::event(Priority::Normal, 1))
            .unwrap();
        queue.close();
        assert!(stage.join(Instant::now() + test_support::WAIT));
        let calls: Vec<&str> = rx.try_iter().collect();
        assert_eq!(calls, ["consume", "health", "finish"]);
    }

    #[test]
    fn a_queue_wake_runs_idle_work_then_health_without_an_event() {
        let queue = Arc::new(Queue::new(4, 1));
        let (tx, rx) = mpsc::channel();
        queue.raise_health(syte_engine::alert::AgentAlert::QueueLoss);
        queue.close();
        let stage = ConsumerStage::start(
            &queue,
            EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16])),
            Box::new(Observed::new(Calls(tx)).with_lineage(Lineage::new(None))),
            Box::new(|| panic!("the consumer must not fail")),
        )
        .unwrap();
        assert!(stage.join(Instant::now() + test_support::WAIT));
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            ["idle", "health", "finish"]
        );
    }

    #[test]
    fn observers_see_each_event_in_order_before_the_consumer() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let counter = CountingConsumer::new();
        let mut consumer = Observed::new(Log(Arc::clone(&log), 'c'))
            .with(Box::new(Log(Arc::clone(&log), 'a')))
            .with(Box::new(counter.clone()))
            .with(Box::new(Log(Arc::clone(&log), 'b')));
        let mut stamper =
            EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16]));
        for n in [1, 2] {
            consumer.consume(
                stamper
                    .stamp(test_support::event(Priority::Normal, n))
                    .unwrap(),
            );
        }
        assert_eq!(
            *log.lock().unwrap(),
            [('a', 1), ('b', 1), ('c', 1), ('a', 2), ('b', 2), ('c', 2)]
        );
        assert_eq!(counter.count(), 2, "the counter composes as an observer");
    }
}
