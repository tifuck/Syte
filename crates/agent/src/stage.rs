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
//! [`Consumer::consume`] runs on the consumer thread for every event. It
//! must return quickly: no blocking I/O, no lock held by a client, no
//! waiting on a client (ADR-0016). Work that can block (store writes,
//! outputs, the `events.tail` tap of P1.4.4) goes behind its own bounded
//! buffer that drops and counts when full. While `consume` runs the queue
//! keeps accepting events, and when it fills it evicts by the drop policy,
//! so a slow consumer costs events, never stalls a sensor.
//!
//! The boundary is synchronous and runtime-free so it fits either world:
//! a tokio-based consumer (P1.4.4) implements `consume` with a
//! non-blocking `try_send` into a bounded tokio channel.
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
use std::time::Instant;

use antimalware_common::{Counter, Event, EventStamper, Ident};

use crate::queue::Queue;

/// Receives every stamped event, in order, on the consumer thread.
///
/// Implementations must not block for long (module docs).
pub trait Consumer: Send {
    /// Takes one event.
    fn consume(&mut self, event: Event);
}

impl<F: FnMut(Event) + Send> Consumer for F {
    fn consume(&mut self, event: Event) {
        self(event);
    }
}

/// A consumer that only counts: the agent's consumer until the engine is
/// wired in (P1.6.1).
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
                    while let Some((_, event)) = queue.pop() {
                        match stamper.stamp(event) {
                            Some(event) => consumer.consume(event),
                            None => {
                                if shared.unstamped.fetch_add(1, Ordering::Relaxed) == 0 {
                                    log::error!(
                                        "event ids exhausted; events are discarded until the \
                                         agent restarts with a new boot id"
                                    );
                                }
                            }
                        }
                    }
                }));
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
