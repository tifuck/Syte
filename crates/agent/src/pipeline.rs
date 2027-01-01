//! The pipeline: queue, consumer stage and sensor runner, started and
//! stopped together.
//!
//! # Threads and how they wait
//!
//! - One thread per sensor, named `sensor-<name>`: waits on its source
//!   with a timeout of at most [`MAX_POLL_TIMEOUT`](crate::runner::MAX_POLL_TIMEOUT).
//! - One consumer thread: blocks on the queue's condition variable while
//!   the queue is empty, up to its next health or exit-retention deadline.
//! - The caller (the daemon's main thread) blocks on its own channel.
//!
//! Without pending work or deadlines an idle consumer stays asleep.
//!
//! # Start and stop order
//!
//! Start: the consumer first, then the sensors, so the queue drains from
//! the first event. A startup worker waits for the exec attach callback
//! before walking `/proc`. Publication wakes even an idle consumer.
//!
//! Stop, within one deadline: cancel the walk, stop the sensors and wait
//! for their threads; let the caller forward what they delivered outside the
//! queue, while the consumer still runs; close the queue (late sends get `Closed`); let the consumer
//! drain what is left and wait for it. Events still queued when the
//! deadline passes are lost with the process. Join the walk last; a blocked
//! read never holds up event draining.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use syte_common::{CheckTimes, Counter, EventStamper, Ident, Sensor, SensorStatus, WatchAges};
use syte_engine::alert::AgentAlert;

use crate::queue::{Queue, QueueSnapshot};
use crate::runner::{SensorRunner, SensorSnapshot, SensorStats};
use crate::service::watchdog::{Watch, Watched};
use crate::stage::lineage::startup::{Startup, Worker};
use crate::stage::{Consumer, ConsumerStage, StageStats};

/// The longest a shutdown waits for the sensors to stop and the consumer
/// to drain the queue, together. Sensors stop within
/// [`MAX_POLL_TIMEOUT`](crate::runner::MAX_POLL_TIMEOUT); the rest is
/// margin for the drain. Far below systemd's default stop timeout (90 s).
pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// Counters a part outside the pipeline adds to its counters, and so to
/// the `pipeline` list of `status`: sensor losses and process-tree totals.
/// Read from any thread; never blocks.
pub trait CounterSource: fmt::Debug + Send + Sync {
    /// Appends the counters now.
    fn counters(&self, out: &mut Vec<Counter>);

    /// Include only observed completions; never poll a sensor on a reader's behalf.
    fn successes(&self, _times: &mut CheckTimes) {}

    /// System watch history, only from the file sensor. Never a wire counter.
    fn watch_ages(&self) -> Option<WatchAges> {
        None
    }
}

/// A running pipeline.
pub struct Pipeline {
    queue: Arc<Queue>,
    runner: SensorRunner,
    stage: ConsumerStage,
    seed: Option<Worker>,
    sources: Vec<Arc<dyn CounterSource>>,
}

impl fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pipeline")
            .field("queue", &self.queue)
            .finish_non_exhaustive()
    }
}

/// How a shutdown went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Sensors still running at the deadline.
    pub hung_sensors: Vec<Ident>,
    /// Whether the consumer drained the queue and ended in time.
    pub consumer_finished: bool,
    /// Whether the startup walk stopped within the same deadline.
    pub seed_finished: bool,
    /// Whether the consumer had panicked.
    pub consumer_failed: bool,
    /// The counters after the stop.
    pub snapshot: PipelineSnapshot,
}

impl ShutdownReport {
    /// Whether everything stopped in time and nothing failed.
    pub fn is_clean(&self) -> bool {
        self.hung_sensors.is_empty()
            && self.consumer_finished
            && self.seed_finished
            && !self.consumer_failed
    }
}

impl Pipeline {
    /// Starts the consumer stage and then `sensors` over one queue of
    /// `capacity` events and `budget` bytes of size estimates.
    /// `on_consumer_failure` is called if the consumer panics.
    pub fn start_with_budget(
        capacity: usize,
        budget: usize,
        sensors: Vec<Box<dyn Sensor>>,
        stamper: EventStamper,
        consumer: Box<dyn Consumer>,
        on_consumer_failure: Box<dyn FnOnce() + Send>,
    ) -> io::Result<Self> {
        let queue = Arc::new(Queue::with_budget(capacity, budget, sensors.len()));
        let stage = ConsumerStage::start(&queue, stamper, consumer, on_consumer_failure)?;
        let runner = match SensorRunner::start(&queue, sensors) {
            Ok(runner) => runner,
            Err(e) => {
                queue.close();
                stage.join(Instant::now() + SHUTDOWN_DEADLINE);
                return Err(e);
            }
        };
        Ok(Self {
            queue,
            runner,
            stage,
            seed: None,
            sources: Vec::new(),
        })
    }

    /// [`start_with_budget`](Self::start_with_budget) with the default
    /// byte budget ([`QueueBytes::DEFAULT`](syte_common::QueueBytes::DEFAULT)).
    pub fn start(
        capacity: usize,
        sensors: Vec<Box<dyn Sensor>>,
        stamper: EventStamper,
        consumer: Box<dyn Consumer>,
        on_consumer_failure: Box<dyn FnOnce() + Send>,
    ) -> io::Result<Self> {
        let budget = crate::queue::default_budget();
        Self::start_with_budget(
            capacity,
            budget,
            sensors,
            stamper,
            consumer,
            on_consumer_failure,
        )
    }

    pub(crate) fn start_seed(&mut self, startup: Arc<Startup>, root: PathBuf) {
        self.seed = startup.start(root, &self.queue);
    }

    /// Adds `source`'s counters to every later [`stats`](Self::stats)
    /// handle's snapshot, after the queue's and the stage's.
    pub fn add_counters(&mut self, source: Arc<dyn CounterSource>) {
        self.sources.push(source);
    }

    /// A handle that reads the counters from any thread (P1.4.4).
    pub fn stats(&self) -> PipelineStats {
        PipelineStats {
            queue: Arc::clone(&self.queue),
            sensors: self.runner.stats(),
            stage: self.stage.stats(),
            sources: self.sources.clone(),
        }
    }

    /// Stops the sensors, closes the queue and lets the consumer drain it,
    /// all by `deadline`.
    pub fn shutdown(self, deadline: Instant) -> ShutdownReport {
        self.shutdown_after(deadline, || ())
    }

    /// [`shutdown`](Self::shutdown), calling `flush` between the end of the
    /// sensors and that of the queue.
    pub(crate) fn shutdown_after(self, deadline: Instant, flush: impl FnOnce()) -> ShutdownReport {
        let stats = self.stats();
        if let Some(worker) = &self.seed {
            worker.startup.cancel();
        }
        let hung_sensors = self.runner.stop(deadline);
        flush();
        self.queue.close();
        let consumer_finished = self.stage.join(deadline);
        ShutdownReport {
            hung_sensors,
            consumer_finished,
            seed_finished: self.seed.is_none_or(|worker| worker.join(deadline)),
            consumer_failed: stats.stage.failed(),
            snapshot: stats.snapshot(),
        }
    }
}

/// Reads the pipeline's counters from any thread.
#[derive(Debug, Clone)]
pub struct PipelineStats {
    queue: Arc<Queue>,
    sensors: SensorStats,
    stage: StageStats,
    sources: Vec<Arc<dyn CounterSource>>,
}

impl PipelineStats {
    /// Raises an agent health flag and wakes the consumer if it was not
    /// set (`Queue::raise_health`). Any thread; never waits on the disk.
    pub fn raise_health(&self, alert: AgentAlert) {
        self.queue.raise_health(alert);
    }

    /// Wakes the consumer for work outside the queue (scan matches,
    /// `control::scan`). Any thread; never waits beyond the queue lock.
    pub(crate) fn wake_consumer(&self) {
        self.queue.wake();
    }

    pub(crate) fn successes(&self, times: &mut CheckTimes) {
        for source in &self.sources {
            source.successes(times);
        }
    }

    /// Missing or ambiguous sources give no evidence.
    pub(crate) fn watch_ages(&self) -> WatchAges {
        let mut reports = self.sources.iter().filter_map(|source| source.watch_ages());
        match (reports.next(), reports.next()) {
            (Some(ages), None) => ages,
            _ => WatchAges::default(),
        }
    }

    /// The counters now.
    pub fn snapshot(&self) -> PipelineSnapshot {
        let mut sources = Vec::new();
        for source in &self.sources {
            source.counters(&mut sources);
        }
        PipelineSnapshot {
            sensors: self.sensors.snapshot(),
            queue: self.queue.snapshot(),
            stage: self.stage.counters(),
            sources,
        }
    }
}

/// The pipeline's threads for the watchdog: the consumer (poked through
/// [`Queue::probe`]) and every sensor (`service::watchdog` module docs).
impl Watch for PipelineStats {
    fn poke(&self) {
        self.queue.probe();
    }

    fn sample(&self, out: &mut Vec<Watched>) {
        out.push(Watched::new("consumer", self.queue.consumer().progress()));
        self.sensors.sample(out);
    }
}

/// The pipeline's counters at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineSnapshot {
    /// Per sensor, in start order.
    pub sensors: Vec<SensorSnapshot>,
    /// The queue.
    pub queue: QueueSnapshot,
    /// The consumer stage's named counters.
    pub stage: Vec<Counter>,
    /// The added sources' counters ([`Pipeline::add_counters`]).
    pub sources: Vec<Counter>,
}

impl PipelineSnapshot {
    /// The `sensors` list of the `status` response.
    pub fn sensor_statuses(&self) -> Vec<SensorStatus> {
        self.sensors.iter().map(SensorSnapshot::status).collect()
    }

    /// The `pipeline` list of the `status` response: the queue's counters,
    /// then the stage's, then the added sources'.
    pub fn counters(&self) -> Vec<Counter> {
        let mut counters = self.queue.counters();
        counters.extend(self.stage.iter().cloned());
        counters.extend(self.sources.iter().cloned());
        counters
    }
}

#[cfg(test)]
mod tests;
