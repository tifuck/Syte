//! The sensor runner: one named OS thread per sensor, the shared stop
//! signal, failure recording and the stop deadline.
//!
//! # Rules for sensor authors
//!
//! - [`Sensor::run`] checks [`SensorContext::stop_requested`] at least
//!   every [`MAX_POLL_TIMEOUT`]: every blocking wait on its source (ring
//!   buffer poll, fanotify read, journal wait) uses a timeout of at most
//!   that, so a stop takes effect within it.
//! - A sensor never waits on the queue: [`SensorContext::emit`] returns at
//!   once.
//! - A sensor that cannot start or loses its source returns a
//!   [`SensorError`]; a panic is caught at the thread boundary and recorded
//!   the same way. Its kinds are then not covered, which the snapshot
//!   reports for `ctl status`.
//!
//! # Restart policy
//!
//! None. A failed sensor stays failed until the agent restarts; the others
//! keep running. A failure is logged at error level with the kinds no
//! longer covered and shown in the snapshot. Restarting in-process would
//! hide a broken source behind a loop of retries; a sensor failure is rare
//! and systemd restarts the whole agent (P5.3.1, P5.3.6), which also
//! re-runs the capability probe (P1.4.3). A bounded-backoff restart can be
//! added here if a source turns out to fail transiently.
//!
//! # Stop
//!
//! [`SensorRunner::stop`] requests the stop and waits until every sensor
//! thread has returned or the deadline passes. Every thread holds a clone
//! of one channel sender and drops it when it ends, so the wait is one
//! `recv_timeout` on the receiver: no polling. A thread still running at
//! the deadline is reported as hung, logged and left detached; the process
//! exits anyway, since a hung agent protects nothing and systemd restarts
//! it.

use std::any::Any;
use std::fmt;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use antimalware_common::{
    EventKind, Ident, MessageText, Sensor, SensorContext, SensorCounters, SensorError,
    SensorStatus, StopSignal,
};

use crate::queue::Queue;
use crate::service::watchdog::{self, Progress, Watched};

/// The longest a sensor may wait on its source before it checks the stop
/// signal again. Sensor authors use it as their poll timeout.
pub const MAX_POLL_TIMEOUT: Duration = Duration::from_millis(100);

/// What a sensor is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SensorState {
    /// Running on its thread.
    Running,
    /// Returned `Ok(())`.
    Stopped,
    /// Returned an error; its kinds are not covered.
    Failed(SensorError),
    /// Panicked; its kinds are not covered. The panic message, bounded.
    Panicked(MessageText),
    /// Did not return within the stop deadline.
    Hung,
}

impl fmt::Display for SensorState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => f.write_str("running"),
            Self::Stopped => f.write_str("stopped"),
            Self::Failed(e) => write!(f, "failed: {e}"),
            Self::Panicked(message) => write!(f, "panicked: {message}"),
            Self::Hung => f.write_str("hung"),
        }
    }
}

/// What the runner keeps per sensor, shared with the sensor's thread.
struct Record {
    name: Ident,
    kinds: Box<[EventKind]>,
    counters: SensorCounters,
    state: Mutex<SensorState>,
    /// The thread's kernel id, for the watchdog's progress check.
    tid: OnceLock<u32>,
}

impl Record {
    fn set(&self, state: SensorState) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = state;
    }

    fn state(&self) -> SensorState {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// One sensor's state and counters at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorSnapshot {
    /// The sensor's own counters: `sent` is what the queue accepted,
    /// `dropped` what it refused.
    pub counters: SensorStatus,
    /// Its accepted events the queue evicted later.
    pub evicted: u64,
    /// The kinds it emits.
    pub kinds: Vec<EventKind>,
    /// What it is doing.
    pub state: SensorState,
}

impl SensorSnapshot {
    /// The entry of the `status` response: `seen`, `filtered` and `sent`
    /// as the sensor counted them, `dropped` its refused events plus its
    /// evicted ones, so `dropped` is every event of this sensor the agent
    /// lost after it was read.
    pub fn status(&self) -> SensorStatus {
        SensorStatus {
            dropped: self.counters.dropped.saturating_add(self.evicted),
            ..self.counters.clone()
        }
    }

    /// Whether the sensor's kinds are covered: only while it runs.
    pub fn covers(&self) -> bool {
        self.state == SensorState::Running
    }
}

/// Runs sensors on their threads until [`stop`](SensorRunner::stop).
pub struct SensorRunner {
    queue: Arc<Queue>,
    stop: Arc<StopSignal>,
    records: Arc<[Arc<Record>]>,
    threads: Vec<JoinHandle<()>>,
    ended: Receiver<()>,
}

impl fmt::Debug for SensorRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SensorRunner")
            .field("sensors", &self.records.len())
            .finish_non_exhaustive()
    }
}

impl SensorRunner {
    /// Starts each sensor on its own thread, named `sensor-<name>`. Sensor
    /// `i` sends through the queue's sink `i`, so the queue must be made
    /// for at least `sensors.len()` sources. Fails if a thread cannot be
    /// spawned; the sensors started before are stopped again.
    pub fn start(queue: &Arc<Queue>, sensors: Vec<Box<dyn Sensor>>) -> io::Result<Self> {
        let records: Arc<[Arc<Record>]> = sensors
            .iter()
            .map(|sensor| {
                Arc::new(Record {
                    name: sensor.name().clone(),
                    kinds: sensor.kinds().into(),
                    counters: SensorCounters::new(),
                    state: Mutex::new(SensorState::Running),
                    tid: OnceLock::new(),
                })
            })
            .collect();
        let (ended_tx, ended) = mpsc::channel();
        let mut runner = Self {
            queue: Arc::clone(queue),
            stop: Arc::new(StopSignal::new()),
            records: Arc::clone(&records),
            threads: Vec::with_capacity(sensors.len()),
            ended,
        };
        for (i, (sensor, record)) in sensors.into_iter().zip(records.iter()).enumerate() {
            let spawned = runner.spawn(i, sensor, Arc::clone(record), ended_tx.clone());
            if let Err(e) = spawned {
                drop(ended_tx);
                runner.stop(Instant::now() + MAX_POLL_TIMEOUT * 10);
                return Err(e);
            }
        }
        Ok(runner)
    }

    fn spawn(
        &mut self,
        index: usize,
        mut sensor: Box<dyn Sensor>,
        record: Arc<Record>,
        ended: Sender<()>,
    ) -> io::Result<()> {
        let sink = self.queue.sink(index).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "queue made for fewer sensors")
        })?;
        let stop = Arc::clone(&self.stop);
        let thread = thread::Builder::new()
            .name(format!("sensor-{}", record.name))
            .spawn(move || {
                if let Some(tid) = watchdog::current_tid() {
                    let _ = record.tid.set(tid);
                }
                let ctx = SensorContext::new(&sink, &record.counters, &stop);
                let result = panic::catch_unwind(AssertUnwindSafe(|| sensor.run(ctx)));
                let state = match result {
                    Ok(Ok(())) => SensorState::Stopped,
                    Ok(Err(e)) => SensorState::Failed(e),
                    Err(payload) => SensorState::Panicked(panic_message(payload.as_ref())),
                };
                report_end(&record, &state, stop.is_requested());
                record.set(state);
                // Last: the runner reads the state once every sender is gone.
                drop(ended);
            })?;
        log::info!("sensor {} started", self.records[index].name);
        self.threads.push(thread);
        Ok(())
    }

    /// The state and counters of every sensor, in start order, with the
    /// evictions the queue attributed to each. Cheap; any thread.
    pub fn snapshot(&self) -> Vec<SensorSnapshot> {
        snapshot(&self.records, &self.queue)
    }

    /// A handle that takes snapshots from another thread.
    pub fn stats(&self) -> SensorStats {
        SensorStats {
            records: Arc::clone(&self.records),
            queue: Arc::clone(&self.queue),
        }
    }

    /// Requests the stop and waits for every sensor thread until
    /// `deadline`. Returns the names of the sensors still running then,
    /// which are recorded as [`SensorState::Hung`] and logged.
    pub fn stop(mut self, deadline: Instant) -> Vec<Ident> {
        self.stop.request();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.ended.recv_timeout(left) {
                Ok(()) => {}
                Err(RecvTimeoutError::Disconnected | RecvTimeoutError::Timeout) => break,
            }
        }
        let mut hung = Vec::new();
        for (thread, record) in self.threads.drain(..).zip(self.records.iter()) {
            // A thread that recorded its end is past the sensor's code and
            // about to exit.
            if record.state() != SensorState::Running {
                // The closure catches panics, so join only returns Ok.
                let _ = thread.join();
            } else {
                log::error!(
                    "sensor {} did not stop within the shutdown deadline",
                    record.name
                );
                record.set(SensorState::Hung);
                hung.push(record.name.clone());
            }
        }
        hung
    }
}

/// Takes sensor snapshots from any thread (for `ctl status`, P1.4.4).
#[derive(Clone)]
pub struct SensorStats {
    records: Arc<[Arc<Record>]>,
    queue: Arc<Queue>,
}

impl fmt::Debug for SensorStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SensorStats")
            .field("sensors", &self.records.len())
            .finish_non_exhaustive()
    }
}

impl SensorStats {
    /// As [`SensorRunner::snapshot`].
    pub fn snapshot(&self) -> Vec<SensorSnapshot> {
        snapshot(&self.records, &self.queue)
    }

    /// The watchdog's samples, one per sensor (`sensor-<name>`): a sensor
    /// no longer running has ended; a running one counts its thread's
    /// voluntary context switches plus its event counters (the
    /// `service::watchdog` module docs). If the thread's procfs entry
    /// cannot be read, the sample is unknown and a warning is logged once.
    pub fn sample(&self, out: &mut Vec<Watched>) {
        static WARNED: AtomicBool = AtomicBool::new(false);
        for record in self.records.iter() {
            let name = format!("sensor-{}", record.name);
            let progress = if record.state() != SensorState::Running {
                Progress::Ended
            } else {
                let switches = record
                    .tid
                    .get()
                    .and_then(|&tid| watchdog::voluntary_switches(tid));
                match switches {
                    Some(switches) => {
                        let c = record.counters.status(record.name.clone());
                        Progress::Count(
                            switches
                                .wrapping_add(c.seen)
                                .wrapping_add(c.filtered)
                                .wrapping_add(c.sent)
                                .wrapping_add(c.dropped),
                        )
                    }
                    None => {
                        if !WARNED.swap(true, Ordering::Relaxed) {
                            log::warn!(
                                "watchdog: cannot read the context switches of {name}; \
                                 sensors count as alive"
                            );
                        }
                        Progress::Unknown
                    }
                }
            };
            out.push(Watched::new(name, progress));
        }
    }
}

fn snapshot(records: &[Arc<Record>], queue: &Queue) -> Vec<SensorSnapshot> {
    let evicted = queue.snapshot().evicted_by_source;
    records
        .iter()
        .enumerate()
        .map(|(i, record)| SensorSnapshot {
            counters: record.counters.status(record.name.clone()),
            evicted: evicted.get(i).copied().unwrap_or(0),
            kinds: record.kinds.to_vec(),
            state: record.state(),
        })
        .collect()
}

/// Logs how a sensor thread ended.
fn report_end(record: &Record, state: &SensorState, stop_requested: bool) {
    let kinds = || {
        let names: Vec<&str> = record.kinds.iter().map(|k| k.as_str()).collect();
        names.join(", ")
    };
    match state {
        SensorState::Stopped if stop_requested => log::info!("sensor {} stopped", record.name),
        SensorState::Stopped => log::warn!(
            "sensor {} returned without a stop request; not covered: {}",
            record.name,
            kinds()
        ),
        SensorState::Running | SensorState::Hung => {}
        SensorState::Failed(_) | SensorState::Panicked(_) => {
            log::error!("sensor {} {state}; not covered: {}", record.name, kinds())
        }
    }
}

/// The message of a panic payload, bounded.
fn panic_message(payload: &(dyn Any + Send)) -> MessageText {
    let text = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("panic without a message");
    MessageText::from(text)
}

#[cfg(test)]
mod tests;
