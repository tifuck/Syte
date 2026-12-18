//! The `observations` sampler: one worker thread runs `procfs::observe`
//! on demand for a window of the published live process list, never on
//! the event path or the control loop (LINUX-SENSORS.md, on-demand
//! console observations; `crates/sensor-linux/README.md`).
//!
//! - Single flight: at most one sample runs, shared by every client. A
//!   request starts one only if none started in the last [`INTERVAL`];
//!   otherwise it waits for the running one or gets the cached sample.
//!   With no reader the worker sleeps and reads nothing.
//! - Readers of one sample share its [`DEADLINE`], counted from the
//!   request that started it: a reader that joins late waits only for
//!   what is left. Once the deadline passed, a sample still running (a
//!   read blocked in the kernel, or a worker that died) can no longer be
//!   published, so every later request is answered at once from the cache,
//!   marked stale, and starts no second sample until that one ends.
//! - Window: at most [`OBSERVE_MAX_KEYS`] keys of the live list, starting
//!   where the previous window ended, so larger lists rotate.
//! - Shutdown or a missed deadline discards a sample (also when rechecked
//!   under the lock at publication): the previous sample stays with its
//!   own time, marked stale. Without one the answer is `unavailable`,
//!   never an empty sample.
//! - Started only when the agent runs in the initial pid and time
//!   namespaces, so keys from the live list match `/proc`.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use syte_common::{
    BootId, List, MonoTime, ObservationGaps, ObservationSample, ObservedExecutable,
    ObservedProcess, ObservedSocket, ProcessKey, Text,
};
use syte_sensor_linux::procfs::{self, Observations, limits::OBSERVE_MAX_KEYS};

use super::tap::Hub;

/// The shortest time between two sample starts.
pub const INTERVAL: Duration = Duration::from_secs(5);

/// How long one sample may take, from the request that started it,
/// before it is discarded; also the longest a client waits for it.
pub const DEADLINE: Duration = Duration::from_secs(2);

/// A cached sample older than this is stale even without a missed refresh.
const STALE_AFTER: Duration = Duration::from_secs(10);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every change under this lock completes before anything can panic.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a request gets from [`Observer::request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ticket {
    /// Answer from [`Observer::current`] now.
    Ready,
    /// Wait until [`Observer::finished_since`] `finished`, at most
    /// `until`.
    Wait {
        /// The count of finished samples when it was asked.
        finished: u64,
        /// The running sample's deadline.
        until: Instant,
    },
    /// The running sample missed its deadline: answer from
    /// [`Observer::current`], marked stale, now.
    Late,
}

#[derive(Debug, Default)]
struct State {
    /// The latest published sample, with `age_ns` 0 and `stale` false.
    sample: Option<Arc<ObservationSample>>,
    /// A refresh was asked for and the worker has not taken it yet.
    wanted: bool,
    running: bool,
    started: Option<Instant>,
    /// Refreshes finished, published or not.
    finished: u64,
    /// The last refresh finished without publishing.
    missed: bool,
    /// Where the next window starts in the live list.
    next: usize,
}

/// The sampler shared by the worker and the control thread.
#[derive(Debug)]
pub struct Observer {
    hub: Arc<Hub>,
    proc_root: PathBuf,
    stop: AtomicBool,
    state: Mutex<State>,
    wake: Condvar,
}

impl Observer {
    /// A sampler over `proc_root` for the live list `hub` publishes, and
    /// its worker thread (named `observe`).
    pub fn start(hub: Arc<Hub>, proc_root: PathBuf) -> io::Result<(Arc<Self>, ObserverThread)> {
        let observer = Arc::new(Self::new(hub, proc_root));
        let worker = Arc::clone(&observer);
        let (ended_tx, ended) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("observe".to_owned())
            .spawn(move || {
                let _ended = ended_tx;
                let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| worker.run()));
                if run.is_err() {
                    log::error!("observations: the sampler panicked; samples are unavailable");
                }
            })?;
        Ok((
            Arc::clone(&observer),
            ObserverThread {
                observer,
                thread,
                ended,
            },
        ))
    }

    pub(super) fn new(hub: Arc<Hub>, proc_root: PathBuf) -> Self {
        Self {
            hub,
            proc_root,
            stop: AtomicBool::new(false),
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
        }
    }

    /// Starts a refresh when one is due and none runs (module docs).
    pub fn request(&self, now: Instant) -> Ticket {
        let mut state = lock(&self.state);
        if state.running {
            let until = state.started.unwrap_or(now) + DEADLINE;
            if now >= until {
                return Ticket::Late;
            }
            return Ticket::Wait {
                finished: state.finished,
                until,
            };
        }
        if state.started.is_some_and(|at| now < at + INTERVAL) {
            return Ticket::Ready;
        }
        state.wanted = true;
        state.running = true;
        state.started = Some(now);
        self.wake.notify_one();
        Ticket::Wait {
            finished: state.finished,
            until: now + DEADLINE,
        }
    }

    /// Whether a refresh finished after `ticket` was taken.
    pub fn finished_since(&self, ticket: u64) -> bool {
        lock(&self.state).finished > ticket
    }

    /// The cached sample with its age now; `late` marks it stale (a
    /// refresh did not finish in time). `None` before the first sample.
    pub fn current(&self, late: bool) -> Option<ObservationSample> {
        let (sample, missed) = {
            let state = lock(&self.state);
            (state.sample.clone()?, state.missed)
        };
        let mut sample = (*sample).clone();
        let now = crate::alerts::health_clock().0.as_nanos();
        sample.age_ns = now.saturating_sub(sample.observed_ns.as_nanos());
        sample.stale = late || missed || Duration::from_nanos(sample.age_ns) > STALE_AFTER;
        Some(sample)
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn run(&self) {
        loop {
            let (start, deadline) = {
                let mut state = lock(&self.state);
                while !state.wanted && !self.stopped() {
                    state = self
                        .wake
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                if self.stopped() {
                    return;
                }
                state.wanted = false;
                let started = state.started.unwrap_or_else(Instant::now);
                (state.next, started + DEADLINE)
            };
            let sampled = self.sample(start, deadline);
            let mut state = lock(&self.state);
            let sampled = sampled.filter(|_| !self.stopped() && Instant::now() < deadline);
            state.running = false;
            state.finished += 1;
            state.missed = sampled.is_none();
            if let Some((sample, next)) = sampled {
                state.sample = Some(Arc::new(sample));
                state.next = next;
            }
            drop(state);
            self.hub.waker().wake();
        }
    }

    /// One window from `start`, and where the next one starts; `None` if
    /// cancelled, past `deadline` or without a live list.
    fn sample(&self, start: usize, deadline: Instant) -> Option<(ObservationSample, usize)> {
        let (boot_id, partial, keys) = self.hub.with_processes(|list| {
            let keys: Vec<ProcessKey> = list.processes.items().iter().map(|p| p.key).collect();
            let partial = list.seeding || list.incomplete || list.processes.is_truncated();
            (list.boot_id, partial, keys)
        })?;
        // shortcut: the window is an index into a list that changes between
        // samples, so a rotation can skip or repeat a key; exact rotation
        // would need a cursor by key.
        let start = if start < keys.len() { start } else { 0 };
        let window: Vec<ProcessKey> = keys
            .iter()
            .cycle()
            .skip(start)
            .take(keys.len().min(OBSERVE_MAX_KEYS))
            .copied()
            .collect();
        let next = (start + window.len()) % keys.len().max(1);
        let observed_ns = crate::alerts::health_clock().0;
        let late = || self.stopped() || Instant::now() >= deadline;
        let found = procfs::observe(&self.proc_root, &window, late)?;
        if late() {
            return None;
        }
        let sample = body(
            found,
            boot_id,
            observed_ns,
            (keys.len(), window.len()),
            partial,
        );
        Some((sample, next))
    }
}

fn gaps(g: procfs::ObservationGaps) -> ObservationGaps {
    ObservationGaps {
        missing: g.missing,
        denied: g.denied,
        failed: g.failed,
        malformed: g.malformed,
        stale: g.stale,
        limited: g.limited,
        other_namespace: g.other_namespace,
        unmatched: g.unmatched,
    }
}

fn body(
    found: Observations,
    boot_id: BootId,
    observed_ns: MonoTime,
    (eligible, offered): (usize, usize),
    partial: bool,
) -> ObservationSample {
    let processes: List<ObservedProcess, _> = found
        .processes
        .into_iter()
        .map(|p| ObservedProcess {
            key: p.key,
            state: char::from(p.state),
            cpu_ticks: p.cpu_ticks,
            rss_bytes: p.rss_bytes,
            service: p.service.as_deref().map(|s| Text::from_bytes(s.as_bytes())),
            executable: p.executable.map(|exe| ObservedExecutable {
                id: exe.id,
                path: if exe.path.is_truncated() {
                    Text::from_partial_bytes(exe.path.as_bytes())
                } else {
                    Text::from_bytes(exe.path.as_bytes())
                },
                size_bytes: exe.size_bytes,
                mode: exe.mode,
                mtime_secs: exe.mtime_secs,
            }),
        })
        .collect();
    let sockets: List<ObservedSocket, _> = found
        .sockets
        .into_iter()
        .map(|s| ObservedSocket {
            owner: s.owner,
            inode: s.inode,
            connection: s.connection,
            listening: s.listening,
        })
        .collect();
    let incomplete = partial
        || offered < eligible
        || found.gaps.is_partial()
        || found.socket_gaps.is_partial()
        || processes.is_truncated()
        || sockets.is_truncated();
    ObservationSample {
        boot_id,
        observed_ns,
        age_ns: 0,
        stale: false,
        incomplete,
        eligible: u32::try_from(eligible).unwrap_or(u32::MAX),
        offered: u32::try_from(offered).unwrap_or(u32::MAX),
        processes,
        sockets,
        gaps: gaps(found.gaps),
        socket_gaps: gaps(found.socket_gaps),
    }
}

/// The running worker.
#[derive(Debug)]
pub struct ObserverThread {
    observer: Arc<Observer>,
    thread: JoinHandle<()>,
    ended: Receiver<()>,
}

impl ObserverThread {
    /// Cancels a sample in flight and waits for the thread until
    /// `deadline`. Returns whether it ended; a read blocked in the kernel
    /// can outlast cancellation.
    pub fn shutdown(self, deadline: Instant) -> bool {
        {
            let _state = lock(&self.observer.state);
            self.observer.stop.store(true, Ordering::Relaxed);
            self.observer.wake.notify_all();
        }
        let left = deadline.saturating_duration_since(Instant::now());
        match self.ended.recv_timeout(left) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                let _ = self.thread.join();
                true
            }
            Err(RecvTimeoutError::Timeout) => {
                log::error!("observation sampler did not finish within the shutdown deadline");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests;
