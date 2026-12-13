//! The systemd watchdog: keep-alives only while the agent's essential
//! threads make progress.
//!
//! # Why
//!
//! fanotify permission events have no kernel timeout: while the agent
//! holds one unanswered, the process that opened the file waits
//! (docs/research/2026-12-12-plan-review.md, "Permission events have no
//! kernel timeout"). A hung or stopped (`SIGSTOP`) agent therefore stalls
//! file access until it dies, which closes its descriptors and releases
//! the events (THREAT-MODEL.md). With `WatchdogSec=` systemd kills an
//! agent that sends no `WATCHDOG=1` within that time and restarts it. A
//! keep-alive from a timer thread alone would prove only that the timer
//! runs, so a keep-alive here means "every essential thread made progress
//! since the last check".
//!
//! # When it runs
//!
//! systemd sets `WATCHDOG_USEC` (and `WATCHDOG_PID`, the main pid) when
//! the unit has `WatchdogSec=`. [`interval`] reads them as
//! sd_watchdog_enabled(3) does
//! (<https://www.freedesktop.org/software/systemd/man/latest/sd_watchdog_enabled.html>):
//! a decimal count of microseconds, neither 0 nor `u64::MAX`, for this
//! process if `WATCHDOG_PID` is unset or names it. Without both a
//! watchdog interval and a notification socket no watchdog thread runs.
//!
//! # The check
//!
//! The `watchdog` thread wakes every quarter of the interval ([`tick`];
//! systemd recommends half or more often). Each turn it:
//!
//! 1. samples a progress count of every essential thread ([`Watch`]);
//! 2. compares it with the previous turn ([`Checker`]): a thread whose
//!    count did not move is stalled; a thread that has ended (a failed
//!    sensor the runner recorded, the control thread after a panic it
//!    survived) is not;
//! 3. sends `WATCHDOG=1` if no thread is stalled; otherwise sends nothing
//!    and logs once at error level which threads stalled;
//! 4. pokes the threads that may be idle, so a healthy idle thread shows
//!    progress by the next turn.
//!
//! systemd acts only when no keep-alive arrived for the whole interval,
//! four turns: one slow turn is tolerated, a thread stuck for an interval
//! is not. Worst case from a thread hanging to the kill: one turn to
//! notice, plus the interval since the last keep-alive, about 1.25 times
//! the interval. A stopped process (`SIGSTOP`) sends nothing at once:
//! killed within the interval.
//!
//! # Progress of each thread, with no CPU while idle
//!
//! - `consumer`: blocks on the queue's condition variable while the queue
//!   is empty. It bumps a counter on every event and every wake-up
//!   ([`Queue::pop`](crate::queue::Queue::pop)); the poke is
//!   [`Queue::probe`](crate::queue::Queue::probe), one condition-variable
//!   notification under the queue lock.
//! - `control`: blocks in `poll(2)`. It bumps a counter every time `poll`
//!   returns; the poke writes its `eventfd`.
//! - `sensor-<name>`: by the runner's rule it returns from a bounded wait
//!   on its source at least every
//!   [`MAX_POLL_TIMEOUT`](crate::runner::MAX_POLL_TIMEOUT) (100 ms).
//!   Sensor code is not asked to report anything: the count is the
//!   kernel's `voluntary_ctxt_switches` of the thread
//!   (`/proc/self/task/<tid>/status`, proc(5)), which grows each time the
//!   thread sleeps in such a wait, plus the sensor's event counters,
//!   which grow while it is busy and never sleeps. A sensor blocked
//!   without a timeout, deadlocked, stuck in an uninterruptible wait or
//!   spinning without events shows neither. A sensor whose state is no
//!   longer "running" (failed, panicked, stopped) is not checked. If the
//!   file cannot be read the sensor counts as alive (logged once at warn
//!   level): a missing `/proc` is not a hung thread, and treating it as
//!   one would restart the agent in a loop.
//!
//! The cost while idle: one wake-up of the watchdog, the consumer and the
//! control thread per turn (every 2.5 s with `WatchdogSec=10s`), one
//! small procfs read per sensor and one datagram.
//!
//! Not watched: the main thread (blocked on its channel until a shutdown
//! request) and the `signals` thread (blocked reading a pipe). If either
//! hangs, `systemctl stop` still ends the agent through `TimeoutStopSec=`
//! and `SIGKILL`.
//!
//! If the watchdog thread itself dies or blocks (for example on a
//! deadlocked queue lock during [`Watch::poke`]), keep-alives stop too,
//! which is the safe direction.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::notify::Notifier;

/// The environment variable with the watchdog interval in microseconds.
pub const WATCHDOG_USEC: &str = "WATCHDOG_USEC";

/// The environment variable with the pid the watchdog applies to.
pub const WATCHDOG_PID: &str = "WATCHDOG_PID";

/// Why the watchdog variables were not usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntervalError {
    /// `WATCHDOG_USEC` is not a decimal number of microseconds, or is 0 or
    /// `u64::MAX` (not a time span).
    Usec(String),
    /// `WATCHDOG_PID` is not a decimal pid.
    Pid(String),
}

impl fmt::Display for IntervalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usec(value) => write!(f, "{WATCHDOG_USEC}={value} is not a usable interval"),
            Self::Pid(value) => write!(f, "{WATCHDOG_PID}={value} is not a pid"),
        }
    }
}

impl std::error::Error for IntervalError {}

/// The watchdog interval systemd expects from process `own_pid`, given
/// the values of [`WATCHDOG_USEC`] and [`WATCHDOG_PID`]. `Ok(None)`: no
/// watchdog for this process.
pub fn interval(
    usec: Option<&OsStr>,
    pid: Option<&OsStr>,
    own_pid: u32,
) -> Result<Option<Duration>, IntervalError> {
    let Some(usec) = usec else {
        return Ok(None);
    };
    let shown = |value: &OsStr| crate::logger::escape(&value.to_string_lossy());
    let micros = usec
        .to_str()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n != 0 && n != u64::MAX)
        .ok_or_else(|| IntervalError::Usec(shown(usec)))?;
    if let Some(pid) = pid {
        let pid = pid
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| IntervalError::Pid(shown(pid)))?;
        if pid != own_pid {
            return Ok(None);
        }
    }
    Ok(Some(Duration::from_micros(micros)))
}

/// How often the watchdog thread checks and sends: a quarter of the
/// interval.
pub fn tick(interval: Duration) -> Duration {
    interval / 4
}

/// A thread's progress counter, bumped by the thread itself.
#[derive(Debug, Default)]
pub struct Heartbeat {
    beats: AtomicU64,
    ended: AtomicBool,
}

impl Heartbeat {
    /// A heartbeat at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records progress: one loop turn or one return from a wait.
    pub fn beat(&self) {
        self.beats.fetch_add(1, Ordering::Relaxed);
    }

    /// Records that the thread has ended; it is no longer checked.
    pub fn end(&self) {
        self.ended.store(true, Ordering::Relaxed);
    }

    /// The progress now.
    pub fn progress(&self) -> Progress {
        if self.ended.load(Ordering::Relaxed) {
            Progress::Ended
        } else {
            Progress::Count(self.beats.load(Ordering::Relaxed))
        }
    }
}

/// What a sample says about one thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// A count that grows while the thread makes progress.
    Count(u64),
    /// The thread has ended and its end was recorded: not a stall.
    Ended,
    /// Cannot be told (logged where it happens): counts as alive.
    Unknown,
}

/// One thread's sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    /// The thread's name, for the log.
    pub name: String,
    /// Its progress now.
    pub progress: Progress,
}

impl Watched {
    /// A sample of the thread `name`.
    pub fn new(name: impl Into<String>, progress: Progress) -> Self {
        Self {
            name: name.into(),
            progress,
        }
    }
}

/// Essential threads the watchdog checks.
pub trait Watch: Send {
    /// Wakes the threads that may be blocked while idle, so they show
    /// progress by the next sample. Must not block for long.
    fn poke(&self);

    /// Appends one sample per thread, in a stable order.
    fn sample(&self, out: &mut Vec<Watched>);
}

/// Compares each turn's samples with the previous turn's.
#[derive(Debug, Default)]
pub struct Checker {
    last: Vec<(String, u64)>,
}

impl Checker {
    /// A checker with no previous turn: its first check finds nothing
    /// stalled.
    pub fn new() -> Self {
        Self::default()
    }

    /// The names of the threads whose count did not move since the
    /// previous check. Threads that ended, cannot be told, or were not in
    /// the previous check are not stalled.
    pub fn check(&mut self, samples: &[Watched]) -> Vec<String> {
        let stalled = samples
            .iter()
            .filter(|s| {
                let Progress::Count(now) = s.progress else {
                    return false;
                };
                self.last
                    .iter()
                    .any(|(name, before)| *name == s.name && *before == now)
            })
            .map(|s| s.name.clone())
            .collect();
        self.last = samples
            .iter()
            .filter_map(|s| match s.progress {
                Progress::Count(n) => Some((s.name.clone(), n)),
                Progress::Ended | Progress::Unknown => None,
            })
            .collect();
        stalled
    }
}

/// The running `watchdog` thread.
#[derive(Debug)]
pub struct Watchdog {
    stop: Sender<()>,
    thread: JoinHandle<()>,
}

impl Watchdog {
    /// Starts the thread: a check and, if all is well, a keep-alive at
    /// once and then every [`tick`] of `interval`.
    pub fn start(
        notifier: Arc<Notifier>,
        interval: Duration,
        watches: Vec<Box<dyn Watch>>,
    ) -> io::Result<Self> {
        let (stop, stopped) = mpsc::channel::<()>();
        let every = tick(interval);
        let thread = thread::Builder::new()
            .name("watchdog".to_owned())
            .spawn(move || {
                let mut checker = Checker::new();
                let mut samples = Vec::new();
                let mut was_stalled = false;
                loop {
                    samples.clear();
                    for watch in &watches {
                        watch.sample(&mut samples);
                    }
                    let stalled = checker.check(&samples);
                    if stalled.is_empty() {
                        if was_stalled {
                            log::warn!("watchdog: every thread progresses again");
                        }
                        notifier.watchdog();
                    } else if !was_stalled {
                        log::error!(
                            "watchdog: no progress from {} within {every:?}; keep-alives \
                             stop, systemd restarts the agent if this lasts {interval:?}",
                            stalled.join(", ")
                        );
                    }
                    was_stalled = !stalled.is_empty();
                    for watch in &watches {
                        watch.poke();
                    }
                    match stopped.recv_timeout(every) {
                        Err(RecvTimeoutError::Timeout) => {}
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                    }
                }
            })?;
        Ok(Self { stop, thread })
    }

    /// Stops the thread and waits for it: at most one turn's check.
    pub fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.thread.join();
    }
}

/// The kernel's count of voluntary context switches of thread `tid` of
/// this process, or `None` if it cannot be read.
pub fn voluntary_switches(tid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/self/task/{tid}/status")).ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
        .and_then(|value| value.trim().parse().ok())
}

/// The calling thread's id, from `/proc/thread-self` (`<pid>/task/<tid>`).
pub fn current_tid() -> Option<u32> {
    let link = std::fs::read_link("/proc/thread-self").ok()?;
    link.file_name()?.to_str()?.parse().ok()
}

#[cfg(test)]
mod tests;
