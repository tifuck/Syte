//! Experimental permission responder. A generation owns exactly one group.
//! Only the analysis thread can touch the scanner, store or finding inbox;
//! it never owns the group or the original permission descriptors.

mod inspect;
mod kernel;
mod stats;

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, StatxFlags, makedev, statx};
use syte_common::{Mode, ResponseConfig};
use syte_engine::ioc::{FileIdentity, ListType};
use syte_engine::rules::{Level, PackStatus, Source};

use crate::alerts::{AlertClient, health_clock};
use crate::control::scan::{Finding, ScanAlerts};
use crate::pipeline::CounterSource;
use crate::reload::ConfigState;
use crate::rules::Rules;

use inspect::{Candidate, Inspector};
use kernel::{Group, Permission};
use stats::Stats;

const TICK: Duration = Duration::from_millis(1);

pub(super) struct Controller {
    alerts: Option<AlertClient>,
    output: Arc<ScanAlerts>,
    host_ok: bool,
    stats: Arc<Stats>,
    // Never replace this thread on reload: it owns the rolling approval limit.
    worker: Option<Arc<Worker>>,
    attached: Option<Attached>,
}

struct Attached {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

#[cfg(test)]
pub(super) fn idle_counters() -> Arc<dyn CounterSource> {
    Arc::<Stats>::default()
}

impl Controller {
    pub(super) fn new(alerts: Option<AlertClient>, output: ScanAlerts, host_ok: bool) -> Self {
        Self {
            alerts,
            output: Arc::new(output),
            host_ok,
            stats: Arc::default(),
            worker: None,
            attached: None,
        }
    }

    pub(super) fn counters(&self) -> Arc<dyn CounterSource> {
        self.stats.clone()
    }

    pub(super) fn note_configured(&self, selected: bool) {
        self.stats
            .configured
            .store(u64::from(selected), Ordering::Relaxed);
    }

    pub(super) fn configure(&mut self, state: &Arc<ConfigState>) {
        if self.attached.is_some() {
            return;
        }
        let (_, config, rules) = state.published();
        let policy = config.response();
        self.note_configured(!policy.pre_exec_list.is_empty());
        let Some(alerts) = &self.alerts else { return };
        if cfg!(any(test, feature = "test-hooks")) || !self.host_ok || !eligible(policy, &rules) {
            return;
        }
        let timeout = Duration::from_millis(policy.pre_exec_timeout_ms.into());
        let inspector = Inspector::new(
            config,
            rules,
            alerts.clone(),
            state.preexec_cache(),
            Arc::clone(&self.stats),
        );
        if self.attach(inspector, timeout).is_err() {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn attach(&mut self, inspector: Inspector, timeout: Duration) -> io::Result<()> {
        let stats = Arc::clone(&self.stats);
        let worker = match &self.worker {
            Some(worker) if worker.thread.is_finished() => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Some(worker) => Arc::clone(worker),
            None => {
                let worker = Arc::new(Worker::start(self.output.clone(), stats.clone())?);
                self.worker = Some(worker.clone());
                worker
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("preexec".into())
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(|| {
                    respond(&stopping, &stats, &worker, inspector, timeout)
                }));
                stats.armed.store(0, Ordering::Release);
                if !matches!(result, Ok(Ok(()))) {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                }
            })?;
        self.attached = Some(Attached { stop, thread });
        Ok(())
    }

    /// Even before `open` succeeds the thread is attached. Never infer
    /// closure from the status gauge, nor detach a still-opening group.
    pub(super) fn disarm(&mut self) -> bool {
        let Some(active) = &self.attached else {
            return true;
        };
        active.stop.store(true, Ordering::Release);
        let until = Instant::now() + Duration::from_millis(100);
        while !active.thread.is_finished() {
            if Instant::now() >= until {
                return false;
            }
            thread::sleep(TICK);
        }
        self.attached = None;
        true
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        if let Some(active) = &self.attached {
            active.stop.store(true, Ordering::Release);
        }
    }
}

fn eligible(policy: &ResponseConfig, rules: &Rules) -> bool {
    policy.mode == Mode::Protect
        && !policy.pre_exec_list.is_empty()
        && (1..=250).contains(&policy.pre_exec_timeout_ms)
        && rules.mode() == Mode::Protect
        && rules.pack().is_some()
        && !rules.pack_refused()
        && rules.set().pack() == PackStatus::Loaded
        && !rules.has_skipped_local()
        && !rules
            .set()
            .diagnostics()
            .iter()
            .any(|d| d.level() == Level::Error)
        && rules.ioc().lists().iter().any(|list| {
            list.source() == Source::Local
                && list.list_type() == ListType::Sha256
                && list.id() == policy.pre_exec_list
                && syte_response::preexec::eligible(
                    policy,
                    list.id(),
                    list.confidence(),
                    list.severity(),
                )
                && rules.ioc().has_sha256_for(list.id())
        })
}

// Instant supplies the worker's absolute deadline. CLOCK_BOOTTIME also
// charges suspend; neither a late result nor a busy queue renews either.
#[derive(Clone, Copy)]
struct Deadline {
    awake: Instant,
    boot: Duration,
}

impl Deadline {
    fn now() -> Self {
        Self {
            awake: Instant::now(),
            boot: Duration::from_nanos(health_clock().0.as_nanos()),
        }
    }

    fn after(self, budget: Duration) -> Self {
        Self {
            awake: self.awake + budget,
            boot: self.boot + budget,
        }
    }

    fn remaining(self, now: Self) -> Duration {
        self.awake
            .saturating_duration_since(now.awake)
            .min(self.boot.saturating_sub(now.boot))
    }
}

struct Worker {
    send: SyncSender<Request>,
    thread: JoinHandle<()>,
}

struct Request {
    // Only the worker locks this. A request retains its own generation.
    inspector: Arc<Mutex<Inspector>>,
    event: Permission,
    deadline: Deadline,
    reply: SyncSender<Option<Candidate>>,
    confirmed: Receiver<Finding>,
}

impl Worker {
    fn start(output: Arc<ScanAlerts>, stats: Arc<Stats>) -> io::Result<Self> {
        // No queue behind a stalled inspection, even across reloads.
        let (send, requests) = sync_channel::<Request>(0);
        let thread = thread::Builder::new()
            .name("preexec-check".into())
            .spawn(move || {
                while let Ok(job) = requests.recv() {
                    if job.deadline.remaining(Deadline::now()).is_zero() {
                        let _ = job.reply.try_send(None);
                        continue;
                    }
                    let Ok(mut inspector) = job.inspector.lock() else {
                        break;
                    };
                    let candidate = inspector.inspect(&job.event, job.deadline.awake);
                    drop(inspector);
                    let report = candidate.is_some();
                    if job.reply.try_send(candidate).is_ok()
                        && report
                        && let Ok(finding) = job.confirmed.recv()
                    {
                        if output.inbox.push(finding) {
                            (output.wake)();
                        } else {
                            stats.errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })?;
        Ok(Self { send, thread })
    }
}

struct Pending {
    event: Permission,
    deadline: Deadline,
    reply: Receiver<Option<Candidate>>,
    confirm: SyncSender<Finding>,
}

fn submit<T>(send: &SyncSender<T>, job: T) -> io::Result<bool> {
    match send.try_send(job) {
        Ok(()) => Ok(true),
        Err(TrySendError::Full(_)) => Ok(false),
        Err(TrySendError::Disconnected(_)) => Err(io::ErrorKind::BrokenPipe.into()),
    }
}

fn poll<T>(
    reply: &Receiver<Option<T>>,
    deadline: Deadline,
    now: Deadline,
    stats: &Stats,
) -> Result<Option<T>, TryRecvError> {
    if deadline.remaining(now).is_zero() {
        stats.timed_out.fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    }
    reply.try_recv()
}

fn respond(
    stop: &AtomicBool,
    stats: &Stats,
    worker: &Worker,
    inspector: Inspector,
    timeout: Duration,
) -> io::Result<()> {
    let inspector = Arc::new(Mutex::new(inspector));
    let mut pending: Option<Pending> = None;
    if stop.load(Ordering::Acquire) {
        return Ok(());
    }
    if worker.thread.is_finished() {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    let group = Group::open()?;
    if stop.load(Ordering::Acquire) {
        return Ok(());
    }
    stats.armed.store(1, Ordering::Release);
    while !stop.load(Ordering::Acquire) {
        if worker.thread.is_finished() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if let Some(held) = &pending {
            match poll(&held.reply, held.deadline, Deadline::now(), stats) {
                Ok(candidate) => {
                    answer(&group, held, candidate, stop, stats)?;
                    pending = None;
                    continue;
                }
                Err(TryRecvError::Disconnected) => return Err(io::ErrorKind::BrokenPipe.into()),
                Err(TryRecvError::Empty) => {}
            }
        }
        let start = Deadline::now();
        let Some(event) = group.next()? else {
            if let Some(held) = &pending {
                thread::sleep(TICK.min(held.deadline.remaining(Deadline::now())));
            } else {
                group.wait(Duration::from_millis(20))?;
            }
            continue;
        };
        stats.seen.fetch_add(1, Ordering::Relaxed);
        if pending.is_none() {
            let deadline = start.after(timeout);
            let (send, reply) = sync_channel(1);
            let (confirm, confirmed) = sync_channel(1);
            let request = Request {
                inspector: Arc::clone(&inspector),
                event: Permission {
                    file: event.file.try_clone()?,
                    pid: event.pid,
                    pidfd: event.pidfd.as_ref().map(|fd| fd.try_clone()).transpose()?,
                },
                deadline,
                reply: send,
                confirmed,
            };
            if submit(&worker.send, request)? {
                pending = Some(Pending {
                    event,
                    deadline,
                    reply,
                    confirm,
                });
                continue;
            }
        }
        stats.saturated.fetch_add(1, Ordering::Relaxed);
        group.answer(&event, false)?;
        stats.allowed.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

fn answer(
    group: &Group,
    held: &Pending,
    candidate: Option<Candidate>,
    stop: &AtomicBool,
    stats: &Stats,
) -> io::Result<()> {
    if let Some(candidate) = candidate {
        let live = || {
            if held.deadline.remaining(Deadline::now()).is_zero() {
                stats.timed_out.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            !stop.load(Ordering::Acquire)
        };
        let claim = || {
            let claimed = candidate.permit.claim();
            if !claimed {
                stats.audit_failed.fetch_add(1, Ordering::Relaxed);
            }
            claimed
        };
        if !unchanged(&held.event, candidate.identity) {
            stats.errors.fetch_add(1, Ordering::Relaxed);
        } else if live() && claim() && live() {
            // An ambiguous write must leave the claimed intent pending.
            group.answer(&held.event, true)?;
            candidate.permit.finish(true);
            stats.denied.fetch_add(1, Ordering::Relaxed);
            if held.confirm.try_send(candidate.finding).is_err() {
                stats.errors.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(());
        }
        candidate.permit.finish(false);
    }
    group.answer(&held.event, false)?;
    stats.allowed.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Only after the worker verified the local mount on a duplicate. Never
/// resolve a path or ask a filesystem to sync attributes for this check.
fn unchanged(event: &Permission, expected: FileIdentity) -> bool {
    let needed = StatxFlags::TYPE
        | StatxFlags::INO
        | StatxFlags::SIZE
        | StatxFlags::MTIME
        | StatxFlags::CTIME;
    let flags = AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC;
    let Ok(stat) = statx(&event.file, "", flags, needed) else {
        return false;
    };
    let ns = |sec: i64, nsec: u32| i128::from(sec) * 1_000_000_000 + i128::from(nsec);
    stat.stx_mask & needed.bits() == needed.bits()
        && FileType::from_raw_mode(stat.stx_mode.into()) == FileType::RegularFile
        && makedev(stat.stx_dev_major, stat.stx_dev_minor) == expected.dev()
        && stat.stx_ino == expected.ino()
        && stat.stx_size == expected.size()
        && ns(stat.stx_mtime.tv_sec, stat.stx_mtime.tv_nsec) == expected.mtime_ns()
        && ns(stat.stx_ctime.tv_sec, stat.stx_ctime.tv_nsec) == expected.ctime_ns()
}

#[cfg(test)]
mod tests;
