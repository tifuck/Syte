//! Known-bad content checks after an exec (P3.3.3, the SHA-256 part): the
//! executable of a new process is hashed on a worker and its digest looked
//! up in the running IOC lists. Detection only: nothing is delayed, denied
//! or killed.
//!
//! # Threads
//!
//! - The consumer thread owns [`ExecIoc`]. [`ExecIoc::submit`] copies a
//!   `process.exec` event into a bounded channel and returns; it opens and
//!   reads nothing. [`ExecIoc::drain`] takes finished checks. While checks
//!   are pending the consumer wakes every [`POLL`] to drain them.
//! - The `exec-ioc` thread, at the nice value of the `scan` thread, opens
//!   and hashes one executable at a time.
//!
//! # What is hashed
//!
//! Never a path from the event. The worker opens `/proc/<pid>`, checks that
//! `stat` shows the process key of the event, and opens `exe` with `O_PATH`,
//! which runs no file system's open. The device and inode must be the
//! event's `exe_id`; only then is that descriptor reopened for reading. The
//! sensor sets `exe_id` only on file systems whose device number it can
//! prove, so an exec without one (overlayfs, network, FUSE) is not checked.
//! After the hash the process must still be the same and still run the same
//! file: a file nobody executes any more can have been rewritten since.
//!
//! Digests are cached by file identity ([`VerdictCache`]). The consumer
//! looks the digest up in the set in force when the check ends, so a reload
//! during a hash neither raises a removed indicator nor misses a new one.
//!
//! # Bounds and misses
//!
//! At most [`PENDING_MAX`] checks are queued, running or waiting to be
//! drained; a file is at most [`EXEC_HASH_MAX_BYTES`] and [`BUDGET`]. An
//! exec that gets no digest is counted under the reason ([`Stats`]); without
//! loaded SHA-256 lists nothing is submitted or counted.
//!
//! At shutdown [`ExecIoc::finish`] waits at most [`FINISH_GRACE`] for the
//! pending checks, counts the rest as abandoned and detaches the thread,
//! which ends after its current file.

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, StatxFlags};
use rustix::io::Errno;
use syte_common::{Event, EventPayload, FileId, PathText, ProcessKey, Sha256};
use syte_engine::ioc::limits::EXEC_HASH_MAX_BYTES;
use syte_engine::ioc::{
    FileHasher, FileIdentity, FileVerdict, HashLimits, IocSet, NotChecked, OpenError, VerdictCache,
    check_file,
};
use syte_sensor_linux::procfs::limits::STAT_MAX_BYTES;
use syte_sensor_linux::procfs::parse::parse_stat;

use crate::control::scan::lower_priority;
use crate::reload::ConfigState;

/// Checks queued, running or waiting for the consumer at once. Each holds
/// one exec event.
pub(super) const PENDING_MAX: usize = 64;

/// The time to hash one file. The 100 ms of the exec permission path
/// (ADR-0013) do not apply: no process waits for this hash.
const BUDGET: Duration = Duration::from_secs(2);

/// Digests kept, about 200 bytes each.
const CACHE_ENTRIES: usize = 4096;

/// How often the consumer looks for finished checks while some are pending.
const POLL: Duration = Duration::from_millis(50);

/// The longest [`ExecIoc::finish`] waits for pending checks.
const FINISH_GRACE: Duration = Duration::from_millis(250);

/// What happened to the execs seen while SHA-256 lists were loaded. Written
/// by the consumer thread only.
#[derive(Debug, Default)]
pub(super) struct Stats {
    /// A digest was looked up.
    checked: AtomicU64,
    /// The digest is in a loaded list.
    matched: AtomicU64,
    /// The event names no proven executable identity.
    unverified: AtomicU64,
    /// [`PENDING_MAX`] checks were pending.
    saturated: AtomicU64,
    gone: AtomicU64,
    mismatched: AtomicU64,
    changed: AtomicU64,
    too_large: AtomicU64,
    timed_out: AtomicU64,
    failed: AtomicU64,
    /// Still pending when the agent stopped.
    abandoned: AtomicU64,
}

impl Stats {
    /// The counters by their `status` names.
    pub(super) fn counters(&self) -> [(&'static str, u64); 11] {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        [
            ("alerts.exec_ioc_checked", load(&self.checked)),
            ("alerts.exec_ioc_matched", load(&self.matched)),
            ("alerts.exec_ioc_unverified", load(&self.unverified)),
            ("alerts.exec_ioc_saturated", load(&self.saturated)),
            ("alerts.exec_ioc_gone", load(&self.gone)),
            ("alerts.exec_ioc_mismatched", load(&self.mismatched)),
            ("alerts.exec_ioc_changed", load(&self.changed)),
            ("alerts.exec_ioc_too_large", load(&self.too_large)),
            ("alerts.exec_ioc_timed_out", load(&self.timed_out)),
            ("alerts.exec_ioc_failed", load(&self.failed)),
            ("alerts.exec_ioc_abandoned", load(&self.abandoned)),
        ]
    }

    pub(super) fn note_match(&self) {
        super::bump(&self.matched);
    }

    fn miss(&self, miss: Miss) {
        super::bump(match miss {
            Miss::Gone => &self.gone,
            Miss::Mismatched => &self.mismatched,
            Miss::Changed => &self.changed,
            Miss::TooLarge => &self.too_large,
            Miss::TimedOut => &self.timed_out,
            Miss::Failed => &self.failed,
        });
    }
}

/// Why a submitted exec has no digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Miss {
    /// The process ended, or its pid names another process.
    Gone,
    /// The process runs another file than the event's.
    Mismatched,
    /// The file changed while it was read.
    Changed,
    /// Over [`EXEC_HASH_MAX_BYTES`].
    TooLarge,
    /// Not read within [`BUDGET`].
    TimedOut,
    /// An open or read failed, or the worker is not running.
    Failed,
}

/// An executable that was hashed while the event's process ran it.
#[derive(Debug)]
pub(super) struct Checked {
    /// The `process.exec` event.
    pub(super) event: Event,
    /// The executable's path: the event's, else the descriptor's link.
    pub(super) path: PathText,
    /// Its identity.
    pub(super) file_id: FileId,
    /// The digest of its content.
    pub(super) digest: Sha256,
}

/// The process key and executable identity an exec event proves.
fn subject(event: &Event) -> Option<(ProcessKey, FileId)> {
    let proc = event.proc.as_ref()?;
    Some((proc.key, proc.snapshot.as_ref()?.exe_id?))
}

/// The consumer's side (module docs).
pub(super) struct ExecIoc {
    /// `None` when the worker is not running.
    jobs: Option<SyncSender<Event>>,
    done: Receiver<Result<Checked, Miss>>,
    /// Submitted and not drained.
    pending: usize,
    stop: Arc<AtomicBool>,
    stats: Arc<Stats>,
}

impl ExecIoc {
    /// Starts the worker over `proc_root`, normally `/proc`. Without it
    /// every submission counts as failed.
    pub(super) fn start(config: Arc<ConfigState>, proc_root: PathBuf, stats: Arc<Stats>) -> Self {
        let (exec, jobs, done) = Self::channels(stats);
        let stop = Arc::clone(&exec.stop);
        let worker = Worker {
            proc_root,
            cache: VerdictCache::new(CACHE_ENTRIES),
            hasher: FileHasher::new(),
        };
        let spawned = thread::Builder::new()
            .name("exec-ioc".to_owned())
            .spawn(move || {
                lower_priority();
                worker.run(&config, &stop, &jobs, &done);
            });
        if let Err(e) = spawned {
            log::error!("exec checks against IOC lists unavailable: cannot start the thread: {e}");
        }
        exec
    }

    /// The consumer's side and the worker's two channel ends.
    pub(super) fn channels(
        stats: Arc<Stats>,
    ) -> (Self, Receiver<Event>, SyncSender<Result<Checked, Miss>>) {
        // `pending` counts both channels together, so neither ever fills.
        let (jobs, submitted) = mpsc::sync_channel(PENDING_MAX);
        let (finished, done) = mpsc::sync_channel(PENDING_MAX);
        let exec = Self {
            jobs: Some(jobs),
            done,
            pending: 0,
            stop: Arc::default(),
            stats,
        };
        (exec, submitted, finished)
    }

    /// Queues the executable of a `process.exec` event if `ioc` has digests
    /// to compare. Never blocks and touches no file.
    pub(super) fn submit(&mut self, event: &Event, ioc: &IocSet) {
        if !matches!(event.payload, EventPayload::ProcessExec(_)) || ioc.sha256_len() == 0 {
            return;
        }
        if subject(event).is_none() {
            super::bump(&self.stats.unverified);
        } else if self.pending >= PENDING_MAX {
            super::bump(&self.stats.saturated);
        } else if let Some(jobs) = &self.jobs
            && jobs.try_send(event.clone()).is_ok()
        {
            self.pending += 1;
        } else {
            self.stats.miss(Miss::Failed);
        }
    }

    /// How long the consumer may sleep, while checks are pending.
    pub(super) fn wait(&self) -> Option<Duration> {
        (self.pending != 0).then_some(POLL)
    }

    /// Takes the finished checks. Never blocks.
    pub(super) fn drain(&mut self) -> Vec<Checked> {
        let mut found = Vec::new();
        while self.pending != 0 {
            match self.done.try_recv() {
                Ok(result) => self.take(result, &mut found),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    log::error!("exec checks against IOC lists stopped: the thread ended");
                    self.jobs = None;
                    while self.pending != 0 {
                        self.pending -= 1;
                        self.stats.miss(Miss::Failed);
                    }
                }
            }
        }
        found
    }

    fn take(&mut self, result: Result<Checked, Miss>, found: &mut Vec<Checked>) {
        self.pending -= 1;
        match result {
            Ok(checked) => {
                super::bump(&self.stats.checked);
                found.push(checked);
            }
            Err(miss) => self.stats.miss(miss),
        }
    }

    /// The last drain (module docs): blocks for at most [`FINISH_GRACE`].
    pub(super) fn finish(&mut self) -> Vec<Checked> {
        self.jobs = None;
        let deadline = Instant::now() + FINISH_GRACE;
        let mut found = Vec::new();
        while self.pending != 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.done.recv_timeout(left) {
                Ok(result) => self.take(result, &mut found),
                Err(_) => break,
            }
        }
        self.stop.store(true, Ordering::Relaxed);
        let left = u64::try_from(self.pending).unwrap_or(u64::MAX);
        self.stats.abandoned.fetch_add(left, Ordering::Relaxed);
        self.pending = 0;
        found
    }
}

impl Drop for ExecIoc {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// The `exec-ioc` thread's state.
struct Worker {
    proc_root: PathBuf,
    cache: VerdictCache,
    hasher: FileHasher,
}

impl Worker {
    fn run(
        mut self,
        config: &ConfigState,
        stop: &AtomicBool,
        jobs: &Receiver<Event>,
        done: &SyncSender<Result<Checked, Miss>>,
    ) {
        for event in jobs {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let ioc = Arc::clone(config.rules().ioc());
            if done.send(self.check(event, &ioc)).is_err() {
                return;
            }
        }
    }

    /// Hashes the executable of `event`'s process (module docs).
    fn check(&mut self, event: Event, ioc: &IocSet) -> Result<Checked, Miss> {
        let (key, file_id) = subject(&event).ok_or(Miss::Failed)?;
        // The descriptor stays with this process: once it is gone, reads
        // through it fail even if the pid is used again.
        let dir = rustix::fs::open(
            self.proc_root.join(key.pid().to_string()),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(missing)?;
        same_process(&dir, key)?;
        let pinned = executable(&dir, file_id)?;
        let link = format!("/proc/self/fd/{}", pinned.as_raw_fd());
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
        let file =
            File::from(rustix::fs::open(&link, flags, Mode::empty()).map_err(|_| Miss::Failed)?);
        match FileIdentity::of(&file) {
            Ok(identity) if identity.file_id() == file_id => {}
            Ok(_) | Err(OpenError::NotRegular(_)) => return Err(Miss::Mismatched),
            Err(OpenError::Io(_)) => return Err(Miss::Failed),
        }
        let limits = HashLimits {
            max_bytes: EXEC_HASH_MAX_BYTES,
            deadline: Some(Instant::now() + BUDGET),
        };
        let digest = match check_file(&file, ioc, &self.cache, &mut self.hasher, &limits) {
            FileVerdict::Clean { digest, .. } => digest,
            FileVerdict::KnownBad { hit, .. } => hit.digest(),
            FileVerdict::NotChecked(why) => {
                return Err(match why {
                    NotChecked::TooLarge { .. } => Miss::TooLarge,
                    NotChecked::BudgetExceeded { .. } => Miss::TimedOut,
                    NotChecked::Changed => Miss::Changed,
                    NotChecked::NotRegular(_) => Miss::Mismatched,
                    NotChecked::Io(_) => Miss::Failed,
                });
            }
        };
        executable(&dir, file_id)?;
        same_process(&dir, key)?;
        let known = event
            .proc
            .as_ref()
            .and_then(|proc| proc.snapshot.as_ref()?.exe.clone());
        let path = match known {
            Some(path) => path,
            None => {
                let target = std::fs::read_link(&link).map_err(|_| Miss::Failed)?;
                PathText::from_bytes(target.as_os_str().as_bytes())
            }
        };
        Ok(Checked {
            event,
            path,
            file_id,
            digest,
        })
    }
}

/// The miss for a failed open below `/proc/<pid>`.
fn missing(error: Errno) -> Miss {
    match error {
        Errno::NOENT | Errno::SRCH => Miss::Gone,
        _ => Miss::Failed,
    }
}

/// Checks that the process directory `dir` shows the live process `key`.
fn same_process(dir: impl AsFd, key: ProcessKey) -> Result<(), Miss> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let stat = rustix::fs::openat(dir, "stat", flags, Mode::empty()).map_err(missing)?;
    let mut bytes = Vec::new();
    let max = u64::try_from(STAT_MAX_BYTES).unwrap_or(u64::MAX);
    File::from(stat)
        .take(max)
        .read_to_end(&mut bytes)
        .map_err(|e| match e.raw_os_error() {
            Some(code) => missing(Errno::from_raw_os_error(code)),
            None => Miss::Failed,
        })?;
    let stat = parse_stat(&bytes).map_err(|_| Miss::Failed)?;
    let same = stat.pid == key.pid() && stat.start_ns() == Some(key.start_ns()) && !stat.exiting;
    if same { Ok(()) } else { Err(Miss::Gone) }
}

/// Opens the executable of the process directory `dir` as a path only and
/// checks that it is the regular file `id`. `AT_STATX_DONT_SYNC` keeps a
/// FUSE or network server the process switched to from stalling the check.
fn executable(dir: impl AsFd, id: FileId) -> Result<OwnedFd, Miss> {
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    let exe = rustix::fs::openat(dir, "exe", flags, Mode::empty()).map_err(missing)?;
    let stat = rustix::fs::statx(
        &exe,
        "",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        StatxFlags::TYPE | StatxFlags::INO,
    )
    .map_err(|_| Miss::Failed)?;
    let dev = rustix::fs::makedev(stat.stx_dev_major, stat.stx_dev_minor);
    let regular = FileType::from_raw_mode(stat.stx_mode.into()) == FileType::RegularFile;
    if regular && FileId::from_dev_inode(dev, stat.stx_ino) == id {
        Ok(exe)
    } else {
        Err(Miss::Mismatched)
    }
}
