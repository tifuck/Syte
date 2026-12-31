//! The `scan` worker (P3.3.8): one thread, `scan`, scans one file or
//! directory on demand with the running IOC and YARA content, never on
//! the event path or the control loop (ADR-0020: a request that cannot be
//! served from memory runs on a worker that hands its answer back through
//! the control socket's `eventfd`).
//!
//! - Single flight: at most one scan runs; a request while one runs or
//!   while its client still owns the pending answer is
//!   refused ([`Scanner::request`] gives no ticket, the client gets
//!   `busy`). A restore can request a single-file recheck only while idle
//!   with no outstanding answer. It never owns a client ticket or follows
//!   symlinks, even in the parent path. Without a request the worker sleeps.
//! - Priority: the thread sets its own nice value to at least [`NICE`]
//!   when it starts. The kernel derives the best-effort I/O priority from
//!   it while no I/O class is set (`ioprio_set(2)`); rustix has no
//!   `ioprio_set`, so the thread sets no I/O class of its own.
//! - The generation: one published snapshot ([`ConfigState::published`])
//!   for the whole scan, so a reload during a scan changes nothing in it.
//! - Walk: the requested path's parent is opened as a path (root named it,
//!   so symlinks in it are followed); every entry below is reached relative
//!   to its open parent (`statat` without following, then `openat`),
//!   never by a path again. Symbolic links are never followed, a directory
//!   or file on another file system than the requested entry is never
//!   entered, and a requested entry on a virtual file system (`/proc`,
//!   `/sys` and the like, [`VIRTUAL_FS`]) is `excluded`. FIFOs, sockets
//!   and devices are never opened. A regular file is opened with
//!   `O_PATH | O_NOFOLLOW`, checked and reopened `O_RDONLY | O_NONBLOCK`
//!   ([`open_regular_at`]). Names are sorted per directory; a scan of the
//!   same tree lists it in the same order.
//! - Per file: YARA-X scans targets (YARA.md section 4) and gives the
//!   digest of the bytes it read; any other file is hashed. The digest is
//!   looked up when there are SHA-256 indicators. A digest alone is not a
//!   verdict. Matches are offered to the consumer through the [`Inbox`]
//!   for a scan-triggered alert (YARA.md section 8, IOC-LISTS.md section
//!   1). Enqueueing does not establish storage; a full inbox drops the
//!   finding, never the result.
//! - Bounds ([`ScanBounds`]): file size, time per file and per scan,
//!   directory entries read, entries reported, depth and bytes read. A
//!   file over the size limit is `skipped` without being read; a scan that
//!   reaches another bound stops and says which ([`ScanSummary::stopped`]).
//!   The time per file is the YARA scan limit and the hashing deadline;
//!   YARA-X checks its timeout once per second and a read blocked in the
//!   kernel (FUSE, network) can outlast both, so the client waits at most
//!   [`ANSWER_GRACE`] past the scan's limit and then gets `busy`.
//! - Shutdown: checked before every entry; a scan in progress stops with
//!   `shutdown` once its current file is done.

use std::collections::VecDeque;
use std::ffi::{CStr, CString, OsStr};
use std::fmt;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, openat2};
use syte_common::{
    BootId, CheckScope, ErrorCode, FileId, Ident, List, MonoTime, NameText, PathText, ScanFile,
    ScanSummary, Sha256, WallTime,
};
use syte_engine::ioc::{
    FileHasher, FileIdentity, FileKind, HashLimits, IocSet, NotChecked, OpenError, OpenedFile,
    open_regular_at,
};
use syte_engine::yara::limits::{SCAN_MAX_BYTES, SCAN_TIMEOUT};
use syte_engine::yara::{RuleHit, ScanLimits, Skip, YaraRules, YaraScanner, YaraVerdict};

use super::tap::Hub;
use crate::reload::ConfigState;
use crate::rules::walk::{Problem, open_dir};

/// The nice value the `scan` thread runs at, at least.
pub const NICE: i32 = 10;

/// How long past [`ScanBounds::total_timeout`] a client waits for the
/// answer before it gets `busy`.
pub const ANSWER_GRACE: Duration = Duration::from_secs(10);

/// The most matches waiting in the [`Inbox`] for the consumer thread.
pub const INBOX_MAX: usize = 256;

/// File system magic numbers (`statfs` `f_type`, linux/magic.h) of
/// virtual file systems: reading their files reports or changes kernel
/// state (some `/sys` and `/proc` reads have effects), and nothing on them
/// is content to scan. A requested entry on one is `excluded`.
pub const VIRTUAL_FS: &[u64] = &[
    0x9FA0,      // proc
    0x6265_6572, // sysfs
    0x6462_6720, // debugfs
    0x7472_6163, // tracefs
    0x7363_6673, // securityfs
    0x0027_E0EB, // cgroup
    0x6367_7270, // cgroup2
    0xCAFE_4A11, // bpf
    0x6265_6570, // configfs
    0xDE5E_81E4, // efivarfs
    0x6165_676C, // pstore
    0x1CD1,      // devpts
    0x1980_0202, // mqueue
    0x6573_7546, // fusectl
    0x4249_4E4D, // binfmt_misc
];

/// The bounds of one scan. Production uses [`ScanBounds::default`]; the
/// integration tests shorten the times through the test hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanBounds {
    /// Larger files are `skipped` as `too_large`: the YARA scan limit
    /// (32 MiB), so all applicable loaded checks can run.
    pub file_bytes: u64,
    /// Time for one file: YARA-X's limit and the hashing deadline.
    /// Default the YARA scan time, 5 s.
    pub file_timeout: Duration,
    /// Time for the whole scan. Default 120 s.
    pub total_timeout: Duration,
    /// Most directory entries read over all directories. Default 100 000.
    pub entries: usize,
    /// Most entries reported. Default 10 000: each holds a path of up to
    /// 4 KiB until the answer is written.
    pub files: usize,
    /// Most directory levels entered below the requested one. Default 64.
    pub depth: usize,
    /// Most bytes read from files. Default 2 GiB.
    pub bytes: u64,
}

impl Default for ScanBounds {
    fn default() -> Self {
        Self {
            file_bytes: SCAN_MAX_BYTES,
            file_timeout: SCAN_TIMEOUT,
            total_timeout: Duration::from_secs(120),
            entries: 100_000,
            files: 10_000,
            depth: 64,
            bytes: 2 << 30,
        }
    }
}

/// A finished scan: its entries in walk order and the summary.
#[derive(Debug)]
pub struct Report {
    /// One per entry reported.
    pub files: Vec<ScanFile>,
    /// The summary.
    pub summary: ScanSummary,
}

/// What a request gets: the report, or the error to answer with.
pub type Answer = Result<Report, (ErrorCode, String)>;

/// What matched a file, for the alert ([`Finding`]).
#[derive(Debug)]
pub enum Matched {
    /// The digest is in this IOC set.
    Ioc(Arc<IocSet>),
    /// This YARA rule matched.
    Yara(RuleHit),
}

/// One match on a scanned file, for the consumer thread to raise.
#[derive(Debug)]
pub struct Finding {
    /// The file's path as reported.
    pub path: PathText,
    /// The file's identity while it was read.
    pub file_id: FileId,
    /// The digest of its content.
    pub digest: Sha256,
    /// What matched.
    pub matched: Matched,
    /// When, on the health clock and the wall clock.
    pub at: (MonoTime, WallTime),
}

/// Matches waiting for the consumer thread, at most [`INBOX_MAX`].
#[derive(Debug, Default)]
pub struct Inbox {
    pending: Mutex<PendingFindings>,
    dropped: AtomicU64,
}

#[derive(Debug, Default)]
struct PendingFindings {
    findings: VecDeque<Finding>,
    closed: bool,
}

impl Inbox {
    /// Adds a finding; `false` when dropped because the inbox is full or closed.
    pub fn push(&self, finding: Finding) -> bool {
        let mut pending = lock(&self.pending);
        if pending.closed || pending.findings.len() >= INBOX_MAX {
            let _ = self
                .dropped
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    Some(n.saturating_add(1))
                });
            return false;
        }
        pending.findings.push_back(finding);
        true
    }

    /// Seal admission under the same lock as push. Already accepted findings
    /// remain available for the consumer's final drain.
    pub fn close(&self) {
        lock(&self.pending).closed = true;
    }

    /// Findings refused since startup, including other producers sharing this inbox.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Take at most one FIFO entry, only with writer headroom. The second
    /// value requests a later poll, including when the producer holds the
    /// lock. Deferred work stays in this same bounded inbox.
    pub(crate) fn try_take(&self, ready: bool) -> (Option<Finding>, bool) {
        let mut pending = match self.pending.try_lock() {
            Ok(pending) => pending,
            Err(TryLockError::Poisoned(err)) => err.into_inner(),
            Err(TryLockError::WouldBlock) => return (None, true),
        };
        let next = if ready {
            pending.findings.pop_front()
        } else {
            None
        };
        (next, !pending.findings.is_empty())
    }

    /// Takes every finding waiting.
    pub fn drain(&self) -> VecDeque<Finding> {
        std::mem::take(&mut lock(&self.pending).findings)
    }
}

/// The way from the scanner to the alert path: the inbox and what wakes
/// the consumer thread to drain it.
pub struct ScanAlerts {
    /// The inbox the consumer drains.
    pub inbox: Arc<Inbox>,
    /// Wakes the consumer thread; never blocks.
    pub wake: Box<dyn Fn() + Send + Sync>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every change under these locks completes before anything can panic.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug)]
enum Job {
    Client(u64, PathBuf),
    Restored(PathBuf, FileId, Sha256),
}

#[derive(Debug, Default)]
struct State {
    /// The scan asked for, until the worker takes it.
    wanted: Option<Job>,
    /// Admission time, including any delay before the worker wakes up.
    running_since: Option<Instant>,
    /// The last ticket given.
    ticket: u64,
    /// The client still waiting for the running scan, if any.
    waiting: Option<u64>,
    /// The last answer, until its client takes it or abandons its ticket.
    done: Option<(u64, Answer)>,
    /// Only the aggregate of the last finished manual job, never its paths.
    latest: Option<ScanSummary>,
    /// Generation and completion time of the last complete manual check.
    last_success: Option<(u64, Instant)>,
}

impl State {
    fn finish_client(&mut self, ticket: u64, answer: Answer) {
        self.running_since = None;
        self.latest = answer.as_ref().ok().map(|report| report.summary.clone());
        if let Some(summary) = &self.latest {
            if summary.complete == Some(true) {
                self.last_success = Some((summary.generation, Instant::now()));
            } else {
                self.last_success = self
                    .last_success
                    .filter(|(generation, _)| *generation == summary.generation);
            }
        }
        if self.waiting.take() == Some(ticket) {
            self.done = Some((ticket, answer));
        }
    }
}

/// The scanner shared by the worker and the control thread.
pub struct Scanner {
    config: Arc<ConfigState>,
    hub: Arc<Hub>,
    boot_id: BootId,
    bounds: ScanBounds,
    alerts: Option<ScanAlerts>,
    stop: AtomicBool,
    state: Mutex<State>,
    wake: Condvar,
}

/// A retained scanner handle is not evidence the worker survived.
struct WorkerExit<'a>(&'a AtomicBool);

impl Drop for WorkerExit<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl fmt::Debug for Scanner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scanner")
            .field("bounds", &self.bounds)
            .field("alerts", &self.alerts.is_some())
            .finish_non_exhaustive()
    }
}

impl Scanner {
    /// A scanner of the generations `config` publishes, waking the
    /// control thread through `hub`, and its worker thread (named
    /// `scan`). Matches go to `alerts` when given.
    pub fn start(
        config: Arc<ConfigState>,
        hub: Arc<Hub>,
        boot_id: BootId,
        bounds: ScanBounds,
        alerts: Option<ScanAlerts>,
    ) -> io::Result<(Arc<Self>, ScannerThread)> {
        let scanner = Arc::new(Self {
            config,
            hub,
            boot_id,
            bounds,
            alerts,
            stop: AtomicBool::new(false),
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
        });
        let worker = Arc::clone(&scanner);
        let (ended_tx, ended) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("scan".to_owned())
            .spawn(move || {
                let _ended = ended_tx;
                let _exit = WorkerExit(&worker.stop);
                lower_priority();
                worker.run();
            })?;
        Ok((
            Arc::clone(&scanner),
            ScannerThread {
                scanner,
                thread,
                ended,
            },
        ))
    }

    /// The bounds of every scan.
    pub const fn bounds(&self) -> ScanBounds {
        self.bounds
    }

    /// Idle is healthy. An admitted job must still be within its scan budget;
    /// the client's extra answer grace is not additional time for checking.
    pub(crate) fn healthy(&self) -> bool {
        let state = lock(&self.state);
        !self.stopped()
            && state
                .running_since
                .is_none_or(|start| start.elapsed() < self.bounds.total_timeout)
    }

    /// Read the last manual summary and the last complete manual scan's
    /// (generation, age in seconds) together. A later partial scan may have
    /// replaced only the summary; restore jobs replace neither.
    pub(crate) fn status_snapshot(&self) -> (Option<ScanSummary>, Option<(u64, u32)>) {
        let state = lock(&self.state);
        let success = state.last_success.map(|(generation, at)| {
            let age_s = u32::try_from(at.elapsed().as_secs()).unwrap_or(u32::MAX);
            (generation, age_s)
        });
        (state.latest.clone(), success)
    }

    /// Starts a scan of `path` only when no scan or answer occupies the slot.
    pub fn request(&self, path: PathBuf) -> Option<u64> {
        let mut state = lock(&self.state);
        if state.running_since.is_some() || state.done.is_some() || self.stopped() {
            return None;
        }
        state.ticket = state.ticket.checked_add(1)?;
        let ticket = state.ticket;
        state.wanted = Some(Job::Client(ticket, path));
        state.running_since = Some(Instant::now());
        state.waiting = Some(ticket);
        self.wake.notify_one();
        Some(ticket)
    }

    /// Best effort only: never wait for a slot or displace a client answer.
    pub(super) fn rescan(&self, path: &PathText, id: FileId, digest: Sha256) -> bool {
        let Ok(mut state) = self.state.try_lock() else {
            return false;
        };
        if state.running_since.is_some()
            || state.wanted.is_some()
            || state.done.is_some()
            || self.stopped()
            || self.alerts.is_none()
        {
            return false;
        }
        let bytes = path.as_bytes();
        if path.is_truncated()
            || !bytes.starts_with(b"/")
            || bytes.contains(&0)
            || bytes[1..]
                .split(|&b| b == b'/')
                .any(|s| s.is_empty() || s == b"." || s == b"..")
        {
            return false;
        }
        let path = PathBuf::from(OsStr::from_bytes(bytes));
        state.wanted = Some(Job::Restored(path, id, digest));
        state.running_since = Some(Instant::now());
        self.wake.notify_one();
        true
    }

    /// A dropped client relinquishes only its own answer. A running scan
    /// still owns the worker until it finishes, but won't leave a reply.
    pub(super) fn abandon(&self, ticket: u64) {
        let mut state = lock(&self.state);
        if state.waiting == Some(ticket) {
            state.waiting = None;
        }
        if matches!(&state.done, Some((done, _)) if *done == ticket) {
            state.done = None;
        }
    }

    /// The answer of the scan `ticket`, once it finished; taken once.
    pub fn take(&self, ticket: u64) -> Option<Answer> {
        let mut state = lock(&self.state);
        match &state.done {
            Some((done, _)) if *done == ticket => state.done.take().map(|(_, answer)| answer),
            _ => None,
        }
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn run(&self) {
        loop {
            let job = {
                let mut state = lock(&self.state);
                loop {
                    if self.stopped() {
                        if matches!(state.wanted, Some(Job::Restored(..))) {
                            log::warn!("scan: shutdown prevented the scheduled restore rescan");
                        }
                        return;
                    }
                    if let Some(wanted) = state.wanted.take() {
                        break wanted;
                    }
                    state = self
                        .wake
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            };
            let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.scan(&job)))
                .unwrap_or_else(|_| {
                    log::error!("scan: the scanner panicked; the scan has no result");
                    Err((ErrorCode::Internal, "the scanner failed".to_owned()))
                });
            let mut state = lock(&self.state);
            if let Job::Client(ticket, _) = job {
                state.finish_client(ticket, answer);
                drop(state);
                self.hub.waker().wake();
            } else {
                state.running_since = None;
                drop(state);
                if !answer.is_ok_and(|r| r.summary.complete == Some(true) && r.summary.files == 1) {
                    log::warn!("scan: restore rescan incomplete; check the restored file manually");
                }
            }
        }
    }

    /// One scan with a single snapshot of the current rules.
    fn scan(&self, job: &Job) -> Answer {
        let start = Instant::now();
        let (generation, _, rules) = self.config.published();
        let record = |scope, at| rules.record_success(scope, at);
        let mut walk = Walk::new(
            self.bounds,
            start,
            &self.stop,
            self.alerts.as_ref(),
            rules.ioc(),
            rules.yara().map(Arc::as_ref),
            &record,
        )?;
        match job {
            Job::Client(_, path) => walk.root(path)?,
            Job::Restored(path, id, digest) => walk.restored(path, *id, *digest),
        }
        walk.halted();
        let complete = walk.complete();
        let Walk {
            files,
            summary: counts,
            stopped,
            ..
        } = walk;
        // The alert service observes Inbox::dropped and warns once per
        // delivery episode. Report this job's own enqueue results separately.
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let summary = ScanSummary {
            boot_id: self.boot_id,
            generation,
            ioc_hashes: u64::try_from(rules.ioc().sha256_len()).unwrap_or(u64::MAX),
            yara_rules: rules
                .yara()
                .map_or(0, |set| u64::try_from(set.rule_count()).unwrap_or(u64::MAX)),
            files: count(files.len()),
            matched: count(counts.matched),
            clean: count(counts.clean),
            skipped: count(counts.skipped),
            timed_out: count(counts.timed_out),
            bytes: counts.bytes,
            elapsed_ns: u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX),
            stopped: stopped.and_then(|why| Ident::new(why).ok()),
            complete: Some(complete),
            findings_queued: Some(count(counts.queued)),
            findings_dropped: Some(count(counts.dropped)),
        };
        Ok(Report { files, summary })
    }
}

/// Lowers the calling thread's priority to [`NICE`] unless it is lower
/// already. `setpriority` on a thread id changes that thread only.
pub(crate) fn lower_priority() {
    let tid = rustix::thread::gettid();
    let current = rustix::process::getpriority_process(Some(tid)).unwrap_or(0);
    if current < NICE
        && let Err(e) = rustix::process::setpriority_process(Some(tid), NICE)
    {
        log::warn!("scan: cannot lower the scanner's priority: {e}");
    }
}

#[derive(Debug, Default)]
struct Counts {
    matched: usize,
    clean: usize,
    skipped: usize,
    timed_out: usize,
    bytes: u64,
    /// Findings accepted by the inbox, not necessarily stored.
    queued: usize,
    /// Findings not queued (including matches beyond the engine's hit limit).
    dropped: usize,
}

/// The state of one scan.
struct Walk<'a> {
    bounds: ScanBounds,
    deadline: Instant,
    stop: &'a AtomicBool,
    alerts: Option<&'a ScanAlerts>,
    ioc: &'a Arc<IocSet>,
    yara: Option<YaraScanner<'a>>,
    record: &'a dyn Fn(CheckScope, u64),
    /// Loaded definitions but no reportable YARA rule. Keep IOC matches,
    /// but don't mistake this for a complete scan with no YARA configured.
    private_only: bool,
    hasher: FileHasher,
    /// The device of the requested entry: nothing on another is entered.
    root_dev: u64,
    /// Directory entries read.
    entries: usize,
    files: Vec<ScanFile>,
    summary: Counts,
    /// Why the scan stopped early.
    stopped: Option<&'static str>,
}

/// Why a file was skipped, from its kind.
fn kind_reason(kind: FileKind) -> &'static str {
    match kind {
        FileKind::Symlink => "symlink",
        FileKind::Fifo | FileKind::Socket | FileKind::CharDevice | FileKind::BlockDevice => {
            "special"
        }
        FileKind::Regular | FileKind::Directory | FileKind::Other => "not_regular",
    }
}

/// Whether `fd` is on a [`VIRTUAL_FS`].
fn on_virtual_fs(fd: impl AsFd) -> bool {
    rustix::fs::fstatfs(fd).is_ok_and(|st| {
        // `f_type` is signed on some architectures; the magic is 32 bits.
        let magic = (st.f_type as u64) & 0xFFFF_FFFF;
        VIRTUAL_FS.contains(&magic)
    })
}

impl<'a> Walk<'a> {
    fn new(
        bounds: ScanBounds,
        start: Instant,
        stop: &'a AtomicBool,
        alerts: Option<&'a ScanAlerts>,
        ioc: &'a Arc<IocSet>,
        rules: Option<&'a YaraRules>,
        record: &'a dyn Fn(CheckScope, u64),
    ) -> Result<Self, (ErrorCode, String)> {
        let limits = ScanLimits {
            max_bytes: bounds.file_bytes,
            timeout: bounds.file_timeout,
        };
        let yara = match rules.filter(|set| set.public_rule_count() != 0) {
            Some(set) => Some(YaraScanner::new(set, limits).ok_or_else(|| {
                (
                    ErrorCode::Internal,
                    "the YARA scanner could not start".to_owned(),
                )
            })?),
            None => None,
        };
        Ok(Self {
            bounds,
            deadline: start.checked_add(bounds.total_timeout).unwrap_or(start),
            stop,
            alerts,
            ioc,
            record,
            private_only: rules.is_some() && yara.is_none(),
            yara,
            hasher: FileHasher::new(),
            root_dev: 0,
            entries: 0,
            files: Vec::new(),
            summary: Counts::default(),
            stopped: None,
        })
    }

    /// Whether the scan must stop now; records why the first time.
    fn halted(&mut self) -> bool {
        if self.stopped.is_none() {
            if self.stop.load(Ordering::Relaxed) {
                self.stopped = Some("shutdown");
            } else if Instant::now() >= self.deadline {
                self.stopped = Some("time_limit");
            }
        }
        self.stopped.is_some()
    }

    fn complete(&self) -> bool {
        self.stopped.is_none()
            && !self.private_only
            && self.summary.dropped == 0
            && !self.files.is_empty()
            && self.files.iter().all(|file| {
                matches!(file.outcome.as_str(), "clean" | "matched")
                    && !file.path.is_truncated()
                    && file.sha256.is_some()
                    && !file.matches.is_truncated()
                    && matches!(
                        (
                            file.ioc_check.as_ref().map(Ident::as_str),
                            file.yara_check.as_ref().map(Ident::as_str),
                        ),
                        (
                            Some("checked"),
                            Some("checked" | "not_target" | "unavailable")
                        ) | (Some("unavailable"), Some("checked"))
                    )
            })
    }

    fn push(&mut self, file: ScanFile) {
        match file.outcome.as_str() {
            "matched" => self.summary.matched += 1,
            "clean" => self.summary.clean += 1,
            "timed_out" => self.summary.timed_out += 1,
            _ => self.summary.skipped += 1,
        }
        self.files.push(file);
    }

    fn skip(&mut self, path: &[u8], reason: &str) {
        self.skip_checks(path, reason, "skipped", "skipped");
    }

    fn skip_checks(&mut self, path: &[u8], reason: &str, ioc: &str, yara: &str) {
        let Ok(outcome) = Ident::new("skipped") else {
            return;
        };
        self.push(ScanFile {
            path: PathText::from_bytes(path),
            outcome,
            reason: Ident::new(reason).ok(),
            sha256: None,
            matches: List::new(),
            ioc_check: Ident::new(ioc).ok(),
            yara_check: Ident::new(yara).ok(),
        });
    }

    /// The requested path (module docs).
    fn root(&mut self, path: &Path) -> Result<(), (ErrorCode, String)> {
        let shown = path.as_os_str().as_bytes();
        let (parent, name) = match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => (parent, name),
            _ => (path, OsStr::new(".")),
        };
        let failed = |e: rustix::io::Errno| {
            let code = match e {
                rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR => ErrorCode::NotFound,
                _ => ErrorCode::Internal,
            };
            (
                code,
                format!("cannot open the path: {}", io::Error::from(e)),
            )
        };
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let dir = rustix::fs::open(parent, flags, Mode::empty()).map_err(failed)?;
        let name = CString::new(name.as_bytes()).map_err(|_| {
            (
                ErrorCode::InvalidRequest,
                "the path has a NUL byte".to_owned(),
            )
        })?;
        let stat = rustix::fs::statat(&dir, &name, AtFlags::SYMLINK_NOFOLLOW).map_err(failed)?;
        self.root_dev = stat.st_dev;
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            match open_dir(dir.as_fd(), &name) {
                Ok(fd) if on_virtual_fs(&fd) => self.skip(shown, "excluded"),
                Ok(fd) => self.directory(fd, shown, 0),
                Err(problem) => self.skip(shown, problem_reason(&problem)),
            }
        } else if on_virtual_fs(&dir) {
            self.skip(shown, "excluded");
        } else {
            self.entry(dir.as_fd(), &name, shown, 0);
        }
        Ok(())
    }

    /// The entries of the open directory `fd` at `path`, `depth` levels
    /// below the requested one.
    fn directory(&mut self, fd: OwnedFd, path: &[u8], depth: usize) {
        let mut dir = match Dir::new(fd) {
            Ok(dir) => dir,
            Err(_) => return self.skip(path, "unreadable"),
        };
        let mut names: Vec<CString> = Vec::new();
        for entry in dir.by_ref() {
            if self.halted() {
                return;
            }
            let Ok(entry) = entry else {
                return self.skip(path, "unreadable");
            };
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            if self.entries >= self.bounds.entries {
                self.stopped.get_or_insert("entry_limit");
                return;
            }
            self.entries += 1;
            names.push(name.to_owned());
        }
        names.sort();
        let Ok(parent) = dir.fd() else {
            return self.skip(path, "unreadable");
        };
        for name in names {
            if self.stopped.is_some() {
                break;
            }
            let mut child = path.to_vec();
            if !child.ends_with(b"/") {
                child.push(b'/');
            }
            child.extend_from_slice(name.as_bytes());
            self.entry(parent, &name, &child, depth);
        }
    }

    /// One entry `name` of the open directory `parent`, at `path`.
    fn entry(&mut self, parent: BorrowedFd<'_>, name: &CStr, path: &[u8], depth: usize) {
        if self.halted() {
            return;
        }
        if self.files.len() >= self.bounds.files {
            self.stopped = Some("file_limit");
            return;
        }
        let Ok(stat) = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) else {
            return self.skip(path, "unreadable");
        };
        let kind = FileType::from_raw_mode(stat.st_mode);
        if stat.st_dev != self.root_dev {
            return self.skip(path, "other_filesystem");
        }
        match kind {
            FileType::Directory if depth >= self.bounds.depth => self.skip(path, "too_deep"),
            FileType::Directory => match open_dir(parent, name) {
                Ok(fd) => self.directory(fd, path, depth + 1),
                Err(problem) => self.skip(path, problem_reason(&problem)),
            },
            FileType::RegularFile => {
                self.file(parent, name, path, &stat);
            }
            FileType::Symlink => self.skip(path, "symlink"),
            FileType::Fifo
            | FileType::Socket
            | FileType::CharacterDevice
            | FileType::BlockDevice => self.skip(path, "special"),
            FileType::Unknown => self.skip(path, "not_regular"),
        }
    }

    /// A restored path is never a walk root, even if replaced by a directory.
    fn restored(&mut self, path: &Path, id: FileId, digest: Sha256) {
        if self.halted() || self.bounds.files == 0 {
            return;
        }
        let shown = path.as_os_str().as_bytes();
        let open = || {
            let dir = openat2(
                rustix::fs::CWD,
                path.parent()?,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )
            .ok()?;
            let name = CString::new(path.file_name()?.as_bytes()).ok()?;
            open_regular_at(dir.as_fd(), &name).ok()
        };
        let Some(opened) = open() else {
            return self.skip(shown, "unreadable");
        };
        if opened.identity().file_id() != id || on_virtual_fs(opened.file()) {
            return self.skip(shown, "changed");
        }
        if opened.identity().size() > self.bounds.bytes {
            return self.skip(shown, "too_large");
        }
        if self.halted() {
            return;
        }
        self.read_file(opened, shown, Some(digest));
    }

    /// The regular file `name` of `parent`, as listed before opening.
    fn file(&mut self, parent: BorrowedFd<'_>, name: &CStr, path: &[u8], stat: &rustix::fs::Stat) {
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        if size > self.bounds.file_bytes {
            return self.skip(path, "too_large");
        }
        if self.summary.bytes.saturating_add(size) > self.bounds.bytes {
            self.stopped = Some("byte_limit");
            return;
        }
        let opened = match open_regular_at(parent, name) {
            Ok(opened) => opened,
            Err(OpenError::NotRegular(kind)) => return self.skip(path, kind_reason(kind)),
            Err(OpenError::Io(_)) => return self.skip(path, "unreadable"),
        };
        let id = opened.identity();
        if (id.dev(), id.ino(), id.size()) != (stat.st_dev, stat.st_ino, size) {
            return self.skip(path, "changed");
        }
        self.read_file(opened, path, None);
    }

    fn read_file(&mut self, opened: OpenedFile, path: &[u8], restored: Option<Sha256>) {
        let identity = opened.identity();
        if identity.size() > self.bounds.file_bytes {
            return self.skip(path, "too_large");
        }
        self.summary.bytes = self.summary.bytes.saturating_add(identity.size());
        let start = Instant::now();
        let verdict = self
            .yara
            .as_mut()
            .map(|yara| yara.scan(Path::new(OsStr::from_bytes(path)), opened.file()));
        self.finish_file(&opened, path, restored, verdict, start);
    }

    /// A YARA timeout may still carry a usable digest. Conversely, a
    /// successful hash is not an IOC check without a loaded SHA-256 list.
    fn finish_file(
        &mut self,
        opened: &OpenedFile,
        path: &[u8],
        restored: Option<Sha256>,
        verdict: Option<YaraVerdict>,
        start: Instant,
    ) {
        let identity = opened.identity();
        let file = opened.file();
        let has_ioc = self.ioc.sha256_len() != 0;
        let mut ioc_check = if has_ioc { "skipped" } else { "unavailable" };
        let mut hits = Vec::new();
        let mut omitted = 0;
        let (mut digest, yara_check) = match verdict {
            None => (None, "unavailable"),
            Some(YaraVerdict::Matched {
                digest,
                identity: scanned,
                hits: found,
                more,
                ..
            }) if scanned == identity => {
                hits = found;
                omitted = more;
                (Some(digest), "checked")
            }
            Some(YaraVerdict::Clean {
                digest,
                identity: scanned,
                ..
            }) if scanned == identity => (Some(digest), "checked"),
            Some(YaraVerdict::Matched { .. } | YaraVerdict::Clean { .. }) => {
                return self.skip_checks(path, "changed", ioc_check, "failed");
            }
            Some(YaraVerdict::TimedOut { digest, .. }) => (digest, "timed_out"),
            Some(YaraVerdict::Skipped(Skip::NotTarget(_))) => (None, "not_target"),
            Some(YaraVerdict::Skipped(Skip::TooLarge { .. })) => {
                return self.skip_checks(path, "too_large", ioc_check, "skipped");
            }
            Some(YaraVerdict::NotChecked(NotChecked::BudgetExceeded { .. })) => (None, "timed_out"),
            Some(YaraVerdict::NotChecked(other)) => {
                return self.skip_checks(path, not_checked_reason(other), ioc_check, "failed");
            }
            Some(YaraVerdict::Failed(_)) => {
                return self.skip_checks(path, "error", ioc_check, "failed");
            }
        };
        let mut late_hash = false;
        if digest.is_none() && yara_check != "timed_out" {
            let deadline = start.checked_add(self.bounds.file_timeout).unwrap_or(start);
            let limits = HashLimits {
                max_bytes: self.bounds.file_bytes,
                deadline: Some(deadline),
            };
            let failed = if has_ioc { "failed" } else { "unavailable" };
            match self.hasher.hash(file, &limits) {
                Ok(hashed) if hashed.identity != identity => {
                    return self.skip_checks(path, "changed", failed, yara_check);
                }
                Ok(hashed) => {
                    // A final read may outlast the deadline. Keep the verified
                    // digest for matches, never for an on-time no-match claim.
                    digest = Some(hashed.digest);
                    late_hash = Instant::now() >= deadline;
                }
                Err(NotChecked::BudgetExceeded { .. }) => {
                    if has_ioc {
                        ioc_check = "timed_out";
                    }
                }
                Err(other) => {
                    return self.skip_checks(path, not_checked_reason(other), failed, yara_check);
                }
            }
        }
        // Detection can outlast the read. Never apply its verdict to an
        // identity that changed between opening, hashing and matching.
        if FileIdentity::of(file).ok() != Some(identity) {
            return self.skip_checks(path, "changed", ioc_check, yara_check);
        }
        if let (Some(expected), Some(actual)) = (restored, digest) {
            if actual != expected {
                return self.skip_checks(path, "changed", ioc_check, yara_check);
            }
            // Re-resolve the full path without following any link. Compare
            // device, inode, size and both change times with the scanned fd.
            let current = openat2(
                rustix::fs::CWD,
                OsStr::from_bytes(path),
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )
            .ok()
            .and_then(|fd| FileIdentity::of(&std::fs::File::from(fd)).ok());
            if current != Some(identity) || self.halted() {
                return self.skip(path, "changed");
            }
        }
        let ioc = if let Some(digest) = digest
            && has_ioc
        {
            ioc_check = if late_hash { "timed_out" } else { "checked" };
            self.ioc.lookup_sha256(&digest)
        } else {
            None
        };
        let mut matches: Vec<NameText> = Vec::new();
        if let Some(hit) = &ioc {
            matches.push(NameText::from(format!("ioc:{}", hit.list().id()).as_str()));
        }
        for hit in &hits {
            matches.push(NameText::from(
                format!("yara:{}:{}", hit.namespace(), hit.rule()).as_str(),
            ));
        }
        let outcome = if !matches.is_empty() {
            "matched"
        } else if digest.is_none() || late_hash || yara_check == "timed_out" {
            "timed_out"
        } else if !self.private_only && (ioc_check == "checked" || yara_check == "checked") {
            "clean"
        } else {
            "skipped"
        };
        let Ok(outcome) = Ident::new(outcome) else {
            return;
        };
        let shown = PathText::from_bytes(path);
        self.summary.dropped += omitted;
        if let Some(digest) = digest {
            let at = crate::alerts::health_clock();
            let boot = at.0.as_nanos();
            let checked_yara = yara_check == "checked" && self.yara.is_some();
            if ioc_check == "checked" {
                (self.record)(CheckScope::IocSha256, boot);
            }
            if checked_yara {
                (self.record)(CheckScope::Yara, boot);
            }
            if ioc_check == "checked" || checked_yara {
                (self.record)(CheckScope::Detectors, boot);
            }
            let file_id = identity.file_id();
            let finding = |matched| Finding {
                path: shown.clone(),
                file_id,
                digest,
                matched,
                at,
            };
            let mut found = Vec::new();
            if ioc.is_some() {
                found.push(finding(Matched::Ioc(Arc::clone(self.ioc))));
            }
            found.extend(hits.into_iter().map(|hit| finding(Matched::Yara(hit))));
            self.raise(found);
        }
        self.push(ScanFile {
            path: shown,
            reason: if outcome.as_str() == "skipped" {
                Ident::new("no_detector").ok()
            } else {
                None
            },
            outcome,
            sha256: digest,
            matches: List::from_items(matches),
            ioc_check: Ident::new(ioc_check).ok(),
            yara_check: Ident::new(yara_check).ok(),
        });
    }

    /// Hands `found` to the consumer thread (module docs).
    fn raise(&mut self, found: Vec<Finding>) {
        if found.is_empty() {
            return;
        }
        let Some(alerts) = self.alerts else {
            self.summary.dropped += found.len();
            return;
        };
        for finding in found {
            if alerts.inbox.push(finding) {
                self.summary.queued += 1;
            } else {
                self.summary.dropped += 1;
            }
        }
        (alerts.wake)();
    }
}

fn problem_reason(problem: &Problem) -> &'static str {
    match problem {
        Problem::Symlink => "symlink",
        Problem::NotRegular => "special",
        _ => "unreadable",
    }
}

fn not_checked_reason(not_checked: NotChecked) -> &'static str {
    match not_checked {
        NotChecked::TooLarge { .. } => "too_large",
        NotChecked::BudgetExceeded { .. } => "timed_out",
        NotChecked::Changed => "changed",
        NotChecked::NotRegular(kind) => kind_reason(kind),
        NotChecked::Io(_) => "unreadable",
    }
}

/// The running worker.
#[derive(Debug)]
pub struct ScannerThread {
    scanner: Arc<Scanner>,
    thread: JoinHandle<()>,
    ended: Receiver<()>,
}

impl ScannerThread {
    /// Stops a scan in flight after its current file and waits for the
    /// thread until `deadline`. Returns whether it ended; a read blocked in
    /// the kernel or a long YARA scan can outlast it.
    pub fn shutdown(self, deadline: Instant) -> bool {
        {
            let _state = lock(&self.scanner.state);
            self.scanner.stop.store(true, Ordering::Release);
            self.scanner.wake.notify_all();
        }
        let left = deadline.saturating_duration_since(Instant::now());
        match self.ended.recv_timeout(left) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                let _ = self.thread.join();
                true
            }
            Err(RecvTimeoutError::Timeout) => {
                log::error!("scanner did not finish within the shutdown deadline");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests;
