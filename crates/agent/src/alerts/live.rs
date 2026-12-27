//! Post-exec YARA and watched-file content checks. Only the worker reads
//! descriptors. Neither the consumer nor shutdown waits for a filesystem.

use std::collections::{HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use syte_common::{CheckScope, Event, EventPayload, FileId, PathText, Sha256};
use syte_engine::ioc::{FileHasher, FileIdentity, HashLimits};
use syte_engine::yara::limits::SCAN_MAX_BYTES;
use syte_engine::yara::{RuleHit, ScanLimits, Skip, YaraRules, YaraScanner, YaraVerdict};

use super::bump;
use super::exec_ioc::Checked;
use crate::control::scan::lower_priority;
use crate::reload::ConfigState;

mod files;

// Count both channels, the worker's backlog and its current job together.
// Accept one full exec batch. At most half the file reserve can be used
// for speculative creates, leaving room for closes, renames and deletes.
const EXEC_MAX: usize = super::exec_ioc::PENDING_MAX;
const FILE_RESERVE: usize = 16;
const CREATE_MAX: usize = FILE_RESERVE / 2;
const PENDING_MAX: usize = EXEC_MAX + FILE_RESERVE;
// Downloads never consume exec, system write or speculative create slots.
const DOWNLOAD_MAX: usize = 8;
const CACHE_MAX: usize = 2048;
const BUDGET: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(50);
const FINISH_GRACE: Duration = Duration::from_millis(100);

#[derive(Debug, Default)]
pub(super) struct Stats {
    checked: AtomicU64,
    cached: AtomicU64,
    missed: AtomicU64,
    saturated: AtomicU64,
    abandoned: AtomicU64,
    download_checked: AtomicU64,
    download_missed: AtomicU64,
    download_saturated: AtomicU64,
}

impl Stats {
    pub(super) fn counters(&self) -> [(&'static str, u64); 8] {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        [
            ("alerts.live_checked", load(&self.checked)),
            ("alerts.live_cached", load(&self.cached)),
            ("alerts.live_missed", load(&self.missed)),
            ("alerts.live_saturated", load(&self.saturated)),
            ("alerts.live_abandoned", load(&self.abandoned)),
            ("alerts.download_checked", load(&self.download_checked)),
            ("alerts.download_missed", load(&self.download_missed)),
            ("alerts.download_saturated", load(&self.download_saturated)),
        ]
    }
}

pub(super) struct ResultItem {
    pub(super) event: Event,
    pub(super) path: PathText,
    pub(super) file_id: FileId,
    pub(super) digest: Sha256,
    pub(super) check_ioc: bool,
    pub(super) hits: Vec<RuleHit>,
    pub(super) yara: Option<Arc<YaraRules>>,
    pub(super) previous: Option<Sha256>,
}

#[derive(Clone, Copy)]
enum Slot {
    Exec,
    Write,
    Create,
    Download(Instant),
}

type PinnedExec = (File, PathText, FileIdentity, Sha256);

struct Job {
    slot: Slot,
    event: Event,
    exec: Option<PinnedExec>,
}

struct Completion {
    slot: Slot,
    item: Option<ResultItem>,
}

struct Shared {
    scan_downloads: bool,
    state: Arc<ConfigState>,
    stats: Arc<Stats>,
    stop: AtomicBool,
    clean: Mutex<Clean>,
}

// Never retain old rule sets. Only a complete, verified Clean can skip
// a scan: even NotTarget depends on the name, not just the digest.
#[derive(Default)]
struct Clean {
    rules: Weak<YaraRules>,
    digests: HashSet<Sha256>,
}

impl Clean {
    fn current(&self, rules: &Arc<YaraRules>) -> bool {
        self.rules.ptr_eq(&Arc::downgrade(rules))
    }

    fn remember(&mut self, digest: Sha256, rules: &Arc<YaraRules>) {
        if !self.current(rules) || self.digests.len() >= CACHE_MAX {
            self.digests.clear();
            self.rules = Arc::downgrade(rules);
        }
        self.digests.insert(digest);
    }
}

impl Shared {
    fn cached(&self, digest: Sha256) -> bool {
        let Some(rules) = self
            .clean
            .try_lock()
            .ok()
            .and_then(|cache| cache.digests.contains(&digest).then(|| cache.rules.clone()))
        else {
            return false;
        };
        if let Some(active) = self.state.rules().yara()
            && rules.ptr_eq(&Arc::downgrade(active))
        {
            bump(&self.stats.cached);
            return true;
        }
        false
    }

    fn remember(&self, digest: Sha256, rules: &Arc<YaraRules>) {
        if let Some(active) = self.state.rules().yara()
            && Arc::ptr_eq(active, rules)
            && let Ok(mut cache) = self.clean.try_lock()
        {
            cache.remember(digest, rules);
        }
    }
}

pub(super) struct Live {
    jobs: Option<SyncSender<Job>>,
    done: Receiver<Completion>,
    pending: usize,
    creates: usize,
    downloads: usize,
    shared: Arc<Shared>,
}

impl Live {
    pub(super) fn start(state: Arc<ConfigState>, stats: Arc<Stats>) -> Self {
        let (live, jobs, done) = Self::channels(state, stats);
        let shared = Arc::clone(&live.shared);
        let spawned = thread::Builder::new()
            .name("live-scan".to_owned())
            .spawn(move || {
                lower_priority();
                Worker::default().run(&shared, &jobs, &done);
            });
        if let Err(e) = spawned {
            log::error!("live content checks unavailable: cannot start the thread: {e}");
        }
        live
    }

    fn channels(
        state: Arc<ConfigState>,
        stats: Arc<Stats>,
    ) -> (Self, Receiver<Job>, SyncSender<Completion>) {
        let (jobs, submitted) = mpsc::sync_channel(PENDING_MAX + DOWNLOAD_MAX);
        let (finished, done) = mpsc::sync_channel(PENDING_MAX + DOWNLOAD_MAX);
        let live = Self {
            jobs: Some(jobs),
            done,
            pending: 0,
            creates: 0,
            downloads: 0,
            shared: Arc::new(Shared {
                scan_downloads: state.current().agent().scan_downloads,
                state,
                stats,
                stop: AtomicBool::default(),
                clean: Mutex::default(),
            }),
        };
        (live, submitted, finished)
    }

    pub(super) fn submit_exec(&mut self, checked: &mut Checked) {
        let Some((file, identity)) = checked.pinned.take() else {
            return;
        };
        if identity.file_id() != checked.file_id || identity.size() > SCAN_MAX_BYTES {
            bump(&self.shared.stats.missed);
        } else if !self.shared.cached(checked.digest) {
            self.submit(
                Slot::Exec,
                &checked.event,
                Some((file, checked.path.clone(), identity, checked.digest)),
            );
        }
    }

    pub(super) fn submit_file(&mut self, event: &Event) {
        let slot = match &event.payload {
            EventPayload::FileCreate(e) | EventPayload::FileWriteClose(e) => {
                if self.shared.scan_downloads && files::download(&e.path).is_some() {
                    if e.id.is_none() || e.meta.is_none() {
                        bump(&self.shared.stats.download_missed);
                        return;
                    }
                    Slot::Download(Instant::now() + BUDGET)
                } else if e.id.is_none() || e.meta.is_none() || files::watched(&e.path).is_none() {
                    return;
                } else if matches!(event.payload, EventPayload::FileCreate(_)) {
                    Slot::Create
                } else {
                    Slot::Write
                }
            }
            // Forget the old name even if the destination cannot be verified.
            EventPayload::FileRenameTo(e)
                if files::watched(&e.from).is_some() || files::watched(&e.path).is_some() =>
            {
                Slot::Write
            }
            EventPayload::FileDelete(e) if files::watched(&e.path).is_some() => Slot::Write,
            _ => return,
        };
        self.submit(slot, event, None);
    }

    fn submit(&mut self, slot: Slot, event: &Event, exec: Option<PinnedExec>) {
        let regular = self.pending - self.downloads;
        let full = match slot {
            Slot::Exec => regular >= EXEC_MAX,
            Slot::Write => regular >= PENDING_MAX,
            Slot::Create => regular >= PENDING_MAX || self.creates >= CREATE_MAX,
            Slot::Download(_) => self.downloads >= DOWNLOAD_MAX,
        };
        let stats = &self.shared.stats;
        if full {
            bump(&stats.saturated);
            if matches!(slot, Slot::Download(_)) {
                bump(&stats.download_saturated);
            }
            return;
        }
        let job = Job {
            slot,
            event: event.clone(),
            exec,
        };
        if let Some(jobs) = &self.jobs
            && jobs.try_send(job).is_ok()
        {
            self.pending += 1;
            self.creates += usize::from(matches!(slot, Slot::Create));
            self.downloads += usize::from(matches!(slot, Slot::Download(_)));
        } else {
            bump(&stats.missed);
            if matches!(slot, Slot::Download(_)) {
                bump(&stats.download_missed);
            }
        }
    }

    pub(super) fn wait(&self) -> Option<Duration> {
        (self.pending != 0).then_some(POLL)
    }

    fn take(&mut self, result: Completion, found: &mut Vec<ResultItem>) {
        self.pending -= 1;
        match result.slot {
            Slot::Create => self.creates -= 1,
            Slot::Download(_) => {
                self.downloads -= 1;
                // Count only delivered digests; shutdown counts undelivered work once.
                if result.item.is_some() {
                    bump(&self.shared.stats.download_checked);
                } else {
                    bump(&self.shared.stats.download_missed);
                }
            }
            _ => {}
        }
        found.extend(result.item);
    }

    pub(super) fn drain(&mut self) -> Vec<ResultItem> {
        let mut found = Vec::new();
        while self.pending != 0 {
            match self.done.try_recv() {
                Ok(result) => self.take(result, &mut found),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.abandon();
                    break;
                }
            }
        }
        found
    }

    pub(super) fn finish(&mut self) -> Vec<ResultItem> {
        self.jobs = None;
        let deadline = Instant::now() + FINISH_GRACE;
        let mut found = Vec::new();
        while self.pending != 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(result) = self.done.recv_timeout(left) else {
                break;
            };
            self.take(result, &mut found);
        }
        self.abandon();
        found
    }

    fn abandon(&mut self) {
        self.jobs = None;
        self.shared.stop.store(true, Ordering::Relaxed);
        let count = u64::try_from(self.pending).unwrap_or(u64::MAX);
        self.shared
            .stats
            .abandoned
            .fetch_add(count, Ordering::Relaxed);
        self.shared.stats.download_missed.fetch_add(
            u64::try_from(self.downloads).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.pending = 0;
        self.creates = 0;
        self.downloads = 0;
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Worker {
    files: files::Files,
    hasher: FileHasher,
    backlog: VecDeque<Job>,
    publication: Weak<crate::rules::Rules>,
}

impl Worker {
    // Preserve system event order and put queued downloads behind all execs.
    fn next(&mut self, jobs: &Receiver<Job>) -> Option<Job> {
        if self.backlog.is_empty() {
            self.backlog.push_back(jobs.recv().ok()?);
        }
        self.backlog.extend(jobs.try_iter());
        let index = self
            .backlog
            .iter()
            .position(|j| matches!(j.slot, Slot::Create | Slot::Write))
            .or_else(|| {
                self.backlog
                    .iter()
                    .position(|j| matches!(j.slot, Slot::Exec))
            })
            .unwrap_or(0);
        self.backlog.remove(index)
    }

    fn run(mut self, shared: &Shared, jobs: &Receiver<Job>, done: &SyncSender<Completion>) {
        let mut rules: Option<Arc<YaraRules>> = None;
        let mut scanner = None;
        while let Some(job) = self.next(jobs) {
            if shared.stop.load(Ordering::Relaxed) {
                return;
            }
            let active = shared.state.rules();
            if active.yara().map(Arc::as_ptr) != rules.as_ref().map(Arc::as_ptr)
                || (scanner.is_none() && active.yara().is_some())
            {
                drop(scanner);
                rules = active.yara().cloned();
                let limits = ScanLimits {
                    max_bytes: SCAN_MAX_BYTES,
                    timeout: BUDGET,
                };
                scanner = rules.as_ref().and_then(|r| YaraScanner::new(r, limits));
            }
            // A blocked read must not keep a whole replaced pack alive.
            if self.publication.as_ptr() != Arc::as_ptr(&active) {
                self.publication = Arc::downgrade(&active);
            }
            drop(active);
            let slot = job.slot;
            let item = self.check(shared, job, rules.as_ref(), scanner.as_mut());
            // Every accepted job owns one completion slot, including misses.
            if done.try_send(Completion { slot, item }).is_err() {
                return;
            }
        }
    }

    fn check(
        &mut self,
        shared: &Shared,
        job: Job,
        rules: Option<&Arc<YaraRules>>,
        scanner: Option<&mut YaraScanner<'_>>,
    ) -> Option<ResultItem> {
        let Job { slot, event, exec } = job;
        let expired = || matches!(slot, Slot::Download(deadline) if Instant::now() >= deadline);
        let mut compare = !matches!(slot, Slot::Download(_));
        match &event.payload {
            EventPayload::FileCreate(e) if compare && !self.files.has_baseline(&e.path) => {
                if !files::first_create(&e.path) {
                    return None;
                }
                compare = false;
            }
            EventPayload::FileDelete(_) => {
                self.files.forget(&event);
                return None;
            }
            EventPayload::FileRenameTo(_) => self.files.forget(&event),
            _ => {}
        }
        let (file, path, identity, expected) = match exec {
            Some((file, path, identity, digest)) => {
                // Earlier jobs in the same burst may just have completed.
                if shared.cached(digest) {
                    return None;
                }
                (file, path, identity, Some(digest))
            }
            None => {
                let opened = if matches!(slot, Slot::Download(_)) {
                    if !shared.scan_downloads || expired() {
                        bump(&shared.stats.missed);
                        return None;
                    }
                    self.files.open_download(&event)
                } else {
                    self.files.open(&event)
                };
                let Some((file, path, identity)) = opened else {
                    bump(&shared.stats.missed);
                    return None;
                };
                (file, path, identity, None)
            }
        };
        if shared.stop.load(Ordering::Relaxed) || expired() {
            bump(&shared.stats.missed);
            return None;
        }
        // The name is only a target hint. Both readers use positional reads.
        let name = Path::new(OsStr::from_bytes(path.as_bytes()));
        let scan = |file: &File| match scanner {
            Some(s) => Some(s.scan(name, file)),
            None if rules.is_some() => Some(YaraVerdict::Failed("scanner unavailable".into())),
            None => None,
        };
        let Some((digest, hits, generation)) =
            self.scan(&file, identity, expected, &shared.stats, scan)
        else {
            bump(&shared.stats.missed);
            return None;
        };
        bump(&shared.stats.checked);
        let check_ioc = expected.is_none();
        if let Some(generation) = generation
            && let Some(active) = self.publication.upgrade()
            && active
                .yara()
                .is_some_and(|set| set.generation() == generation && set.public_rule_count() != 0)
        {
            super::detector_success(&active, &[CheckScope::Yara, CheckScope::LiveFileChecks]);
        }
        let previous = if !compare {
            None
        } else if check_ioc {
            self.files.observe(&path, digest)
        } else if hits.is_empty() {
            if let Some(rules) = rules {
                shared.remember(digest, rules);
            }
            return None;
        } else {
            None
        };
        let yara = if hits.is_empty() {
            None
        } else {
            rules.cloned()
        };
        Some(ResultItem {
            event,
            path,
            file_id: identity.file_id(),
            digest,
            check_ioc,
            hits,
            yara,
            previous,
        })
    }

    fn scan(
        &mut self,
        file: &File,
        identity: FileIdentity,
        expected: Option<Sha256>,
        stats: &Stats,
        scan: impl FnOnce(&File) -> Option<YaraVerdict>,
    ) -> Option<(Sha256, Vec<RuleHit>, Option<u64>)> {
        if identity.size() > SCAN_MAX_BYTES || FileIdentity::of(file).ok()? != identity {
            return None;
        }
        let deadline = Instant::now() + BUDGET;
        let verdict = scan(file);
        let yara_missed = matches!(
            verdict,
            Some(YaraVerdict::TimedOut { .. } | YaraVerdict::Failed(_))
        );
        let (digest, read, hits, generation) = match verdict {
            Some(YaraVerdict::Matched {
                digest,
                identity,
                hits,
                generation,
                ..
            }) => (digest, identity, hits, Some(generation)),
            Some(YaraVerdict::Clean {
                digest,
                identity,
                generation,
            }) => (digest, identity, Vec::new(), Some(generation)),
            // Hashing completed before matching timed out. This digest is
            // useful for file IOC/FIM only, never as a clean exec verdict.
            Some(YaraVerdict::TimedOut {
                digest: Some(digest),
                ..
            }) if expected.is_none() => (digest, identity, Vec::new(), None),
            // Config files are often not YARA targets. They still need a
            // verified digest for IOC comparison and the in-memory baseline.
            None | Some(YaraVerdict::Skipped(Skip::NotTarget(_)) | YaraVerdict::Failed(_))
                if expected.is_none() =>
            {
                let limits = HashLimits {
                    max_bytes: SCAN_MAX_BYTES,
                    deadline: Some(deadline),
                };
                let hashed = self.hasher.hash(file, &limits).ok()?;
                (hashed.digest, hashed.identity, Vec::new(), None)
            }
            _ => return None,
        };
        if read != identity
            || expected.is_some_and(|want| want != digest)
            || FileIdentity::of(file).ok()? != identity
        {
            return None;
        }
        // The caller counts a missing or invalid digest as one miss already.
        if yara_missed {
            bump(&stats.missed);
        }
        Some((digest, hits, generation))
    }
}

#[cfg(test)]
mod tests;
