//! The rule signal `process.first_seen.exe` (P3.6.1, RULES.md 4.5): whether
//! an exec ran an executable path this host has not run before.
//!
//! # Threads
//!
//! The consumer thread owns [`FirstSeen`]: the paths the store holds, read
//! once at start, and the new ones on their way there. An exec of a held
//! path costs one lookup. Unknown paths are gathered for [`FLUSH`] and go to
//! the `alerts` thread as one write request, in the room of the alert
//! writes: one transaction and one `fsync` per batch, one batch at a time.
//! The consumer never waits for it; while one is out it polls every
//! [`POLL`].
//!
//! # When a path is new
//!
//! Only once the store has committed it as new. The rules see the event
//! right away with the field absent. The matches that a true value would
//! add are evaluated then too, against the tree of that moment, and held
//! until the answer. A batch that fails is dropped and counted: its paths
//! stay unknown and a later exec tries again. So a failure or a full store
//! never reads as a new path, and a path is new once, also across restarts.
//!
//! Only a path the sensor tied to the running file counts ([`verified`]).
//!
//! # Learning
//!
//! For [`LEARNING_NS`] from the first stored observation new paths are stored
//! as learned and give no signal. Within a run the end is a time on the
//! event clock (`CLOCK_BOOTTIME`), so setting the wall clock does not move
//! it. A restart works out what is left from the stored wall time: at most
//! the whole period again if the clock is behind, and nothing if the store
//! holds a path from after learning. An exec before [`CLOCK_MIN_NS`] (a
//! clock not set yet) is not recorded.
//!
//! # Bounds
//!
//! The held paths have the store's bounds. At most [`PENDING_MAX`] paths
//! and [`PENDING_BYTES_MAX`] are gathered, and as much is out or waiting to
//! be raised. Once the store is full no unknown path is recorded or
//! reported until the next start. [`Stats`] counts what was left out.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::time::{Duration, Instant};

use syte_common::{Event, EventPayload, MonoTime, PathText, WallTime};
use syte_engine::rules::FirstSeenMatches;
use syte_sensor_linux::procfs::parse::DELETED_SUFFIX;
use syte_store::{
    EXE_BATCH_MAX, EXE_PATHS_MAX, EXE_PATHS_MAX_BYTES, ExeObservation, ExeOutcome, ExePath, Store,
};

use crate::rules::Rules;

/// How long new paths are stored without a signal: 24 hours.
pub(super) const LEARNING_NS: u64 = 24 * 3600 * 1_000_000_000;

/// 2025-01-01 UTC, before this code existed: an earlier wall clock was not
/// set yet and would end the learning period as soon as it is.
pub(super) const CLOCK_MIN_NS: u64 = 1_735_689_600_000_000_000;

/// How long unknown paths are gathered before they are stored.
pub(super) const FLUSH: Duration = Duration::from_secs(1);

/// How often the consumer looks for the answer to a batch.
const POLL: Duration = Duration::from_millis(50);

/// The longest [`super::AlertPath`] waits for the last batches at shutdown.
pub(super) const FINISH_GRACE: Duration = Duration::from_millis(250);

/// Paths gathered at once: one store batch.
pub(super) const PENDING_MAX: usize = EXE_BATCH_MAX;

/// Estimated bytes of the gathered paths and their held matches.
pub(super) const PENDING_BYTES_MAX: usize = 4 << 20;

/// What happened to exec events and their paths.
#[derive(Debug, Default)]
pub(super) struct Stats {
    pub(super) successes: syte_common::CheckHistory,
    /// Paths held.
    paths: AtomicU64,
    /// 1 while new paths are learned.
    learning: AtomicU64,
    /// Paths stored as new after learning.
    new: AtomicU64,
    /// Execs without a verified path.
    unverified: AtomicU64,
    /// Execs of an unknown path before [`CLOCK_MIN_NS`].
    clock: AtomicU64,
    /// Execs of an unknown path without room to gather it.
    saturated: AtomicU64,
    /// Execs of an unknown path while the store has no room for it.
    full: AtomicU64,
    /// Paths of failed batches; 1 for a baseline that did not load.
    failed: AtomicU64,
    /// Paths still on their way when the agent stopped.
    abandoned: AtomicU64,
}

impl Stats {
    pub(super) fn checked(&self, at: u64) {
        self.successes
            .record(syte_common::CheckScope::FirstSeen, at);
    }

    /// The counters by their `status` names.
    pub(super) fn counters(&self) -> [(&'static str, u64); 8] {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        [
            ("alerts.first_seen_paths", load(&self.paths)),
            ("alerts.first_seen_learning", load(&self.learning)),
            ("alerts.first_seen_new", load(&self.new)),
            // Both are execs about which nothing could be said.
            (
                "alerts.first_seen_unverified",
                load(&self.unverified).saturating_add(load(&self.clock)),
            ),
            ("alerts.first_seen_saturated", load(&self.saturated)),
            ("alerts.first_seen_full", load(&self.full)),
            ("alerts.first_seen_failed", load(&self.failed)),
            ("alerts.first_seen_abandoned", load(&self.abandoned)),
        ]
    }
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// What the cache says about one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Seen {
    /// No statement: not an exec, no verified path, learning, or the path
    /// is on its way already.
    Unknown,
    /// The store holds the path.
    Known,
    /// Learning is over and the store may not hold the path: give it to
    /// [`FirstSeen::add`].
    Candidate,
}

/// The matches a new path raises, with the generation they belong to.
#[derive(Debug)]
pub(super) struct Held {
    pub(super) rules: Arc<Rules>,
    pub(super) matches: FirstSeenMatches,
}

/// One unknown path.
#[derive(Debug)]
struct Entry {
    path: PathText,
    mono: MonoTime,
    wall: WallTime,
    learned: bool,
    held: Option<Held>,
}

/// One path for the store.
#[derive(Debug)]
struct Observation {
    path: PathText,
    at: WallTime,
    learned: bool,
}

/// One write request to the `alerts` thread.
#[derive(Debug)]
pub(super) struct Batch {
    paths: Vec<Observation>,
    /// `None` if the store failed: nothing of the batch is stored.
    answer: SyncSender<Option<Vec<ExeOutcome>>>,
}

impl Batch {
    /// The estimated bytes it keeps alive.
    pub(super) fn cost(&self) -> usize {
        self.paths
            .iter()
            .map(|o| size_of::<Observation>() + o.path.len())
            .sum()
    }

    /// Records the paths and answers. Runs on the `alerts` thread and never
    /// blocks on the consumer: the answer has its own slot.
    /// Returns whether the store confirmed at least one path.
    pub(super) fn record(self, store: &mut Store) -> syte_store::Result<bool> {
        let seen: Vec<ExeObservation<'_>> = self
            .paths
            .iter()
            .filter_map(|o| {
                Some(ExeObservation {
                    path: ExePath::new(&o.path)?,
                    at: o.at,
                    learned: o.learned,
                })
            })
            .collect();
        let result = store.record_exe_paths(&seen);
        let (outcomes, result) = match result {
            Ok(outcomes) => {
                let checked = outcomes.len() == self.paths.len()
                    && outcomes.iter().any(|outcome| *outcome != ExeOutcome::Full);
                (Some(outcomes), Ok(checked))
            }
            Err(e) => (None, Err(e)),
        };
        let _ = self.answer.try_send(outcomes);
        result
    }
}

/// The batch the `alerts` thread has.
#[derive(Debug)]
struct Flight {
    entries: Vec<Entry>,
    answer: Receiver<Option<Vec<ExeOutcome>>>,
}

/// The consumer's side (module docs). The default has no baseline and says
/// nothing about any event.
#[derive(Debug, Default)]
pub(super) struct FirstSeen {
    available: bool,
    known: HashSet<Box<[u8]>>,
    known_bytes: usize,
    /// The earliest stored observation.
    started: Option<WallTime>,
    /// The end of learning on the event clock, once an exec gave this run a
    /// reading of both clocks.
    learn_until: Option<MonoTime>,
    learned: bool,
    full: bool,
    pending: Vec<Entry>,
    pending_bytes: usize,
    /// When to send `pending`.
    pub(super) flush_at: Option<Instant>,
    flight: Option<Flight>,
    /// Matches of paths the store has committed as new.
    confirmed: VecDeque<Held>,
    stats: Arc<Stats>,
}

/// The path of a `process.exec` event if it names the executable: the
/// sensor sets `exe` from `/proc/<pid>/exe` and only when the link's file
/// is the `exe_id` of the exec record. Left out are cut paths, files
/// without a name (deleted, or a `memfd`; a file really named `x (deleted)`
/// looks the same) and containers, whose paths are not the host's.
fn verified(event: &Event) -> Option<ExePath<'_>> {
    let EventPayload::ProcessExec(exec) = &event.payload else {
        return None;
    };
    let snapshot = event.proc.as_ref()?.snapshot.as_deref()?;
    snapshot.exe_id?;
    let path = snapshot.exe.as_ref()?;
    let named = exec.fileless.is_none()
        && snapshot.container.is_none()
        && !path.as_bytes().ends_with(DELETED_SUFFIX);
    named.then(|| ExePath::new(path)).flatten()
}

impl FirstSeen {
    /// Reads the baseline. If that fails the signal stays absent until the
    /// next start.
    pub(super) fn load(store: &Store, stats: Arc<Stats>) -> Self {
        let baseline = match store.load_exe_paths() {
            Ok(baseline) => baseline,
            Err(e) => {
                super::bump(&stats.failed);
                log::error!("first-seen executables unavailable: reading them failed: {e}");
                return Self {
                    stats,
                    ..Self::default()
                };
            }
        };
        let mut seen = Self {
            available: true,
            learned: baseline.paths.iter().any(|path| !path.learned),
            started: baseline
                .paths
                .iter()
                .map(|path| path.first_seen)
                .filter(|at| at.as_unix_nanos() >= CLOCK_MIN_NS)
                .min(),
            stats,
            ..Self::default()
        };
        for path in baseline.paths {
            seen.remember(&path.path);
        }
        seen.stats
            .learning
            .store(u64::from(!seen.learned), Ordering::Relaxed);
        seen
    }

    /// What is known about the executable of `event`. While learning, an
    /// unknown path is gathered here. Never blocks.
    pub(super) fn look(&mut self, event: &Event) -> Seen {
        if !self.available || !matches!(event.payload, EventPayload::ProcessExec(_)) {
            return Seen::Unknown;
        }
        let Some(path) = verified(event) else {
            super::bump(&self.stats.unverified);
            return Seen::Unknown;
        };
        if self.known.contains(path.as_bytes()) {
            return Seen::Known;
        }
        let out = self.flight.iter().flat_map(|flight| &flight.entries);
        if out
            .chain(&self.pending)
            .any(|entry| entry.path.as_bytes() == path.as_bytes())
        {
            return Seen::Unknown;
        }
        if self.full {
            super::bump(&self.stats.full);
            return Seen::Unknown;
        }
        if event.ts_wall.as_unix_nanos() < CLOCK_MIN_NS {
            super::bump(&self.stats.clock);
            return Seen::Unknown;
        }
        if self.learning(event) {
            self.gather(event, true, None);
            return Seen::Unknown;
        }
        Seen::Candidate
    }

    fn learning(&mut self, event: &Event) -> bool {
        if self.learned {
            return false;
        }
        let Some(started) = self.started else {
            return true;
        };
        let now = event.ts_mono_ns.as_nanos();
        let until = *self.learn_until.get_or_insert_with(|| {
            let end = started.as_unix_nanos().saturating_add(LEARNING_NS);
            let left = end.saturating_sub(event.ts_wall.as_unix_nanos());
            MonoTime::from_nanos(now.saturating_add(left.min(LEARNING_NS)))
        });
        if now < until.as_nanos() {
            return true;
        }
        log::info!("first-seen executables: learning is over");
        self.learned = true;
        self.stats.learning.store(0, Ordering::Relaxed);
        false
    }

    /// Gathers the path of a [`Seen::Candidate`] event with the matches to
    /// raise if it is new.
    pub(super) fn add(&mut self, event: &Event, held: Option<Held>) {
        self.gather(event, false, held);
    }

    fn gather(&mut self, event: &Event, learned: bool, held: Option<Held>) {
        let snapshot = event.proc.as_ref().and_then(|p| p.snapshot.as_deref());
        let Some(path) = snapshot.and_then(|s| s.exe.clone()) else {
            return;
        };
        let bytes = size_of::<Entry>()
            + path.len()
            + held.as_ref().map_or(0, |held| held.matches.size_estimate());
        if self.pending.len() >= PENDING_MAX
            || self.pending_bytes.saturating_add(bytes) > PENDING_BYTES_MAX
        {
            super::bump(&self.stats.saturated);
            return;
        }
        self.pending_bytes += bytes;
        self.pending.push(Entry {
            path,
            mono: event.ts_mono_ns,
            wall: event.ts_wall,
            learned,
            held,
        });
        if self.pending.len() == PENDING_MAX {
            self.flush_at = Some(Instant::now());
        } else {
            self.flush_at.get_or_insert_with(|| Instant::now() + FLUSH);
        }
    }

    /// Takes the answer to the batch that is out, if it is there, then gives
    /// the gathered paths to `submit` if they are due, or at once with
    /// `last`. A refused batch stays for another [`FLUSH`]. Never blocks.
    pub(super) fn poll(&mut self, last: bool, submit: impl FnOnce(Batch) -> bool) {
        if let Some(flight) = &self.flight {
            match flight.answer.try_recv() {
                Ok(outcomes) => self.settle(outcomes),
                Err(TryRecvError::Disconnected) => self.settle(None),
                Err(TryRecvError::Empty) => return,
            }
        }
        // The next batch waits until the last one is raised, which bounds
        // the held matches.
        if self.pending.is_empty() || !self.confirmed.is_empty() {
            return;
        }
        let now = Instant::now();
        if !last && self.flush_at.is_some_and(|at| at > now) {
            return;
        }
        let (answer, receiver) = mpsc::sync_channel(1);
        let paths = self
            .pending
            .iter()
            .map(|entry| Observation {
                path: entry.path.clone(),
                at: entry.wall,
                learned: entry.learned,
            })
            .collect();
        if submit(Batch { paths, answer }) {
            self.flush_at = None;
            self.pending_bytes = 0;
            self.flight = Some(Flight {
                entries: std::mem::take(&mut self.pending),
                answer: receiver,
            });
        } else {
            self.flush_at = Some(now + FLUSH);
        }
    }

    fn settle(&mut self, outcomes: Option<Vec<ExeOutcome>>) {
        let Some(Flight { entries, .. }) = self.flight.take() else {
            return;
        };
        let Some(outcomes) = outcomes.filter(|o| o.len() == entries.len()) else {
            self.stats
                .failed
                .fetch_add(count(entries.len()), Ordering::Relaxed);
            return;
        };
        for (entry, outcome) in entries.into_iter().zip(outcomes) {
            if outcome == ExeOutcome::Full {
                super::bump(&self.stats.full);
                self.fill();
                continue;
            }
            if self.started.is_none() {
                self.started = Some(entry.wall);
                let end = entry.mono.as_nanos().saturating_add(LEARNING_NS);
                self.learn_until = Some(MonoTime::from_nanos(end));
            }
            self.remember(entry.path.as_bytes());
            if outcome == ExeOutcome::New && !entry.learned {
                super::bump(&self.stats.new);
                self.confirmed.extend(entry.held);
            }
        }
    }

    /// Holds a stored path, within the store's bounds.
    fn remember(&mut self, path: &[u8]) {
        let bytes = self.known_bytes.saturating_add(path.len());
        if self.known.len() >= EXE_PATHS_MAX || bytes > EXE_PATHS_MAX_BYTES {
            self.fill();
        } else if self.known.insert(path.into()) {
            self.known_bytes = bytes;
        }
        self.stats
            .paths
            .store(count(self.known.len()), Ordering::Relaxed);
    }

    fn fill(&mut self) {
        if !self.full {
            log::warn!(
                "first-seen executables: the store is full; new ones are no longer reported"
            );
            self.full = true;
        }
    }

    /// The next matches to raise.
    pub(super) fn next_confirmed(&mut self) -> Option<Held> {
        self.confirmed.pop_front()
    }

    /// How long the consumer may sleep; `None` with nothing on its way.
    pub(super) fn wait(&self) -> Option<Duration> {
        if self.flight.is_some() || !self.confirmed.is_empty() {
            return Some(POLL);
        }
        self.flush_at
            .map(|at| at.saturating_duration_since(Instant::now()))
    }

    /// Counts and drops what is still on its way at shutdown. A path the
    /// store commits after this is known at the next start.
    pub(super) fn abandon(&mut self) {
        let out = self.flight.take().map_or(0, |flight| flight.entries.len());
        let left = out + self.pending.len();
        self.stats
            .abandoned
            .fetch_add(count(left), Ordering::Relaxed);
        self.pending = Vec::new();
        self.pending_bytes = 0;
        self.flush_at = None;
    }
}
