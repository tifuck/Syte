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
//! - Window: up to [`OBSERVE_MAX_KEYS`] keys. A private key-only tail
//!   lets successive samples rotate beyond the fixed `processes.list` page.
//!   Every such sample is partial. When the longest answer (largest request
//!   id and age) would not fit one response line, trim independent recent
//!   network activity first. If still too large, keep the first processes
//!   with their sockets, count one `limited` gap and start the next window
//!   at the first process cut.
//! - UDP activity is independently revocable. Even a cached reply must
//!   still match the active epoch; omit unavailable activity, never replace
//!   it with an empty history or a newer one.
//! - Shutdown or a missed deadline discards a sample (also when rechecked
//!   under the lock at publication): the previous sample stays with its
//!   own time, marked stale. Without one the answer is `unavailable`,
//!   never an empty sample.
//! - Started only when the agent runs in the initial pid and time
//!   namespaces, so keys from the live list match `/proc`.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use syte_common::{
    BootId, List, MonoTime, NameText, ObservationGaps, ObservationSample, ObservedExecutable,
    ObservedProcess, ObservedSocket, ProcessKey, RequestId, Response, ResponseLine, Text,
};
use syte_sensor_linux::exec::ExecCounters;
use syte_sensor_linux::procfs::{self, Observations, limits::OBSERVE_MAX_KEYS};

use super::tap::Hub;
use crate::daemon::datagrams::{Datagrams, LegacyCache};

mod packages;

/// The shortest time between two sample starts.
pub const INTERVAL: Duration = Duration::from_secs(5);

/// How long one sample may take, from the request that started it,
/// before it is discarded; also the longest a client waits for it.
pub const DEADLINE: Duration = Duration::from_secs(2);

/// Leave time to fit and publish the sample after optional package lookup.
const PUBLISH_RESERVE: Duration = Duration::from_millis(200);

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
    /// The worker ended or a refresh missed its deadline: answer from
    /// [`Observer::current`], marked stale, now.
    Late,
}

/// First key to offer next, scoped to the publication's boot.
type Cursor = Option<(BootId, ProcessKey)>;

#[derive(Debug, Default)]
struct State {
    /// The latest published sample, with `age_ns` 0 and `stale` false.
    sample: Option<Arc<ObservationSample>>,
    /// Only a weak reference to the packet history fitted to that sample.
    udp: Option<LegacyCache>,
    /// Last complete, nonempty publication, even across later gaps.
    last_success: Option<Instant>,
    /// A refresh was asked for and the worker has not taken it yet.
    wanted: bool,
    running: bool,
    started: Option<Instant>,
    /// Refreshes finished, published or not.
    finished: u64,
    /// The last refresh finished without publishing.
    missed: bool,
    /// Where the next window starts in the live list.
    next: Cursor,
}

/// The sampler shared by the worker and the control thread.
#[derive(Debug)]
pub struct Observer {
    hub: Arc<Hub>,
    proc_root: PathBuf,
    exec: Option<Arc<ExecCounters>>,
    udp: Option<Arc<Datagrams>>,
    launched: bool,
    stop: AtomicBool,
    state: Mutex<State>,
    wake: Condvar,
}

impl Observer {
    /// A sampler over `proc_root` for the live list `hub` publishes, and
    /// its worker thread (named `observe`).
    pub fn start(hub: Arc<Hub>, proc_root: PathBuf) -> io::Result<(Arc<Self>, ObserverThread)> {
        Self::start_with_sources(hub, proc_root, None, None)
    }

    pub(crate) fn start_with_sources(
        hub: Arc<Hub>,
        proc_root: PathBuf,
        exec: Option<Arc<ExecCounters>>,
        udp: Option<Arc<Datagrams>>,
    ) -> io::Result<(Arc<Self>, ObserverThread)> {
        let observer = Arc::new(Self {
            exec,
            udp,
            launched: true,
            ..Self::new(hub, proc_root)
        });
        let worker = Arc::clone(&observer);
        let (ended_tx, ended) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("observe".to_owned())
            .spawn(move || {
                let _ended = ended_tx;
                worker.supervise(|| worker.run());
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
            exec: None,
            udp: None,
            launched: false,
            stop: AtomicBool::new(false),
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
        }
    }

    fn supervise(&self, run: impl FnOnce()) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
        self.stop.store(true, Ordering::Release);
        self.hub.waker().wake();
        if result.is_err() {
            log::error!("observations: the sampler panicked; samples are unavailable");
        }
    }

    /// Idle samplers need no heartbeat. A refresh is overdue at its shared
    /// deadline even if the thread is still blocked in a kernel read.
    pub(crate) fn healthy(&self) -> bool {
        let state = lock(&self.state);
        self.launched
            && !self.stopped()
            && (!state.running || state.started.is_some_and(|at| at.elapsed() < DEADLINE))
    }

    /// No sample is requested or cloned on a status read.
    pub(crate) fn last_success_age_s(&self) -> Option<u32> {
        let at = lock(&self.state).last_success?;
        Some(u32::try_from(at.elapsed().as_secs()).unwrap_or(u32::MAX))
    }

    /// Starts a refresh when one is due and none runs (module docs).
    pub fn request(&self, now: Instant) -> Ticket {
        let mut state = lock(&self.state);
        if self.stopped() {
            return Ticket::Late;
        }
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

    /// Whether a refresh finished or the worker ended after `ticket` was taken.
    pub fn finished_since(&self, ticket: u64) -> bool {
        self.stopped() || lock(&self.state).finished > ticket
    }

    /// The cached sample with its age now; `late` marks it stale (a
    /// refresh did not finish in time). `None` before the first sample.
    pub fn current(&self, late: bool) -> Option<ObservationSample> {
        let (sample, missed, udp) = {
            let state = lock(&self.state);
            (state.sample.clone()?, state.missed, state.udp.clone())
        };
        let mut sample = (*sample).clone();
        let now = crate::alerts::health_clock().0.as_nanos();
        sample.age_ns = now.saturating_sub(sample.observed_ns.as_nanos());
        sample.stale =
            late || missed || self.stopped() || Duration::from_nanos(sample.age_ns) > STALE_AFTER;
        sample.udp_activity = udp.and_then(|cache| cache.current(self.udp.as_deref()?));
        Some(sample)
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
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
            let now = Instant::now();
            let sampled = sampled.filter(|_| !self.stopped() && now < deadline);
            state.running = false;
            state.finished += 1;
            state.missed = sampled.is_none();
            if let Some((mut sample, next, epoch)) = sampled {
                if !sample.incomplete && !sample.processes.items().is_empty() {
                    state.last_success = Some(now);
                }
                state.udp = sample
                    .udp_activity
                    .take()
                    .and_then(|rows| self.udp.as_ref()?.cache_legacy(epoch?, rows));
                state.sample = Some(Arc::new(sample));
                state.next = next;
            }
            drop(state);
            self.hub.waker().wake();
        }
    }

    /// One window, the next cursor and the UDP epoch used to fit it. `None`
    /// if cancelled, past `deadline` or without a live list.
    fn sample(
        &self,
        start: Cursor,
        deadline: Instant,
    ) -> Option<(ObservationSample, Cursor, Option<u64>)> {
        let (boot_id, partial, mut keys) = self.hub.observation_keys()?;
        let start = start
            .filter(|(boot, _)| *boot == boot_id)
            .map(|(_, key)| key);
        let offset = if keys.len() > OBSERVE_MAX_KEYS {
            // Order only on this worker. If the cursor exited, resume at
            // its successor instead of restarting on each publication.
            let order = |key: &ProcessKey| (key.pid(), key.start_ns());
            keys.sort_unstable_by_key(order);
            start.map(|key| keys.partition_point(|k| order(k) < order(&key)))
        } else {
            start.and_then(|key| keys.iter().position(|&k| k == key))
        };
        keys.rotate_left(offset.unwrap_or(0));
        let window = &keys[..keys.len().min(OBSERVE_MAX_KEYS)];
        let observed_ns = crate::alerts::health_clock().0;
        let late = || self.stopped() || Instant::now() >= deadline;
        let found = procfs::observe(&self.proc_root, window, late)?;
        let cancel_lookup = || {
            self.stopped() || deadline.saturating_duration_since(Instant::now()) <= PUBLISH_RESERVE
        };
        let owners = if cancel_lookup() {
            HashMap::new()
        } else {
            packages::owners(&found.processes, cancel_lookup)
        };
        if late() {
            return None;
        }
        let mut sample = body(
            found,
            owners,
            boot_id,
            observed_ns,
            (keys.len(), window.len()),
            partial,
        );
        // Independent histories also cover lifetimes outside this holder window.
        sample.tcp_flows = self.exec.as_ref().and_then(|stats| {
            (stats.flow_counts()[0] == 1).then(|| List::from_items(stats.recent_flows()))
        });
        let epoch = self.udp.as_ref().and_then(|stats| {
            let (epoch, rows) = stats.legacy_snapshot()?;
            sample.udp_activity = Some(List::from_items(rows));
            Some(epoch)
        });
        let next = fit(&mut sample)
            .or_else(|| keys.get(window.len()).copied())
            .map(|key| (boot_id, key));
        Some((sample, next, epoch))
    }
}

/// Whether the longest answer to `sample`, with the largest request id and
/// age, fits one response line.
fn fits(sample: &ObservationSample) -> bool {
    let mut longest = sample.clone();
    longest.age_ns = u64::MAX;
    ResponseLine {
        id: Some(RequestId::new(u64::MAX)),
        response: Response::Observations(Box::new(longest)),
    }
    .encode()
    .is_ok()
}

/// `sample` with only its first `n` processes and their sockets.
fn first(sample: &ObservationSample, n: usize) -> ObservationSample {
    let processes = sample.processes.items().get(..n).unwrap_or_default();
    let kept: HashSet<ProcessKey> = processes.iter().map(|p| p.key).collect();
    ObservationSample {
        boot_id: sample.boot_id,
        observed_ns: sample.observed_ns,
        age_ns: sample.age_ns,
        stale: sample.stale,
        incomplete: sample.incomplete,
        eligible: sample.eligible,
        offered: sample.offered,
        processes: processes
            .iter()
            .cloned()
            .map(|mut p| {
                p.session_leader = p.session_leader.filter(|key| kept.contains(key));
                p
            })
            .collect(),
        sockets: sample
            .sockets
            .items()
            .iter()
            .filter(|s| kept.contains(&s.owner))
            .cloned()
            .collect(),
        tcp_flows: sample.tcp_flows.clone(),
        udp_activity: sample.udp_activity.clone(),
        gaps: sample.gaps,
        socket_gaps: sample.socket_gaps,
    }
}

/// Fit holders first, then use any remaining space for the newest entries
/// of each independent history. Only a process cut changes the next cursor.
fn fit(sample: &mut ObservationSample) -> Option<ProcessKey> {
    if fits(sample) {
        return None;
    }
    sample.incomplete = true;
    let tcp = sample.tcp_flows.take();
    let udp = sample.udp_activity.take();
    if tcp.is_none() && udp.is_none() {
        return fit_holders(sample);
    }
    let cut = if fits(sample) {
        None
    } else {
        fit_holders(sample)
    };
    let (tcp, udp) = (tcp.as_ref(), udp.as_ref());
    // Prefer balanced prefixes. If even one pair is too large, try each alone.
    let choices = [(tcp, udp), (tcp, None), (None, udp)];
    for (attempt, (flows, packets)) in choices.into_iter().enumerate() {
        let max = flows
            .map_or(0, |l| l.items().len())
            .max(packets.map_or(0, |l| l.items().len()));
        if attempt != 0 && max == 0 {
            continue;
        }
        let keep = |sample: &mut ObservationSample, n| {
            sample.tcp_flows = recent_prefix(flows, n);
            sample.udp_activity = recent_prefix(packets, n);
        };
        keep(sample, 1);
        if fits(sample) {
            let extra = fitting_prefix(max.max(1), |n| {
                keep(sample, n + 1);
                fits(sample)
            });
            keep(sample, extra + 1);
            break;
        }
        keep(sample, 0);
        if tcp.is_none() || udp.is_none() {
            break;
        }
    }
    cut
}

fn fit_holders(sample: &mut ObservationSample) -> Option<ProcessKey> {
    // Include the limit in each size check: the count can gain a digit.
    let count = sample.processes.items().len();
    if count > 1 {
        sample.gaps.limited = sample.gaps.limited.saturating_add(1);
    }
    let kept = fitting_prefix(count, |n| fits(&first(sample, n)));
    let cut = sample.processes.items().get(kept.max(1)).map(|p| p.key);
    *sample = first(sample, kept.max(1));
    if kept == 0 {
        // One holder can own the entire socket budget. Keep the process
        // and trim its sockets rather than rotating back to it forever.
        sample.socket_gaps.limited = sample.socket_gaps.limited.saturating_add(1);
        let sockets = std::mem::take(&mut sample.sockets);
        let prefix = |n| sockets.items().iter().take(n).cloned().collect();
        let n = fitting_prefix(sockets.items().len(), |n| {
            sample.sockets = prefix(n);
            fits(sample)
        });
        sample.sockets = prefix(n);
    }
    cut
}

/// Zero fits; `over` is excluded (too large or past the last entry).
fn fitting_prefix(mut over: usize, mut fits: impl FnMut(usize) -> bool) -> usize {
    let mut kept = 0;
    while over - kept > 1 {
        let mid = kept + (over - kept) / 2;
        if fits(mid) {
            kept = mid;
        } else {
            over = mid;
        }
    }
    kept
}

fn recent_prefix<T: Clone>(list: Option<&List<T, 64>>, n: usize) -> Option<List<T, 64>> {
    list.filter(|_| n != 0)
        .map(|list| list.items().iter().take(n).cloned().collect())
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
    mut owners: HashMap<ProcessKey, (NameText, Option<bool>)>,
    boot_id: BootId,
    observed_ns: MonoTime,
    (eligible, offered): (usize, usize),
    partial: bool,
) -> ObservationSample {
    // Even a non-leader with a reused PID makes that SID ambiguous.
    let mut leaders = HashMap::new();
    for p in &found.processes {
        let pid = p.key.pid();
        let leader = (pid != 0 && p.session_id == Some(pid)).then_some(p.key);
        leaders
            .entry(pid)
            .and_modify(|candidate| *candidate = None)
            .or_insert(leader);
    }
    let processes: List<ObservedProcess, _> = found
        .processes
        .into_iter()
        .map(|p| ObservedProcess {
            key: p.key,
            state: char::from(p.state),
            cpu_ticks: p.cpu_ticks,
            rss_bytes: p.rss_bytes,
            service: p.service.as_deref().map(|s| Text::from_bytes(s.as_bytes())),
            executable: p.executable.map(|exe| {
                let (package, checksum) = owners.remove(&p.key).unzip();
                ObservedExecutable {
                    id: exe.id,
                    path: if exe.path.is_truncated() {
                        Text::from_partial_bytes(exe.path.as_bytes())
                    } else {
                        Text::from_bytes(exe.path.as_bytes())
                    },
                    size_bytes: exe.size_bytes,
                    mode: exe.mode,
                    mtime_secs: exe.mtime_secs,
                    package,
                    package_checksum: checksum.flatten(),
                }
            }),
            session_leader: p
                .session_id
                .and_then(|sid| *leaders.get(&sid)?)
                .filter(|key| key.start_ns() <= p.key.start_ns()),
            net_namespace: p.net_namespace,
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
            tcp_state: s.tcp_state,
        })
        .collect();
    let mut process_gaps = found.gaps;
    if offered < eligible {
        process_gaps.limited = process_gaps.limited.saturating_add(1);
    }
    let incomplete = partial
        || processes.items().len() != offered
        || process_gaps.is_partial()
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
        tcp_flows: None,
        udp_activity: None,
        gaps: gaps(process_gaps),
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
            self.observer.stop.store(true, Ordering::Release);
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
