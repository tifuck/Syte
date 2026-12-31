//! Joins the socket sensor and the packet worker to the network worker. One
//! thread, started only with `agent.network_monitor`, waits on the sensor's
//! bounded channel, so neither the sensor nor the consumer ever waits here.
//!
//! - **Citations.** Listen, accept and close are also ordinary events, sent
//!   in process order. [`Tap`] notes their stamped keys; the same kernel
//!   record (time, endpoints and actor) links a fact to its event. The
//!   existing `net.connect` comes from another program with its own clock
//!   reading, so an attempt is never linked by proximity.
//! - **Images.** A caller's executable is linked only if it was known before
//!   the operation (its exec event, or an earlier check) and `/proc` still
//!   shows the same process and file afterwards.
//! - **Late evidence.** A fact waits at most [`HOLD`] for either, in order,
//!   then goes on without it.
//! - **DNS.** Successful sends go to the packet worker's matcher. A question
//!   gets its caller only under [`SendProof`].
//! - **Losses.** Every sensor count is read once a second and forwarded as
//!   an increase.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use syte_common::{
    Config, Connection, DnsEvidence, Event, EventKey, EventKind, EventPayload, FileId, NetActor,
    NetPhase, NetworkFact, ProcessKey,
};
use syte_sensor_linux::exec::ExecCounters;
use syte_sensor_linux::exec::enrich::enrich;
use syte_sensor_linux::exec::sensor::udp;

use super::health::{self, Sample, SocketCounters, Totals, UDP_SENDS};
use super::{Network, SECOND, Worker, lock};
use crate::alerts::boot_ns;
use crate::daemon::datagrams::{Datagrams, dns};
use crate::pipeline::CounterSource;
use crate::stage::Observer;

/// Facts between the sensor and this thread; the sensor counts the rest.
const FACTS: usize = 512;
const NOTES: usize = 1024;
const HOLD: u64 = 250_000_000;
const HOLD_POLL: Duration = Duration::from_millis(10);
const TICK: Duration = Duration::from_millis(250);
/// Process checks per pass. The rest go on without an image.
const PROC_READS: usize = 32;
/// One check covers every earlier fact of a process, so let them gather.
const RECHECK: u64 = 20_000_000;

enum Note {
    Exec(ProcessKey, u64, Option<FileId>),
    Exit(ProcessKey),
    Cite(Cite),
}

struct Cite {
    at: u64,
    kind: EventKind,
    process: Option<ProcessKey>,
    connection: Connection,
    key: EventKey,
}

/// Notes stamped events on the consumer thread. Never waits.
pub(crate) struct Tap {
    notes: SyncSender<Note>,
    missed: Arc<AtomicBool>,
}

impl Observer for Tap {
    fn observe(&mut self, event: &Event) {
        let process = event.proc.as_ref().map(|p| p.key);
        let note = match (&event.payload, process) {
            (EventPayload::ProcessExec(_), Some(key)) => {
                let image = event
                    .proc
                    .as_ref()
                    .and_then(|p| p.snapshot.as_ref()?.exe_id);
                Note::Exec(key, event.ts_mono_ns.as_nanos(), image)
            }
            (EventPayload::ProcessExit(_), Some(key)) => Note::Exit(key),
            (
                EventPayload::NetListen(c) | EventPayload::NetAccept(c) | EventPayload::NetClose(c),
                process,
            ) => Note::Cite(Cite {
                at: event.ts_mono_ns.as_nanos(),
                kind: event.kind(),
                process,
                connection: c.clone(),
                key: event.key(),
            }),
            _ => return,
        };
        if self.notes.try_send(note).is_err() {
            self.missed.store(true, Ordering::Release);
        }
    }
}

/// The receiving ends, created before any sensor starts.
pub(crate) struct Inputs {
    facts: Receiver<NetworkFact>,
    notes: Receiver<Note>,
    missed: Arc<AtomicBool>,
}

impl Inputs {
    pub(crate) fn new() -> (Self, SyncSender<NetworkFact>, Tap) {
        let (facts_tx, facts) = mpsc::sync_channel(FACTS);
        let (notes_tx, notes) = mpsc::sync_channel(NOTES);
        let missed = Arc::<AtomicBool>::default();
        let tap = Tap {
            notes: notes_tx,
            missed: Arc::clone(&missed),
        };
        let inputs = Self {
            facts,
            notes,
            missed,
        };
        (inputs, facts_tx, tap)
    }
}

/// The sources this run may use.
pub(crate) struct Sources {
    /// The registered process sensor, if any.
    pub exec: Option<Arc<ExecCounters>>,
    /// The packet worker, for DNS only.
    pub datagrams: Option<Arc<Datagrams>>,
    /// Root in the host's user, pid, time and mount namespaces.
    pub host: bool,
    /// Where process keys can be checked.
    pub proc_root: PathBuf,
}

#[derive(Default)]
struct Control {
    stop: AtomicBool,
    refresh: AtomicU64,
}

/// Owns the network worker and everything that feeds it.
pub(crate) struct Feed {
    network: Network,
    worker: Worker,
    control: Arc<Control>,
    exec: Option<Arc<ExecCounters>>,
    datagrams: Option<Arc<Datagrams>>,
    ended: Receiver<()>,
    thread: Option<JoinHandle<()>>,
}

impl Feed {
    pub(crate) fn start(
        network: Network,
        worker: Worker,
        inputs: Inputs,
        sources: Sources,
    ) -> io::Result<Self> {
        let Sources {
            exec,
            datagrams,
            host,
            proc_root,
        } = sources;
        let _ = network.0.packets.set(datagrams.clone());
        if !host && let Some(exec) = &exec {
            exec.disable_udp();
        }
        let control = Arc::<Control>::default();
        let mut bridge = Bridge {
            network: network.clone(),
            control: Arc::clone(&control),
            missed: inputs.missed,
            notes: inputs.notes,
            exec: exec.clone(),
            datagrams: datagrams.clone(),
            host,
            generation: network.generation(),
            was_attached: false,
            reported: Totals::default(),
            held: VecDeque::new(),
            cites: VecDeque::new(),
            images: Images::new(proc_root),
            proof: SendProof::default(),
            context: None,
            loader: None,
            sampled: 0,
        };
        // Before the first fact: verifying UDP later would discard others.
        bridge.report(boot_ns());
        bridge.generation = network.generation();
        let (end, ended) = mpsc::channel::<()>();
        let facts = inputs.facts;
        let thread = thread::Builder::new()
            .name("network-feed".into())
            .spawn(move || {
                let _end = end;
                let network = bridge.network.clone();
                let run = std::panic::AssertUnwindSafe(|| bridge.run(&facts));
                if std::panic::catch_unwind(run).is_err() {
                    network.stop();
                    log::error!("network feed stopped unexpectedly; socket evidence unavailable");
                }
            })?;
        Ok(Self {
            network,
            worker,
            control,
            exec,
            datagrams,
            ended,
            thread: Some(thread),
        })
    }

    pub(crate) fn network(&self) -> Network {
        self.network.clone()
    }

    pub(crate) fn counters(&self) -> Option<Arc<dyn CounterSource>> {
        Some(Arc::new(SocketCounters(Arc::clone(self.exec.as_ref()?))))
    }

    /// Apply the opt-outs of a valid file at once: readers and queues first,
    /// then the sources. Opt-ins it adds wait for a restart. Accounting hooks
    /// have no switch of their own; their counts are dropped on arrival.
    pub(crate) fn restrict(&self, file: &Config) -> bool {
        let changed = self.network.restrict(file);
        let agent = file.agent();
        if let Some(exec) = &self.exec {
            if !agent.network_monitor {
                exec.disable_network();
            } else if !agent.udp_monitor {
                exec.disable_udp();
            }
        }
        if let Some(datagrams) = &self.datagrams {
            datagrams.restrict(agent.udp_monitor, agent.dns_queries, agent.network_monitor);
        }
        changed
    }

    /// Read the approved offline context again after an accepted reload.
    pub(crate) fn refresh(&self) {
        self.control.refresh.fetch_add(1, Ordering::Release);
    }

    /// After the sensors: forward what is left, then revoke and stop.
    pub(crate) fn shutdown(mut self, deadline: Instant) -> bool {
        self.control.stop.store(true, Ordering::Release);
        if let Some(thread) = &self.thread {
            thread.thread().unpark();
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let ended = !matches!(
            self.ended.recv_timeout(left),
            Err(RecvTimeoutError::Timeout)
        );
        let joined = ended && self.thread.take().is_some_and(|t| t.join().is_ok());
        self.worker.shutdown(deadline) && joined
    }
}

struct Held {
    fact: NetworkFact,
    received: u64,
}

struct Bridge {
    network: Network,
    control: Arc<Control>,
    missed: Arc<AtomicBool>,
    notes: Receiver<Note>,
    exec: Option<Arc<ExecCounters>>,
    datagrams: Option<Arc<Datagrams>>,
    host: bool,
    generation: u64,
    was_attached: bool,
    reported: Totals,
    held: VecDeque<Held>,
    cites: VecDeque<Cite>,
    images: Images,
    proof: SendProof,
    context: Option<(u64, u64)>,
    loader: Option<JoinHandle<()>>,
    sampled: u64,
}

impl Bridge {
    fn run(&mut self, facts: &Receiver<NetworkFact>) {
        let mut open = true;
        while !self.control.stop.load(Ordering::Acquire) {
            let wait = if self.held.is_empty() {
                TICK
            } else {
                HOLD_POLL
            };
            let mut first = None;
            if open {
                match facts.recv_timeout(wait) {
                    Ok(fact) => first = Some(fact),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => open = false,
                }
            } else {
                thread::park_timeout(wait);
            }
            self.pass(first.into_iter().chain(facts.try_iter().take(FACTS)));
        }
        self.pass(facts.try_iter().take(FACTS));
        self.release(u64::MAX);
    }

    fn pass(&mut self, facts: impl Iterator<Item = NetworkFact>) {
        self.follow_scope();
        for fact in facts {
            self.accept(fact, boot_ns());
        }
        self.read_notes();
        let now = boot_ns();
        self.release(now);
        self.names(now);
        if now.saturating_sub(self.sampled) >= SECOND {
            self.report(now);
        }
        self.context();
    }

    /// Nothing from before a policy change survives it.
    fn follow_scope(&mut self) {
        let generation = self.network.generation();
        if generation == self.generation {
            return;
        }
        self.generation = generation;
        self.held.clear();
        self.cites.clear();
        self.images.known.clear();
        self.proof.doubt(boot_ns());
        if let Some(datagrams) = &self.datagrams {
            datagrams.dns_gap();
        }
    }

    fn accept(&mut self, fact: NetworkFact, now: u64) {
        if fact.connection.protocol == syte_common::Protocol::Udp {
            self.proof.operation(fact.at.as_nanos(), now);
        }
        if fact.phase == NetPhase::UdpSend
            && let Some(datagrams) = &self.datagrams
        {
            match send(&fact) {
                Send::Dns(send) => datagrams.observe_dns_send(send),
                Send::Other => {}
                Send::Unknown => self.proof.doubt(now),
            }
        }
        if self.held.len() == FACTS
            && let Some(old) = self.held.pop_front()
        {
            // The oldest fact goes on without the evidence it waited for.
            self.forward(old.fact, None, None);
        }
        self.held.push_back(Held {
            fact,
            received: now,
        });
    }

    fn read_notes(&mut self) {
        if self.missed.swap(false, Ordering::AcqRel) {
            // An unseen exec would make every known image doubtful.
            self.images.known.clear();
        }
        for note in self.notes.try_iter().take(NOTES) {
            match note {
                Note::Exec(key, at, image) => self.images.exec(key, at, image),
                Note::Exit(key) => {
                    self.images.known.remove(&key);
                }
                Note::Cite(cite) => {
                    if self.cites.len() == FACTS {
                        self.cites.pop_front();
                    }
                    self.cites.push_back(cite);
                }
            }
        }
    }

    fn release(&mut self, now: u64) {
        self.images.reads = PROC_READS;
        while let Some(head) = self.held.front() {
            let late = now.saturating_sub(head.received) >= HOLD;
            let event = cited(&mut self.cites, &head.fact);
            let image = self.images.at(&head.fact);
            if !late && (event.is_none() || image.is_none()) {
                // Keep a citation already taken for this fact.
                if let Some(Some(cite)) = event {
                    self.cites.push_front(cite);
                }
                return;
            }
            let Some(Held { fact, .. }) = self.held.pop_front() else {
                return;
            };
            self.forward(fact, event.flatten().map(|c| c.key), image.flatten());
        }
    }

    fn forward(&mut self, fact: NetworkFact, event: Option<EventKey>, image: Option<FileId>) {
        // The worker counts what it refuses.
        self.network.try_linked(fact, event, image);
    }

    fn names(&mut self, now: u64) {
        let Some(exec) = &self.exec else { return };
        let Some(datagrams) = &self.datagrams else {
            return;
        };
        if self.proof.check(exec.udp(), now) {
            datagrams.dns_gap();
        }
        let policy = self.network.policy();
        if !policy.active || !policy.dns {
            return;
        }
        let through = self.proof.watermark(now);
        if let Some((epoch, rows)) = datagrams.drain_dns(through) {
            for row in rows {
                self.network.try_names(epoch, evidence(row));
            }
        }
    }

    fn report(&mut self, now: u64) {
        self.sampled = now;
        let policy = self.network.policy();
        let mut sample = Sample {
            registered: self.exec.is_some(),
            host: self.host,
            accounting: policy.accounting,
            udp: policy.udp,
            dns: policy.dns,
            ..Sample::default()
        };
        if let Some(exec) = &self.exec {
            sample.attached = exec.snapshot().attached == 1;
            sample.tcp = exec.tcp_status();
            sample.packets = exec.udp();
        }
        let first = sample.attached && !self.was_attached;
        self.was_attached |= sample.attached;
        sample.was_attached = self.was_attached;
        let lost = self.datagrams.as_ref().map_or(0, |d| d.dns_losses());
        sample.capture = self
            .datagrams
            .as_ref()
            .is_some_and(|d| d.dns_epoch().is_some());
        sample.dns_lost = lost != 0;
        sample.sends_complete = self.proof.watermark(now).is_some();
        let checks = health::checks(&sample);
        if first {
            for check in checks
                .iter()
                .filter(|c| matches!(c.state.0, "unavailable" | "degraded"))
            {
                log::warn!("{}: {} ({})", check.name, check.state.0, check.state.1);
            }
        }
        *lock(&self.network.0.health) = checks;
        // The host checks admit socket evidence unless the attached sensor has
        // no UDP hook. Packet capture has no say in this, and rows from before
        // the sensor stopped stay true.
        self.network.set_udp_verified(
            self.host && self.exec.is_some() && (!sample.attached || sample.packets.attached != 0),
        );
        let totals = health::totals(&sample.tcp, &sample.packets, lost);
        let dns = policy.dns && sample.capture;
        self.network
            .gaps(health::gaps(&self.reported, &totals, sample.tcp.state, dns));
        self.reported = totals;
    }

    /// One reader at a time, off this thread: a stalled disk must cost
    /// labels, never socket evidence.
    fn context(&mut self) {
        let policy = self.network.policy();
        let wanted = (
            policy.generation,
            self.control.refresh.load(Ordering::Acquire),
        );
        if !policy.active
            || self.context == Some(wanted)
            || self.loader.as_ref().is_some_and(|t| !t.is_finished())
        {
            return;
        }
        self.context = Some(wanted);
        let network = self.network.clone();
        self.loader = thread::Builder::new()
            .name("network-context".into())
            .spawn(move || network.load_context(policy.generation))
            .map_err(|e| log::warn!("offline peer context unavailable: {e}"))
            .ok();
    }
}

/// `None` while an event for this record may still arrive.
fn cited(cites: &mut VecDeque<Cite>, fact: &NetworkFact) -> Option<Option<Cite>> {
    let kind = match fact.phase {
        NetPhase::Listen => EventKind::NetListen,
        NetPhase::Accept => EventKind::NetAccept,
        NetPhase::Closed | NetPhase::Failed
            if fact.connection.protocol == syte_common::Protocol::Tcp =>
        {
            EventKind::NetClose
        }
        _ => return Some(None),
    };
    // A close names no process, on purpose: the closer is unknown.
    let process = fact.process.filter(|_| fact.actor == NetActor::Caller);
    let i = cites.iter().position(|c| {
        c.at == fact.at.as_nanos()
            && c.kind == kind
            && c.process == process
            && c.connection == fact.connection
    })?;
    cites.remove(i).map(Some)
}

struct Image {
    known: u64,
    checked: u64,
    id: FileId,
}

/// Executables seen running before an operation, checked again after it.
struct Images {
    root: PathBuf,
    known: HashMap<ProcessKey, Image>,
    reads: usize,
}

impl Images {
    const MAX: usize = 1024;

    fn new(root: PathBuf) -> Self {
        Self {
            root,
            known: HashMap::new(),
            reads: 0,
        }
    }

    fn exec(&mut self, key: ProcessKey, at: u64, image: Option<FileId>) {
        let Some(id) = image else {
            self.known.remove(&key);
            return;
        };
        self.insert(
            key,
            Image {
                known: at,
                checked: at,
                id,
            },
        );
    }

    fn insert(&mut self, key: ProcessKey, image: Image) {
        if self.known.len() >= Self::MAX && !self.known.contains_key(&key) {
            // shortcut: start over when full; evict by age if this shows up.
            self.known.clear();
        }
        self.known.insert(key, image);
    }

    /// `None` while an earlier exec event may still arrive or a check is due.
    fn at(&mut self, fact: &NetworkFact) -> Option<Option<FileId>> {
        let Some(key) = fact.process.filter(|_| fact.actor == NetActor::Caller) else {
            return Some(None);
        };
        let at = fact.at.as_nanos();
        match self.known.get(&key) {
            Some(i) if i.known >= at => None,
            Some(i) if i.checked >= at => Some(Some(i.id)),
            Some(i) if boot_ns().saturating_sub(i.checked) < RECHECK => None,
            _ if self.reads == 0 => Some(None),
            Some(i) => {
                self.reads -= 1;
                let (id, now) = (i.id, boot_ns());
                let same = enrich(&self.root, key, Some(id)).is_ok();
                if !same {
                    self.known.remove(&key);
                    return Some(None);
                }
                if let Some(i) = self.known.get_mut(&key) {
                    i.checked = now;
                }
                Some(Some(id))
            }
            None => {
                self.reads -= 1;
                // A first look cannot date an earlier image, only later ones.
                if let Some(id) = current(&self.root, key) {
                    let now = boot_ns();
                    self.insert(
                        key,
                        Image {
                            known: now,
                            checked: now,
                            id,
                        },
                    );
                }
                None
            }
        }
    }
}

fn current(root: &Path, key: ProcessKey) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;

    let exe = root.join(key.pid().to_string()).join("exe");
    let meta = std::fs::metadata(exe).ok()?;
    let id = FileId::new(meta.dev(), u128::from(meta.ino()));
    enrich(root, key, Some(id)).ok().map(|_| id)
}

enum Send {
    Dns(dns::DnsSend),
    Other,
    /// It may have been a DNS question; nothing here can rule that out.
    Unknown,
}

fn send(f: &NetworkFact) -> Send {
    let Some(remote) = f.connection.remote else {
        return Send::Unknown;
    };
    if remote.port() != 53 {
        return Send::Other;
    }
    let bytes = f.traffic.and_then(|t| t.sent);
    let local = f.connection.local.filter(|l| !l.ip().is_unspecified());
    let (Some(bytes), Some(local), Some(socket)) = (bytes, local, f.socket) else {
        return Send::Unknown;
    };
    Send::Dns(dns::DnsSend {
        at: f.at,
        netns: socket.netns,
        lifetime: socket.lifetime,
        local,
        remote,
        bytes,
        requester: f.process,
    })
}

// Ambiguous questions stay questions, without a caller. The packet worker
// already counted them.
fn evidence(row: dns::DnsEvidence) -> DnsEvidence {
    DnsEvidence {
        at: row.at,
        local: row.local,
        remote: row.remote,
        netns: Some(row.netns),
        question: row.question,
        qtype: row.qtype,
        answer: row.answer,
        ttl_s: row.ttl_s,
        // A question has no TTL; the worker bounds its retention.
        expires: row.answer.map(|_| row.expires),
        requester: row.requester.filter(|_| !row.ambiguous),
    }
}

/// Whether every UDP send up to a time has reached this thread.
///
/// The sensor's ring is in operation order, and the sensor reads the
/// kernel's loss counts once a second at the start of a pass that takes at
/// most [`udp::BATCH`] records. So when a record made a second after an
/// earlier one arrived was followed by more than a batch, a read of the
/// counts came in between. If they did not move, nothing before the earlier record
/// is missing. Quiet systems never get there: their questions have no caller.
#[derive(Default)]
struct SendProof {
    prior: Option<udp::Snapshot>,
    /// Newest operation: its time and arrival.
    last: Option<(u64, u64)>,
    mark: Option<(u64, u64)>,
    /// Operation time to prove, and the records taken when it was dated.
    turn: Option<(u64, u64)>,
    ready: Option<u64>,
    through: Option<u64>,
    doubted: u64,
}

impl SendProof {
    /// Longest a settled question waits for the proof of its caller.
    const LAG: u64 = 4 * SECOND;
    /// Every question a doubt could affect has left the matcher by then.
    const DOUBT: u64 = Self::LAG + SECOND;

    fn operation(&mut self, at: u64, now: u64) {
        self.last = Some((self.last.map_or(at, |(old, _)| old.max(at)), now));
    }

    fn doubt(&mut self, now: u64) {
        *self = Self {
            prior: self.prior,
            doubted: now,
            ..Self::default()
        };
    }

    /// Returns whether records were lost since the last check.
    fn check(&mut self, s: udp::Snapshot, now: u64) -> bool {
        let lost = |s: &udp::Snapshot| {
            [
                s.ring_lost,
                s.unreadable,
                s.malformed,
                s.rejected,
                s.count_read_failed,
                s.backlog_unknown,
            ]
        };
        let hidden = |s: &udp::Snapshot| [s.worker, s.unknown_peer, s.unrepresented];
        let first = self.prior.is_none();
        let prior = self.prior.replace(s).unwrap_or_default();
        let gap = lost(&s) != lost(&prior);
        if first
            || gap
            || hidden(&s) != hidden(&prior)
            || s.attached != prior.attached
            || s.attached & UDP_SENDS != UDP_SENDS
        {
            self.doubt(now);
            return gap;
        }
        // Dated on the previous check, so these counts were read later.
        self.through = self.ready.take().max(self.through);
        let taken = s.forwarded;
        if let Some((at, before)) = self.turn
            && taken.saturating_sub(before) > udp::BATCH as u64
        {
            self.ready = Some(at);
            self.turn = None;
        }
        if self.turn.is_none()
            && let (Some((at, arrived)), Some(last)) = (self.mark, self.last)
            && last.0 >= arrived.saturating_add(SECOND)
        {
            self.turn = Some((at, taken));
            self.mark = Some(last);
        }
        self.mark = self.mark.or(self.last);
        false
    }

    fn watermark(&self, now: u64) -> Option<syte_common::MonoTime> {
        self.through
            .filter(|at| {
                now.saturating_sub(self.doubted) >= Self::DOUBT
                    && now.saturating_sub(*at) <= Self::LAG
            })
            .map(syte_common::MonoTime::from_nanos)
    }
}

#[cfg(test)]
mod tests;
