//! Joins the socket sensor and the packet worker to the network worker. One
//! thread, started only with `agent.network_monitor`, waits on the sensor's
//! bounded channel, so neither the sensor nor the consumer ever waits here.
//!
//! - **Citations.** TCP starts and closes are also ordinary events, sent in
//!   process order. [`Tap`] notes their stamped keys; the same kernel record
//!   (time, endpoints and actor) links a fact to its event, never proximity.
//! - **Images.** A caller's executable is linked only if it was known before
//!   the operation (its exec event, or an earlier check) and `/proc` still
//!   shows the same process and file afterwards.
//! - **Late evidence.** A fact waits at most [`HOLD`] for either, in order,
//!   then goes on without it.
//! - **DNS.** Successful sends go to the packet worker's matcher, with their
//!   length even without accounting. A question gets its caller only under
//!   [`SendProof`].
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
    NetPhase, NetworkFact, PeerSource, ProcessKey,
};
use syte_sensor_linux::exec::ExecCounters;
use syte_sensor_linux::exec::enrich::enrich;
use syte_sensor_linux::exec::sensor::udp;

use super::health::{self, Sample, SocketCounters, Totals, UDP_SENDS};
use super::{Network, SECOND, Worker, lock};
use crate::alerts::{NetworkControl, boot_ns};
use crate::daemon::datagrams::{Datagrams, dns};
use crate::network_sources::SourceError;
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
                EventPayload::NetConnect(c)
                | EventPayload::NetListen(c)
                | EventPayload::NetAccept(c)
                | EventPayload::NetClose(c),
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
    /// Scope changes through the alert path, when there is a store.
    pub control: Option<NetworkControl>,
    /// Root in the host's user, pid, time and mount namespaces.
    pub host: bool,
    /// Where process keys can be checked.
    pub proc_root: PathBuf,
}

#[derive(Default)]
struct Signals {
    stop: AtomicBool,
    refresh: AtomicU64,
}

/// Owns the network worker and everything that feeds it.
pub(crate) struct Feed {
    network: Network,
    worker: Worker,
    signals: Arc<Signals>,
    control: Option<NetworkControl>,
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
            control,
            host,
            proc_root,
        } = sources;
        let _ = network.0.packets.set(datagrams.clone());
        if let Some(exec) = &exec {
            if !host {
                exec.disable_udp();
            }
            exec.set_dns_lengths(datagrams.is_some() && network.policy().dns);
        }
        let signals = Arc::<Signals>::default();
        let mut bridge = Bridge {
            network: network.clone(),
            signals: Arc::clone(&signals),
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
            signals,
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

    /// Apply the opt-outs of a valid file at once, whatever becomes of the
    /// rest of its reload. Returns whether there were any. Opt-ins it adds
    /// wait for a restart.
    pub(crate) fn narrow(&self, file: &Config) -> bool {
        let changed = self.network.narrows(file)
            || self
                .control
                .as_ref()
                .is_some_and(|c| c.narrows_baselines(file));
        if changed {
            self.follow(file);
        }
        changed
    }

    /// Read the approved local sources again after an accepted reload.
    /// `narrowed` is the result of [`Self::narrow`] for the same file.
    pub(crate) fn reload(&self, file: &Config, narrowed: bool) {
        if !narrowed {
            self.follow(file);
        }
        self.signals.refresh.fetch_add(1, Ordering::Release);
    }

    /// Readers, queues and consumers first, then the sources. Reads the
    /// indicator files, for up to a second.
    fn follow(&self, file: &Config) {
        if let Some(control) = &self.control {
            let before = control.indicator_state();
            let result = control.reload(file);
            let after = control.indicator_state();
            if after != before {
                if matches!(result, Ok(0)) {
                    log::info!("approved network indicators: {}", after.1);
                } else {
                    log_lists(result);
                }
            }
        } else {
            self.network.restrict(file);
        }
        let agent = file.agent();
        if let Some(exec) = &self.exec {
            if !agent.network_monitor {
                exec.disable_network();
            } else if !agent.udp_monitor {
                exec.disable_udp();
            }
            if !agent.network_accounting {
                exec.disable_accounting();
            }
            if !agent.dns_queries {
                exec.set_dns_lengths(false);
            }
        }
        if let Some(datagrams) = &self.datagrams {
            datagrams.restrict(agent.udp_monitor, agent.dns_queries, agent.network_monitor);
        }
    }

    /// Call once the sensors stopped, while the consumer still runs: every
    /// fact they delivered reaches detection and the history queue, with its
    /// event if that is stamped within [`HOLD`]. Returns whether it all did.
    pub(crate) fn flush(&mut self, deadline: Instant) -> bool {
        self.signals.stop.store(true, Ordering::Release);
        let Some(thread) = self.thread.take() else {
            return true;
        };
        thread.thread().unpark();
        let left = deadline.saturating_duration_since(Instant::now());
        if matches!(
            self.ended.recv_timeout(left),
            Err(RecvTimeoutError::Timeout)
        ) {
            log::error!("network feed did not finish within the shutdown deadline");
            return false;
        }
        thread.join().is_ok() && self.network.settle(deadline)
    }

    /// Last, after the `alerts` thread stored what is queued: revoke every
    /// ticket and reader and stop the worker.
    pub(crate) fn finish(self, deadline: Instant) -> bool {
        self.worker.shutdown(deadline)
    }
}

pub(crate) fn log_lists(lists: Result<usize, SourceError>) {
    match lists {
        Ok(0) => log::info!("approved network indicators: none_active"),
        Ok(_) => log::info!("approved network indicators: approved_lists_loaded"),
        Err(e) => log::warn!("approved network indicators: {}", e.indicator_reason()),
    }
}

struct Held {
    fact: NetworkFact,
    received: u64,
}

struct Bridge {
    network: Network,
    signals: Arc<Signals>,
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
        while !self.signals.stop.load(Ordering::Acquire) {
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
            self.pass(first, facts);
        }
        let end = boot_ns().saturating_add(HOLD);
        self.pass(None, facts);
        while !self.held.is_empty() && boot_ns() < end {
            thread::sleep(HOLD_POLL);
            self.pass(None, facts);
        }
        self.release(u64::MAX);
    }

    fn pass(&mut self, first: Option<NetworkFact>, facts: &Receiver<NetworkFact>) {
        self.follow_scope();
        // Read before the channel is emptied, for SendProof::check.
        let sends = self.exec.as_ref().map(|exec| exec.udp());
        let reads = sends.as_ref().is_some_and(receives);
        let mut taken = 0;
        for fact in first.into_iter().chain(facts.try_iter().take(FACTS)) {
            taken += 1;
            self.accept(fact, boot_ns(), reads);
        }
        let drained = taken < FACTS;
        self.read_notes();
        let now = boot_ns();
        self.release(now);
        if let Some(sends) = sends {
            self.names(sends, drained, now);
        }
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

    fn accept(&mut self, fact: NetworkFact, now: u64, reads: bool) {
        if self.host
            && matches!(fact.phase, NetPhase::UdpSend | NetPhase::UdpReceive)
            && let Some(datagrams) = &self.datagrams
        {
            let policy = self.network.policy();
            if policy.generation == self.generation && policy.active && policy.dns {
                if fact.phase == NetPhase::UdpSend {
                    match send(&fact) {
                        Send::Dns(send) => datagrams.observe_dns_send(send),
                        Send::Other => {}
                        Send::Unknown => self.proof.uncertain(&fact, now),
                    }
                } else if policy.accounting
                    && reads
                    && fact.connection.remote.is_none_or(|peer| peer.port() == 53)
                {
                    datagrams.observe_dns_receive(&fact);
                }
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

    fn names(&mut self, sends: udp::Snapshot, drained: bool, now: u64) {
        let Some(datagrams) = &self.datagrams else {
            return;
        };
        if self.proof.check(sends, drained, now) {
            datagrams.dns_gap();
        }
        let policy = self.network.policy();
        if !policy.active || !policy.dns || policy.generation != self.generation {
            return;
        }
        let through = self.proof.watermark(now);
        // A prior drain cannot exclude a competing operation in this batch.
        // Wait within the existing lag bound, then emit without attribution.
        if through.is_some() && !self.proof.current(&sends, now) {
            return;
        }
        if let Some((epoch, rows)) = datagrams.drain_dns(through) {
            for mut row in rows {
                if self.proof.contested(&row) {
                    row.requester = None;
                }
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
        sample.capture_partial = self.datagrams.as_ref().is_some_and(|d| d.partial());
        sample.dns_lost = lost != 0;
        sample.sends_complete = self.proof.current(&sample.packets, now);
        if first {
            for check in health::checks(&sample)
                .iter()
                .filter(|c| matches!(c.state.0, "unavailable" | "degraded"))
            {
                log::warn!("{}: {} ({})", check.name, check.state.0, check.state.1);
            }
        }
        *lock(&self.network.0.health) = Some((now, sample));
        // The host checks admit socket evidence unless the attached sensor has
        // no UDP hook. Packet capture has no say in this, and rows from before
        // the sensor stopped stay true.
        self.network.set_udp_verified(
            self.host && self.exec.is_some() && (!sample.attached || sample.packets.attached != 0),
        );
        let (totals, _) = health::measured(&sample.tcp, sample.packets, lost);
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
            self.signals.refresh.load(Ordering::Acquire),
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
        NetPhase::Attempt => EventKind::NetConnect,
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

// The receive hook follows its send hook in udp::HOOKS. A partial set
// cannot prove that a competing read on the same socket was absent.
fn receives(s: &udp::Snapshot) -> bool {
    let required = UDP_SENDS | (UDP_SENDS << 1);
    !s.revoked && s.attached & required == required
}

enum Send {
    Dns(dns::DnsSend),
    Other,
    /// It may have been a DNS question; nothing here can rule that out.
    Unknown,
}

fn send(f: &NetworkFact) -> Send {
    if f.phase != NetPhase::UdpSend || f.peer_source.is_none() || !f.valid() {
        return Send::Unknown;
    }
    let Some(remote) = f.connection.remote else {
        return Send::Unknown;
    };
    if remote.port() != 53 {
        // A socket may have been connected elsewhere during the call.
        return if f.peer_source == Some(PeerSource::Message) {
            Send::Other
        } else {
            Send::Unknown
        };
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
        message_peer: f.peer_source == Some(PeerSource::Message) && f.actor == NetActor::Caller,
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

/// What is known of the UDP sends around a question, beyond the matcher's own
/// candidates: how far the stream is complete, and which sockets sent
/// something whose destination is not certain.
#[derive(Default)]
struct SendProof {
    prior: Option<udp::Snapshot>,
    drained: bool,
    through: Option<u64>,
    doubted: u64,
    /// Latest uncertain send per namespace and local port.
    uncertain: HashMap<(u64, u16), u64>,
}

impl SendProof {
    /// Longest a settled question waits for the proof of its caller.
    const LAG: u64 = 4 * SECOND;
    /// Every question a doubt could affect has left the matcher by then.
    const DOUBT: u64 = Self::LAG + SECOND;
    const PORTS: usize = 1024;

    /// A gap of unknown extent: no caller for any question around it.
    fn doubt(&mut self, now: u64) {
        *self = Self {
            prior: self.prior,
            doubted: now,
            ..Self::default()
        };
    }

    /// A send that may have been a question. It rules out its own socket's
    /// address only; without one, every caller.
    fn uncertain(&mut self, fact: &NetworkFact, now: u64) {
        let (Some(socket), Some(local)) = (fact.socket, fact.connection.local) else {
            self.doubt(now);
            return;
        };
        if self.uncertain.len() >= Self::PORTS {
            self.uncertain
                .retain(|_, at| now.saturating_sub(*at) < Self::DOUBT);
            if self.uncertain.len() >= Self::PORTS {
                self.doubt(now);
                return;
            }
        }
        let at = self
            .uncertain
            .entry((socket.netns, local.port()))
            .or_default();
        *at = (*at).max(fact.at.as_nanos());
    }

    /// Whether `row`'s caller could be mistaken for the sender of an
    /// uncertain send from the same local port.
    fn contested(&self, row: &dns::DnsEvidence) -> bool {
        let first = row
            .paired_at
            .map_or(row.query_at, |at| at.min(row.query_at));
        first.as_nanos().saturating_sub(self.doubted) < dns::SEND_SKEW
            || self
                .uncertain
                .get(&(row.netns, row.local.port()))
                .is_some_and(|at| at.saturating_add(dns::SEND_SKEW) >= first.as_nanos())
    }

    fn gap(s: &udp::Snapshot, prior: &udp::Snapshot) -> bool {
        // `late` already contributes to backlog_unknown. Compare (never add)
        // both so even a saturated aggregate invalidates proof exactly once.
        let counts = |s: &udp::Snapshot| {
            [
                s.ring_lost,
                s.unreadable,
                s.malformed,
                s.rejected,
                s.count_read_failed,
                s.backlog_unknown,
                s.late,
            ]
        };
        counts(s) != counts(prior)
    }

    fn continuous(s: &udp::Snapshot, prior: &udp::Snapshot) -> bool {
        !s.revoked
            && !prior.revoked
            && s.attached == prior.attached
            && s.attached & UDP_SENDS == UDP_SENDS
            && s.worker == prior.worker
            && s.hidden_sends == prior.hidden_sends
    }

    // The old watermark can still settle earlier questions, not prove that
    // the queue is currently drained. The report may also see a newer sensor sample.
    fn current(&self, s: &udp::Snapshot, now: u64) -> bool {
        self.drained
            && self.watermark(now).is_some()
            && s.complete_through().is_some()
            && self
                .prior
                .as_ref()
                .is_some_and(|p| Self::continuous(s, p) && !Self::gap(s, p))
    }

    /// Returns whether caller proof was interrupted since the last check. With
    /// `drained`, every fact offered before `s` was read has arrived.
    fn check(&mut self, s: udp::Snapshot, drained: bool, now: u64) -> bool {
        let first = self.prior.is_none();
        let prior = self.prior.replace(s).unwrap_or_default();
        let gap = Self::gap(&s, &prior);
        if first || gap || !Self::continuous(&s, &prior) {
            self.doubt(now);
            return gap;
        }
        self.drained = drained;
        if drained {
            self.through = self.through.max(s.complete_through());
        }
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
