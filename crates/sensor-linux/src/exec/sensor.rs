//! The live process sensor: reads exec, fork, exit and outbound TCP
//! connects in reservation order from one ring and emits through the
//! pipeline's [`SensorContext`]. The exec program is required; fork, exit
//! and connect are attempted independently.
//! [`ExecSensor::on_attach`] reports the actual coverage without polling.
//!
//! - **Trusted object.** The caller hands over the object's bytes; this
//!   module never opens a path. The daemon takes them from a root-owned
//!   install location (P5.3.2) and checks them before calling.
//! - **Event-driven, bounded.** The reader waits on the ring buffer's
//!   descriptor (`poll`), at most [`STOP_POLL`] at a time and never past
//!   the next drop-counter read, so stop is seen within about
//!   [`STOP_POLL`] plus one batch; it never wakes on a timer while records
//!   flow. Each pass drains at most [`BATCH`] records. Emitting never
//!   blocks (the sink drops and counts).
//! - **Same key, later exec.** Records are enriched from `/proc` (the exe
//!   path only) only when their drain emptied the ring; the ring is then
//!   drained once more before they are emitted. A later record for the
//!   same key in that drain removes the enrichment, which may describe the
//!   later exec; a full drain (more may follow beyond it) removes every
//!   pending enrichment, and a full batch is not enriched at all, so
//!   overload costs no `/proc` reads ([`ExecCountersSnapshot::busy`]).
//!   The kernel facts always stay, and no event waits for another record.
//! - **Shutdown.** All attached programs are detached first,
//!   then what the ring holds is drained (at most [`SHUTDOWN_MAX`]) and
//!   emitted. A failed detach or a full shutdown drain leaves a backlog
//!   that cannot be counted; [`ExecCountersSnapshot`] says so. An exec ABI
//!   mismatch also leaves an unknown backlog: only earlier records emit.
//! - **Failure.** A ring buffer that cannot be waited on again (an error,
//!   hang-up or invalid descriptor from `poll`, or `poll` itself failing
//!   other than by interruption) ends the run after the usual shutdown,
//!   with a [`SensorError`]: the runner records the sensor as failed.
//!   Running unprivileged or without kernel BTF is
//!   [`SensorError::Unavailable`].
//! - **Losses, each counted apart** ([`ExecCounters`]): records refused as
//!   malformed or without a key (read, so in `seen`, never `sent`), records
//!   the program could not send (`ring_lost`) or could not assemble
//!   (`assembly_lost`), read from the program's per-CPU counter about once
//!   a second and at stop. Kernel losses never reach `seen`.

mod flows;
pub mod raw;
mod records;
pub mod tcp;
pub mod udp;

pub use records::{ConnectSnapshot, HookSnapshot, LifecycleSnapshot};

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aya::Ebpf;
use aya::maps::{MapData, MapError, PerCpuArray, RingBuf};
use aya::programs::raw_trace_point::RawTracePointLinkId;
use aya::programs::trace_point::TracePointLinkId;
use aya::programs::{RawTracePoint, TracePoint};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::time::{ClockId, Timespec, clock_gettime};
use syte_common::{
    CheckHistory, CheckScope, CheckTimes, EventKind, Ident, MessageText, NetworkFact, ParseError,
    ProcessKey, SendError, Sensor, SensorContext, SensorError, WallTime,
};
use syte_sensor_linux_ebpf::connect::{self as connect_abi, CONNECT_ABI, FlowRecord};
use syte_sensor_linux_ebpf::exec::{EXEC_ABI, EXEC_RECORD_MAX_SIZE, earlier_version};
use syte_sensor_linux_ebpf::lifecycle::{LIFECYCLE_ABI, counts, first_word};
use syte_sensor_linux_ebpf::tcp::{TCP_ABI, TcpRecord};

use super::enrich::{Enrichment, Skipped, enrich};
use super::{ExecFacts, Rejected, convert, wall_ns};
use crate::connect::ConnectFacts;
use crate::lifecycle::{LifecycleFacts, RecentExits};

/// Most records drained in one pass.
pub const BATCH: usize = 256;

/// Longest wait on the ring buffer: the bound on noticing a stop request.
pub const STOP_POLL: Duration = Duration::from_millis(100);

/// More than the 4 MiB ring holds even when 48-byte connect records fill
/// the half they may use and 88-byte lifecycle records the rest.
/// Rejected records count against both drain bounds too.
pub const SHUTDOWN_MAX: usize = 65_536;

/// How often the program's drop counters are read.
const DROPS_EVERY: Duration = Duration::from_secs(1);

const EXEC: &str = "sched_process_exec";
const FORK: &str = "sched_process_fork";
const EXIT: &str = "sched_process_exit";
const CONNECT: &str = "inet_sock_set_state";
const COUNTS: &str = "LIFECYCLE_COUNTS";
const CONNECT_COUNTS: &str = "CONNECT_COUNTS";
const RECORDS: &str = "EXEC_RECORDS";
const DROPS: &str = "EXEC_RECORD_DROPS";
const SCRATCH: &str = "EXEC_SCRATCH";
const BTF: &str = "/sys/kernel/btf/vmlinux";

/// What the exec sensor lost or could not enrich, apart from the
/// pipeline's seen, sent and dropped. Relaxed atomics, shared with the
/// daemon for status.
#[derive(Debug, Default)]
pub struct ExecCounters {
    malformed: AtomicU64,
    no_key: AtomicU64,
    ring_lost: AtomicU64,
    assembly_lost: AtomicU64,
    enriched: AtomicU64,
    not_enriched: [AtomicU64; 7],
    detach_failed: AtomicU64,
    backlog_unknown: AtomicU64,
    attached: AtomicU64,
    exe_id_unverified: AtomicU64,
    lifecycle: records::LifecycleCounters,
    connect: records::ConnectCounters,
    flows: flows::Counters,
    tcp: tcp::Counters,
    udp: udp::Counters,
    history: CheckHistory,
}

/// A copy of [`ExecCounters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecCountersSnapshot {
    /// Records read but refused: not one well-formed record.
    pub malformed: u64,
    /// Records read but refused: no start time or tgid.
    pub no_key: u64,
    /// Records the program assembled but the ring refused (full), since
    /// the program was loaded.
    pub ring_lost: u64,
    /// Records the program could not assemble, since it was loaded.
    pub assembly_lost: u64,
    /// Events with the exe path from `/proc`.
    pub enriched: u64,
    /// Events without it: the record had no exe id.
    pub unverifiable: u64,
    /// Events without it: the process was gone or a file unreadable.
    pub gone: u64,
    /// Events without it: the pid named another process.
    pub reused: u64,
    /// Events without it: the exe was another file.
    pub exe_changed: u64,
    /// Events without it: the exe's device could not be matched to the
    /// record's (btrfs, overlayfs).
    pub volume_unverified: u64,
    /// Events without it: a later exec of the same key arrived.
    pub superseded: u64,
    /// Events without it: the ring was not drained empty around them
    /// (backlog) or the sensor was stopping, so a later exec of the same
    /// key could not be ruled out; no `/proc` read was spent.
    pub busy: u64,
    /// Shutdowns where the exec program could not be detached.
    pub detach_failed: u64,
    /// Shutdowns with an unknown backlog (detach failed, incompatible
    /// layout, or the shutdown drain reached [`SHUTDOWN_MAX`]).
    pub backlog_unknown: u64,
    /// 1 while exec is attached and the reader is running. For the
    /// others, see [`ExecCounters::lifecycle`] and [`ExecCounters::connect`].
    pub attached: u64,
    /// Events whose exe inode was read but whose `stat(2)` device could
    /// not be proven, so they carry no `exe_id` (and so no exe path).
    pub exe_id_unverified: u64,
}

impl ExecCounters {
    /// Last successful queue admissions and TCP transition observations.
    pub fn successes(&self, times: &mut CheckTimes) {
        times.include(&self.history);
    }

    fn record(&self, scopes: &[Option<CheckScope>]) {
        if scopes.iter().any(Option::is_some)
            && let Some(now) = Clock::boot_ns()
        {
            for &scope in scopes.iter().flatten() {
                self.history.record(scope, now);
            }
        }
    }

    /// The current values.
    pub fn snapshot(&self) -> ExecCountersSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let [
            unverifiable,
            gone,
            reused,
            exe_changed,
            volume,
            superseded,
            busy,
        ] = &self.not_enriched;
        ExecCountersSnapshot {
            malformed: get(&self.malformed),
            no_key: get(&self.no_key),
            ring_lost: get(&self.ring_lost),
            assembly_lost: get(&self.assembly_lost),
            enriched: get(&self.enriched),
            unverifiable: get(unverifiable),
            gone: get(gone),
            reused: get(reused),
            exe_changed: get(exe_changed),
            volume_unverified: get(volume),
            superseded: get(superseded),
            busy: get(busy),
            detach_failed: get(&self.detach_failed),
            backlog_unknown: get(&self.backlog_unknown),
            attached: self.attached.load(Ordering::Acquire),
            exe_id_unverified: get(&self.exe_id_unverified),
        }
    }

    fn add(counter: &AtomicU64, n: u64) {
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
            Some(old.saturating_add(n))
        });
    }

    fn not_enriched(&self, why: Skipped) {
        let index = match why {
            Skipped::Unverifiable => 0,
            Skipped::Gone => 1,
            Skipped::Reused => 2,
            Skipped::ExeChanged => 3,
            Skipped::VolumeUnverified => 4,
        };
        Self::add(&self.not_enriched[index], 1);
    }

    fn superseded(&self, n: u64) {
        Self::add(&self.not_enriched[5], n);
    }

    fn busy(&self, n: u64) {
        Self::add(&self.not_enriched[6], n);
    }
}

/// Outcome of the independent attempts, reported only after exec attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessAttachment {
    /// Raw fork tracepoint, or why it could not be used.
    pub fork: Result<(), SensorError>,
    /// Exit tracepoint, or why it could not be used.
    pub exit: Result<(), SensorError>,
    /// Raw socket state tracepoint (outbound TCP connects), or why it could
    /// not be used.
    pub connect: Result<(), SensorError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hook {
    Exec,
    Fork,
    Exit,
    Connect,
}

/// The kernel side as the reader sees it: one ring, independent hooks.
trait Source {
    fn udp_object(&mut self) -> Option<&mut Ebpf> {
        None
    }
    fn attach(&mut self, hook: Hook) -> Result<(), SensorError>;
    /// Copies the next record into `out`; `false` when the ring is empty.
    fn next(&mut self, out: &mut Vec<u8>) -> bool;
    /// Waits until a record may be ready, or `timeout` passed. An error
    /// means the ring cannot be waited on again (a bad or hung-up
    /// descriptor, a failing `poll`); an interrupted wait is no error.
    fn wait(&mut self, timeout: Duration) -> Result<(), String>;
    /// Detaches one program; a missing link is already detached.
    fn detach(&mut self, hook: Hook) -> bool;
    /// Exec drop counters: ring refused, not assembled.
    fn drops(&self) -> Option<[u64; 2]>;
    fn store_lifecycle_counts(&self, counters: &records::LifecycleCounters);
    fn store_connect_counts(&self, counters: &ExecCounters);
    fn has_flows(&self) -> bool;
    fn next_flow(&mut self) -> Option<Result<FlowRecord, connect_abi::DecodeError>>;
    fn attach_tcp(&mut self, options: tcp::TcpOptions) -> u64;
    fn next_tcp(&mut self) -> Option<Result<TcpRecord, connect_abi::DecodeError>>;
    fn stop_tcp(&mut self) -> bool;
    /// Whether the sampling hooks detached; `None` if the programs still count.
    fn stop_tcp_accounting(&mut self) -> Option<bool>;
}

/// Aya owns the links until explicitly detached or the object is dropped.
struct Kernel {
    ebpf: Ebpf,
    exec: Option<TracePointLinkId>,
    fork: Option<RawTracePointLinkId>,
    exit: Option<TracePointLinkId>,
    connect: Option<RawTracePointLinkId>,
    ring: RingBuf<MapData>,
    drops: PerCpuArray<MapData, u64>,
    counts: Result<PerCpuArray<MapData, u64>, SensorError>,
    connect_counts: Result<PerCpuArray<MapData, u64>, SensorError>,
    flows: Option<flows::Maps>,
    tcp: Option<tcp::Maps>,
}

impl Kernel {
    fn load(object: &[u8]) -> Result<Self, SensorError> {
        let mut ebpf = Ebpf::load(object).map_err(|e| failed(&format!("load: {e}")))?;
        // The program's scratch buffer holds one largest record of its
        // layout, so its value size tells the layout before anything is
        // attached.
        let scratch = ebpf
            .map(SCRATCH)
            .ok_or_else(|| failed(&format!("no map {SCRATCH}")))?;
        match PerCpuArray::<_, [u8; EXEC_RECORD_MAX_SIZE]>::try_from(scratch) {
            Ok(_) => {}
            Err(MapError::InvalidValueSize { size, expected }) => {
                return Err(failed(&layout_mismatch(expected, size)));
            }
            Err(e) => return Err(failed(&format!("{SCRATCH}: {e}"))),
        }
        let mut map = |name: &str| {
            ebpf.take_map(name)
                .ok_or_else(|| failed(&format!("no map {name}")))
        };
        let ring = RingBuf::try_from(map(RECORDS)?).map_err(|e| failed(&format!("{e}")))?;
        let drops = PerCpuArray::<MapData, u64>::try_from(map(DROPS)?)
            .map_err(|e| failed(&format!("{e}")))?;
        // An old object or an unusable count map must not cost exec.
        let mut count_map = |name: &str, len: u32| {
            let map = PerCpuArray::<MapData, u64>::try_from(map(name)?)
                .map_err(|e| failed(&format!("{name}: {e}")))?;
            if map.len() < len {
                return Err(failed(&format!("short {name} map")));
            }
            Ok(map)
        };
        let counts = count_map(COUNTS, counts::LEN);
        let connect_counts = count_map(CONNECT_COUNTS, connect_abi::counts::LEN);
        let flows = flows::Maps::take(&mut ebpf);
        Ok(Self {
            ebpf,
            exec: None,
            fork: None,
            exit: None,
            connect: None,
            ring,
            drops,
            counts,
            connect_counts,
            flows,
            tcp: None,
        })
    }
}

fn tracepoint<'a>(ebpf: &'a mut Ebpf, name: &str) -> Result<&'a mut TracePoint, SensorError> {
    ebpf.program_mut(name)
        .ok_or_else(|| failed(&format!("no program {name}")))?
        .try_into()
        .map_err(|e| failed(&format!("{name}: {e}")))
}

fn raw_tracepoint<'a>(
    ebpf: &'a mut Ebpf,
    name: &str,
) -> Result<&'a mut RawTracePoint, SensorError> {
    ebpf.program_mut(name)
        .ok_or_else(|| failed(&format!("no program {name}")))?
        .try_into()
        .map_err(|e| failed(&format!("{name}: {e}")))
}

fn sum(map: &PerCpuArray<MapData, u64>, index: u32) -> Option<u64> {
    let values = map.get(&index, 0).ok()?;
    sum_counts(values.iter().copied())
}

fn sum_counts(mut values: impl Iterator<Item = u64>) -> Option<u64> {
    // Kernel counters reserve the high bit for an exhausted slot.
    values.try_fold(0u64, |a, b| {
        (b >> 63 == 0).then_some(b).and_then(|b| a.checked_add(b))
    })
}

impl Source for Kernel {
    fn udp_object(&mut self) -> Option<&mut Ebpf> {
        Some(&mut self.ebpf)
    }

    fn attach(&mut self, hook: Hook) -> Result<(), SensorError> {
        let (name, counts) = match hook {
            Hook::Exec => (EXEC, None),
            Hook::Fork => (FORK, Some(&self.counts)),
            Hook::Exit => (EXIT, Some(&self.counts)),
            Hook::Connect => (CONNECT, Some(&self.connect_counts)),
        };
        if let Some(Err(e)) = counts {
            return Err(e.clone());
        }
        let verify = |e| failed(&format!("{name} verifier: {e}"));
        let attach = |e| failed(&format!("{name} attach: {e}"));
        if matches!(hook, Hook::Fork | Hook::Connect) {
            let program = raw_tracepoint(&mut self.ebpf, name)?;
            program.load().map_err(verify)?;
            let link = program.attach(name).map_err(attach)?;
            if hook == Hook::Fork {
                self.fork = Some(link);
            } else {
                self.connect = Some(link);
            }
        } else {
            let program = tracepoint(&mut self.ebpf, name)?;
            program.load().map_err(verify)?;
            let link = program.attach("sched", name).map_err(attach)?;
            if hook == Hook::Exec {
                self.exec = Some(link);
            } else {
                self.exit = Some(link);
            }
        }
        Ok(())
    }

    fn next(&mut self, out: &mut Vec<u8>) -> bool {
        let Some(item) = self.ring.next() else {
            return false;
        };
        out.clear();
        out.extend_from_slice(&item);
        true
    }

    fn wait(&mut self, timeout: Duration) -> Result<(), String> {
        let timeout = Timespec {
            tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: timeout.subsec_nanos().into(),
        };
        let mut fds = [PollFd::new(&self.ring, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(_) => wait_result(fds[0].revents()),
            Err(rustix::io::Errno::INTR) => Ok(()),
            Err(e) => Err(format!("poll on the ring buffer: {e}")),
        }
    }

    fn detach(&mut self, hook: Hook) -> bool {
        match hook {
            Hook::Fork => self.fork.take().is_none_or(|link| {
                raw_tracepoint(&mut self.ebpf, FORK).is_ok_and(|p| p.detach(link).is_ok())
            }),
            Hook::Connect => self.connect.take().is_none_or(|link| {
                raw_tracepoint(&mut self.ebpf, CONNECT).is_ok_and(|p| p.detach(link).is_ok())
            }),
            Hook::Exit => self.exit.take().is_none_or(|link| {
                tracepoint(&mut self.ebpf, EXIT).is_ok_and(|p| p.detach(link).is_ok())
            }),
            Hook::Exec => self.exec.take().is_none_or(|link| {
                tracepoint(&mut self.ebpf, EXEC).is_ok_and(|p| p.detach(link).is_ok())
            }),
        }
    }

    fn drops(&self) -> Option<[u64; 2]> {
        Some([sum(&self.drops, 0)?, sum(&self.drops, 1)?])
    }

    fn store_lifecycle_counts(&self, counters: &records::LifecycleCounters) {
        // An absent map is a startup failure of both hooks, not four
        // more failed reads every second on an exec-only object.
        if let Ok(map) = &self.counts {
            counters.store_counts(|index| sum(map, index));
        }
    }

    fn store_connect_counts(&self, counters: &ExecCounters) {
        if let Ok(map) = &self.connect_counts {
            counters.store_connect_counts(|index| sum(map, index));
        }
        if let Some(maps) = &self.flows {
            maps.sample(&counters.flows);
        }
        if let Some(maps) = &self.tcp {
            maps.sample(&counters.tcp);
        }
    }

    fn has_flows(&self) -> bool {
        self.flows.is_some()
    }

    fn next_flow(&mut self) -> Option<Result<FlowRecord, connect_abi::DecodeError>> {
        self.flows.as_mut()?.next()
    }

    fn attach_tcp(&mut self, options: tcp::TcpOptions) -> u64 {
        self.tcp = tcp::Maps::attach(&mut self.ebpf, options, self.connect.is_some());
        self.tcp.as_ref().map_or(0, tcp::Maps::hooks)
    }

    fn next_tcp(&mut self) -> Option<Result<TcpRecord, connect_abi::DecodeError>> {
        self.tcp.as_mut()?.next()
    }

    fn stop_tcp(&mut self) -> bool {
        self.tcp
            .as_mut()
            .is_none_or(|maps| maps.stop(&mut self.ebpf))
    }

    fn stop_tcp_accounting(&mut self) -> Option<bool> {
        self.tcp.as_mut()?.stop_accounting(&mut self.ebpf)
    }
}

/// The startup refusal of an object whose records have another layout:
/// its scratch buffer holds `object` bytes, this reader's `reader`.
fn layout_mismatch(object: usize, reader: usize) -> String {
    format!(
        "exec program and reader do not match: the object's largest record is {object} \
         bytes, record layout version {EXEC_ABI} needs {reader}"
    )
}

/// The failure of a reader that got a record of an earlier layout version.
fn version_mismatch(observed: u32) -> String {
    format!(
        "exec program and reader do not match: record layout version {observed}, \
         this reader needs version {EXEC_ABI}"
    )
}

/// What a returned `poll` says about the ring's descriptor: an error, a
/// hang-up or an invalid descriptor never clears, so waiting again would
/// spin.
fn wait_result(revents: PollFlags) -> Result<(), String> {
    let broken = PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL;
    if revents.intersects(broken) {
        Err(format!("ring buffer descriptor unusable ({revents:?})"))
    } else {
        Ok(())
    }
}

/// The process sensor. `kinds()` lists possible events, not live coverage;
/// use [`Self::on_attach`] or the attached gauges for the latter.
pub struct ExecSensor {
    name: Ident,
    object: Vec<u8>,
    proc_root: PathBuf,
    counters: Arc<ExecCounters>,
    on_attach: Option<Box<dyn Fn(ProcessAttachment) + Send>>,
    tcp: Option<tcp::Outlet>,
    udp: Option<udp::Sink>,
}

/// Additional permissions for [`ExecSensor::with_network`]. That call is
/// itself the TCP monitoring opt-in; without it no new hooks are attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct NetworkOptions {
    /// UDP socket metadata, independent of the legacy packet sampler.
    pub udp: bool,
    /// Successful TCP/UDP operation bytes and TCP socket counters, never packets.
    pub accounting: bool,
    /// Also emit ordered listen, accept and close events for the pipeline.
    pub events: bool,
}

impl ExecCounters {
    /// Permanently stop both optional streams. Invalidate the consumer's
    /// queues and caches separately before serving under a narrower scope.
    pub fn disable_network(&self) {
        self.disable_tcp();
        self.disable_udp();
    }

    /// Permanently stop byte accounting in both streams, not the streams.
    pub fn disable_accounting(&self) {
        self.disable_tcp_accounting();
        self.disable_udp_accounting();
    }
}

impl ExecSensor {
    /// Opt in to the common evidence stream only when monitoring is enabled.
    /// Both sources use nonblocking delivery and independent drain quotas.
    pub fn with_network(mut self, options: NetworkOptions, tx: SyncSender<NetworkFact>) -> Self {
        self.udp = options
            .udp
            .then(|| udp::Sink::network(tx.clone(), options.accounting));
        self.with_tcp(
            tcp::TcpOptions {
                accounting: options.accounting,
                events: options.events,
            },
            tx,
            tcp::TcpFact::into_network,
        )
    }

    /// A sensor that loads `object`, the bytes of the verified
    /// `exec-sensor` program, from a source the caller trusts.
    pub fn new(object: Vec<u8>) -> Result<Self, ParseError> {
        Ok(Self {
            name: Ident::new("process")?,
            object,
            proc_root: PathBuf::from("/proc"),
            counters: Arc::default(),
            on_attach: None,
            tcp: None,
            udp: None,
        })
    }

    /// Notify the caller once per successful exec startup, after trying
    /// the optional hooks and before reading the ring. The callback runs
    /// on the reader thread and must not block. Fatal startup failures go
    /// through `Sensor::run` as before, with no readiness notification.
    pub fn on_attach(mut self, notify: impl Fn(ProcessAttachment) + Send + 'static) -> Self {
        self.on_attach = Some(Box::new(notify));
        self
    }

    /// The sensor's own counters, for status.
    pub fn counters(&self) -> Arc<ExecCounters> {
        Arc::clone(&self.counters)
    }
}

impl Sensor for ExecSensor {
    fn name(&self) -> &Ident {
        &self.name
    }

    fn kinds(&self) -> &[EventKind] {
        if self.tcp.as_ref().is_some_and(|out| out.options.events) {
            return &[
                EventKind::ProcessExec,
                EventKind::ProcessFork,
                EventKind::ProcessExit,
                EventKind::NetConnect,
                EventKind::NetListen,
                EventKind::NetAccept,
                EventKind::NetClose,
            ];
        }
        &[
            EventKind::ProcessExec,
            EventKind::ProcessFork,
            EventKind::ProcessExit,
            EventKind::NetConnect,
        ]
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        if !std::path::Path::new(BTF).exists() {
            return Err(Ident::new("btf")
                .map_or_else(|_| failed("kernel BTF missing"), SensorError::Unavailable));
        }
        if !rustix::process::geteuid().is_root() {
            // Loading and attaching need root (CAP_BPF and CAP_PERFMON at
            // least); the agent runs as root (packaging).
            return Err(Ident::new("root")
                .map_or_else(|_| failed("not running as root"), SensorError::Unavailable));
        }
        let mut kernel = Kernel::load(&self.object)?;
        self.read(&ctx, &mut kernel, SHUTDOWN_MAX)
    }
}

/// Whether the kernel creates BPF ring buffer maps, which this sensor
/// cannot run without: aya's feature probe creates a one-page map and
/// closes it. Needs root like loading; an error leaves the answer open.
pub fn ring_buffer_supported() -> std::io::Result<bool> {
    aya::sys::is_map_supported(aya::maps::MapType::RingBuf).map_err(|e| e.io_error)
}

/// A read record whose enrichment waits for one more drain.
struct Pending {
    facts: ExecFacts,
    enrichment: Option<Enrichment>,
}

/// Keep one ordered batch, not a queue per kind. At most two batches are
/// live (one being emitted and the drain that checks its enrichment).
#[allow(
    clippy::large_enum_variant,
    reason = "bounded by BATCH; boxing would add an allocation per exec"
)]
enum Record {
    Exec(Pending),
    Lifecycle(LifecycleFacts),
    Connect(ConnectFacts),
    Tcp(tcp::Pending),
}

impl Record {
    fn exec(&mut self) -> Option<&mut Pending> {
        match self {
            Self::Exec(p) => Some(p),
            Self::Lifecycle(_) | Self::Connect(_) | Self::Tcp(_) => None,
        }
    }

    fn exec_key(&self) -> Option<ProcessKey> {
        match self {
            Self::Exec(p) => Some(p.facts.key),
            Self::Lifecycle(_) | Self::Connect(_) | Self::Tcp(_) => None,
        }
    }
}

#[derive(Default)]
struct Batch {
    records: Vec<Record>,
    read: usize,
    mismatch: Option<SensorError>,
}

#[derive(Default)]
struct Reader {
    buf: Vec<u8>,
    recent: RecentExits,
    flows: flows::Recent,
}

/// Clear coverage before detach, including when the sensor unwinds.
struct Ready<'a>(&'a ExecCounters, Option<udp::Reader<'a>>);

impl Drop for Ready<'_> {
    fn drop(&mut self) {
        self.0.flows.set_available(false);
        self.0.tcp.clear();
        let (life, connect) = (&self.0.lifecycle, &self.0.connect);
        for hook in [&life.fork, &life.exit, &connect.hook] {
            hook.attached.store(0, Ordering::Relaxed);
        }
        self.0.attached.store(0, Ordering::Release);
    }
}

impl ExecSensor {
    fn attach(&self, source: &mut dyn Source) -> Result<Ready<'_>, SensorError> {
        source.attach(Hook::Exec)?;
        let report = ProcessAttachment {
            fork: source.attach(Hook::Fork),
            exit: source.attach(Hook::Exit),
            connect: source.attach(Hook::Connect),
        };
        let c = &self.counters.lifecycle;
        for (hook, result) in [
            (&c.fork, &report.fork),
            (&c.exit, &report.exit),
            (&self.counters.connect.hook, &report.connect),
        ] {
            if result.is_ok() {
                hook.attached.store(1, Ordering::Relaxed);
            } else {
                ExecCounters::add(&hook.attach_failed, 1);
            }
        }
        self.counters
            .flows
            .set_available(report.connect.is_ok() && source.has_flows());
        self.start_tcp(source);
        let udp = self
            .udp
            .as_ref()
            .and_then(|sink| udp::Reader::enable(source.udp_object(), sink, &self.counters.udp));
        self.counters.attached.store(1, Ordering::Release);
        let ready = Ready(&self.counters, udp);
        if let Some(notify) = &self.on_attach {
            notify(report);
        }
        Ok(ready)
    }

    /// Reads until stop is requested, the sink closes or the ring can no
    /// longer be waited on, then shuts down. The last is the sensor's
    /// failure: its kinds are no longer covered.
    fn read(
        &self,
        ctx: &SensorContext<'_>,
        source: &mut dyn Source,
        mut shutdown_max: usize,
    ) -> Result<(), SensorError> {
        let mut ready = self.attach(source)?;
        let mut outcome = Ok(());
        let mut reader = Reader::default();
        let mut pending = Vec::new();
        let mut next_drops = Instant::now() + DROPS_EVERY;
        while !ctx.stop_requested() {
            let batch = self.drain(ctx, source, &mut reader, BATCH);
            let full = batch.read == BATCH;
            let uncertain = full || batch.mismatch.is_some();
            let open = self.emit(ctx, &mut pending, &batch.records, uncertain);
            pending = batch.records;
            self.enrich(&mut pending, open && !uncertain);
            if let Some(e) = batch.mismatch {
                // Detach, flush the valid prefix and sample losses, but the
                // unread tail is untrusted and its size stays unknown.
                shutdown_max = 0;
                outcome = Err(e);
                break;
            }
            if !open {
                break;
            }
            let now = Instant::now();
            if now >= next_drops {
                self.store_drops(source);
                if let Some(udp) = &ready.1 {
                    udp.sample();
                }
                next_drops = now + DROPS_EVERY;
            }
            // Never wait on the optional ring. Give the process ring first
            // turn again after each flow quota, even under a flow flood.
            let (more_flows, flow) = reader
                .flows
                .drain(source, &self.counters.flows, flows::BATCH);
            self.counters.record(&[flow]);
            let more_tcp = self.drain_tcp(source, tcp::BATCH);
            let more_udp = udp::Reader::drain(&mut ready.1);
            if !full && pending.is_empty() && !more_flows && !more_tcp && !more_udp {
                let timeout = STOP_POLL.min(next_drops.saturating_duration_since(now));
                if let Err(reason) = source.wait(timeout) {
                    outcome = Err(failed(&reason));
                    break;
                }
            }
        }
        drop(ready);
        self.stop_tcp(source);
        outcome.and(self.shutdown(ctx, source, &mut reader, pending, shutdown_max))
    }

    /// Attempt every detach, even if an earlier one failed. Keep the same
    /// recent-death window across the last live batch and the shutdown drain.
    fn shutdown(
        &self,
        ctx: &SensorContext<'_>,
        source: &mut dyn Source,
        reader: &mut Reader,
        mut pending: Vec<Record>,
        max: usize,
    ) -> Result<(), SensorError> {
        let c = &self.counters.lifecycle;
        let mut detached = true;
        for (hook, counters) in [
            (Hook::Connect, &self.counters.connect.hook),
            (Hook::Fork, &c.fork),
            (Hook::Exit, &c.exit),
        ] {
            if !source.detach(hook) {
                ExecCounters::add(&counters.detach_failed, 1);
                detached = false;
            }
        }
        if !source.detach(Hook::Exec) {
            ExecCounters::add(&self.counters.detach_failed, 1);
            detached = false;
        }
        // Stopping: no later drain can clear an enrichment, so none is kept
        // and no `/proc` read is spent. A closed sink still counts each
        // event as dropped.
        self.emit(ctx, &mut pending, &[], true);
        let mut drained = 0;
        let mut complete = false;
        let mut outcome = Ok(());
        while drained < max {
            let limit = BATCH.min(max - drained);
            let mut batch = self.drain(ctx, source, reader, limit);
            drained += batch.read;
            self.enrich(&mut batch.records, false);
            self.emit(ctx, &mut batch.records, &[], true);
            if let Some(e) = batch.mismatch {
                outcome = Err(e);
                break;
            }
            if batch.read < limit {
                complete = true;
                break;
            }
        }
        if !detached || !complete {
            ExecCounters::add(&self.counters.backlog_unknown, 1);
        }
        let (_, flow) = reader
            .flows
            .drain(source, &self.counters.flows, SHUTDOWN_MAX);
        self.counters.record(&[flow]);
        self.drain_tcp(source, SHUTDOWN_MAX);
        self.store_drops(source);
        outcome
    }

    /// Reads at most `max` records, counting the refused ones. A record of
    /// an earlier layout version ([`earlier_version`]) means the program
    /// and this reader do not match: an error, the records already read
    /// are kept for the caller to emit.
    fn drain(
        &self,
        ctx: &SensorContext<'_>,
        source: &mut dyn Source,
        reader: &mut Reader,
        max: usize,
    ) -> Batch {
        let mut batch = Batch::default();
        let Reader { buf, recent, .. } = reader;
        while batch.read < max && source.next(buf) {
            batch.read += 1;
            ctx.seen(1);
            // Dispatch on the family, not the size. Even a future or cut
            // lifecycle or connect layout must not be mistaken for an exec record.
            let family = first_word(buf).map(|tag| tag >> 16);
            if family == Some(LIFECYCLE_ABI >> 16) {
                if let Some(facts) = self.counters.lifecycle.decode(ctx, recent, buf) {
                    batch.records.push(Record::Lifecycle(facts));
                }
                continue;
            }
            if family == Some(CONNECT_ABI >> 16) {
                if let Some(facts) = self.counters.connect.decode(buf) {
                    batch.records.push(Record::Connect(facts));
                }
                continue;
            }
            if family == Some(TCP_ABI >> 16) {
                if let Some(pending) = self.tcp_event(buf) {
                    batch.records.push(Record::Tcp(pending));
                }
                continue;
            }
            if let Some(observed) = earlier_version(buf) {
                batch.mismatch = Some(failed(&version_mismatch(observed)));
                break;
            }
            match convert(buf) {
                Ok(facts) => {
                    if facts.exe_id_unverified {
                        ExecCounters::add(&self.counters.exe_id_unverified, 1);
                    }
                    batch.records.push(Record::Exec(Pending {
                        facts,
                        enrichment: None,
                    }));
                }
                Err(Rejected::Malformed(_)) => ExecCounters::add(&self.counters.malformed, 1),
                Err(Rejected::NoKey) => ExecCounters::add(&self.counters.no_key, 1),
            }
        }
        batch
    }

    /// Emits `pending`, first removing the enrichment of every record whose
    /// key is in `later`, or of every record when `uncertain` (more records
    /// may follow `later`); `false` when the sink is closed.
    fn emit(
        &self,
        ctx: &SensorContext<'_>,
        pending: &mut Vec<Record>,
        later: &[Record],
        uncertain: bool,
    ) -> bool {
        if pending.is_empty() {
            return true;
        }
        let keys: Vec<_> = later.iter().filter_map(Record::exec_key).collect();
        let execs = pending.iter_mut().filter_map(Record::exec);
        self.counters.superseded(supersede(execs, &keys));
        if uncertain {
            self.counters.busy(strip(pending));
        }
        let (open, admitted) = Self::send(ctx, pending);
        self.counters.record(&admitted);
        open
    }

    fn send(ctx: &SensorContext<'_>, pending: &mut Vec<Record>) -> (bool, [Option<CheckScope>; 4]) {
        let [mut exec, mut fork, mut exit, mut connect] = [false; 4];
        let clock = Clock::now();
        let mut open = true;
        for record in pending.drain(..) {
            let (event, admitted) = match record {
                Record::Exec(p) => {
                    let wall = clock.wall(p.facts.boot_ns);
                    (apply(p.facts, p.enrichment).into_event(wall), &mut exec)
                }
                Record::Lifecycle(LifecycleFacts::Fork(f)) => {
                    (f.into_event(clock.wall(f.boot_ns)), &mut fork)
                }
                Record::Lifecycle(LifecycleFacts::Exit(e)) => {
                    (e.into_event(clock.wall(e.boot_ns)), &mut exit)
                }
                Record::Connect(c) => (c.into_event(clock.wall(c.boot_ns)), &mut connect),
                Record::Tcp(record) => {
                    if let Some(event) = record.event(&clock) {
                        open &= ctx.emit(event);
                    }
                    continue;
                }
            };
            match ctx.try_emit(event) {
                Ok(()) => *admitted = true,
                Err(SendError::Full) => {}
                Err(SendError::Closed) => open = false,
            }
        }
        let scopes = [
            exec.then_some(CheckScope::ProcessExec),
            fork.then_some(CheckScope::ProcessFork),
            exit.then_some(CheckScope::ProcessExit),
            connect.then_some(CheckScope::TcpConnect),
        ];
        (open, scopes)
    }

    /// Enriches a drained batch from `/proc` when `allowed` (the drain
    /// emptied the ring), except records whose key comes again later in the
    /// batch; at most one batch of reads per pass.
    fn enrich(&self, batch: &mut [Record], allowed: bool) {
        let keys: Vec<_> = batch.iter().filter_map(Record::exec_key).collect();
        for (i, p) in batch.iter_mut().filter_map(Record::exec).enumerate() {
            let facts = &p.facts;
            let later = keys.get(i + 1..).unwrap_or_default();
            p.enrichment = if !allowed {
                self.counters.busy(1);
                None
            } else if later.contains(&facts.key) {
                self.counters.superseded(1);
                None
            } else {
                match enrich(&self.proc_root, facts.key, facts.snapshot.exe_id) {
                    Ok(found) => {
                        ExecCounters::add(&self.counters.enriched, 1);
                        Some(found)
                    }
                    Err(why) => {
                        self.counters.not_enriched(why);
                        None
                    }
                }
            };
        }
    }

    /// Copies the program's drop counters; a failed read keeps the last
    /// values.
    fn store_drops(&self, source: &dyn Source) {
        if let Some([ring, assembly]) = source.drops() {
            self.counters.ring_lost.store(ring, Ordering::Relaxed);
            self.counters
                .assembly_lost
                .store(assembly, Ordering::Relaxed);
        } else {
            ExecCounters::add(&self.counters.lifecycle.count_read_failed, 1);
        }
        source.store_lifecycle_counts(&self.counters.lifecycle);
        source.store_connect_counts(&self.counters);
    }
}

/// Drops the enrichment of every pending record whose key is in `later`;
/// returns how many lost it.
fn supersede<'a>(pending: impl IntoIterator<Item = &'a mut Pending>, later: &[ProcessKey]) -> u64 {
    let mut n = 0;
    for p in pending {
        if p.enrichment.is_some() && later.contains(&p.facts.key) {
            p.enrichment = None;
            n += 1;
        }
    }
    n
}

/// Drops every pending enrichment; returns how many there were.
fn strip(pending: &mut [Record]) -> u64 {
    let mut n = 0;
    for p in pending.iter_mut().filter_map(Record::exec) {
        n += u64::from(p.enrichment.take().is_some());
    }
    n
}

fn apply(mut facts: ExecFacts, enrichment: Option<Enrichment>) -> ExecFacts {
    if let Some(found) = enrichment {
        facts.snapshot.exe = Some(found.exe);
        facts.exec.fileless = found.fileless;
    }
    facts
}

fn failed(reason: &str) -> SensorError {
    SensorError::Failed(MessageText::from(reason))
}

/// The clock of the records and of the events' `ts_mono_ns`:
/// `CLOCK_BOOTTIME`, the clock `bpf_ktime_get_boot_ns` reads and the one
/// health alerts use (docs/architecture/LINUX-SENSORS.md, timestamps).
pub const EVENT_CLOCK: ClockId = ClockId::Boottime;

/// One reading of the boot and wall clocks.
struct Clock {
    /// `CLOCK_BOOTTIME`, the clock of the records.
    boot_ns: Option<u64>,
    wall_ns: u64,
}

impl Clock {
    fn boot_ns() -> Option<u64> {
        let boot = clock_gettime(EVENT_CLOCK);
        u64::try_from(boot.tv_sec)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000_000))
            .zip(u64::try_from(boot.tv_nsec).ok())
            .and_then(|(s, n)| s.checked_add(n))
    }

    fn now() -> Self {
        let boot_ns = Self::boot_ns();
        let wall_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_nanos()).ok())
            .unwrap_or(0);
        Self { boot_ns, wall_ns }
    }

    /// New evidence requires a checked correlation, not drain time as a fallback.
    fn network_wall(&self, event_boot_ns: u64) -> Option<WallTime> {
        let age = self.boot_ns?.checked_sub(event_boot_ns)?;
        let wall = self.wall_ns.checked_sub(age)?;
        (wall != 0).then(|| WallTime::from_unix_nanos(wall))
    }

    /// The wall time of `event_boot_ns`. Without a boot clock reading,
    /// the wall reading itself.
    fn wall(&self, event_boot_ns: u64) -> WallTime {
        let wall = self.boot_ns.map_or(self.wall_ns, |boot| {
            wall_ns(event_boot_ns, boot, self.wall_ns)
        });
        WallTime::from_unix_nanos(wall)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    use syte_common::{
        Argv, EventPayload, EventSink, Exec, FileId, PathText, ProcessSnapshot, SensorCounters,
        SensorEvent, StopSignal,
    };
    use syte_sensor_linux_ebpf::connect::{AF_INET, ConnectRecord};
    use syte_sensor_linux_ebpf::exec::{EXEC_ABI, ExecHeader, flags};
    use syte_sensor_linux_ebpf::lifecycle::{KIND_EXIT, KIND_FORK, LifecycleRecord, flags as life};

    use super::*;
    use crate::exec::StdioState;

    /// A sink that keeps every event.
    #[derive(Default)]
    struct Sink(Mutex<Vec<SensorEvent>>);

    impl EventSink for Sink {
        fn try_send(&self, event: SensorEvent) -> Result<(), SendError> {
            self.0.lock().unwrap().push(event);
            Ok(())
        }
    }

    impl Sink {
        fn kinds(&self) -> Vec<EventKind> {
            let events = self.0.lock().unwrap();
            events.iter().map(SensorEvent::kind).collect()
        }

        fn pids(&self) -> Vec<u32> {
            let events = self.0.lock().unwrap();
            events
                .iter()
                .map(|e| e.proc.as_ref().unwrap().key.pid())
                .collect()
        }
    }

    /// Refuses exactly the first offer; all later events reach the sink.
    #[derive(Default)]
    struct FullOnce {
        refused: AtomicBool,
        kept: Sink,
    }

    impl EventSink for FullOnce {
        fn try_send(&self, event: SensorEvent) -> Result<(), SendError> {
            if !self.refused.swap(true, Ordering::Relaxed) {
                return Err(SendError::Full);
            }
            self.kept.try_send(event)
        }
    }

    /// A scripted kernel side: queued records, records that keep coming
    /// until detached, waits that request stop, drop counters.
    struct Script<'a> {
        /// `None` ends one drain: the ring is empty at that moment.
        records: VecDeque<Option<Vec<u8>>>,
        flows: Option<VecDeque<Vec<u8>>>,
        tcp: Option<VecDeque<Vec<u8>>>,
        tcp_attaches: usize,
        /// Calls to stop accounting; the first one fails.
        tcp_narrowed: usize,
        endless: bool,
        attach_failed: Vec<Hook>,
        attempted: Vec<Hook>,
        detaches: Vec<Hook>,
        failed_index: Option<u32>,
        detach_ok: bool,
        detached: bool,
        stop_on_wait: Option<&'a StopSignal>,
        waits: Vec<Duration>,
        emitted_at_wait: Vec<usize>,
        sink: Option<&'a Sink>,
        wait_error: Option<String>,
    }

    impl<'a> Script<'a> {
        fn new(records: impl IntoIterator<Item = Vec<u8>>) -> Self {
            Self {
                records: records.into_iter().map(Some).collect(),
                flows: None,
                tcp: None,
                tcp_attaches: 0,
                tcp_narrowed: 0,
                endless: false,
                attach_failed: Vec::new(),
                attempted: Vec::new(),
                detaches: Vec::new(),
                failed_index: None,
                detach_ok: true,
                detached: false,
                stop_on_wait: None,
                waits: Vec::new(),
                emitted_at_wait: Vec::new(),
                sink: None,
                wait_error: None,
            }
        }
    }

    impl Source for Script<'_> {
        fn attach(&mut self, hook: Hook) -> Result<(), SensorError> {
            self.attempted.push(hook);
            if self.attach_failed.contains(&hook) {
                return Err(failed(&format!("{hook:?} unavailable")));
            }
            Ok(())
        }

        fn next(&mut self, out: &mut Vec<u8>) -> bool {
            let record = match self.records.pop_front() {
                Some(Some(r)) => r,
                Some(None) => return false,
                None if self.endless && !self.detached => record(9),
                None => return false,
            };
            *out = record;
            true
        }

        fn wait(&mut self, timeout: Duration) -> Result<(), String> {
            self.waits.push(timeout);
            if let Some(reason) = &self.wait_error {
                return Err(reason.clone());
            }
            self.emitted_at_wait
                .push(self.sink.map_or(0, |s| s.0.lock().unwrap().len()));
            if let Some(stop) = self.stop_on_wait {
                stop.request();
            }
            Ok(())
        }

        fn detach(&mut self, hook: Hook) -> bool {
            if self.attach_failed.contains(&hook) {
                return true;
            }
            self.detaches.push(hook);
            if hook == Hook::Exec {
                self.detached = self.detach_ok;
            }
            self.detach_ok
        }

        fn drops(&self) -> Option<[u64; 2]> {
            Some([3, 4])
        }

        fn store_lifecycle_counts(&self, counters: &records::LifecycleCounters) {
            counters.store_counts(|index| {
                (Some(index) != self.failed_index).then_some(10 + u64::from(index))
            });
        }

        fn store_connect_counts(&self, counters: &ExecCounters) {
            counters.store_connect_counts(|index| Some(20 + u64::from(index)));
        }

        fn has_flows(&self) -> bool {
            self.flows.is_some()
        }

        fn next_flow(&mut self) -> Option<Result<FlowRecord, connect_abi::DecodeError>> {
            let bytes = self.flows.as_mut()?.pop_front()?;
            Some(FlowRecord::decode(&bytes))
        }

        fn attach_tcp(&mut self, options: tcp::TcpOptions) -> u64 {
            self.tcp_attaches += 1;
            if self.tcp.is_none() {
                0
            } else if options.accounting {
                31
            } else {
                7
            }
        }

        fn next_tcp(&mut self) -> Option<Result<TcpRecord, connect_abi::DecodeError>> {
            Some(TcpRecord::decode(&self.tcp.as_mut()?.pop_front()?))
        }

        fn stop_tcp(&mut self) -> bool {
            self.detach_ok
        }

        fn stop_tcp_accounting(&mut self) -> Option<bool> {
            self.tcp_narrowed += 1;
            (self.tcp_narrowed > 1).then_some(self.detach_ok)
        }
    }

    /// A record for `pid` with only a start time: no exe id, so no
    /// `/proc` read.
    fn record(pid: u32) -> Vec<u8> {
        ExecHeader {
            abi: EXEC_ABI,
            flags: flags::START,
            start_boottime_ns: 10_000_000,
            tgid: pid,
            ..ExecHeader::default()
        }
        .to_bytes()
        .to_vec()
    }

    fn sensor() -> ExecSensor {
        ExecSensor::new(Vec::new()).unwrap()
    }

    fn run(
        sensor: &ExecSensor,
        sink: &dyn EventSink,
        stop: &StopSignal,
        script: &mut Script<'_>,
        max: usize,
    ) -> SensorCounters {
        let counters = SensorCounters::new();
        let ctx = SensorContext::new(sink, &counters, stop);
        assert_eq!(sensor.read(&ctx, script, max), Ok(()));
        counters
    }

    fn fork() -> LifecycleRecord {
        LifecycleRecord {
            abi: LIFECYCLE_ABI,
            kind: KIND_FORK,
            flags: life::START | life::CHILD,
            tgid: 10,
            pid: 11,
            start_boottime_ns: 10_000_000,
            child_tgid: 70,
            child_pid: 70,
            child_start_boottime_ns: 50_000_000,
            ktime_boot_ns: 50_000_001,
            ..LifecycleRecord::default()
        }
    }

    fn exit() -> LifecycleRecord {
        LifecycleRecord {
            abi: LIFECYCLE_ABI,
            kind: KIND_EXIT,
            flags: life::START | life::LIVE,
            tgid: 70,
            pid: 70,
            start_boottime_ns: 50_000_000,
            ktime_boot_ns: 60_000_000,
            ..LifecycleRecord::default()
        }
    }

    fn connect(pid: u32) -> ConnectRecord {
        ConnectRecord {
            abi: CONNECT_ABI,
            family: AF_INET,
            remote_port: 443,
            ktime_boot_ns: 55_000_000,
            start_boottime_ns: 50_000_000,
            tgid: pid,
            pid,
            ..ConnectRecord::default()
        }
    }

    #[test]
    fn admissions_distinguish_a_dropped_attempt_from_an_admitted_one() {
        use CheckScope::{ProcessExec, ProcessExit, ProcessFork, TcpConnect};

        let (sink, stop, s) = (FullOnce::default(), StopSignal::new(), sensor());
        let counters = SensorCounters::new();
        let ctx = SensorContext::new(&sink, &counters, &stop);
        let mut script = Script::new([
            connect(70).to_bytes().to_vec(),
            fork().to_bytes().to_vec(),
            record(70),
            exit().to_bytes().to_vec(),
            connect(71).to_bytes().to_vec(),
        ]);
        let mut reader = Reader::default();
        let mut mixed = s.drain(&ctx, &mut script, &mut reader, 4);
        let (open, scopes) = ExecSensor::send(&ctx, &mut mixed.records);
        assert!(open);
        assert!(matches!(
            scopes,
            [
                Some(ProcessExec),
                Some(ProcessFork),
                Some(ProcessExit),
                None
            ]
        ));
        let mut attempt = s.drain(&ctx, &mut script, &mut reader, BATCH);
        let (open, scopes) = ExecSensor::send(&ctx, &mut attempt.records);
        assert!(open);
        assert!(matches!(scopes, [None, None, None, Some(TcpConnect)]));
        assert_eq!(s.counters.connect().accepted, 2);
    }

    #[test]
    fn accounting_overflow_never_becomes_a_small_successful_count() {
        assert_eq!(sum_counts([1, 2].into_iter()), Some(3));
        assert_eq!(sum_counts([1 << 63].into_iter()), None);
        assert_eq!(sum_counts([i64::MAX as u64; 3].into_iter()), None);
        let counter = AtomicU64::new(u64::MAX - 1);
        ExecCounters::add(&counter, 2);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn a_connect_keeps_its_place_in_the_ring_and_its_own_losses() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        let mut cut = connect(70).to_bytes().to_vec();
        cut.truncate(8);
        let mut script = Script::new([
            fork().to_bytes().to_vec(),
            record(70),
            cut,
            connect(70).to_bytes().to_vec(),
            exit().to_bytes().to_vec(),
        ]);
        script.stop_on_wait = Some(&stop);
        let counters = run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(
            sink.kinds(),
            [
                EventKind::ProcessFork,
                EventKind::ProcessExec,
                EventKind::NetConnect,
                EventKind::ProcessExit,
            ]
        );
        assert_eq!(sink.pids(), [10, 70, 70, 70]);
        let status = counters.status(s.name().clone());
        assert_eq!((status.seen, status.sent), (5, 4));
        assert_eq!(s.counters.snapshot().malformed, 0);
        let c = s.counters.connect();
        assert_eq!((c.accepted, c.malformed), (1, 1));
        assert_eq!((c.ring_lost, c.unreadable, c.kernel_threads), (20, 21, 22));
        // A failed read of a kernel count keeps the last value.
        s.counters.store_connect_counts(|_| None);
        assert_eq!(s.counters.connect(), c);
        assert_eq!(s.counters.lifecycle().count_read_failed, 3);
    }

    #[test]
    fn flow_coverage_requires_both_maps_and_a_live_connect_hook() {
        for (maps, hooked) in [(false, true), (true, false), (true, true)] {
            let s = sensor();
            let mut script = Script::new([]);
            script.flows = maps.then(VecDeque::new);
            if !hooked {
                script.attach_failed.push(Hook::Connect);
            }
            let ready = s.attach(&mut script).unwrap();
            assert_eq!(s.counters.flow_counts()[0], u64::from(maps && hooked));
            assert_eq!(s.counters.connect().attached, u64::from(hooked));
            drop(ready);
            assert_eq!(s.counters.flow_counts(), [0; 7]);
        }
    }

    #[test]
    fn flow_drains_count_rejections_and_only_explicit_failures() {
        use connect_abi::{FLOW_CLOSED, FLOW_FAILED};

        let mut recent = flows::Recent::default();
        let stats = ExecCounters::default();
        let mut script = Script::new([]);
        let mut close = FlowRecord {
            attempt: connect(70),
            flags: FLOW_CLOSED,
            at_ns: 60_000_000,
            ..FlowRecord::default()
        };
        let unspecified = close;
        close.attempt.remote_addr[..4].copy_from_slice(&[192, 0, 2, 7]);
        let mut early = close;
        early.at_ns = close.attempt.ktime_boot_ns - 1;
        let mut bad_key = close;
        bad_key.attempt.tgid = 0;
        let mut failure = close;
        failure.attempt.ktime_boot_ns += 1;
        failure.flags |= FLOW_FAILED;
        failure.at_ns += 1;
        let mut success = close;
        success.attempt.ktime_boot_ns += 2;
        success.established_ns = 59_000_000;
        success.at_ns += 2;
        script.flows = Some(
            [early, bad_key, success, close, unspecified, failure]
                .map(|r| r.to_bytes().to_vec())
                .into(),
        );
        let (full, scope) = recent.drain(&mut script, &stats.flows, 2);
        assert!(full);
        assert!(scope.is_none());
        assert_eq!(stats.flow_counts(), [0, 0, 0, 0, 0, 0, 2]);
        let (full, scope) = recent.drain(&mut script, &stats.flows, flows::BATCH);
        assert!(!full);
        assert!(matches!(scope, Some(CheckScope::TcpFlows)));
        assert_eq!(stats.flow_counts(), [0, 0, 3, 1, 0, 0, 3]);
        let got = stats.recent_flows();
        assert_eq!(got.len(), 3);
        assert!(got.iter().all(syte_common::TcpFlow::valid));
        assert!(got[0].established.is_some() && !got[0].failed);
        assert!(got[1].established.is_none() && got[1].failed);
        assert!(got[2].established.is_none() && !got[2].failed);
        assert!(got.iter().all(|f| f.sent.is_none() && f.received.is_none()));
    }

    #[test]
    fn an_explicit_failure_is_new_flow_evidence_but_replay_and_idle_are_not() {
        let mut failure = FlowRecord {
            attempt: connect(70),
            flags: connect_abi::FLOW_CLOSED | connect_abi::FLOW_FAILED,
            at_ns: 60_000_000,
            ..FlowRecord::default()
        };
        failure.attempt.remote_addr[..4].copy_from_slice(&[192, 0, 2, 7]);
        let mut script = Script::new([]);
        script.flows = Some(vec![failure.to_bytes().to_vec(); 2].into());
        let mut recent = flows::Recent::default();
        let stats = ExecCounters::default();
        let (full, scope) = recent.drain(&mut script, &stats.flows, 1);
        assert!(full);
        assert!(matches!(scope, Some(CheckScope::TcpFlows)));
        let (full, replay) = recent.drain(&mut script, &stats.flows, 1);
        assert!(full && replay.is_none());
        let (full, idle) = recent.drain(&mut script, &stats.flows, 1);
        assert!(!full && idle.is_none());
        assert_eq!(stats.flow_counts(), [0, 0, 2, 2, 0, 0, 0]);
        assert!(stats.recent_flows()[0].established.is_none());
    }

    #[test]
    fn udp_requires_opt_in_and_an_older_object_still_delivers_exec() {
        for scope in [None, Some(false), Some(true)] {
            let s = match scope {
                Some(enabled) => sensor().with_udp(move || enabled, |_| panic!("no UDP object")),
                None => sensor(),
            };
            let (sink, stop) = (Sink::default(), StopSignal::new());
            let mut script = Script::new([record(70)]);
            script.stop_on_wait = Some(&stop);
            run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
            assert_eq!(sink.kinds(), [EventKind::ProcessExec]);
            let stats = s.counters.udp();
            assert_eq!(stats.attached, 0);
            assert_eq!(stats.failed != 0, scope == Some(true));
        }
    }

    #[test]
    fn flow_pressure_never_enters_the_event_stream_or_its_loss_counts() {
        for stopping in [false, true] {
            let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
            let mut script = Script::new([
                record(70),
                connect(70).to_bytes().to_vec(),
                exit().to_bytes().to_vec(),
            ]);
            let n = 3 * flows::BATCH + 1;
            script.flows = Some(vec![vec![]; n].into());
            script.stop_on_wait = Some(&stop);
            if stopping {
                stop.request();
            }
            let counters = run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
            assert_eq!(
                sink.kinds(),
                [
                    EventKind::ProcessExec,
                    EventKind::NetConnect,
                    EventKind::ProcessExit,
                ]
            );
            let status = counters.status(s.name().clone());
            assert_eq!((status.seen, status.sent), (3, 3));
            assert_eq!(s.counters.snapshot().malformed, 0);
            assert_eq!(s.counters.connect().accepted, 1);
            let rejected = u64::try_from(n).unwrap();
            assert_eq!(s.counters.flow_counts(), [0, 0, 0, 0, 0, 0, rejected]);
        }
    }

    fn tcp_accept() -> TcpRecord {
        use syte_sensor_linux_ebpf::connect::AF_INET6;
        use syte_sensor_linux_ebpf::tcp::{ACCEPT, Endpoints};
        TcpRecord {
            abi: TCP_ABI,
            phase: ACCEPT,
            origin: ACCEPT,
            lifetime: 1 << 16,
            at_ns: 21_000_000,
            started_ns: 21_000_000,
            start_boottime_ns: 12_300_000,
            tgid: 70,
            cgroup: 6,
            endpoints: Endpoints {
                family: AF_INET6,
                protocol: 6,
                state: 1,
                netns: 9,
                local: std::net::Ipv4Addr::new(192, 0, 2, 12)
                    .to_ipv6_mapped()
                    .octets(),
                local_port: 8080,
                remote: std::net::Ipv4Addr::new(192, 0, 2, 15)
                    .to_ipv6_mapped()
                    .octets(),
                remote_port: 50_000,
                ..Endpoints::default()
            },
            ..TcpRecord::default()
        }
    }

    #[test]
    fn common_sink_preserves_socket_and_actor_without_duplicate_connects() {
        use syte_common::{ByteSource, NetActor, NetPhase, SocketKey};
        use syte_sensor_linux_ebpf::tcp::{ATTEMPT, BYTES, CLOSED, ESTABLISHED};

        let mut established = tcp_accept();
        let ep = established.endpoints;
        let legacy = ConnectRecord {
            family: ep.family,
            remote_port: ep.remote_port,
            remote_addr: ep.remote,
            ktime_boot_ns: established.started_ns,
            start_boottime_ns: established.start_boottime_ns,
            ..connect(established.tgid)
        };
        let attempt =
            TcpRecord::attempt(&legacy, ep.netns, established.lifetime, established.cgroup);
        established.origin = ATTEMPT;
        established.phase = ESTABLISHED;
        established.at_ns += 10;
        established.flags = BYTES;
        let mut close = established;
        close.at_ns += 30;
        close.phase = CLOSED;
        close.endpoints.state = 7;
        close.errno = 104;
        close.received = 31;
        for accounting in [false, true] {
            let (sink, stop) = (Sink::default(), StopSignal::new());
            let (tx, rx) = std::sync::mpsc::sync_channel(3);
            let s = sensor().with_network(
                NetworkOptions {
                    accounting,
                    ..NetworkOptions::default()
                },
                tx,
            );
            assert!(s.udp.is_none());
            let mut script = Script::new([legacy.to_bytes().to_vec()]);
            script.tcp = Some(
                [attempt, established, close]
                    .map(|r| r.to_bytes().to_vec())
                    .into(),
            );
            script.stop_on_wait = Some(&stop);
            run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
            assert_eq!(sink.kinds(), [EventKind::NetConnect]);
            let facts: Vec<_> = rx.try_iter().collect();
            assert_eq!(facts.len(), 3);
            assert!(facts.iter().all(|f| f.valid()
                && f.wall.as_unix_nanos() > 0
                && f.process == Some(ProcessKey::new(70, 10_000_000))
                && f.cgroup == Some(6)
                && f.socket
                    == Some(SocketKey {
                        netns: 9,
                        lifetime: 1 << 16
                    })
                && f.started == Some(facts[0].at)
                && f.ifindex.is_none()));
            assert_eq!(facts[0].actor, NetActor::Caller);
            assert_eq!(facts[0].phase, NetPhase::Attempt);
            let events = sink.0.lock().unwrap();
            let matches = |e: &SensorEvent| {
                e.ts_mono_ns == facts[0].at
                    && e.proc.as_ref().map(|p| p.key) == facts[0].process
                    && e.payload == EventPayload::NetConnect(facts[0].connection.clone())
            };
            assert!(matches(&events[0]));
            // A second clock read, even one nanosecond later with identical
            // caller and peer, is not the same citation.
            let later = ConnectRecord {
                ktime_boot_ns: legacy.ktime_boot_ns + 1,
                ..legacy
            };
            let other = crate::connect::convert(&later.to_bytes())
                .unwrap()
                .into_event(events[0].ts_wall);
            assert!(!matches(&other));
            assert!(facts[0].traffic.is_none());
            assert_eq!(facts[1].actor, NetActor::Originator);
            assert_eq!(facts[1].phase, NetPhase::Established);
            assert_eq!(facts[2].phase, NetPhase::Closed);
            assert_eq!(facts[2].actor, NetActor::Originator);
            assert_eq!(facts[2].errno, Some(104));
            assert_eq!(facts[2].at.as_nanos() - facts[0].at.as_nanos(), 40);
            if accounting {
                assert_eq!(facts[1].traffic.unwrap().received, Some(0));
                let t = facts[2].traffic.unwrap();
                assert_eq!(t.source, ByteSource::SocketCounter);
                assert_eq!((t.sent, t.received), (Some(0), Some(31)));
                assert_eq!((t.sent_packets, t.received_packets), (None, None));
            } else {
                assert!(facts.iter().all(|f| f.traffic.is_none()));
            }
        }
    }

    #[test]
    fn an_accounting_opt_out_stops_the_programs_and_only_the_counters() {
        use syte_common::NetPhase;
        use syte_sensor_linux_ebpf::tcp::{BYTES, CLOSED, TRANSFER};

        let accept = tcp_accept();
        let mut transfer = accept;
        transfer.phase = TRANSFER;
        transfer.at_ns += 10;
        transfer.flags = BYTES;
        transfer.sent = 7;
        let mut close = transfer;
        close.phase = CLOSED;
        close.at_ns += 10;
        close.endpoints.state = 7;
        let queue = || {
            Some(
                [accept, transfer, close]
                    .map(|r| r.to_bytes().to_vec())
                    .into(),
            )
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        let options = NetworkOptions {
            accounting: true,
            ..NetworkOptions::default()
        };
        let s = sensor().with_network(options, tx);
        let mut script = Script::new([]);
        script.tcp = queue();
        let ready = s.attach(&mut script).unwrap();
        assert!(s.counters.tcp_status().send_sample);
        assert!(!s.drain_tcp(&mut script, tcp::BATCH));
        let measured: Vec<_> = rx.try_iter().filter(|f| f.traffic.is_some()).collect();
        assert_eq!(measured.len(), 2);
        assert_eq!(script.tcp_narrowed, 0);

        s.counters.disable_accounting();
        for (calls, attached) in [(1, true), (2, false), (2, false)] {
            // Records from before the programs stopped carry counters.
            script.tcp = queue();
            assert!(!s.drain_tcp(&mut script, tcp::BATCH));
            let facts: Vec<_> = rx.try_iter().collect();
            let phases: Vec<_> = facts.iter().map(|f| f.phase).collect();
            assert_eq!(phases, [NetPhase::Accept, NetPhase::Closed]);
            assert!(facts.iter().all(|f| f.traffic.is_none()));
            assert_eq!(script.tcp_narrowed, calls, "retried until it worked");
            let status = s.counters.tcp_status();
            assert!(status.state && status.listen && status.accept);
            assert_eq!(
                (status.send_sample, status.recv_sample),
                (attached, attached)
            );
            assert_eq!((status.malformed, status.detach_failed), (0, 0));
        }
        drop(ready);
    }

    #[test]
    fn revoked_common_stream_never_attaches_or_delivers_queued_events() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let s = sensor().with_network(
            NetworkOptions {
                udp: true,
                events: true,
                accounting: true,
            },
            tx,
        );
        assert!(s.udp.is_some());
        let bytes = tcp_accept().to_bytes().to_vec();
        let mut script = Script::new([bytes.clone(), record(70)]);
        script.tcp = Some([bytes].into());
        let (sink, stop) = (Sink::default(), StopSignal::new());
        script.stop_on_wait = Some(&stop);
        s.counters.disable_network();
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(script.tcp_attaches, 0);
        assert!(s.counters.tcp_status().revoked);
        assert!(s.counters.udp().revoked);
        assert_eq!(s.counters.udp().failed, 0);
        assert_eq!(sink.kinds(), [EventKind::ProcessExec]);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn tcp_opt_in_preserves_reservation_order_and_does_not_assign_close_to_a_task() {
        use syte_sensor_linux_ebpf::tcp::{BYTES, CLOSED, LISTEN};
        let (sink, stop) = (Sink::default(), StopSignal::new());
        let (tx, rx) = std::sync::mpsc::sync_channel(3);
        let s = sensor().with_tcp(
            tcp::TcpOptions {
                accounting: true,
                events: true,
            },
            tx,
            Some,
        );
        let accept = tcp_accept();
        let mut listen = accept;
        listen.lifetime += 1;
        listen.phase = LISTEN;
        listen.origin = LISTEN;
        listen.endpoints.state = 10;
        listen.endpoints.local = [0; 16];
        listen.endpoints.remote = [0; 16];
        listen.endpoints.remote_port = 0;
        let mut close = accept;
        close.phase = CLOSED;
        close.endpoints.state = 7;
        close.at_ns += 10;
        close.flags = BYTES;
        close.received = 42;
        let [l, a, c] = [listen, accept, close].map(|r| r.to_bytes().to_vec());
        let mut script = Script::new([
            record(70),
            l.clone(),
            a.clone(),
            connect(70).to_bytes().to_vec(),
            c.clone(),
            exit().to_bytes().to_vec(),
        ]);
        script.tcp = Some([l, a, c].into());
        script.stop_on_wait = Some(&stop);
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(script.tcp_attaches, 1);
        assert_eq!(
            sink.kinds(),
            [
                EventKind::ProcessExec,
                EventKind::NetListen,
                EventKind::NetAccept,
                EventKind::NetConnect,
                EventKind::NetClose,
                EventKind::ProcessExit
            ]
        );
        let events = sink.0.lock().unwrap();
        assert!(events[4].proc.is_none());
        let facts: Vec<_> = rx.try_iter().collect();
        assert_eq!(facts.len(), 3);
        for (event, raw) in events[1..=2].iter().zip(&facts[..2]) {
            let fact = raw.clone().into_network().unwrap();
            assert_eq!(event.ts_mono_ns, fact.at);
            assert_eq!(event.proc.as_ref().map(|p| p.key), fact.process);
            let payload = match fact.phase {
                syte_common::NetPhase::Listen => EventPayload::NetListen(fact.connection),
                syte_common::NetPhase::Accept => EventPayload::NetAccept(fact.connection),
                _ => panic!("unexpected TCP start"),
            };
            assert_eq!(event.payload, payload);
        }
        assert_eq!(
            facts[0].connection.local,
            Some("[::]:8080".parse().unwrap())
        );
        assert_eq!(facts[0].connection.remote, None);
        assert_eq!(facts[0].connection.direction, None);
        assert_eq!(
            facts[1].connection.local,
            Some("192.0.2.12:8080".parse().unwrap())
        );
        assert_eq!(
            facts[1].connection.remote,
            Some("192.0.2.15:50000".parse().unwrap())
        );
        assert_eq!(
            facts[1].connection.direction,
            Some(syte_common::Direction::Inbound)
        );
        assert_eq!(facts[1].process, ProcessKey::new(70, 10_000_000));
        assert_eq!((facts[1].netns, facts[1].cgroup), (9, Some(6)));
        assert!(facts[1].caller() && !facts[2].caller());
        assert_eq!(facts[1].bytes, None);
        assert_eq!(facts[2].bytes, Some((0, 42)));
        assert_eq!(facts[2].elapsed_ns(), Some(10));
        assert_eq!(facts[2].lifetime, facts[1].lifetime);
        assert_eq!(s.counters.tcp_status().delivered, 3);
        assert!(!s.counters.tcp_status().state);
    }

    #[test]
    fn tcp_inactive_or_older_object_never_disables_the_legacy_path() {
        for enable in [false, true] {
            let (sink, stop) = (Sink::default(), StopSignal::new());
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let s = if enable {
                sensor().with_tcp(tcp::TcpOptions::default(), tx, Some)
            } else {
                sensor()
            };
            let mut script = Script::new([connect(70).to_bytes().to_vec()]);
            script.stop_on_wait = Some(&stop);
            run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
            assert_eq!(script.tcp_attaches, usize::from(enable));
            assert_eq!(s.counters.tcp_status().attach_failed, u64::from(enable));
            assert_eq!(sink.kinds(), [EventKind::NetConnect]);
            assert_eq!(s.counters.connect().accepted, 1);
            assert!(rx.try_recv().is_err());
        }
    }

    #[test]
    fn tcp_drain_has_a_separate_quota_even_on_refusal_and_revocation() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let s = sensor().with_tcp(
            tcp::TcpOptions {
                events: true,
                accounting: false,
            },
            tx,
            Some,
        );
        let raw = tcp_accept().to_bytes().to_vec();
        let mut script = Script::new([]);
        let mut inputs = VecDeque::from(vec![raw.clone(); tcp::BATCH + 1]);
        inputs.push_front(vec![]);
        script.tcp = Some(inputs);
        s.start_tcp(&mut script);
        let pending = s.tcp_event(&raw).unwrap();
        assert!(s.drain_tcp(&mut script, tcp::BATCH));
        let stats = s.counters.tcp_status();
        assert!(stats.state && stats.listen && stats.accept && !stats.send_sample);
        assert_eq!(stats.malformed, 1);
        assert_eq!(stats.sink_refused, u64::try_from(tcp::BATCH - 2).unwrap());
        assert_eq!(script.tcp.as_ref().unwrap().len(), 2);
        assert_eq!(rx.try_iter().count(), 1);
        s.counters.disable_tcp();
        assert!(!s.drain_tcp(&mut script, tcp::BATCH));
        assert!(pending.event(&Clock::now()).is_none());
        assert!(rx.try_recv().is_err());
        assert!(s.counters.tcp_status().revoked);
        assert!(!s.counters.tcp_status().state);
        assert_eq!(s.counters.flow_counts(), [0; 7]);
    }

    #[test]
    fn optional_hooks_fail_independently_and_never_cost_exec() {
        for failures in [
            vec![],
            vec![Hook::Fork],
            vec![Hook::Exit],
            vec![Hook::Connect],
            vec![Hook::Fork, Hook::Exit, Hook::Connect],
        ] {
            let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
            let counters = s.counters();
            let reports = Arc::new(Mutex::new(Vec::new()));
            let capture = Arc::clone(&reports);
            let s = s.on_attach(move |report| {
                assert_eq!(counters.snapshot().attached, 1);
                let c = counters.lifecycle();
                assert_eq!(c.fork.attached, u64::from(report.fork.is_ok()));
                assert_eq!(c.exit.attached, u64::from(report.exit.is_ok()));
                let connect = counters.connect().attached;
                assert_eq!(connect, u64::from(report.connect.is_ok()));
                capture.lock().unwrap().push(report);
            });
            let mut script = Script::new([record(1)]);
            script.stop_on_wait = Some(&stop);
            script.attach_failed = failures;
            run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
            assert_eq!(
                script.attempted,
                [Hook::Exec, Hook::Fork, Hook::Exit, Hook::Connect]
            );
            assert_eq!(sink.pids(), [1]);
            assert_eq!(script.waits.len(), 1);
            let reports = reports.lock().unwrap();
            assert_eq!(reports.len(), 1);
            let c = s.counters.lifecycle();
            assert_eq!(s.counters.snapshot().attached, 0);
            let connect = s.counters.connect();
            assert_eq!((c.fork.attached, c.exit.attached), (0, 0));
            assert_eq!(connect.attached, 0);
            for (hook, result, attach_failed) in [
                (Hook::Fork, &reports[0].fork, c.fork.attach_failed),
                (Hook::Exit, &reports[0].exit, c.exit.attach_failed),
                (Hook::Connect, &reports[0].connect, connect.attach_failed),
            ] {
                let missing = script.attach_failed.contains(&hook);
                assert_eq!(attach_failed, u64::from(missing));
                assert_eq!(result.is_err(), missing);
                assert_eq!(script.detaches.contains(&hook), !missing);
            }
            assert!(script.detached);
        }
    }

    #[test]
    fn a_failed_exec_never_announces_readiness() {
        let (sink, stop) = (Sink::default(), StopSignal::new());
        let s = sensor().on_attach(|_| panic!("no coverage"));
        let mut script = Script::new([record(1)]);
        script.stop_on_wait = Some(&stop);
        script.attach_failed.push(Hook::Exec);
        let counters = SensorCounters::new();
        let ctx = SensorContext::new(&sink, &counters, &stop);
        let result = s.read(&ctx, &mut script, SHUTDOWN_MAX);
        assert_eq!(result, Err(failed("Exec unavailable")));
        assert_eq!(script.attempted, [Hook::Exec]);
        assert!(script.waits.is_empty());
        assert_eq!(s.counters.snapshot().attached, 0);
    }

    #[test]
    fn one_ring_order_survives_enrichment_and_a_second_drain() {
        let (tree, rec) = enrichable();
        let (sink, stop, mut s) = (Sink::default(), StopSignal::new(), sensor());
        s.proc_root = tree.root.clone();
        let mut script = Script::new([fork().to_bytes().to_vec(), rec.clone()]);
        script
            .records
            .extend([None, Some(rec), Some(exit().to_bytes().to_vec())]);
        script.stop_on_wait = Some(&stop);
        script.sink = Some(&sink);
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(script.emitted_at_wait, [4]);
        assert_eq!(sink.pids(), [10, 70, 70, 70]);
        assert_eq!(exe_of(&sink, 1), None);
        assert_eq!(requested_path_of(&sink, 1), Some(PathText::from("./tool")));
        assert!(exe_of(&sink, 2).is_some());
        assert_eq!(requested_path_of(&sink, 2), None);
        let events = sink.0.lock().unwrap();
        assert_eq!(events[0].kind(), EventKind::ProcessFork);
        assert_eq!(events[1].kind(), EventKind::ProcessExec);
        assert_eq!(events[2].kind(), EventKind::ProcessExec);
        assert_eq!(events[3].kind(), EventKind::ProcessExit);
        let c = s.counters.snapshot();
        assert_eq!((c.enriched, c.superseded, c.busy), (2, 1, 0));
    }

    #[test]
    fn shutdown_keeps_the_death_window_but_not_a_reused_pid() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        let death = exit();
        let racer = LifecycleRecord { pid: 71, ..death };
        let reuse = LifecycleRecord {
            start_boottime_ns: death.start_boottime_ns + 1,
            ..death
        };
        let mut script = Script::new([death.to_bytes().to_vec()]);
        script.records.extend([
            None,
            None,
            Some(racer.to_bytes().to_vec()),
            Some(record(3)),
            Some(reuse.to_bytes().to_vec()),
        ]);
        script.stop_on_wait = Some(&stop);
        script.sink = Some(&sink);
        let counters = run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(script.emitted_at_wait, [1]);
        assert_eq!(sink.pids(), [70, 3, 70]);
        let status = counters.status(s.name().clone());
        assert_eq!((status.seen, status.sent, status.filtered), (4, 3, 1));
        let c = s.counters.lifecycle();
        assert_eq!((c.exit.accepted, c.duplicate, c.status_unknown), (2, 1, 2));
    }

    #[test]
    fn lifecycle_rejections_and_kernel_losses_are_separate_from_exec() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        let mut bad_fork = fork().to_bytes().to_vec();
        bad_fork.truncate(8);
        let mut bad_exit = exit();
        bad_exit.abi += 1;
        let mut unknown = exit();
        unknown.flags = life::START;
        let mut thread = exit();
        thread.live = 1;
        let mut no_key = fork();
        no_key.child_tgid = 0;
        let mut script = Script::new([
            bad_fork,
            bad_exit.to_bytes().to_vec(),
            LIFECYCLE_ABI.to_ne_bytes().to_vec(),
            unknown.to_bytes().to_vec(),
            thread.to_bytes().to_vec(),
            no_key.to_bytes().to_vec(),
            fork().to_bytes().to_vec(),
            record(4),
        ]);
        script.stop_on_wait = Some(&stop);
        let counters = run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(sink.pids(), [10, 4]);
        let status = counters.status(s.name().clone());
        assert_eq!((status.seen, status.sent, status.filtered), (8, 2, 1));
        let exec = s.counters.snapshot();
        assert_eq!((exec.malformed, exec.no_key, exec.ring_lost), (0, 0, 3));
        let c = s.counters.lifecycle();
        assert_eq!(
            (c.fork.malformed, c.exit.malformed, c.unknown_kind),
            (1, 1, 1)
        );
        assert_eq!((c.fork.no_key, c.last_thread_unknown), (1, 1));
        assert_eq!((c.fork.ring_lost, c.exit.ring_lost), (10, 11));
        assert_eq!((c.fork.threads, c.exit.threads), (12, 14));
        script.failed_index = Some(counts::FORK_OUTPUT);
        s.store_drops(&script);
        let after = s.counters.lifecycle();
        assert_eq!(after.count_read_failed, 1);
        assert_eq!((after.fork, after.exit), (c.fork, c.exit));
    }

    #[test]
    fn rejected_records_bound_both_drains_and_do_not_hide_the_next_exec() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        let cut = LIFECYCLE_ABI.to_ne_bytes().to_vec();
        let mut script = Script::new(std::iter::repeat_n(cut.clone(), BATCH));
        script.records.push_back(Some(record(1)));
        script.stop_on_wait = Some(&stop);
        script.sink = Some(&sink);
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(sink.pids(), [1]);
        assert_eq!(script.emitted_at_wait, [1]);
        let mut script = Script::new([cut.clone(), cut, record(2)]);
        script.detach_ok = false;
        let counters = run(&s, &sink, &stop, &mut script, 2);
        assert_eq!(
            script.detaches,
            [Hook::Connect, Hook::Fork, Hook::Exit, Hook::Exec]
        );
        assert_eq!(counters.status(s.name().clone()).seen, 2);
        assert_eq!(script.records.len(), 1);
        assert_eq!(s.counters.snapshot().backlog_unknown, 1);
        let c = s.counters.lifecycle();
        assert_eq!((c.fork.detach_failed, c.exit.detach_failed), (1, 1));
    }

    #[test]
    fn a_full_sink_drops_one_fork_and_keeps_reading_in_order() {
        let (sink, stop, s) = (FullOnce::default(), StopSignal::new(), sensor());
        let mut script = Script::new([fork().to_bytes().to_vec(), record(70)]);
        script
            .records
            .extend([None, Some(exit().to_bytes().to_vec())]);
        script.stop_on_wait = Some(&stop);
        script.sink = Some(&sink.kept);
        let counters = run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(script.emitted_at_wait, [2]);
        let events = sink.kept.0.lock().unwrap();
        assert_eq!(events[0].kind(), EventKind::ProcessExec);
        assert_eq!(events[1].kind(), EventKind::ProcessExit);
        let status = counters.status(s.name().clone());
        assert_eq!((status.seen, status.sent, status.dropped), (3, 2, 1));
        let c = s.counters.lifecycle();
        assert_eq!((c.fork.accepted, c.exit.accepted), (1, 1));
    }

    #[test]
    fn a_dropped_first_death_still_filters_a_racer_during_shutdown() {
        let (sink, stop, s) = (FullOnce::default(), StopSignal::new(), sensor());
        let racer = LifecycleRecord { pid: 71, ..exit() };
        let mut script = Script::new([exit().to_bytes().to_vec()]);
        script
            .records
            .extend([None, None, Some(racer.to_bytes().to_vec()), Some(record(3))]);
        script.stop_on_wait = Some(&stop);
        let counters = run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(script.waits.len(), 1);
        assert_eq!(sink.kept.pids(), [3]);
        let status = counters.status(s.name().clone());
        assert_eq!((status.seen, status.sent, status.dropped), (3, 1, 1));
        assert_eq!(status.filtered, 1);
        let c = s.counters.lifecycle();
        assert_eq!((c.exit.accepted, c.duplicate), (1, 1));
    }

    #[test]
    fn a_closed_sink_counts_the_lookahead_batch_and_shutdown_drain() {
        struct Closed;
        impl EventSink for Closed {
            fn try_send(&self, _: SensorEvent) -> Result<(), SendError> {
                Err(SendError::Closed)
            }
        }
        let (stop, s) = (StopSignal::new(), sensor());
        let mut script = Script::new([fork().to_bytes().to_vec()]);
        script.records.extend([
            None,
            Some(record(70)),
            None,
            Some(exit().to_bytes().to_vec()),
        ]);
        script.stop_on_wait = Some(&stop);
        let counters = SensorCounters::new();
        let ctx = SensorContext::new(&Closed, &counters, &stop);
        assert_eq!(s.read(&ctx, &mut script, SHUTDOWN_MAX), Ok(()));
        let status = counters.status(s.name().clone());
        assert_eq!((status.seen, status.sent, status.dropped), (3, 0, 3));
        assert!(script.waits.is_empty());
        assert!(script.detached);
        let mut records = vec![Record::Exec(pending(70))];
        let (open, scopes) = ExecSensor::send(&ctx, &mut records);
        assert!(!open);
        assert!(scopes.iter().all(Option::is_none));
    }

    #[test]
    fn a_legacy_exec_during_shutdown_is_still_fatal() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        stop.request();
        let mut script = Script::new([fork().to_bytes().to_vec(), v1_record()]);
        let counters = SensorCounters::new();
        let ctx = SensorContext::new(&sink, &counters, &stop);
        let result = s.read(&ctx, &mut script, SHUTDOWN_MAX);
        assert_eq!(result, Err(failed(&version_mismatch(1))));
        assert_eq!(sink.pids(), [10]);
        assert_eq!(s.counters.snapshot().backlog_unknown, 1);
    }

    #[test]
    fn an_event_is_emitted_before_the_reader_waits() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        let mut script = Script::new([record(1)]);
        script.stop_on_wait = Some(&stop);
        script.sink = Some(&sink);
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        // The one record was out before the first wait: nothing held back.
        assert_eq!(script.emitted_at_wait, [1]);
        assert_eq!(sink.pids(), [1]);
        assert!(script.waits.iter().all(|w| *w <= STOP_POLL && !w.is_zero()));
        let c = s.counters.snapshot();
        assert_eq!(
            (c.unverifiable, c.backlog_unknown, c.detach_failed),
            (1, 0, 0)
        );
        assert_eq!((c.ring_lost, c.assembly_lost), (3, 4));
    }

    #[test]
    fn a_broken_ring_ends_the_run_with_a_failure_after_shutdown() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        let mut script = Script::new([record(1)]);
        script.wait_error = Some("ring buffer descriptor unusable".into());
        let counters = SensorCounters::new();
        let ctx = SensorContext::new(&sink, &counters, &stop);
        let result = s.read(&ctx, &mut script, SHUTDOWN_MAX);
        assert_eq!(result, Err(failed("ring buffer descriptor unusable")));
        // One wait, no spin; the program was detached and the event out.
        assert_eq!(script.waits.len(), 1);
        assert!(script.detached);
        assert_eq!(sink.pids(), [1]);
    }

    #[test]
    fn poll_error_flags_are_permanent() {
        assert_eq!(wait_result(PollFlags::IN), Ok(()));
        assert_eq!(wait_result(PollFlags::empty()), Ok(()));
        for broken in [
            PollFlags::ERR,
            PollFlags::HUP,
            PollFlags::NVAL,
            PollFlags::IN | PollFlags::HUP,
        ] {
            assert!(wait_result(broken).is_err(), "{broken:?}");
        }
    }

    /// A version-1 record (192-byte header, no name or arguments).
    fn v1_record() -> Vec<u8> {
        let mut b = vec![0u8; 192];
        b[..4].copy_from_slice(&1u32.to_ne_bytes());
        b
    }

    #[test]
    fn a_record_of_an_earlier_layout_stops_the_sensor() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        let mut script = Script::new([record(1), v1_record(), v1_record()]);
        let counters = SensorCounters::new();
        let ctx = SensorContext::new(&sink, &counters, &stop);
        let result = s.read(&ctx, &mut script, SHUTDOWN_MAX);
        assert_eq!(
            result,
            Err(failed(
                "exec program and reader do not match: record layout version 1, \
                 this reader needs version 2"
            ))
        );
        // The record before it is emitted; the reader detached and stopped
        // without counting the foreign record as malformed.
        assert_eq!(sink.pids(), [1]);
        assert!(script.detached);
        assert_eq!(s.counters.snapshot().malformed, 0);
    }

    #[test]
    fn a_layout_mismatch_never_decodes_the_tail_even_during_shutdown() {
        for stopping in [false, true] {
            let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
            if stopping {
                stop.request();
            }
            let mut script = Script::new([record(1), v1_record(), record(2)]);
            let counters = SensorCounters::new();
            let ctx = SensorContext::new(&sink, &counters, &stop);
            let result = s.read(&ctx, &mut script, SHUTDOWN_MAX);
            assert_eq!(result, Err(failed(&version_mismatch(1))));
            assert_eq!(
                script.detaches,
                [Hook::Connect, Hook::Fork, Hook::Exit, Hook::Exec]
            );
            assert!(script.waits.is_empty());
            assert_eq!(script.records.len(), 1);
            assert_eq!(sink.pids(), [1]);
            let status = counters.status(s.name().clone());
            assert_eq!((status.seen, status.sent), (2, 1));
            let c = s.counters.snapshot();
            assert_eq!((c.attached, c.backlog_unknown), (0, 1));
            assert_eq!((c.ring_lost, c.assembly_lost), (3, 4));
            let life = s.counters.lifecycle();
            assert_eq!((life.fork.ring_lost, life.exit.ring_lost), (10, 11));
        }
    }

    #[test]
    fn ordinary_malformed_records_do_not_stop_the_sensor() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        let mut v2_tag = record(9);
        v2_tag.truncate(10);
        let mut script = Script::new([vec![7; 300], v2_tag, vec![1, 0, 0], record(3)]);
        script.stop_on_wait = Some(&stop);
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(sink.pids(), [3]);
        assert_eq!(s.counters.snapshot().malformed, 3);
    }

    #[test]
    fn layout_messages_name_both_sides() {
        assert_eq!(
            layout_mismatch(12_736, 12_744),
            "exec program and reader do not match: the object's largest record is 12736 \
             bytes, record layout version 2 needs 12744"
        );
    }

    #[test]
    fn refused_records_are_counted_apart() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        let no_key = ExecHeader {
            abi: EXEC_ABI,
            tgid: 2,
            ..ExecHeader::default()
        };
        let mut script = Script::new([vec![1, 2, 3], no_key.to_bytes().to_vec(), record(3)]);
        script.stop_on_wait = Some(&stop);
        let counters = run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        let c = s.counters.snapshot();
        assert_eq!((c.malformed, c.no_key), (1, 1));
        let status = counters.status(Ident::new("process").unwrap());
        assert_eq!((status.seen, status.sent), (3, 1));
    }

    #[test]
    fn shutdown_detaches_then_drains_what_is_left() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        stop.request();
        let mut script = Script::new([record(1), record(2)]);
        script.endless = true;
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert!(script.detached);
        assert_eq!(sink.pids(), [1, 2]);
        assert_eq!(s.counters.snapshot().backlog_unknown, 0);
    }

    #[test]
    fn a_failed_detach_or_a_full_drain_leaves_an_unknown_backlog() {
        let (sink, stop, s) = (Sink::default(), StopSignal::new(), sensor());
        stop.request();
        let mut script = Script::new([record(1)]);
        script.endless = true;
        script.detach_ok = false;
        run(&s, &sink, &stop, &mut script, 10);
        // Bounded: at most the shutdown maximum was read.
        assert_eq!(sink.pids().len(), 10);
        let c = s.counters.snapshot();
        assert_eq!((c.detach_failed, c.backlog_unknown), (1, 1));
    }

    fn pending(pid: u32) -> Pending {
        Pending {
            facts: convert(&record(pid)).unwrap(),
            enrichment: Some(Enrichment {
                exe: PathText::from("/bin/x"),
                fileless: None,
            }),
        }
    }

    #[test]
    fn a_later_exec_of_the_same_key_removes_the_enrichment() {
        let mut waiting = [pending(1), pending(2)];
        let later = [
            ProcessKey::new(2, 10_000_000),
            ProcessKey::new(3, 10_000_000),
        ];
        assert_eq!(supersede(&mut waiting, &later), 1);
        assert!(waiting[0].enrichment.is_some());
        assert!(waiting[1].enrichment.is_none());
        // The same pid with another start is another process.
        let mut waiting = [pending(1)];
        assert_eq!(supersede(&mut waiting, &[ProcessKey::new(1, 20)]), 0);
    }

    #[test]
    fn enrichment_fills_only_the_exe_path() {
        let p = pending(1);
        let out = apply(p.facts.clone(), p.enrichment);
        assert_eq!(out.snapshot.exe, Some(PathText::from("/bin/x")));
        assert_eq!(out.exec.cwd, None);
        assert_eq!(out.key, p.facts.key);
        let bare = ExecFacts {
            key: ProcessKey::new(1, 1),
            boot_ns: 1,
            snapshot: ProcessSnapshot {
                exe_id: Some(FileId::new(1, 2)),
                ..ProcessSnapshot::default()
            },
            exec: Exec {
                argv: Argv::from_args(["x"]),
                requested_path: None,
                cwd: None,
                env: None,
                stdio: None,
                fileless: None,
                caps: None,
            },
            stdio_state: StdioState::NotInspected,
            filename: None,
            exe_nlink: None,
            exe_id_unverified: false,
        };
        let bare = apply(bare, None);
        assert_eq!((bare.snapshot.exe, bare.exec.cwd), (None, None));
    }

    /// A fake proc tree with process 70 (tick 5) running `<root>/bin/tool`,
    /// and a record for it whose exe id matches, so enrichment succeeds.
    fn enrichable() -> (crate::procfs::fixture::ProcTree, Vec<u8>) {
        use std::os::unix::fs::MetadataExt;
        let tree = crate::procfs::fixture::ProcTree::new();
        let dir = tree.process(70, 1, 5);
        let tool = tree.root.join("bin/tool");
        tree.link(&dir, "exe", &tool);
        let meta = std::fs::metadata(&tool).unwrap();
        let (dev, ino) = (meta.dev(), meta.ino());
        let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000);
        let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
        let filename = b"./tool";
        let h = ExecHeader {
            abi: EXEC_ABI,
            flags: flags::START | flags::EXE | flags::FILENAME,
            filename_len: u16::try_from(filename.len()).unwrap(),
            start_boottime_ns: 50_000_000,
            tgid: 70,
            exe_dev: u32::try_from((major << 20) | minor).unwrap(),
            exe_ino: ino,
            exe_nlink: 1,
            // The record's filesystem type, whatever the test directory is:
            // one whose superblock device is st_dev.
            exe_magic: 0xEF53,
            ..ExecHeader::default()
        };
        let mut record = h.to_bytes().to_vec();
        record.extend_from_slice(filename);
        (tree, record)
    }

    fn requested_path_of(sink: &Sink, i: usize) -> Option<PathText> {
        let events = sink.0.lock().unwrap();
        let EventPayload::ProcessExec(exec) = &events[i].payload else {
            unreachable!();
        };
        exec.requested_path.clone()
    }

    fn exe_of(sink: &Sink, i: usize) -> Option<PathText> {
        let events = sink.0.lock().unwrap();
        events[i].proc.as_ref()?.snapshot.as_ref()?.exe.clone()
    }

    #[test]
    fn an_exited_process_keeps_only_the_requested_path() {
        let (tree, rec) = enrichable();
        let (sink, stop, mut s) = (Sink::default(), StopSignal::new(), sensor());
        s.proc_root = tree.root.clone();
        drop(tree);
        let mut script = Script::new([rec, exit().to_bytes().to_vec()]);
        script.stop_on_wait = Some(&stop);
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(s.counters.snapshot().gone, 1);
        assert_eq!(exe_of(&sink, 0), None);
        assert_eq!(requested_path_of(&sink, 0), Some(PathText::from("./tool")));
    }

    #[test]
    fn an_idle_ring_lets_a_record_keep_its_exe_path() {
        let (tree, rec) = enrichable();
        let (sink, stop) = (Sink::default(), StopSignal::new());
        let mut s = sensor();
        s.proc_root = tree.root.clone();
        let mut script = Script::new([rec]);
        script.stop_on_wait = Some(&stop);
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert!(exe_of(&sink, 0).is_some());
        assert_eq!(s.counters.snapshot().enriched, 1);
    }

    #[test]
    fn a_re_exec_beyond_the_batch_strips_the_path_but_keeps_the_event() {
        let (tree, rec) = enrichable();
        let (sink, stop) = (Sink::default(), StopSignal::new());
        let mut s = sensor();
        s.proc_root = tree.root.clone();
        // Pass 1 reads the record alone and enriches it; pass 2 finds a
        // full batch of others, and the same key again only after it.
        let mut script = Script::new([rec.clone()]);
        script.records.push_back(None);
        script
            .records
            .extend((0..BATCH).map(|i| Some(record(1000 + u32::try_from(i).unwrap()))));
        script.records.push_back(Some(rec));
        script.stop_on_wait = Some(&stop);
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        let pids = sink.pids();
        assert_eq!(pids.first(), Some(&70));
        assert_eq!(pids.last(), Some(&70));
        assert_eq!(pids.len(), BATCH + 2);
        // The first exec keeps its kernel facts, not the path.
        assert_eq!(exe_of(&sink, 0), None);
        // The second exec, read when the ring was idle again, keeps it.
        assert!(exe_of(&sink, BATCH + 1).is_some());
        let first = sink.0.lock().unwrap()[0].clone();
        assert_eq!(first.proc.unwrap().key, ProcessKey::new(70, 50_000_000));
        let c = s.counters.snapshot();
        assert_eq!(c.enriched, 2);
        // Pass 1's enrichment, the full batch, none read for the rest.
        assert_eq!(c.busy, 1 + u64::try_from(BATCH).unwrap(), "{c:?}");
    }

    #[test]
    fn stopping_keeps_no_enrichment() {
        let (tree, rec) = enrichable();
        let (sink, stop) = (Sink::default(), StopSignal::new());
        let mut s = sensor();
        s.proc_root = tree.root.clone();
        stop.request();
        let mut script = Script::new([rec]);
        run(&s, &sink, &stop, &mut script, SHUTDOWN_MAX);
        assert_eq!(sink.pids(), [70]);
        assert_eq!(exe_of(&sink, 0), None);
        let c = s.counters.snapshot();
        assert_eq!((c.enriched, c.busy), (0, 1));
    }

    #[test]
    fn the_counters_keep_every_loss_apart() {
        let c = ExecCounters::default();
        ExecCounters::add(&c.malformed, 2);
        ExecCounters::add(&c.no_key, 3);
        c.not_enriched(Skipped::Reused);
        c.not_enriched(Skipped::ExeChanged);
        c.not_enriched(Skipped::VolumeUnverified);
        c.superseded(4);
        c.busy(5);
        let s = c.snapshot();
        assert_eq!(s.busy, 5);
        assert_eq!((s.malformed, s.no_key), (2, 3));
        assert_eq!((s.reused, s.exe_changed, s.superseded), (1, 1, 4));
        assert_eq!((s.volume_unverified, s.gone, s.unverifiable), (1, 0, 0));
    }

    #[test]
    fn wall_time_is_derived_on_the_boot_clock() {
        let clock = Clock {
            boot_ns: None,
            wall_ns: 1_000,
        };
        assert_eq!(clock.wall(5), WallTime::from_unix_nanos(1_000));
        let clock = Clock {
            boot_ns: Some(150),
            wall_ns: 1_000,
        };
        assert_eq!(clock.wall(100), WallTime::from_unix_nanos(950));
        // A real reading: the boot clock is readable and nonzero.
        assert!(Clock::now().boot_ns.is_some_and(|b| b > 0));
    }

    #[test]
    fn the_sensor_reads_the_boot_clock() {
        assert_eq!(EVENT_CLOCK, ClockId::Boottime);
        assert_ne!(EVENT_CLOCK, ClockId::Monotonic);
        // A live reading falls between two boot clock readings. On a host
        // that was never suspended the monotonic clock reads about the
        // same, so only the constant above tells the two apart.
        let boot_ns = |t: Timespec| {
            u64::try_from(t.tv_sec).unwrap() * 1_000_000_000 + u64::try_from(t.tv_nsec).unwrap()
        };
        let before = boot_ns(clock_gettime(ClockId::Boottime));
        let read = Clock::now().boot_ns.unwrap();
        let after = boot_ns(clock_gettime(ClockId::Boottime));
        assert!((before..=after).contains(&read));
    }
}
