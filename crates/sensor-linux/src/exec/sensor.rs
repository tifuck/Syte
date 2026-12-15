//! The live exec sensor (P1.3.1): loads the production exec program,
//! reads its ring buffer and emits `process.exec` events through the
//! pipeline's [`SensorContext`].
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
//! - **Shutdown.** The program is detached first, so no record is added,
//!   then what the ring holds is drained (at most [`SHUTDOWN_MAX`]) and
//!   emitted. A failed detach or a full shutdown drain leaves a backlog
//!   that cannot be counted; [`ExecCountersSnapshot`] says so.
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

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antimalware_common::{
    EventKind, Ident, MessageText, ParseError, ProcessKey, Sensor, SensorContext, SensorError,
    WallTime,
};
use antimalware_sensor_linux_ebpf::exec::{EXEC_ABI, EXEC_RECORD_MAX_SIZE, earlier_version};
use aya::Ebpf;
use aya::maps::{MapData, MapError, PerCpuArray, RingBuf};
use aya::programs::TracePoint;
use aya::programs::trace_point::TracePointLinkId;
use rustix::event::{PollFd, PollFlags, poll};
use rustix::time::{ClockId, Timespec, clock_gettime};

use super::enrich::{Enrichment, Skipped, enrich};
use super::{ExecFacts, Rejected, convert, wall_ns};

/// Most records drained in one pass.
pub const BATCH: usize = 256;

/// Longest wait on the ring buffer: the bound on noticing a stop request.
pub const STOP_POLL: Duration = Duration::from_millis(100);

/// Most records drained after the program is detached at shutdown: more
/// than the 4 MiB ring holds of the smallest records.
pub const SHUTDOWN_MAX: usize = 32_768;

/// How often the program's drop counters are read.
const DROPS_EVERY: Duration = Duration::from_secs(1);

const PROGRAM: &str = "sched_process_exec";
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
    /// Shutdowns where the program could not be detached.
    pub detach_failed: u64,
    /// Shutdowns that left records in the ring uncounted (detach failed,
    /// or the shutdown drain reached [`SHUTDOWN_MAX`]).
    pub backlog_unknown: u64,
    /// 1 while the program is loaded and attached, else 0: the sensor is
    /// producing records only then.
    pub attached: u64,
    /// Events whose exe inode was read but whose `stat(2)` device could
    /// not be proven, so they carry no `exe_id` (and so no exe path).
    pub exe_id_unverified: u64,
}

impl ExecCounters {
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
            attached: get(&self.attached),
            exe_id_unverified: get(&self.exe_id_unverified),
        }
    }

    fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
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

/// The kernel side as the reader sees it: the ring buffer and the program
/// in production, a script in tests.
trait Source {
    /// Copies the next record into `out`; `false` when the ring is empty.
    fn next(&mut self, out: &mut Vec<u8>) -> bool;
    /// Waits until a record may be ready, or `timeout` passed. An error
    /// means the ring cannot be waited on again (a bad or hung-up
    /// descriptor, a failing `poll`); an interrupted wait is no error.
    fn wait(&mut self, timeout: Duration) -> Result<(), String>;
    /// Stops the program adding records; `false` when that failed.
    fn detach(&mut self) -> bool;
    /// The program's drop counters: ring refused, not assembled.
    fn drops(&self) -> Option<[u64; 2]>;
}

/// The loaded program, its attachment and its maps.
struct Kernel {
    ebpf: Ebpf,
    link: Option<TracePointLinkId>,
    ring: RingBuf<MapData>,
    drops: PerCpuArray<MapData, u64>,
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
        let program = tracepoint(&mut ebpf)?;
        program
            .load()
            .map_err(|e| failed(&format!("verifier: {e}")))?;
        let link = program
            .attach("sched", PROGRAM)
            .map_err(|e| failed(&format!("attach: {e}")))?;
        let mut map = |name: &str| {
            ebpf.take_map(name)
                .ok_or_else(|| failed(&format!("no map {name}")))
        };
        let ring = RingBuf::try_from(map(RECORDS)?).map_err(|e| failed(&format!("{e}")))?;
        let drops = PerCpuArray::<MapData, u64>::try_from(map(DROPS)?)
            .map_err(|e| failed(&format!("{e}")))?;
        Ok(Self {
            ebpf,
            link: Some(link),
            ring,
            drops,
        })
    }
}

fn tracepoint(ebpf: &mut Ebpf) -> Result<&mut TracePoint, SensorError> {
    ebpf.program_mut(PROGRAM)
        .ok_or_else(|| failed("no exec program in the object"))?
        .try_into()
        .map_err(|e| failed(&format!("program: {e}")))
}

impl Source for Kernel {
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

    fn detach(&mut self) -> bool {
        let Some(link) = self.link.take() else {
            return true;
        };
        tracepoint(&mut self.ebpf).is_ok_and(|program| program.detach(link).is_ok())
    }

    fn drops(&self) -> Option<[u64; 2]> {
        let sum = |index: u32| {
            let values = self.drops.get(&index, 0).ok()?;
            Some(values.iter().fold(0u64, |a, &b| a.saturating_add(b)))
        };
        Some([sum(0)?, sum(1)?])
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

/// The exec sensor: emits `process.exec`.
pub struct ExecSensor {
    name: Ident,
    object: Vec<u8>,
    proc_root: PathBuf,
    counters: Arc<ExecCounters>,
}

impl ExecSensor {
    /// A sensor that loads `object`, the bytes of the verified
    /// `exec-sensor` program, from a source the caller trusts.
    pub fn new(object: Vec<u8>) -> Result<Self, ParseError> {
        Ok(Self {
            name: Ident::new("process")?,
            object,
            proc_root: PathBuf::from("/proc"),
            counters: Arc::default(),
        })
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
        &[EventKind::ProcessExec]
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
        self.counters.attached.store(1, Ordering::Relaxed);
        let result = self.read(&ctx, &mut kernel, SHUTDOWN_MAX);
        self.counters.attached.store(0, Ordering::Relaxed);
        result
    }
}

/// A read record whose enrichment waits for one more drain.
struct Pending {
    facts: ExecFacts,
    enrichment: Option<Enrichment>,
}

impl ExecSensor {
    /// Reads until stop is requested, the sink closes or the ring can no
    /// longer be waited on, then shuts down. The last is the sensor's
    /// failure: its kinds are no longer covered.
    fn read(
        &self,
        ctx: &SensorContext<'_>,
        source: &mut dyn Source,
        shutdown_max: usize,
    ) -> Result<(), SensorError> {
        let mut outcome = Ok(());
        let mut buf = Vec::new();
        let mut pending: Vec<Pending> = Vec::new();
        let mut next_drops = Instant::now() + DROPS_EVERY;
        while !ctx.stop_requested() {
            let (batch, mismatch) = self.drain(ctx, source, &mut buf, BATCH);
            let full = batch.len() == BATCH;
            if !self.emit(ctx, &mut pending, &batch, full) {
                break;
            }
            if let Some(e) = mismatch {
                // Emit what was read, without enrichment, then stop.
                pending = self.enrich(batch, false);
                outcome = Err(e);
                break;
            }
            pending = self.enrich(batch, !full);
            let now = Instant::now();
            if now >= next_drops {
                self.store_drops(source);
                next_drops = now + DROPS_EVERY;
            }
            if pending.is_empty() {
                let timeout = STOP_POLL.min(next_drops.saturating_duration_since(now));
                if let Err(reason) = source.wait(timeout) {
                    outcome = Err(failed(&reason));
                    break;
                }
            }
        }
        self.shutdown(ctx, source, &mut buf, pending, shutdown_max);
        outcome
    }

    /// Detaches the program, then drains and emits what the ring holds.
    fn shutdown(
        &self,
        ctx: &SensorContext<'_>,
        source: &mut dyn Source,
        buf: &mut Vec<u8>,
        mut pending: Vec<Pending>,
        max: usize,
    ) {
        let detached = source.detach();
        if !detached {
            ExecCounters::add(&self.counters.detach_failed, 1);
        }
        // Stopping: no later drain can clear an enrichment, so none is kept
        // and no `/proc` read is spent. A closed sink still counts each
        // event as dropped.
        self.emit(ctx, &mut pending, &[], true);
        let mut drained = 0;
        let mut complete = false;
        while drained < max {
            let (batch, mismatch) = self.drain(ctx, source, buf, BATCH.min(max - drained));
            drained += batch.len();
            let empty = batch.is_empty();
            let mut skipped = self.enrich(batch, false);
            self.emit(ctx, &mut skipped, &[], true);
            if mismatch.is_some() {
                // Records of another layout: the rest cannot be read.
                break;
            }
            if empty {
                complete = true;
                break;
            }
        }
        if !detached || !complete {
            ExecCounters::add(&self.counters.backlog_unknown, 1);
        }
        self.store_drops(source);
    }

    /// Reads at most `max` records, counting the refused ones. A record of
    /// an earlier layout version ([`earlier_version`]) means the program
    /// and this reader do not match: an error, the records already read
    /// are kept for the caller to emit.
    fn drain(
        &self,
        ctx: &SensorContext<'_>,
        source: &mut dyn Source,
        buf: &mut Vec<u8>,
        max: usize,
    ) -> (Vec<ExecFacts>, Option<SensorError>) {
        let mut batch = Vec::new();
        while batch.len() < max && source.next(buf) {
            ctx.seen(1);
            if let Some(observed) = earlier_version(buf) {
                return (batch, Some(failed(&version_mismatch(observed))));
            }
            match convert(buf) {
                Ok(facts) => {
                    if facts.exe_id_unverified {
                        ExecCounters::add(&self.counters.exe_id_unverified, 1);
                    }
                    batch.push(facts);
                }
                Err(Rejected::Malformed(_)) => ExecCounters::add(&self.counters.malformed, 1),
                Err(Rejected::NoKey) => ExecCounters::add(&self.counters.no_key, 1),
            }
        }
        (batch, None)
    }

    /// Emits `pending`, first removing the enrichment of every record whose
    /// key is in `later`, or of every record when `uncertain` (more records
    /// may follow `later`); `false` when the sink is closed.
    fn emit(
        &self,
        ctx: &SensorContext<'_>,
        pending: &mut Vec<Pending>,
        later: &[ExecFacts],
        uncertain: bool,
    ) -> bool {
        let keys: Vec<ProcessKey> = later.iter().map(|f| f.key).collect();
        self.counters.superseded(supersede(pending, &keys));
        if uncertain {
            self.counters.busy(strip(pending));
        }
        let clock = Clock::now();
        let mut open = true;
        for p in pending.drain(..) {
            let wall = clock.wall(p.facts.boot_ns);
            open &= ctx.emit(apply(p.facts, p.enrichment).into_event(wall));
        }
        open
    }

    /// Enriches a drained batch from `/proc` when `allowed` (the drain
    /// emptied the ring), except records whose key comes again later in the
    /// batch; at most one batch of reads per pass.
    fn enrich(&self, batch: Vec<ExecFacts>, allowed: bool) -> Vec<Pending> {
        let keys: Vec<ProcessKey> = batch.iter().map(|f| f.key).collect();
        let mut out = Vec::with_capacity(batch.len());
        for (i, facts) in batch.into_iter().enumerate() {
            let later = keys.get(i + 1..).unwrap_or_default();
            let enrichment = if !allowed {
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
            out.push(Pending { facts, enrichment });
        }
        out
    }

    /// Copies the program's drop counters; a failed read keeps the last
    /// values.
    fn store_drops(&self, source: &dyn Source) {
        if let Some([ring, assembly]) = source.drops() {
            self.counters.ring_lost.store(ring, Ordering::Relaxed);
            self.counters
                .assembly_lost
                .store(assembly, Ordering::Relaxed);
        }
    }
}

/// Drops the enrichment of every pending record whose key is in `later`;
/// returns how many lost it.
fn supersede(pending: &mut [Pending], later: &[ProcessKey]) -> u64 {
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
fn strip(pending: &mut [Pending]) -> u64 {
    let mut n = 0;
    for p in pending {
        n += u64::from(p.enrichment.take().is_some());
    }
    n
}

fn apply(mut facts: ExecFacts, enrichment: Option<Enrichment>) -> ExecFacts {
    if let Some(found) = enrichment {
        facts.snapshot.exe = Some(found.exe);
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
    fn now() -> Self {
        let boot = clock_gettime(EVENT_CLOCK);
        let boot_ns = u64::try_from(boot.tv_sec)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000_000))
            .zip(u64::try_from(boot.tv_nsec).ok())
            .and_then(|(s, n)| s.checked_add(n));
        let wall_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_nanos()).ok())
            .unwrap_or(0);
        Self { boot_ns, wall_ns }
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

    use antimalware_common::{
        Argv, EventSink, Exec, FileId, PathText, ProcessSnapshot, SendError, SensorCounters,
        SensorEvent, StopSignal,
    };
    use antimalware_sensor_linux_ebpf::exec::{EXEC_ABI, ExecHeader, flags};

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
        fn pids(&self) -> Vec<u32> {
            let events = self.0.lock().unwrap();
            events
                .iter()
                .map(|e| e.proc.as_ref().unwrap().key.pid())
                .collect()
        }
    }

    /// A scripted kernel side: queued records, records that keep coming
    /// until detached, waits that request stop, drop counters.
    struct Script<'a> {
        /// `None` ends one drain: the ring is empty at that moment.
        records: VecDeque<Option<Vec<u8>>>,
        endless: bool,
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
                endless: false,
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

        fn detach(&mut self) -> bool {
            self.detached = self.detach_ok;
            self.detach_ok
        }

        fn drops(&self) -> Option<[u64; 2]> {
            Some([3, 4])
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
        sink: &Sink,
        stop: &StopSignal,
        script: &mut Script<'_>,
        max: usize,
    ) -> SensorCounters {
        let counters = SensorCounters::new();
        let ctx = SensorContext::new(sink, &counters, stop);
        assert_eq!(sensor.read(&ctx, script, max), Ok(()));
        counters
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
                cwd: None,
                env: None,
                stdio: None,
                fileless: None,
                caps: None,
            },
            stdio_state: StdioState::NotInspected,
            filename: None,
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
        let h = ExecHeader {
            abi: EXEC_ABI,
            flags: flags::START | flags::EXE,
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
        (tree, h.to_bytes().to_vec())
    }

    fn exe_of(sink: &Sink, i: usize) -> Option<PathText> {
        let events = sink.0.lock().unwrap();
        events[i].proc.as_ref()?.snapshot.as_ref()?.exe.clone()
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
