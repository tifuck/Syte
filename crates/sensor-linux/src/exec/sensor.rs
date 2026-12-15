//! The live exec sensor (P1.3.1): loads the production exec program,
//! reads its ring buffer and emits `process.exec` events through the
//! pipeline's [`SensorContext`].
//!
//! - **Trusted object.** The caller hands over the object's bytes; this
//!   module never opens a path. The daemon takes them from a root-owned
//!   install location (P5.3.2) and checks them before calling.
//! - **Bounded.** Each pass drains at most [`BATCH`] records, then emits;
//!   an idle pass sleeps [`IDLE`], so stop is seen within about that time
//!   plus one batch. Emitting never blocks (the sink drops and counts).
//! - **Same key, later exec.** An event is emitted one pass after its
//!   record was read. A record whose key appears again in a later record
//!   (same pass or the next) loses its `/proc` enrichment, which may
//!   describe the later exec; the kernel facts stay.
//! - **Losses, each counted apart** ([`ExecCounters`]): records refused as
//!   malformed or without a key (read, so in `seen`, never `sent`), records
//!   the program could not send (`ring_lost`) or could not assemble
//!   (`assembly_lost`), read from the program's per-CPU counter about once
//!   a second and at stop. Kernel losses never reach `seen`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antimalware_common::{
    EventKind, Ident, MessageText, ParseError, ProcessKey, Sensor, SensorContext, SensorError,
    WallTime,
};
use aya::Ebpf;
use aya::maps::{MapData, PerCpuArray, RingBuf};
use aya::programs::TracePoint;

use super::enrich::{Enrichment, Skipped, enrich};
use super::{ExecFacts, Rejected, convert, wall_ns};
use crate::procfs::read_bounded;

/// Most records drained in one pass.
pub const BATCH: usize = 256;

/// Sleep of a pass that found no record.
pub const IDLE: Duration = Duration::from_millis(10);

/// How often the program's drop counters are read.
const DROPS_EVERY: Duration = Duration::from_secs(1);

const PROGRAM: &str = "sched_process_exec";
const RECORDS: &str = "EXEC_RECORDS";
const DROPS: &str = "EXEC_RECORD_DROPS";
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
    not_enriched: [AtomicU64; 5],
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
    /// Events without it: a later exec of the same key arrived.
    pub superseded: u64,
}

impl ExecCounters {
    /// The current values.
    pub fn snapshot(&self) -> ExecCountersSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let [unverifiable, gone, reused, exe_changed, superseded] = &self.not_enriched;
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
            superseded: get(superseded),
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
        };
        Self::add(&self.not_enriched[index], 1);
    }

    fn superseded(&self, n: u64) {
        Self::add(&self.not_enriched[4], n);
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
        if !Path::new(BTF).exists() {
            return Err(Ident::new("btf")
                .map_or_else(|_| failed("kernel BTF missing"), SensorError::Unavailable));
        }
        let mut ebpf = Ebpf::load(&self.object).map_err(|e| failed(&format!("load: {e}")))?;
        let program: &mut TracePoint = ebpf
            .program_mut(PROGRAM)
            .ok_or_else(|| failed("no exec program in the object"))?
            .try_into()
            .map_err(|e| failed(&format!("program: {e}")))?;
        program
            .load()
            .map_err(|e| failed(&format!("verifier: {e}")))?;
        program
            .attach("sched", PROGRAM)
            .map_err(|e| failed(&format!("attach: {e}")))?;
        let mut map = |name: &str| {
            ebpf.take_map(name)
                .ok_or_else(|| failed(&format!("no map {name}")))
        };
        let mut ring = RingBuf::try_from(map(RECORDS)?).map_err(|e| failed(&format!("{e}")))?;
        let drops = PerCpuArray::<MapData, u64>::try_from(map(DROPS)?)
            .map_err(|e| failed(&format!("{e}")))?;
        let result = self.read(&ctx, &mut ring, &drops);
        self.read_drops(&drops);
        result
    }
}

/// A read record waiting one pass for a later exec of its key.
struct Pending {
    facts: ExecFacts,
    enrichment: Option<Enrichment>,
}

impl ExecSensor {
    fn read(
        &self,
        ctx: &SensorContext<'_>,
        ring: &mut RingBuf<MapData>,
        drops: &PerCpuArray<MapData, u64>,
    ) -> Result<(), SensorError> {
        let mut pending: Vec<Pending> = Vec::new();
        let mut drops_read = Instant::now();
        loop {
            let stop = ctx.stop_requested();
            let mut batch = Vec::new();
            while batch.len() < BATCH {
                let Some(item) = ring.next() else { break };
                ctx.seen(1);
                match convert(&item) {
                    Ok(facts) => batch.push(facts),
                    Err(Rejected::Malformed(_)) => ExecCounters::add(&self.counters.malformed, 1),
                    Err(Rejected::NoKey) => ExecCounters::add(&self.counters.no_key, 1),
                }
            }
            let keys: Vec<ProcessKey> = batch.iter().map(|f| f.key).collect();
            self.counters.superseded(supersede(&mut pending, &keys));
            let clock = Clock::now(&self.proc_root);
            for p in pending.drain(..) {
                let wall = clock.wall(p.facts.boot_ns);
                if !ctx.emit(apply(p.facts, p.enrichment).into_event(wall)) {
                    return Ok(());
                }
            }
            let idle = batch.is_empty();
            for (i, facts) in batch.into_iter().enumerate() {
                let later = keys.get(i + 1..).unwrap_or_default();
                let enrichment = if later.contains(&facts.key) {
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
                pending.push(Pending { facts, enrichment });
            }
            if drops_read.elapsed() >= DROPS_EVERY {
                self.read_drops(drops);
                drops_read = Instant::now();
            }
            if stop {
                // Records still in the ring are lost with the program.
                let clock = Clock::now(&self.proc_root);
                for p in pending.drain(..) {
                    let wall = clock.wall(p.facts.boot_ns);
                    if !ctx.emit(apply(p.facts, p.enrichment).into_event(wall)) {
                        break;
                    }
                }
                return Ok(());
            }
            if idle {
                thread::sleep(IDLE);
            }
        }
    }

    /// Copies the program's per-CPU drop counters (0: ring refused, 1: not
    /// assembled) into the sensor's counters; a failed read keeps the last
    /// values.
    fn read_drops(&self, drops: &PerCpuArray<MapData, u64>) {
        let targets = [&self.counters.ring_lost, &self.counters.assembly_lost];
        for (index, target) in (0u32..).zip(targets) {
            if let Ok(values) = drops.get(&index, 0) {
                let total = values.iter().fold(0u64, |a, &b| a.saturating_add(b));
                target.store(total, Ordering::Relaxed);
            }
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

fn apply(mut facts: ExecFacts, enrichment: Option<Enrichment>) -> ExecFacts {
    if let Some(found) = enrichment {
        facts.snapshot.exe = Some(found.exe);
        facts.exec.cwd = found.cwd;
    }
    facts
}

fn failed(reason: &str) -> SensorError {
    SensorError::Failed(MessageText::from(reason))
}

/// One reading of the boot and wall clocks.
struct Clock {
    /// `CLOCK_BOOTTIME` from `/proc/uptime`, if readable.
    boot_ns: Option<u64>,
    wall_ns: u64,
}

impl Clock {
    fn now(proc_root: &Path) -> Self {
        let boot_ns = read_bounded(&proc_root.join("uptime"), 64)
            .ok()
            .and_then(|(bytes, _)| parse_uptime(&bytes));
        let wall_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_nanos()).ok())
            .unwrap_or(0);
        Self { boot_ns, wall_ns }
    }

    /// The wall time of `event_boot_ns`. Without a boot clock reading,
    /// the wall reading itself (at most one pass late).
    fn wall(&self, event_boot_ns: u64) -> WallTime {
        let wall = self.boot_ns.map_or(self.wall_ns, |boot| {
            wall_ns(event_boot_ns, boot, self.wall_ns)
        });
        WallTime::from_unix_nanos(wall)
    }
}

/// `CLOCK_BOOTTIME` in nanoseconds from the first field of `/proc/uptime`
/// (`<seconds>.<hundredths>`).
///
/// shortcut: 10 ms resolution, enough for the display time it serves; a
/// `clock_gettime(CLOCK_BOOTTIME)` dependency would give nanoseconds.
fn parse_uptime(text: &[u8]) -> Option<u64> {
    let first = text.split(|&b| b == b' ').next()?;
    let text = std::str::from_utf8(first).ok()?;
    let (secs, frac) = text.split_once('.')?;
    if frac.len() != 2 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: u64 = secs.parse().ok()?;
    let centis: u64 = frac.parse().ok()?;
    secs.checked_mul(1_000_000_000)?
        .checked_add(centis * 10_000_000)
}

#[cfg(test)]
mod tests {
    use antimalware_common::{Argv, Exec, FileId, PathText, ProcessSnapshot};

    use super::*;
    use crate::exec::StdioState;

    fn facts(pid: u32) -> ExecFacts {
        ExecFacts {
            key: ProcessKey::new(pid, 10),
            boot_ns: 20,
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
            has_tty: None,
            filename: None,
        }
    }

    fn pending(pid: u32) -> Pending {
        Pending {
            facts: facts(pid),
            enrichment: Some(Enrichment {
                exe: PathText::from("/bin/x"),
                cwd: Some(PathText::from("/")),
            }),
        }
    }

    #[test]
    fn a_later_exec_of_the_same_key_removes_the_enrichment() {
        let mut waiting = [pending(1), pending(2)];
        let later = [ProcessKey::new(2, 10), ProcessKey::new(3, 10)];
        assert_eq!(supersede(&mut waiting, &later), 1);
        assert!(waiting[0].enrichment.is_some());
        assert!(waiting[1].enrichment.is_none());
        // The same pid with another start is another process.
        let mut waiting = [pending(1)];
        assert_eq!(supersede(&mut waiting, &[ProcessKey::new(1, 20)]), 0);
    }

    #[test]
    fn enrichment_fills_only_exe_and_cwd() {
        let p = pending(1);
        let out = apply(p.facts.clone(), p.enrichment);
        assert_eq!(out.snapshot.exe, Some(PathText::from("/bin/x")));
        assert_eq!(out.exec.cwd, Some(PathText::from("/")));
        assert_eq!(out.key, p.facts.key);
        let bare = apply(facts(1), None);
        assert_eq!((bare.snapshot.exe, bare.exec.cwd), (None, None));
    }

    #[test]
    fn uptime_gives_boot_nanoseconds() {
        assert_eq!(
            parse_uptime(b"12345.67 54321.00\n"),
            Some(12_345_670_000_000)
        );
        assert_eq!(parse_uptime(b"0.01 0.00\n"), Some(10_000_000));
        for bad in [
            &b""[..],
            b"12345 1.00",
            b"1.2 1",
            b"1.234 1",
            b"x.00 1",
            b"-1.00 1",
        ] {
            assert_eq!(parse_uptime(bad), None, "{bad:?}");
        }
        assert_eq!(parse_uptime(b"18446744073709551615.00 0"), None);
    }

    #[test]
    fn the_counters_keep_every_loss_apart() {
        let c = ExecCounters::default();
        ExecCounters::add(&c.malformed, 2);
        ExecCounters::add(&c.no_key, 3);
        c.not_enriched(Skipped::Reused);
        c.not_enriched(Skipped::ExeChanged);
        c.superseded(4);
        let s = c.snapshot();
        assert_eq!((s.malformed, s.no_key), (2, 3));
        assert_eq!((s.reused, s.exe_changed, s.superseded), (1, 1, 4));
        assert_eq!((s.gone, s.unverifiable, s.enriched), (0, 0, 0));
    }

    #[test]
    fn a_missing_boot_clock_falls_back_to_the_wall_reading() {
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
    }
}
