//! P1.1.1 spike harness: loads the `exec-spike` eBPF object, attaches it to
//! `sched/sched_process_exec`, starts one benign `/usr/bin/sleep 2` as uid
//! and gid 65534 (no shell), reads the ring buffer until that exec's record
//! arrives or 5 s pass, and checks the record against `/proc`. Read-only: it
//! changes no process.
//!
//! Root and a disposable VM only (tests/README.md); never on a workstation.
//! `tests/integration/exec-spike.sh` checks the object's SHA-256 first:
//!
//!   exec_spike --in-disposable-vm <object>
//!
//! Prints one line per check and exits 0 when all pass, 1 otherwise. Any
//! missing data, malformed record or ring drop fails the run.

use std::error::Error;
use std::fs::{self, File};
use std::io::BufReader;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};
use std::{env, thread};

use antimalware_sensor_linux::exec_spike::{CHILD_ID, Expected, expected_uid, mismatches};
use antimalware_sensor_linux::procfs::parse::{parse_stat, parse_status};
use antimalware_sensor_linux_ebpf::ExecEvent;
use aya::Ebpf;
use aya::maps::{PerCpuArray, RingBuf};
use aya::programs::TracePoint;

const BTF: &str = "/sys/kernel/btf/vmlinux";
const WAIT: Duration = Duration::from_secs(5);
/// Records read before giving up; the ring holds about 5000.
const MAX_RECORDS: u64 = 100_000;

/// Kills and reaps the child on every path out of `run`.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let [flag, object] = args.as_slice() else {
        eprintln!("usage: exec_spike --in-disposable-vm <object>");
        return ExitCode::from(2);
    };
    if flag != "--in-disposable-vm" {
        eprintln!("exec_spike: loads eBPF; run it only in a disposable VM");
        return ExitCode::from(2);
    }
    match run(object) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("exec_spike: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(object: &str) -> Result<bool, Box<dyn Error>> {
    File::open(BTF).map_err(|e| format!("kernel BTF {BTF} not readable: {e}"))?;
    let mut ebpf = Ebpf::load_file(object)?;
    let program: &mut TracePoint = ebpf
        .program_mut("sched_process_exec")
        .ok_or("no program sched_process_exec")?
        .try_into()?;
    program.load()?;
    program.attach("sched", "sched_process_exec")?;
    println!("loaded and attached {object}");
    let mut ring = RingBuf::try_from(ebpf.take_map("EXEC_EVENTS").ok_or("no map EXEC_EVENTS")?)?;

    // Run as root, std drops the supplementary groups (`setgroups(0)`)
    // before changing the ids, so the child inherits no root group.
    let child = Reaped(
        Command::new("/usr/bin/sleep")
            .arg("2")
            .uid(CHILD_ID)
            .gid(CHILD_ID)
            .stdin(Stdio::null())
            .spawn()?,
    );
    // `spawn` returns after the exec, so the record is in the ring and
    // `/proc` shows the new image while the child sleeps.
    let tgid = child.0.id();
    let stat = parse_stat(&fs::read(format!("/proc/{tgid}/stat"))?)
        .map_err(|e| format!("/proc/{tgid}/stat: {e:?}"))?;
    let status = parse_status(BufReader::new(File::open(format!("/proc/{tgid}/status"))?))
        .map_err(|e| format!("/proc/{tgid}/status: {e:?}"))?;
    let expected = Expected {
        tgid,
        ppid: std::process::id(),
        uid: expected_uid(&status).map_err(|e| format!("/proc/{tgid}/status: {e}"))?,
        start_ticks: stat.start_ticks,
    };

    let deadline = Instant::now() + WAIT;
    let (mut records, mut malformed, mut found) = (0u64, 0u64, None);
    while found.is_none() && records < MAX_RECORDS && Instant::now() < deadline {
        match ring.next() {
            Some(item) => {
                records += 1;
                match ExecEvent::from_bytes(&item) {
                    Some(e) if e.tgid == tgid => found = Some(e),
                    Some(_) => {}
                    None => malformed += 1,
                }
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    }
    drop(child);
    let drops: u64 =
        PerCpuArray::<_, u64>::try_from(ebpf.map("EXEC_DROPS").ok_or("no map EXEC_DROPS")?)?
            .get(&0, 0)?
            .iter()
            .sum();
    println!("records={records} malformed={malformed} drops={drops}");
    let clean = malformed == 0 && drops == 0;
    println!("{} no malformed records and no ring drops", verdict(clean));

    let Some(event) = found else {
        println!("FAIL no record for pid {tgid} within {WAIT:?}");
        return Ok(false);
    };
    println!("record {event:?}");
    println!("expected {expected:?}");
    let bad = mismatches(&event, &expected);
    for field in ["read_status", "tgid", "ppid", "uid", "start_boottime_ns"] {
        println!("{} {field}", verdict(!bad.contains(&field)));
    }
    let comm_ok = event.comm.starts_with(b"sleep\0");
    println!("{} comm", verdict(comm_ok));
    Ok(bad.is_empty() && comm_ok && clean)
}

fn verdict(ok: bool) -> &'static str {
    if ok { "PASS" } else { "FAIL" }
}
