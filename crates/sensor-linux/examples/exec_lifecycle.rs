//! P1.3.2 guest helper: exec_lifecycle MARKER RELEASE_FILE.
//! Join a thread, reap a short-lived process, then stay alive while the
//! harness checks that the thread exit was not reported as our death.

use std::env;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

fn main() -> Result<ExitCode, Box<dyn Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [marker, release] = args.as_slice() else {
        return Err("usage: exec_lifecycle MARKER RELEASE_FILE".into());
    };
    let worker = thread::spawn(|| fs::read_to_string("/proc/thread-self/stat"));
    let stat = worker.join().map_err(|_| "worker panicked")??;
    let (tid, _) = stat.split_once(' ').ok_or("missing tid")?;

    let mut child = Command::new("/bin/true").arg(marker).spawn()?;
    let pid = child.id();
    // Even an already exited child still has its stat until we reap it.
    // Reap on a failed read too. Field 22 is field 20 after the comm.
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"));
    let status = child.wait()?;
    let code = status.code().ok_or("child killed by signal")?;
    let ticks: u64 = stat?
        .rsplit_once(") ")
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .ok_or("missing child start time")?
        .parse()?;
    println!("{tid} {pid} {ticks} {code}");
    io::stdout().flush()?;

    let start = Instant::now();
    while !Path::new(release).try_exists()? {
        if start.elapsed() >= Duration::from_secs(30) {
            return Err("release timed out".into());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(ExitCode::from(37))
}
