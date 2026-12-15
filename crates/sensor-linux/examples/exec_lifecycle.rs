//! P1.3.2 guest helper: exec_lifecycle MARKER RELEASE_FILE.
//! Join a thread, reap a short-lived process, then stay alive while the
//! harness checks that the thread exit was not reported as our death.

use std::env;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Child, Command, ExitCode, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

fn wait_until(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "child timed out"));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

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
    let deadline = Instant::now() + Duration::from_secs(3);
    let result = fs::read_to_string(format!("/proc/{pid}/stat"))
        .and_then(|stat| wait_until(&mut child, deadline).map(|status| (stat, status)));
    let (stat, status) = match result {
        Ok(pair) => pair,
        Err(error) => {
            // Stay inside the harness's report and cancellation deadlines.
            // Try to reap even if the child exited while we were killing it.
            let killed = child.kill();
            wait_until(&mut child, Instant::now() + Duration::from_secs(2))?;
            killed?;
            return Err(error.into());
        }
    };
    let code = status.code().ok_or("child killed by signal")?;
    let ticks: u64 = stat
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
