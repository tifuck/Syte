//! Waits with deadlines for the integration tests: every wait ends after
//! [`WAIT`] at most and then fails the test with what it waited for; a
//! child process still running then is killed. [`KillOnDrop`] kills and
//! reaps a child also when a test fails before it waits for it.
#![cfg(test)]

use std::io::{BufRead, BufReader, Read};
use std::ops::{Deref, DerefMut};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How long a test waits for anything a healthy `ctl` or agent does at
/// once: a line, an answer, a process state, an exit (the agent's own
/// shutdown deadline is 5 s). It takes milliseconds, also with eight
/// copies of the suites running at once; 10 s is far above that and well
/// below the 30 s a mutation run gives a whole test run, so a wrong build
/// fails a test with a message instead of hanging it.
pub const WAIT: Duration = Duration::from_secs(10);

/// A child process of a test, killed (SIGKILL, which also ends a stopped
/// process) and reaped when dropped, also while a failed assertion
/// unwinds. `Child::kill` signals nothing once the child is reaped, so
/// the drop never reaches a reused pid; its errors are ignored, it never
/// panics.
pub struct KillOnDrop(Child);

impl From<Child> for KillOnDrop {
    fn from(child: Child) -> Self {
        Self(child)
    }
}

impl Deref for KillOnDrop {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.0
    }
}

impl DerefMut for KillOnDrop {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs `command` with stdin closed and stdout and stderr collected, as
/// `Command::output` does, for at most [`WAIT`] ([`finish`]).
pub fn output(command: &mut Command) -> Output {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    finish(child, &format!("{command:?}"))
}

/// Waits for `child` (`what`, for the message) to exit and collects the
/// stdout and stderr it still has piped. After [`WAIT`] kills it and
/// panics with what it wrote to stderr so far. `child` is killed and
/// reaped also if a wait fails.
pub fn finish(child: impl Into<KillOnDrop>, what: &str) -> Output {
    let mut child: KillOnDrop = child.into();
    let stdout = child.stdout.take().map(read_to_end);
    let stderr = child.stderr.take().map(read_to_end);
    let status = exited_within(&mut child, WAIT);
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let collect = |reader: Option<JoinHandle<Vec<u8>>>| {
        reader.map_or_else(Vec::new, |r| {
            join_within(r, &format!("the output of {what}"))
        })
    };
    let (stdout, stderr) = (collect(stdout), collect(stderr));
    let Some(status) = status else {
        panic!(
            "{what}: no exit within {WAIT:?}; stderr: {}",
            String::from_utf8_lossy(&stderr)
        );
    };
    Output {
        status,
        stdout,
        stderr,
    }
}

/// Reads `reader` to its end on a thread.
fn read_to_end(mut reader: impl Read + Send + 'static) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut all = Vec::new();
        let _ = reader.read_to_end(&mut all);
        all
    })
}

/// The lines of `reader`, each with its line feed (the last one may
/// have none), read on a thread, arriving on a channel that ends with
/// the reader or at text that is not UTF-8.
pub fn lines_of(reader: impl Read + Send + 'static) -> Receiver<String> {
    let (tx, lines) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            }
        }
    });
    lines
}

/// The next line on `lines`; panics naming `what` if none arrives within
/// [`WAIT`] or the stream ended.
pub fn next_line(lines: &Receiver<String>, what: &str) -> String {
    lines
        .recv_timeout(WAIT)
        .unwrap_or_else(|e| panic!("no {what} within {WAIT:?} ({e})"))
}

/// The exit status of `child` once it exits within `limit`; `None` if it
/// still runs then.
pub fn exited_within(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Joins `thread`, passing on its panic; panics naming `what` if it has
/// not finished after [`WAIT`] (the thread is left running).
pub fn join_within<T>(handle: JoinHandle<T>, what: &str) -> T {
    let deadline = Instant::now() + WAIT;
    while !handle.is_finished() {
        assert!(
            Instant::now() < deadline,
            "{what}: not finished within {WAIT:?}"
        );
        thread::sleep(Duration::from_millis(1));
    }
    handle
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
