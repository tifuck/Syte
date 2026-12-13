//! Helpers for the integration tests: temp directories, a running agent
//! whose stderr lines arrive on a channel, and waits with deadlines.
//!
//! Every wait ends after [`WAIT`] at most and then fails the test with
//! what it waited for; a child process still running then is killed.
#![cfg(test)]

use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal};

pub const BIN: &str = env!("CARGO_BIN_EXE_antimalware-agent");

/// How long a test waits for anything a healthy agent does at once: a
/// log line, an answer, a state, the exit of a short command. It takes
/// milliseconds, also with eight copies of the suites running at once;
/// 10 s is far above that and well below the 30 s a mutation run gives a
/// whole test run, so a wrong build fails a test with a message instead
/// of hanging it. An exit after SIGTERM is awaited for the agent's own
/// shutdown deadline plus this.
pub const WAIT: Duration = Duration::from_secs(10);

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "antimalware-agent-it-{}-{label}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// A configuration file with the state directory, the control socket
    /// and the rule directories inside this directory, plus `extra` lines
    /// (before the `[rules]` section). Writes a valid rule pack
    /// ([`write_pack`]) at [`pack`](Self::pack).
    pub fn config(&self, extra: &str, mode: u32) -> PathBuf {
        write_pack(
            &self.pack(),
            1,
            &[("fim/demo.yaml", b"verified, not parsed\n")],
        );
        let path = self.0.join("agent.toml");
        let text = format!(
            "[agent]\nstate_dir = \"{}\"\n[control]\nsocket_path = \"{}\"\n{extra}\n\
             [rules]\npackaged_dir = \"{}\"\nlocal_dir = \"{}\"\n",
            self.0.join("state").display(),
            self.socket().display(),
            self.pack().display(),
            self.local().display()
        );
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        path
    }
}

impl TempDir {
    /// Where [`config`](Self::config) puts the control socket.
    pub fn socket(&self) -> PathBuf {
        self.0.join("run/ctl.sock")
    }

    /// The packaged rule directory of [`config`](Self::config).
    pub fn pack(&self) -> PathBuf {
        self.0.join("pack")
    }

    /// The local rule directory of [`config`](Self::config); not created.
    pub fn local(&self) -> PathBuf {
        self.0.join("rules.d")
    }
}

/// Writes `bytes` at `rel` below `root` (mode `0644`), creating the
/// directories on the way (mode `0755`, `root` included): the modes the
/// rule loader accepts whatever the umask.
pub fn put(root: &Path, rel: &str, bytes: &[u8]) -> PathBuf {
    let path = root.join(rel);
    let mut dir = root.to_path_buf();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
    for part in Path::new(rel).parent().into_iter().flat_map(Path::iter) {
        dir.push(part);
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    path
}

/// Writes a rule pack (PACKS.md) at `root`: `files` (path, content) and
/// a manifest of pack `default` at `version` listing them.
pub fn write_pack(root: &Path, version: u64, files: &[(&str, &[u8])]) {
    use sha2::Digest;
    let mut listed: Vec<&(&str, &[u8])> = files.iter().collect();
    listed.sort_by_key(|(path, _)| *path);
    let mut manifest = format!(
        "#pack-manifest 1\n#pack: default\n#version: {version}\n#min_agent: 0.0.0\n\
         #created: 2026-12-13\n"
    );
    for kind in ["behavior", "fim"] {
        if listed
            .iter()
            .any(|(p, _)| p.starts_with(&format!("{kind}/")))
        {
            manifest.push_str(&format!("#format_{kind}: 1\n"));
        }
    }
    manifest.push('\n');
    for (path, bytes) in listed {
        put(root, path, bytes);
        let digest: String = sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        manifest.push_str(&format!("{digest} {} {path}\n", bytes.len()));
    }
    put(root, "pack.manifest", manifest.as_bytes());
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs the agent with `args` to its end ([`output`]).
#[allow(
    dead_code,
    reason = "not every test file that includes this module runs commands"
)]
pub fn run(args: &[&str]) -> Output {
    output(Command::new(BIN).args(args))
}

/// Runs `command` with stdin closed and stdout and stderr collected, as
/// `Command::output` does, for at most [`WAIT`] ([`finish`]).
#[allow(
    dead_code,
    reason = "not every test file that includes this module runs commands"
)]
pub fn output(command: &mut Command) -> Output {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    finish(child, &format!("{command:?}"))
}

/// Waits for `child` (`what`, for the message) to exit and collects its
/// piped stdout and stderr. After [`WAIT`] kills it and panics with what
/// it wrote to stderr so far.
#[allow(
    dead_code,
    reason = "not every test file that includes this module runs commands"
)]
pub fn finish(mut child: Child, what: &str) -> Output {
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
        panic!("{what}: no exit within {WAIT:?}; stderr: {}", text(&stderr));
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

/// The lines of `reader`, read on a thread, arriving on a channel that
/// ends with the reader.
pub fn lines_of(reader: impl Read + Send + 'static) -> Receiver<String> {
    let (tx, lines) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(reader).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    lines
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
#[allow(
    dead_code,
    reason = "not every test file that includes this module joins threads"
)]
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

/// Calls `probe` every 20 ms until it returns `Ok`; after [`WAIT`]
/// panics naming `what` and the last `Err`, what was seen instead.
#[allow(
    dead_code,
    reason = "not every test file that includes this module polls"
)]
pub fn poll<T>(what: &str, mut probe: impl FnMut() -> Result<T, String>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        let last = match probe() {
            Ok(value) => return value,
            Err(last) => last,
        };
        assert!(
            Instant::now() < deadline,
            "{what}: not within {WAIT:?}; last seen: {last}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[allow(
    dead_code,
    reason = "not every test file that includes this module runs commands"
)]
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A running agent with its stderr lines arriving on a channel. Killed
/// on drop if it still runs (a failed test).
pub struct Agent {
    child: Option<Child>,
    lines: Receiver<String>,
    pub seen: Vec<String>,
}

impl Agent {
    pub fn start(config: &Path) -> Self {
        Self::start_with(config, &[])
    }

    /// Starts the agent with extra environment variables (the test hooks:
    /// `ANTIMALWARE_TEST_SENSOR`, `ANTIMALWARE_TEST_CONTROL`).
    pub fn start_with(config: &Path, env: &[(&str, &str)]) -> Self {
        let mut child = Command::new(BIN)
            .arg("--config")
            .arg(config)
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = lines_of(child.stderr.take().unwrap());
        Self {
            child: Some(child),
            lines,
            seen: Vec::new(),
        }
    }

    /// Waits for a line containing `needle`, for at most [`WAIT`].
    pub fn wait_for(&mut self, needle: &str) {
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self.lines.recv_timeout(left).unwrap_or_else(|e| {
                panic!(
                    "no line with {needle:?} within {WAIT:?} ({e}); seen {:?}",
                    self.seen
                )
            });
            self.seen.push(line);
            if self.seen.last().unwrap().contains(needle) {
                return;
            }
        }
    }

    pub fn signal(&self, signal: Signal) {
        let pid = Pid::from_child(self.child.as_ref().unwrap());
        rustix::process::kill_process(pid, signal).unwrap();
    }

    /// Waits for the exit within `limit`; returns the code, every line and
    /// how long it took. Kills the agent and panics with its lines if it
    /// still runs after `limit`.
    pub fn wait_exit(mut self, limit: Duration) -> (Option<i32>, Vec<String>, Duration) {
        let started = Instant::now();
        let mut child = self.child.take().unwrap();
        let status = exited_within(&mut child, limit);
        let took = started.elapsed();
        if status.is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // The reader ends at EOF once the process is gone.
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => self.seen.push(line),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => panic!(
                    "stderr of the agent still open {WAIT:?} after its end; seen {:?}",
                    self.seen
                ),
            }
        }
        let Some(status) = status else {
            panic!("no exit within {limit:?}; seen {:#?}", self.seen);
        };
        (status.code(), std::mem::take(&mut self.seen), took)
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
