//! Helpers for the integration tests: temp directories and a running
//! agent whose stderr lines arrive on a channel.
#![cfg(test)]

use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal};

pub const BIN: &str = env!("CARGO_BIN_EXE_antimalware-agent");
pub const LONG: Duration = Duration::from_secs(60);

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

    /// A configuration file with the state directory and the control
    /// socket inside this directory, plus `extra` lines.
    pub fn config(&self, extra: &str, mode: u32) -> PathBuf {
        let path = self.0.join("agent.toml");
        let text = format!(
            "[agent]\nstate_dir = \"{}\"\n[control]\nsocket_path = \"{}\"\n{extra}",
            self.0.join("state").display(),
            self.socket().display()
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
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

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
        let stderr = child.stderr.take().unwrap();
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child: Some(child),
            lines,
            seen: Vec::new(),
        }
    }

    /// Waits for a line containing `needle`.
    pub fn wait_for(&mut self, needle: &str) {
        let deadline = Instant::now() + LONG;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self
                .lines
                .recv_timeout(left)
                .unwrap_or_else(|e| panic!("no {needle:?} ({e}); seen {:?}", self.seen));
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

    /// Waits for the exit within `limit`; returns the code and every line.
    pub fn wait_exit(mut self, limit: Duration) -> (Option<i32>, Vec<String>, Duration) {
        let started = Instant::now();
        let (tx, rx) = mpsc::channel();
        let mut child = self.child.take().unwrap();
        thread::spawn(move || {
            let _ = tx.send(child.wait());
        });
        let status = rx
            .recv_timeout(limit)
            .unwrap_or_else(|_| panic!("no exit within {limit:?}; seen {:?}", self.seen))
            .unwrap();
        let took = started.elapsed();
        // The reader ends at EOF once the process is gone.
        while let Ok(line) = self.lines.recv_timeout(LONG) {
            self.seen.push(line);
        }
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
