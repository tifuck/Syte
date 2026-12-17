//! Runs the real `antimalware-session` as the two login launchers would:
//! the duplicate exits, an unsafe runtime directory is refused, and on a
//! private `dbus-daemon` (never the user's bus) the helper shows its
//! indicator honestly and is gone with its bus name after SIGTERM, which
//! is what logout sends. No agent: these tests refuse to run next to a
//! real control socket.
#![cfg(test)]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use antimalware_common::SOCKET_PATH;
use rustix::process::{Pid, Signal, kill_process};

const SESSION: &str = env!("CARGO_BIN_EXE_antimalware-session");
const WAIT: Duration = Duration::from_secs(10);

/// A private 0700 directory standing in for `XDG_RUNTIME_DIR`.
struct Runtime(PathBuf);

impl Runtime {
    fn new(label: &str, mode: u32) -> Self {
        let path = std::env::temp_dir().join(format!(
            "antimalware-session-it-{}-{label}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::DirBuilder::new().mode(mode).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn no_agent_here() {
    assert!(
        !Path::new(SOCKET_PATH).exists(),
        "refusing to run the helper next to a real agent socket ({SOCKET_PATH})"
    );
}

fn helper(env: &[(&str, &Path)]) -> Child {
    let mut command = Command::new(SESSION);
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in env {
        command.env(k, v);
    }
    command.spawn().unwrap()
}

fn exit_within(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let until = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn stderr_of(child: &mut Child) -> String {
    let mut text = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

/// Holds the lock as the first launcher would.
fn hold(runtime: &Runtime) -> File {
    let dir = runtime.0.join("antimalware-session");
    fs::create_dir_all(&dir).unwrap();
    let lock = File::open(dir).unwrap();
    lock.try_lock().unwrap();
    lock
}

#[test]
fn a_second_launcher_exits_quietly_and_unsafe_runtimes_are_refused() {
    let runtime = Runtime::new("dup", 0o700);
    let held = hold(&runtime);
    let mut second = helper(&[("XDG_RUNTIME_DIR", &runtime.0)]);
    let status = exit_within(&mut second, WAIT).expect("duplicate kept running");
    assert!(status.success());
    assert_eq!(stderr_of(&mut second), "");
    drop(held);

    let open = Runtime::new("open", 0o755);
    for env in [vec![("XDG_RUNTIME_DIR", open.0.as_path())], Vec::new()] {
        let mut child = helper(&env);
        let status = exit_within(&mut child, WAIT).expect("refused helper kept running");
        assert!(!status.success());
        assert!(stderr_of(&mut child).contains("cannot lock the private runtime directory"));
    }
}

/// A `dbus-daemon` on a socket in a private directory, no activation.
struct PrivateBus {
    daemon: Child,
    _dir: Runtime,
    address: String,
}

impl PrivateBus {
    fn start() -> Self {
        let dir = Runtime::new("bus", 0o700);
        let config = dir.0.join("bus.conf");
        fs::write(
            &config,
            format!(
                "<busconfig><type>session</type><listen>unix:path={}/bus</listen>\
                 <auth>EXTERNAL</auth><policy context=\"default\">\
                 <allow send_destination=\"*\" eavesdrop=\"true\"/><allow eavesdrop=\"true\"/>\
                 <allow own=\"*\"/></policy></busconfig>",
                dir.0.display()
            ),
        )
        .unwrap();
        let mut daemon = Command::new("/usr/bin/dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--nopidfile", "--nosyslog", "--print-address=1"])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut address = String::new();
        BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        Self {
            daemon,
            _dir: dir,
            address: address.trim().to_owned(),
        }
    }

    /// `gdbus call` on this bus; stdout on success.
    fn call(&self, dest: &str, path: &str, method: &str, args: &[&str]) -> Option<String> {
        let out = Command::new("/usr/bin/gdbus")
            .args(["call", "--address", &self.address, "--timeout", "5"])
            .args([
                "--dest",
                dest,
                "--object-path",
                path,
                "--method",
                method,
                "--",
            ])
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap())
    }

    fn owner(&self, name: &str) -> Option<String> {
        self.call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.GetNameOwner",
            &[name],
        )
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let until = Instant::now() + WAIT;
    while !check() {
        assert!(Instant::now() < until, "no {what} within {WAIT:?}");
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "starts a private /usr/bin/dbus-daemon and uses /usr/bin/gdbus"]
fn login_without_agent_or_host_is_honest_and_logout_ends_it() {
    no_agent_here();
    let bus = PrivateBus::start();
    let runtime = Runtime::new("login", 0o700);
    let address = PathBuf::from(&bus.address);
    let env = [
        ("XDG_RUNTIME_DIR", runtime.0.as_path()),
        ("DBUS_SESSION_BUS_ADDRESS", address.as_path()),
    ];
    let mut first = helper(&env);
    let name = format!("org.kde.StatusNotifierItem-{}-1", first.id());
    eventually("indicator on the bus", || bus.owner(&name).is_some());
    // No agent socket: never watching, and the state says why.
    eventually("agent-not-running state", || {
        bus.call(
            &name,
            "/StatusNotifierItem",
            "org.freedesktop.DBus.Properties.Get",
            &["org.kde.StatusNotifierItem", "IconAccessibleDesc"],
        )
        .is_some_and(|desc| desc.contains("Not watching: agent not running"))
    });

    // The other launcher (XDG autostart next to the user unit) exits.
    let mut second = helper(&env);
    assert!(exit_within(&mut second, WAIT).expect("duplicate").success());
    assert_eq!(stderr_of(&mut second), "");

    // Logout: SIGTERM ends the helper, its item and its lock.
    kill_process(Pid::from_child(&first), Signal::TERM).unwrap();
    assert!(
        exit_within(&mut first, WAIT).is_some(),
        "helper ignored SIGTERM"
    );
    let log = stderr_of(&mut first);
    assert!(log.contains("no indicator host; waiting for one"), "{log}");
    eventually("item removed from the bus", || bus.owner(&name).is_none());
    let mut next = helper(&env);
    thread::sleep(Duration::from_millis(300));
    assert!(next.try_wait().unwrap().is_none(), "lock not released");
    let _ = next.kill();
    let _ = next.wait();
}
