//! Runs the real `antimalware-ctl` against the real agent (and against
//! fake agents for the error paths). Unprivileged; files live in fresh
//! temp directories; every agent started is stopped or killed.
//!
//! The agent binary is the one `cargo test --workspace` builds next to
//! `antimalware-ctl`; its integration tests enable its `test-hooks`
//! feature, which provides the mock sensor these tests use
//! (`ANTIMALWARE_TEST_SENSOR`). Every wait fails the test after
//! `support::WAIT`.
#![cfg(test)]

mod support;

use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use antimalware_common::{
    Decoded, EventKind, List, NameText, RequestId, Response, ResponseLine, SCHEMA_VERSION, Status,
};
use rustix::process::{Pid, Signal};
use support::{WAIT, exited_within, finish, join_within, lines_of, next_line, output};

const CTL: &str = env!("CARGO_BIN_EXE_antimalware-ctl");

fn agent_bin() -> PathBuf {
    let path = Path::new(CTL).with_file_name("antimalware-agent");
    assert!(
        path.exists(),
        "{} missing: run the workspace tests (cargo test --workspace)",
        path.display()
    );
    path
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("antimalware-ctl-it-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("run/ctl.sock")
    }

    fn config(&self) -> PathBuf {
        let path = self.0.join("agent.toml");
        let text = format!(
            "[agent]\nstate_dir = \"{}\"\n[control]\nsocket_path = \"{}\"\n",
            self.0.join("state").display(),
            self.socket().display()
        );
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A running agent; killed on drop if it still runs.
struct Agent {
    child: Option<Child>,
    lines: Receiver<String>,
    seen: Vec<String>,
}

impl Agent {
    fn start(tmp: &TempDir, sensor: Option<&str>) -> Self {
        let mut command = Command::new(agent_bin());
        command
            .arg("--config")
            .arg(tmp.config())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if let Some(sensor) = sensor {
            command.env("ANTIMALWARE_TEST_SENSOR", sensor);
        }
        let mut child = command.spawn().unwrap();
        let lines = lines_of(child.stderr.take().unwrap());
        let mut agent = Self {
            child: Some(child),
            lines,
            seen: Vec::new(),
        };
        if sensor.is_some() {
            agent.wait_for("test hooks: mock sensor");
        }
        agent.wait_for("agent ready");
        agent
    }

    fn wait_for(&mut self, needle: &str) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self.lines.recv_timeout(left).unwrap_or_else(|e| {
                panic!(
                    "no line with {needle:?} within {WAIT:?} ({e}); an agent built without \
                     its test hooks? seen {:?}",
                    self.seen
                )
            });
            self.seen.push(line.clone());
            if line.contains(needle) {
                return line;
            }
        }
    }

    fn signal(&self, signal: Signal) {
        let pid = Pid::from_child(self.child.as_ref().unwrap());
        rustix::process::kill_process(pid, signal).unwrap();
    }

    fn wait_exit(mut self) -> Option<i32> {
        wait_child(self.child.take().unwrap(), "the agent")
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

/// Waits for `child` (`what`, for the message) within [`WAIT`]; kills
/// it after that.
fn wait_child(mut child: Child, what: &str) -> Option<i32> {
    match exited_within(&mut child, WAIT) {
        Some(status) => status.code(),
        None => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what}: no exit within {WAIT:?}");
        }
    }
}

fn ctl(socket: &Path, args: &[&str]) -> Output {
    output(Command::new(CTL).arg("--socket").arg(socket).args(args))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A `ctl` process whose stdout the test reads.
fn spawn_ctl(socket: &Path, args: &[&str]) -> (Child, ChildStdout) {
    let mut child = Command::new(CTL)
        .arg("--socket")
        .arg(socket)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    (child, stdout)
}

fn event_line(line: &str) -> antimalware_common::Event {
    match ResponseLine::decode(line.trim_end().as_bytes()) {
        Ok(Decoded::Message(ResponseLine {
            response: Response::Event(event),
            ..
        })) => *event,
        other => panic!("{other:?}: {line}"),
    }
}

/// The mock sensor's kinds, in order (`test_hooks::KINDS` in the agent).
const MOCK_KINDS: [EventKind; 6] = [
    EventKind::ProcessExec,
    EventKind::ProcessExit,
    EventKind::FileCreate,
    EventKind::NetConnect,
    EventKind::AuthSudo,
    EventKind::KernelModuleLoad,
];

#[test]
fn no_agent_is_reported_with_the_path() {
    let tmp = TempDir::new("none");
    let out = ctl(&tmp.socket(), &["status"]);
    assert_eq!(out.status.code(), Some(3));
    let err = text(&out.stderr);
    assert!(err.contains("not running"), "{err}");
    assert!(err.contains(&tmp.socket().display().to_string()), "{err}");

    let stale = tmp.0.join("stale.sock");
    drop(UnixListener::bind(&stale).unwrap());
    // A process another test spawns at this moment may hold a copy of
    // the listener until its exec; wait until nothing listens for sure.
    let deadline = Instant::now() + WAIT;
    while std::os::unix::net::UnixStream::connect(&stale).is_ok() {
        assert!(
            Instant::now() < deadline,
            "the closed listener still accepts after {WAIT:?}"
        );
        thread::sleep(Duration::from_millis(1));
    }
    let out = ctl(&stale, &["events", "tail"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(text(&out.stderr).contains("nothing listens"));
}

#[test]
fn a_socket_it_cannot_open_names_the_group() {
    if rustix::process::geteuid().is_root() {
        return; // root opens any socket
    }
    let tmp = TempDir::new("perm");
    let path = tmp.0.join("ctl.sock");
    let _listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o000)).unwrap();
    let out = ctl(&path, &["status"]);
    assert_eq!(out.status.code(), Some(4));
    let err = text(&out.stderr);
    assert!(err.contains("permission denied"), "{err}");
    assert!(err.contains("admin group"), "{err}");
}

#[test]
fn status_shows_identity_and_counters() {
    let tmp = TempDir::new("status");
    let agent = Agent::start(&tmp, Some("tick"));
    let ready = agent.seen.last().unwrap().clone();
    let out = ctl(&tmp.socket(), &["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    let host = ready
        .split("host id ")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap();
    let boot = ready
        .split("boot id ")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap();
    assert!(
        stdout.contains(&format!("host id         {host}\n")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("boot id         {boot}\n")),
        "{stdout}"
    );
    assert!(stdout.contains(&format!("agent version   {}\n", env!("CARGO_PKG_VERSION"))));
    for needle in [
        "\n  mock  ",
        "queue.consumed",
        "control.requests.served",
        "(not probed)",
    ] {
        assert!(stdout.contains(needle), "{needle}: {stdout}");
    }

    let out = ctl(&tmp.socket(), &["status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let json = text(&out.stdout);
    assert_eq!(json.matches('\n').count(), 1, "one JSON document");
    let status: Status = serde_json::from_str(&json).unwrap();
    assert_eq!(status.host_id.to_string(), host);
    assert_eq!(status.boot_id.to_string(), boot);
    assert_eq!(status.sensors.items()[0].name.as_str(), "mock");
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(value["pipeline"].is_array());
    drop(agent);
}

#[test]
fn tail_json_streams_events_in_order_until_shutdown() {
    let tmp = TempDir::new("tail");
    let agent = Agent::start(&tmp, Some("tick"));
    let (child, stdout) = spawn_ctl(&tmp.socket(), &["events", "tail", "--json"]);
    let lines = lines_of(stdout);
    let mut last_id = None;
    for i in 0..12 {
        let line = next_line(&lines, &format!("event line {i} from ctl"));
        let event = event_line(&line);
        let id = event.event_id.get();
        if let Some(last) = last_id {
            assert_eq!(id, last + 1, "ids in order, none lost at this rate");
        }
        last_id = Some(id);
        let n = usize::try_from(event.ts_mono_ns.as_nanos()).unwrap();
        assert_eq!(event.kind(), MOCK_KINDS[n % 6], "{line}");
    }
    agent.signal(Signal::TERM);
    let deadline = Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match lines.recv_timeout(left) {
            Ok(line) => {
                event_line(&line);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("ctl's output did not end within {WAIT:?} of the agent's shutdown")
            }
        }
    }
    let out = finish(child, "ctl events tail");
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("shutting down"), "{stderr}");
    assert_eq!(agent.wait_exit(), Some(0));
}

#[test]
fn tail_filters_by_kind_and_prints_text() {
    let tmp = TempDir::new("filter");
    let _agent = Agent::start(&tmp, Some("tick"));
    let (mut child, stdout) = spawn_ctl(
        &tmp.socket(),
        &[
            "events",
            "tail",
            "--json",
            "--kind",
            "net.connect",
            "--kind",
            "auth.sudo",
        ],
    );
    let lines = lines_of(stdout);
    for i in 0..4 {
        let line = next_line(&lines, &format!("filtered event line {i}"));
        let kind = event_line(&line).kind();
        assert!(
            matches!(kind, EventKind::NetConnect | EventKind::AuthSudo),
            "{line}"
        );
    }
    let _ = child.kill();
    let _ = child.wait();

    let (mut child, stdout) =
        spawn_ctl(&tmp.socket(), &["events", "tail", "--kind", "net.connect"]);
    let line = next_line(&lines_of(stdout), "a net.connect line");
    assert!(line.contains(" net.connect pid=10"), "{line}");
    assert!(line.contains(" mock-"), "{line}");
    assert!(line.ends_with("tcp remote=192.0.2.1:443\n"), "{line}");
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn tail_into_a_closed_pipe_exits_quietly() {
    let tmp = TempDir::new("pipe");
    let _agent = Agent::start(&tmp, Some("tick"));
    // `ctl events tail --json | head -n 1`
    let (child, stdout) = spawn_ctl(&tmp.socket(), &["events", "tail", "--json"]);
    let reader = thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        (line, stdout)
    });
    let (line, stdout) = join_within(reader, "the first event line from ctl");
    event_line(&line);
    drop(stdout);
    let out = finish(child, "ctl events tail into a closed pipe");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(text(&out.stderr), "", "no panic, no error");
}

/// A fake agent: accepts one connection, reads the request line and
/// answers with `reply` (nothing if empty), then holds the connection for
/// `hold`.
fn fake_agent(tmp: &TempDir, reply: impl Into<String>, hold: Duration) -> PathBuf {
    let reply = reply.into();
    let path = tmp.0.join("fake.sock");
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        let mut stream = stream;
        let _ = stream.write_all(reply.as_bytes());
        thread::sleep(hold);
    });
    path
}

#[test]
fn protocol_errors_from_the_agent_have_their_own_exit_codes() {
    let cases: [(&str, &[&str], &str, i32, &str); 10] = [
        (
            "version",
            &["status"],
            "{\"v\":2,\"id\":\"1\",\"type\":\"status\",\"body\":{}}\n",
            5,
            "the agent speaks version 2, this ctl version 1",
        ),
        (
            "error",
            &["status"],
            "{\"v\":1,\"id\":\"1\",\"type\":\"error\",\"body\":{\"code\":\"permission_denied\",\"message\":\"no\\u001b[2J\"}}\n",
            1,
            "the agent answered permission_denied: no\\x1b[2J",
        ),
        (
            "garbage",
            &["status"],
            "not json\n",
            5,
            "malformed line from the agent",
        ),
        (
            "too-slow",
            &["events", "tail"],
            "{\"v\":1,\"id\":\"1\",\"type\":\"end\",\"body\":{\"reason\":\"too_slow\"}}\n",
            7,
            "read too slowly",
        ),
        (
            "lost",
            &["events", "tail"],
            "{\"v\":1,\"id\":\"1\",\"type\":\"lost\",\"body\":{\"count\":\"12\"}}\n{\"v\":1,\"id\":\"1\",\"type\":\"end\",\"body\":{\"reason\":\"complete\"}}\n",
            0,
            "dropped 12 events",
        ),
        (
            "closed",
            &["status"],
            "",
            5,
            "closed the connection without an answer",
        ),
        (
            "other-id",
            &["status"],
            "{\"v\":1,\"id\":\"2\",\"type\":\"lost\",\"body\":{\"count\":\"1\"}}\n",
            5,
            "a line from the agent for another request",
        ),
        (
            "half-line",
            &["status"],
            "{\"v\":1,\"id\":\"1\",",
            5,
            "closed the connection in the middle of a line",
        ),
        (
            "unended",
            &["events", "tail"],
            "",
            5,
            "closed the stream without ending it",
        ),
        (
            "other-end",
            &["events", "tail"],
            "{\"v\":1,\"id\":\"1\",\"type\":\"end\",\"body\":{\"reason\":\"maintenance\"}}\n",
            7,
            "the agent ended the stream: maintenance",
        ),
    ];
    for (label, args, reply, code, message) in cases {
        let tmp = TempDir::new(&format!("fake-{label}"));
        let path = fake_agent(&tmp, reply, Duration::ZERO);
        let out = ctl(&path, args);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{label}: {err}");
        assert!(err.contains(message), "{label}: {err}");
    }
}

#[test]
fn a_connection_reset_is_a_protocol_error_not_a_timeout() {
    // The agent closes with ctl's request unread: ctl's read fails with
    // ECONNRESET, which is a broken connection (5), not a timeout (6).
    let tmp = TempDir::new("reset");
    let path = tmp.0.join("fake.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        // Take one byte of the request, so the rest is left unread.
        let mut one = [0u8; 1];
        (&stream).read_exact(&mut one).unwrap();
        drop(stream);
    });
    let out = ctl(&path, &["status"]);
    join_within(server, "the fake agent");
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(5), "{err}");
    assert!(err.contains("reading from the agent failed"), "{err}");
}

#[test]
fn a_silent_agent_times_out() {
    let tmp = TempDir::new("silent");
    let path = fake_agent(&tmp, "", WAIT);
    let out = output(
        Command::new(CTL)
            .env("ANTIMALWARE_CTL_TEST_TIMEOUT_MS", "300")
            .arg("--socket")
            .arg(&path)
            .arg("status"),
    );
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("no answer from the agent in time"));
}

#[test]
fn output_that_cannot_be_written_is_an_error() {
    // A full disk, not a closed pipe: exit 1 with the reason.
    let child = Command::new(CTL)
        .arg("--help")
        .stdin(Stdio::null())
        .stdout(fs::File::create("/dev/full").unwrap())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let out = finish(child, "ctl --help into /dev/full");
    assert_eq!(out.status.code(), Some(1));
    let err = text(&out.stderr);
    assert!(
        err.starts_with("antimalware-ctl: cannot write output: "),
        "{err}"
    );
}

/// The state letter of process `pid` (`R`, `S`, `T`, ...) from
/// `/proc/<pid>/stat`.
fn proc_state(pid: u32) -> char {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let after = stat.rsplit_once(") ").unwrap().1;
    after.chars().next().unwrap()
}

fn wait_state(pid: u32, done: impl Fn(char) -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done(proc_state(pid)) {
        assert!(
            Instant::now() < deadline,
            "the awaited state not within {WAIT:?}; state {}",
            proc_state(pid)
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_status_wait_survives_a_stop_and_continue() {
    // Ctrl-Z and `fg` while ctl waits: after SIGCONT the kernel ends the
    // wait for the answer with EINTR (signal(7): a socket with a receive
    // timeout). ctl must go on waiting, not report a broken connection.
    let tmp = TempDir::new("stopcont");
    let path = tmp.0.join("fake.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (got_request, request_seen) = mpsc::channel();
    let (answer, answer_now) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        got_request.send(()).unwrap();
        answer_now
            .recv_timeout(WAIT)
            .unwrap_or_else(|e| panic!("no cue to answer within {WAIT:?} ({e})"));
        let status = Status {
            agent_version: NameText::from("0.0.0-fake"),
            schema_version: SCHEMA_VERSION,
            host_id: "01234567-89ab-cdef-0123-456789abcdef".parse().unwrap(),
            boot_id: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".parse().unwrap(),
            uptime_ns: 0,
            sensors: List::new(),
            pipeline: List::new(),
            capabilities: List::new(),
        };
        let line = ResponseLine {
            id: Some(RequestId::new(1)),
            response: Response::Status(status),
        };
        let mut stream = stream;
        // Fails if ctl already gave up; the exit code says why.
        let _ = stream.write_all(&line.encode().unwrap());
    });
    let mut child = Command::new(CTL)
        .arg("--socket")
        .arg(&path)
        .arg("status")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let raw = child.id();
    let pid = Pid::from_child(&child);
    let stopped = (|| {
        request_seen.recv_timeout(WAIT).ok()?;
        wait_state(raw, |s| s == 'S');
        rustix::process::kill_process(pid, Signal::STOP).ok()?;
        wait_state(raw, |s| s == 'T');
        rustix::process::kill_process(pid, Signal::CONT).ok()?;
        wait_state(raw, |s| s != 'T');
        answer.send(()).ok()
    })();
    if stopped.is_none() {
        let _ = child.kill();
    }
    let out = finish(child, "ctl status");
    join_within(server, "the fake agent");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("agent version   0.0.0-fake\n"));
}

#[test]
fn usage_and_help() {
    let out = output(Command::new(CTL).arg("frob"));
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("unknown command `frob`"));
    let out = output(Command::new(CTL).arg("--help"));
    assert_eq!(out.status.code(), Some(0));
    let help = text(&out.stdout);
    for needle in [
        "exit codes:",
        "events tail",
        "config check",
        "--socket",
        "  7  ",
        "  8  ",
        "  9  ",
        "  10 ",
    ] {
        assert!(help.contains(needle), "{needle}");
    }
}

/// `config check` and the agent's `--check-config` on the same file.
fn check_both(file: &Path) -> (Output, Output) {
    let ctl = output(
        Command::new(CTL)
            .args(["config", "check", "--file"])
            .arg(file),
    );
    let agent = output(
        Command::new(agent_bin())
            .args(["--check-config", "--config"])
            .arg(file),
    );
    (ctl, agent)
}

#[test]
fn config_check_gives_the_agents_verdict_with_the_agent_stopped() {
    let tmp = TempDir::new("check");
    assert!(!tmp.socket().exists(), "no agent runs for these checks");

    let good = tmp.config();
    let (ctl, agent) = check_both(&good);
    assert_eq!(ctl.status.code(), Some(0), "{}", text(&ctl.stderr));
    assert_eq!(
        text(&ctl.stdout),
        format!("{}: configuration is valid\n", good.display())
    );
    assert_eq!(text(&ctl.stdout), text(&agent.stdout));
    assert_eq!(text(&ctl.stderr), "");

    let bad = tmp.0.join("bad.toml");
    fs::write(
        &bad,
        "[agent]\nlog_level = \"debug\"\n\n[pipeline]\nqueue_capacity = 5\n",
    )
    .unwrap();
    fs::set_permissions(&bad, Permissions::from_mode(0o600)).unwrap();
    let (ctl, agent) = check_both(&bad);
    assert_eq!(ctl.status.code(), Some(8));
    assert_eq!(agent.status.code(), Some(3));
    let message = text(&agent.stderr);
    assert!(
        message.contains("line 5, key `pipeline.queue_capacity`: out of range"),
        "{message}"
    );
    assert_eq!(text(&ctl.stderr), format!("antimalware-ctl: {message}"));
    assert_eq!(text(&ctl.stdout), "");

    // Unsafe: the agent refuses it, so the check does.
    fs::set_permissions(&bad, Permissions::from_mode(0o622)).unwrap();
    let (ctl, agent) = check_both(&bad);
    assert_eq!(ctl.status.code(), Some(8));
    assert!(text(&ctl.stderr).contains("writable by group or others"));
    assert_eq!(
        text(&ctl.stderr),
        format!("antimalware-ctl: {}", text(&agent.stderr))
    );

    let missing = tmp.0.join("missing.toml");
    let (ctl, agent) = check_both(&missing);
    assert_eq!(ctl.status.code(), Some(9));
    assert_eq!(agent.status.code(), Some(5));
    let err = text(&ctl.stderr);
    assert!(
        err.starts_with(&format!("antimalware-ctl: {}", text(&agent.stderr))),
        "{err}"
    );
    assert!(err.contains("No such file"), "{err}");
    assert!(
        err.contains("cannot read the file, so it was not checked"),
        "{err}"
    );

    if !rustix::process::geteuid().is_root() {
        fs::set_permissions(&good, Permissions::from_mode(0o000)).unwrap();
        let (ctl, _) = check_both(&good);
        assert_eq!(ctl.status.code(), Some(9));
        let err = text(&ctl.stderr);
        assert!(
            err.contains("Permission denied") && err.contains("run the check as root"),
            "{err}"
        );
        fs::set_permissions(&good, Permissions::from_mode(0o600)).unwrap();
    }

    let out = output(Command::new(CTL).args(["config", "check", "--file"]));
    assert_eq!(out.status.code(), Some(2));
}

const BOOT: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

/// An `event` line for request 1, as an agent sends it.
fn sample_event_line(event_id: u64) -> String {
    format!(
        concat!(
            r#"{{"v":1,"id":"1","type":"event","body":{{"event_id":"{}","#,
            r#""boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","#,
            r#""host_id":"01234567-89ab-cdef-0123-456789abcdef","#,
            r#""ts_mono_ns":"100","ts_wall":"200","kind":"file.create","#,
            r#""proc":{{"key":{{"pid":1,"start_ns":"1"}}}},"payload":{{"path":"/tmp/x"}}}}}}"#,
            "\n"
        ),
        event_id
    )
}

fn ack_line(next: u64) -> String {
    format!(
        "{{\"v\":1,\"id\":\"1\",\"type\":\"subscribed\",\"body\":{{\"boot_id\":\"{BOOT}\",\"next_event_id\":\"{next}\"}}}}\n"
    )
}

const END_COMPLETE: &str =
    "{\"v\":1,\"id\":\"1\",\"type\":\"end\",\"body\":{\"reason\":\"complete\"}}\n";

#[test]
fn tail_reads_the_acknowledgement_first_and_works_without_one() {
    let event = sample_event_line(7);
    let cases: [(&str, String, i32, &str, &str); 9] = [
        // An agent with acknowledgements: --json prints the events only.
        ("ack", [ack_line(7), event.clone(), END_COMPLETE.to_owned()].concat(), 0, &event, ""),
        // An agent older than this ctl sends none: the first event is
        // taken as the start of the stream.
        ("no-ack", [event.clone(), END_COMPLETE.to_owned()].concat(), 0, &event, ""),
        // A line type of a newer agent is skipped, wherever it comes.
        (
            "unknown-first",
            [
                "{\"v\":1,\"id\":\"1\",\"type\":\"progress\",\"body\":{}}\n".to_owned(),
                ack_line(7),
                event.clone(),
                END_COMPLETE.to_owned(),
            ]
            .concat(),
            0,
            &event,
            "",
        ),
        (
            "wrong-first",
            "{\"v\":1,\"id\":\"1\",\"type\":\"error\",\"body\":{\"code\":\"internal\",\"message\":\"m\"}}\n{\"v\":1,\"id\":\"1\",\"type\":\"lost\",\"body\":{\"count\":\"1\"}}\n".to_owned(),
            1,
            "",
            "the agent answered internal: m",
        ),
        (
            "status-first",
            format!(
                "{{\"v\":1,\"id\":\"1\",\"type\":\"status\",\"body\":{{\"agent_version\":\"0\",\"schema_version\":1,\"host_id\":\"01234567-89ab-cdef-0123-456789abcdef\",\"boot_id\":\"{BOOT}\",\"uptime_ns\":\"0\"}}}}\n"
            ),
            5,
            "",
            "unexpected `status` line from the agent",
        ),
        (
            "ack-later",
            [ack_line(7), event.clone(), ack_line(8)].concat(),
            5,
            &event,
            "unexpected `subscribed` line from the agent",
        ),
        (
            "unavailable",
            "{\"v\":1,\"id\":\"1\",\"type\":\"error\",\"body\":{\"code\":\"unavailable\",\"message\":\"not yet\"}}\n".to_owned(),
            1,
            "",
            "this agent cannot serve the request: not yet",
        ),
        (
            "busy",
            "{\"v\":1,\"id\":\"1\",\"type\":\"error\",\"body\":{\"code\":\"busy\",\"message\":\"at a limit\"}}\n".to_owned(),
            10,
            "",
            "the agent is busy, try again later: at a limit",
        ),
        // A connection-level error has no id: the request was not served.
        (
            "too-many",
            "{\"v\":1,\"type\":\"error\",\"body\":{\"code\":\"busy\",\"message\":\"too many clients\"}}\n".to_owned(),
            10,
            "",
            "the agent is busy, try again later: too many clients",
        ),
    ];
    for (label, reply, code, stdout, message) in cases {
        let tmp = TempDir::new(&format!("ack-{label}"));
        let path = fake_agent(&tmp, reply, Duration::ZERO);
        let out = ctl(&path, &["events", "tail", "--json"]);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{label}: {err}");
        assert_eq!(text(&out.stdout), stdout, "{label}");
        if message.is_empty() {
            assert_eq!(err, "", "{label}");
        } else {
            assert!(err.contains(message), "{label}: {err}");
        }
    }
    // Text output: the acknowledgement prints nothing either.
    let tmp = TempDir::new("ack-text");
    let path = fake_agent(
        &tmp,
        [ack_line(7), event.clone(), END_COMPLETE.to_owned()].concat(),
        Duration::ZERO,
    );
    let out = ctl(&path, &["events", "tail"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    assert!(stdout.contains(" file.create pid=1 "), "{stdout}");
}

#[test]
fn connection_errors_without_an_id_have_their_exit_codes() {
    for (label, reply, code, message) in [
        (
            "busy",
            "{\"v\":1,\"type\":\"error\",\"body\":{\"code\":\"busy\",\"message\":\"too many clients\"}}\n",
            10,
            "the agent is busy, try again later: too many clients",
        ),
        (
            "malformed",
            "{\"v\":1,\"type\":\"error\",\"body\":{\"code\":\"malformed\",\"message\":\"line too long\"}}\n",
            1,
            "the agent answered malformed: line too long",
        ),
        (
            "older-agent",
            "{\"v\":1,\"type\":\"error\",\"body\":{\"code\":\"internal\",\"message\":\"too many clients\"}}\n",
            1,
            "the agent answered internal: too many clients",
        ),
    ] {
        let tmp = TempDir::new(&format!("conn-{label}"));
        let path = fake_agent(&tmp, reply, Duration::ZERO);
        let out = ctl(&path, &["status"]);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{label}: {err}");
        assert!(err.contains(message), "{label}: {err}");
    }
}

/// A fake agent that reads the request, waits for `go`, then writes
/// `reply` and holds the connection until the client closes it.
fn fake_agent_on_cue(tmp: &TempDir, reply: String) -> (PathBuf, mpsc::Sender<()>) {
    let path = tmp.0.join("fake.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (go, cue) = mpsc::channel::<()>();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        if cue.recv_timeout(WAIT).is_err() {
            return;
        }
        let mut stream = stream;
        let _ = stream.write_all(reply.as_bytes());
        let mut rest = Vec::new();
        let _ = reader.read_to_end(&mut rest);
    });
    (path, go)
}

#[test]
fn tail_waits_past_a_missing_or_late_acknowledgement() {
    let event = sample_event_line(3);
    for (label, reply) in [
        // A quiet agent older than this ctl: no acknowledgement, events later.
        (
            "quiet-old",
            [event.clone(), END_COMPLETE.to_owned()].concat(),
        ),
        // A slow agent: the acknowledgement after the wait, still first.
        (
            "late-ack",
            [ack_line(3), event.clone(), END_COMPLETE.to_owned()].concat(),
        ),
    ] {
        let tmp = TempDir::new(label);
        let (path, go) = fake_agent_on_cue(&tmp, reply);
        let mut child = Command::new(CTL)
            .env("ANTIMALWARE_CTL_TEST_TIMEOUT_MS", "200")
            .arg("--socket")
            .arg(&path)
            .args(["events", "tail", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = lines_of(child.stderr.take().unwrap());
        let notice = lines.recv_timeout(WAIT).unwrap_or_else(|e| {
            let _ = child.kill();
            panic!("{label}: no notice within {WAIT:?} ({e})");
        });
        assert!(
            notice.contains("did not acknowledge the subscription in time"),
            "{label}: {notice}"
        );
        go.send(()).unwrap();
        let out = finish(child, &format!("{label}: ctl events tail"));
        assert_eq!(out.status.code(), Some(0), "{label}");
        assert_eq!(text(&out.stdout), event, "{label}");
        assert!(
            lines.try_iter().next().is_none(),
            "{label}: one notice only"
        );
    }
}
