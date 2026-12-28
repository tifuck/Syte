//! Runs the real `syte-ctl` against the real agent (and against
//! fake agents for the error paths). Unprivileged; files live in fresh
//! temp directories; every agent started is stopped or killed.
//!
//! The agent binary is the one `cargo test --workspace` builds next to
//! `syte-ctl`; its integration tests enable its `test-hooks`
//! feature, which provides the mock sensor these tests use
//! (`SYTE_TEST_SENSOR`). Every wait fails the test after
//! `support::WAIT`.
#![cfg(test)]

#[path = "../src/output/fixture.rs"]
mod fixture;
mod support;

use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal};
use support::{KillOnDrop, WAIT, exited_within, finish, join_within, lines_of, next_line, output};
use syte_common::{
    Acknowledged, ActorKind, Alert, AlertAudit, AlertHistory, AlertItem, AlertState, AuditAction,
    Category, Confidence, Cursor, Decoded, EndReason, Event, EventId, EventKey, EventKind,
    EventPayload, Evidence, List, MonoTime, NameText, RequestId, Response, ResponseLine,
    SCHEMA_VERSION, Severity, Status, TitleText, User, WallTime,
};

const CTL: &str = env!("CARGO_BIN_EXE_syte-ctl");

fn agent_bin() -> PathBuf {
    let path = Path::new(CTL).with_file_name("syte-agent");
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
        let path = std::env::temp_dir().join(format!("syte-ctl-it-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("run/ctl.sock")
    }

    fn config(&self) -> PathBuf {
        self.config_with("")
    }

    /// The configuration with `extra` sections after `[control]`.
    fn config_with(&self, extra: &str) -> PathBuf {
        let path = self.0.join("agent.toml");
        let text = format!(
            "[agent]\nstate_dir = \"{}\"\n[control]\nsocket_path = \"{}\"\n{extra}",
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
        Self::start_config(&tmp.config(), sensor)
    }

    fn start_config(config: &Path, sensor: Option<&str>) -> Self {
        Self::start_with(config, sensor, &[])
    }

    /// As [`start_config`](Self::start_config), with `env` set for the
    /// agent (its test hooks, `SYTE_TEST_CONTROL`).
    fn start_with(config: &Path, sensor: Option<&str>, env: &[(&str, &str)]) -> Self {
        let mut command = Command::new(agent_bin());
        command
            .arg("--config")
            .arg(config)
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if let Some(sensor) = sensor {
            command.env("SYTE_TEST_SENSOR", sensor);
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

/// A `ctl` process whose stdout the test reads, killed and reaped when
/// dropped.
fn spawn_ctl(socket: &Path, args: &[&str]) -> (KillOnDrop, ChildStdout) {
    let mut child: KillOnDrop = Command::new(CTL)
        .arg("--socket")
        .arg(socket)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
        .into();
    let stdout = child.stdout.take().unwrap();
    (child, stdout)
}

fn event_line(line: &str) -> syte_common::Event {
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
    for args in [&["status"][..], &["alerts", "list"][..]] {
        let out = ctl(&path, args);
        assert_eq!(out.status.code(), Some(4), "{args:?}");
        let err = text(&out.stderr);
        assert!(err.contains("permission denied"), "{err}");
        assert!(err.contains("admin group"), "{err}");
    }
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
        "namespace.pid.initial",
        "namespace.time.initial",
        "\n  kernel.btf ",
        "\n  bpf.lsm ",
        "\n  cgroup.v2 ",
        "\n  kernel.version_floor ",
        "\n  systemd ",
        // The mock sensor is not the process sensor; nothing is required.
        "\nhealth          degraded\n",
        "\n  process.exec not covered (sensor.process.attached not reported)\n",
    ] {
        assert!(stdout.contains(needle), "{needle}: {stdout}");
    }
    assert!(!stdout.contains("required"), "{stdout}");
    // The system call probes never run unprivileged.
    for name in [
        "bpf.ring_buffer",
        "fanotify",
        "fanotify.permission",
        "fanotify.mark_ignore",
        "fanotify.mark_evictable",
        "fanotify.report_target_fid",
    ] {
        let line = stdout
            .lines()
            .find(|l| l.split_whitespace().next() == Some(name))
            .unwrap_or_else(|| panic!("{name}: {stdout}"));
        assert_eq!(
            line.split_whitespace().collect::<Vec<_>>(),
            [name, "unavailable", "not", "determined:", "needs", "root"],
            "{stdout}"
        );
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
    assert!(value["coverage"]["generation"].is_string());
    assert!(!status.health_problems().is_empty());
    assert!(stdout.contains("coverage  generation="));
    assert!(stdout.contains("udp_monitor requested=false running=false"));
    assert!(stdout.contains("gaps across restarts unknown"));
    drop(agent);
}

#[test]
fn status_json_keeps_rule_health_outside_the_pipeline() {
    let reply = concat!(
        r#"{"v":1,"id":"1","type":"status","body":{"agent_version":"1","schema_version":1,"#,
        r#""host_id":"01234567-89ab-cdef-0123-456789abcdef","#,
        r#""boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","uptime_ns":"0","#,
        r#""rule_health":{"homes_dropped":"1","homes_unresolved":"2","#,
        r#""home_read_failures":"3","evaluations_exhausted":"18446744073709551615"}}}"#,
        "\n"
    );
    let (code, out, err) = against_fake("rule-health", &["status", "--json"], reply);
    assert_eq!(code, Some(0), "{err}");
    let sent: serde_json::Value = serde_json::from_str(reply).unwrap();
    let printed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(printed["rule_health"], sent["body"]["rule_health"]);
    assert!(printed["pipeline"].as_array().unwrap().is_empty());
    assert!(printed.get("coverage").is_none());
    let (code, out, err) = against_fake("legacy-health", &["status"], reply);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("health          degraded"));
    assert!(out.contains("coverage unknown (not reported)"));
    assert!(out.contains("delivery unknown"));
}

#[test]
fn pre_exec_summary_is_text_only() {
    let flag = |name: &str| syte_common::Counter {
        name: syte_common::Ident::new(name).unwrap(),
        value: 1,
    };
    let reply = serde_json::json!({
        "v":1,"id":"1","type":"status","body":{
            "agent_version":"1","schema_version":1,"boot_id":BOOT,
            "host_id":"01234567-89ab-cdef-0123-456789abcdef","uptime_ns":"0",
            "pipeline":[flag("preexec.configured"),flag("preexec.armed")]
        }
    });
    let line = format!("{reply}\n");
    let (code, shown, err) = against_fake("preexec", &["status"], &line);
    assert_eq!(code, Some(0), "{err}");
    assert!(shown.contains("pre-exec        armed (eligible files directly in /var/tmp"));
    assert!(shown.contains("selected local SHA-256 list only"));
    assert!(!shown.contains("0 ms"));
    let (code, out, err) = against_fake("preexec-json", &["status", "--json"], &line);
    assert_eq!(code, Some(0), "{err}");
    let printed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(printed["pipeline"], reply["body"]["pipeline"]);
    assert!(printed.get("preexec").is_none());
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
            .env("SYTE_CTL_TEST_TIMEOUT_MS", "300")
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
    assert!(err.starts_with("syte-ctl: cannot write output: "), "{err}");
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
            ..fixture::healthy()
        };
        let line = ResponseLine {
            id: Some(RequestId::new(1)),
            response: Response::Status(status),
        };
        let mut stream = stream;
        // Fails if ctl already gave up; the exit code says why.
        let _ = stream.write_all(&line.encode().unwrap());
    });
    let mut child: KillOnDrop = Command::new(CTL)
        .arg("--socket")
        .arg(&path)
        .arg("status")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
        .into();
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
    assert!(text(&out.stdout).contains("health          ok\n"));
}

/// A `ctl` stopped with SIGSTOP when an assertion fails is killed and
/// reaped as the test unwinds: its stdout ends, which a stopped process
/// cannot do on its own.
#[test]
fn a_stopped_ctl_is_killed_and_reaped_when_a_test_fails() {
    struct Stopped;
    let tmp = TempDir::new("unwind");
    let path = tmp.0.join("fake.sock");
    // Never accepts: ctl waits for an answer.
    let _listener = UnixListener::bind(&path).unwrap();
    let (child, stdout) = spawn_ctl(&path, &["status"]);
    let stdout = lines_of(stdout);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        rustix::process::kill_process(Pid::from_child(&child), Signal::STOP).unwrap();
        wait_state(child.id(), |s| s == 'T');
        std::panic::resume_unwind(Box::new(Stopped));
    }));
    assert!(unwound.is_err_and(|p| p.is::<Stopped>()), "ctl was stopped");
    assert_eq!(
        stdout.recv_timeout(WAIT),
        Err(mpsc::RecvTimeoutError::Disconnected),
        "the stopped ctl is gone"
    );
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
        "alerts list",
        "alerts show",
        "alerts ack",
        "config check",
        "config show",
        "rules list",
        "allowlist list",
        "actions list",
        "respond <action> <alert-id>",
        "--apply <agent-boot>/<preview-seq>",
        "peer PIDFD support required",
        "multi-member suspend-tree and resume refused",
        "quarantine requires pre-existing fs-verity",
        "and --force even for preview",
        "conntrack NEW only",
        "Behavior rules remain report-only",
        "preexec-lab with pre_exec_list",
        "known-bad files directly in /var/tmp",
        "0 ms timeout allows immediately",
        "observations",
        "--before",
        "--reconnect",
        "--socket",
        "scan <path>",
        "  7  ",
        "  8  ",
        "  9  ",
        "  10 ",
        "  11 ",
        "  13 ",
        "  14 ",
        "  15 ",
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
    assert_eq!(text(&ctl.stderr), format!("syte-ctl: {message}"));
    assert_eq!(text(&ctl.stdout), "");

    // Unsafe: the agent refuses it, so the check does.
    fs::set_permissions(&bad, Permissions::from_mode(0o622)).unwrap();
    let (ctl, agent) = check_both(&bad);
    assert_eq!(ctl.status.code(), Some(8));
    assert!(text(&ctl.stderr).contains("writable by group or others"));
    assert_eq!(
        text(&ctl.stderr),
        format!("syte-ctl: {}", text(&agent.stderr))
    );

    let missing = tmp.0.join("missing.toml");
    let (ctl, agent) = check_both(&missing);
    assert_eq!(ctl.status.code(), Some(9));
    assert_eq!(agent.status.code(), Some(5));
    let err = text(&ctl.stderr);
    assert!(
        err.starts_with(&format!("syte-ctl: {}", text(&agent.stderr))),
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
            .env("SYTE_CTL_TEST_TIMEOUT_MS", "200")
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

const HOST: &str = "01234567-89ab-cdef-0123-456789abcdef";
/// `ts_wall` 200 ns, as `ctl` prints it.
const EPOCH: &str = "1970-01-01T00:00:00.000Z";

/// A stored alert `event_id` citing the event before it, with `state`.
fn alert_item(event_id: u64, state: Option<AlertState>) -> AlertItem {
    let alert = Alert {
        rule_id: NameText::from("LNX-0001"),
        title: TitleText::from("Shell \u{1b}[2J from web"),
        category: Category::Behavior,
        severity: Severity::High,
        confidence: Confidence::Medium,
        attack: List::new(),
        count: NonZeroU32::MIN,
        evidence: Evidence {
            events: List::from_items([EventKey {
                boot_id: BOOT.parse().unwrap(),
                event_id: EventId::new(event_id - 1),
            }]),
            ..Evidence::default()
        },
    };
    AlertItem {
        cursor: Cursor::new(&format!("c-{event_id}")).unwrap(),
        alert: Event {
            event_id: EventId::new(event_id),
            boot_id: BOOT.parse().unwrap(),
            host_id: HOST.parse().unwrap(),
            ts_mono_ns: MonoTime::from_nanos(100),
            ts_wall: WallTime::from_unix_nanos(200),
            proc: None,
            payload: EventPayload::AlertRaise(alert),
        },
        state,
    }
}

fn acked() -> AlertState {
    AlertState {
        acknowledged: Some(Acknowledged {
            at: WallTime::from_unix_nanos(200),
            by: User {
                id: Some("0".parse().unwrap()),
                name: Some(NameText::from("root")),
            },
        }),
        ..AlertState::default()
    }
}

/// `item` as the `alert` line of request 1.
fn alert_line(item: AlertItem) -> String {
    let line = ResponseLine {
        id: Some(RequestId::new(1)),
        response: Response::Alert(Box::new(item)),
    };
    String::from_utf8(line.encode().unwrap()).unwrap()
}

fn end_line(reason: &str, cursor: Option<&str>) -> String {
    let cursor = cursor.map_or_else(String::new, |c| format!(",\"cursor\":\"{c}\""));
    format!(
        "{{\"v\":1,\"id\":\"1\",\"type\":\"end\",\"body\":{{\"reason\":\"{reason}\"{cursor}}}}}\n"
    )
}

fn error_line(code: &str, message: &str) -> String {
    format!(
        "{{\"v\":1,\"id\":\"1\",\"type\":\"error\",\"body\":{{\"code\":\"{code}\",\"message\":\"{message}\"}}}}\n"
    )
}

/// A case of `alerts list`: label, arguments after `alerts`, the reply,
/// exit code, stdout, text on stderr.
type ListCase<'a> = (&'a str, Vec<&'a str>, String, i32, String, String);

/// `ctl args` against a fake agent that answers `reply`: the exit code,
/// stdout and stderr.
fn against_fake(label: &str, args: &[&str], reply: &str) -> (Option<i32>, String, String) {
    let tmp = TempDir::new(&format!("fake-{label}"));
    let path = fake_agent(&tmp, reply, Duration::ZERO);
    let out = ctl(&path, args);
    (out.status.code(), text(&out.stdout), text(&out.stderr))
}

#[test]
fn alerts_list_prints_pages_and_checks_the_answer() {
    let open = alert_line(alert_item(7, Some(AlertState::default())));
    let reopened = AlertState {
        reopened: true,
        ..AlertState::default()
    };
    let line_7 = format!(
        "{BOOT}/7 high     open         count=1 first={EPOCH} last={EPOCH} LNX-0001 \
         Shell \\x1b[2J from web\n"
    );
    let not_alert = {
        let mut item = alert_item(7, None);
        item.alert = event_line(&sample_event_line(5));
        alert_line(item)
    };
    let end = end_line("complete", Some("c-7"));
    // A state that does not decode, and fields and line types newer than
    // this ctl.
    assert!(open.contains("\"state\":{\"history\":[]}"), "{open}");
    let bad_state = open.replace("\"history\":[]", "\"history\":[],\"reopened\":\"yes\"");
    let newer = open.replace("\"history\":[]", "\"history\":[],\"score\":1");
    let note = "{\"v\":1,\"id\":\"1\",\"type\":\"note\",\"body\":{}}\n";
    let cases: Vec<ListCase<'_>> =
        vec![
        (
            "text",
            vec!["list"],
            format!("{open}{end}"),
            0,
            line_7.clone(),
            String::new(),
        ),
        (
            "json",
            vec!["list", "--json"],
            format!("{open}{end}"),
            0,
            open.clone(),
            String::new(),
        ),
        (
            "unknown-state",
            vec!["list"],
            format!("{}{end}", alert_line(alert_item(7, None))),
            0,
            line_7.replace("open        ", "unknown     "),
            String::new(),
        ),
        (
            "reopened",
            vec!["list", "--unacked"],
            format!("{}{end}", alert_line(alert_item(7, Some(reopened)))),
            0,
            line_7.replace("open        ", "reopened    "),
            String::new(),
        ),
        (
            "acknowledged",
            vec!["list"],
            format!("{}{end}", alert_line(alert_item(7, Some(acked())))),
            0,
            line_7.replace("open        ", "acknowledged"),
            String::new(),
        ),
        (
            "empty",
            vec!["list", "--unacked"],
            end_line("complete", None),
            0,
            "no unacknowledged alerts\n".to_owned(),
            String::new(),
        ),
        (
            "empty-after",
            vec!["list", "--since", "c-3"],
            end_line("complete", Some("c-3")),
            0,
            "no alerts after this cursor\n".to_owned(),
            String::new(),
        ),
        (
            "empty-json",
            vec!["list", "--json"],
            end_line("complete", None),
            0,
            String::new(),
            String::new(),
        ),
        (
            "page-full",
            vec!["list", "--limit", "1", "--unacked"],
            format!("{open}{}", end_line("complete", Some("c'7$x"))),
            0,
            line_7.clone(),
            "more alerts may follow: alerts list --since 'c'\\''7$x' --limit 1 --unacked"
                .to_owned(),
        ),
        (
            "over-limit",
            vec!["list", "--limit", "1"],
            format!("{open}{open}{end}"),
            5,
            line_7.clone(),
            "the agent sent more than the 1 alerts asked for".to_owned(),
        ),
        (
            "acked-for-unacked",
            vec!["list", "--unacked"],
            format!("{}{end}", alert_line(alert_item(7, Some(acked())))),
            5,
            String::new(),
            format!("the agent listed the acknowledged alert {BOOT}/7 for --unacked"),
        ),
        (
            "shutdown",
            vec!["list"],
            format!("{open}{}", end_line("shutdown", None)),
            7,
            line_7.clone(),
            "the agent ended the answer early (the agent is shutting down); it is incomplete"
                .to_owned(),
        ),
        (
            "other-end",
            vec!["list"],
            end_line("maintenance", None),
            7,
            String::new(),
            "the agent ended the answer early (maintenance)".to_owned(),
        ),
        (
            "event-line",
            vec!["list"],
            sample_event_line(3),
            5,
            String::new(),
            "unexpected `event` line from the agent".to_owned(),
        ),
        (
            "not-an-alert",
            vec!["list"],
            format!("{not_alert}{end}"),
            5,
            String::new(),
            "an `alert` line from the agent carries a file.create event".to_owned(),
        ),
        (
            "unended",
            vec!["list"],
            open.clone(),
            5,
            line_7.clone(),
            "closed the connection without an answer".to_owned(),
        ),
        (
            "unavailable",
            vec!["list"],
            error_line("unavailable", "alert store not wired"),
            1,
            String::new(),
            "this agent cannot serve the request: alert store not wired".to_owned(),
        ),
        (
            "denied",
            vec!["list"],
            error_line("permission_denied", "no\\u001b[2J"),
            1,
            String::new(),
            "the agent answered permission_denied: no\\x1b[2J".to_owned(),
        ),
        (
            "invalid",
            vec!["list", "--unacked"],
            error_line("invalid_request", "unknown field `acknowledged`"),
            1,
            String::new(),
            "the agent answered invalid_request: unknown field `acknowledged`".to_owned(),
        ),
        (
            "malformed-state",
            vec!["list"],
            format!("{open}{bad_state}{end}"),
            5,
            line_7.clone(),
            "the agent sent a `alert` line this ctl cannot read (malformed, or newer than this \
             ctl); the answer is incomplete"
                .to_owned(),
        ),
        (
            "malformed-state-json",
            vec!["list", "--json"],
            format!("{open}{bad_state}{end}"),
            5,
            open.clone(),
            "the answer is incomplete".to_owned(),
        ),
        (
            "unknown-alert-kind",
            vec!["list", "--json"],
            format!("{}{end}", open.replace("alert.raise", "alert.update")),
            5,
            String::new(),
            "`alert` line this ctl cannot read".to_owned(),
        ),
        (
            "unknown-event-kind",
            vec!["list"],
            format!("{}{end}", sample_event_line(3).replace("file.create", "usb.attach")),
            5,
            String::new(),
            "`event` line this ctl cannot read".to_owned(),
        ),
        (
            "newer-fields-and-lines",
            vec!["list"],
            format!("{newer}{note}{end}"),
            0,
            line_7.clone(),
            String::new(),
        ),
        (
            "newer-fields-json",
            vec!["list", "--json"],
            format!("{newer}{note}{end}"),
            0,
            newer.clone(),
            String::new(),
        ),
        (
            // A read: `busy` with an id is retried later, as ever.
            "busy-with-id",
            vec!["list"],
            error_line("busy", "the alert store did not answer in time; try again"),
            10,
            String::new(),
            "the agent is busy, try again later: the alert store did not answer in time".to_owned(),
        ),
        (
            "busy",
            vec!["list"],
            "{\"v\":1,\"type\":\"error\",\"body\":{\"code\":\"busy\",\"message\":\"full\"}}\n"
                .to_owned(),
            10,
            String::new(),
            "the agent is busy, try again later: full".to_owned(),
        ),
    ];
    for (label, args, reply, code, stdout, stderr) in cases {
        let args: Vec<&str> = ["alerts"].into_iter().chain(args).collect();
        let (got, out, err) = against_fake(&format!("list-{label}"), &args, &reply);
        assert_eq!(got, Some(code), "{label}: {err}");
        assert_eq!(out, stdout, "{label}");
        assert!(err.contains(&stderr), "{label}: {err}");
        if stderr.is_empty() {
            assert_eq!(err, "", "{label}");
        }
    }
}

/// Alert `event_id` at change cursor `cursor` with `count` matches.
fn changed_alert(event_id: u64, cursor: &str, count: u32) -> String {
    let mut item = alert_item(event_id, Some(AlertState::default()));
    item.cursor = Cursor::new(cursor).unwrap();
    if let EventPayload::AlertRaise(alert) = &mut item.alert.payload {
        alert.count = NonZeroU32::new(count).unwrap();
    }
    alert_line(item)
}

#[test]
fn alerts_list_cursor_rejects_stalls_and_cycles_without_a_hint() {
    let first: &str = &changed_alert(7, "c7", 1);
    let second: &str = &changed_alert(8, "c8", 1);
    let pair: &str = &format!("{first}{second}");
    let again: &str = &changed_alert(9, "c7", 1);
    for (label, limit, since, good, bad, end) in [
        ("stalled", "1", Some("c7"), "", first, "c7"),
        ("bad-end", "1", Some("c6"), first, "", "c6"),
        ("late-since", "3", Some("c7"), second, again, "c9"),
        ("duplicate", "2", None, first, again, "c9"),
        ("row-cycle", "3", None, pair, again, "c9"),
        ("end-cycle", "2", None, pair, "", "c7"),
        ("short-end", "2", Some("c6"), first, "", "c6"),
        ("short-cycle", "3", None, pair, "", "c7"),
    ] {
        let mut args = vec!["alerts", "list", "--limit", limit, "--json"];
        if let Some(cursor) = since {
            args.extend(["--since", cursor]);
        }
        let reply = format!("{good}{bad}{}", end_line("complete", Some(end)));
        let (code, out, err) = against_fake(&format!("list-{label}"), &args, &reply);
        assert_eq!(code, Some(5), "{label}: {err}");
        assert_eq!(out, good, "{label}");
        assert!(err.contains("cursor"), "{label}: {err}");
        assert!(!err.contains("more alerts may follow"), "{label}: {err}");
        assert!(!err.contains("--since"), "{label}: {err}");
    }
}

#[test]
fn alerts_list_cursor_accepts_opaque_advances_and_last_row_fallback() {
    let row: &str = &changed_alert(7, "middle", 1);
    for (label, limit, rows, end, next) in [
        ("same", "1", row, Some("middle"), Some("middle")),
        ("advanced", "1", row, Some("ahead"), Some("ahead")),
        ("fallback", "1", row, None, Some("middle")),
        ("filtered", "2", row, Some("ahead"), None),
        ("empty-since", "1", "", Some("start"), None),
        ("empty-advance", "1", "", Some("ahead"), None),
    ] {
        let args = [
            "alerts",
            "list",
            "--since",
            "start",
            "--limit",
            limit,
            "--unacked",
            "--json",
        ];
        let reply = format!("{rows}{}", end_line("complete", end));
        let (code, out, err) = against_fake(&format!("list-{label}"), &args, &reply);
        assert_eq!(code, Some(0), "{label}: {err}");
        assert_eq!(out, rows, "{label}");
        if let Some(next) = next {
            let hint = format!("--since '{next}' --limit {limit} --unacked");
            assert!(err.contains(&hint), "{label}: {err}");
        } else {
            assert_eq!(err, "", "{label}");
        }
    }
}

#[test]
fn alerts_list_keeps_a_repeated_alert_at_its_later_change() {
    // Change order: alert 7 stored (c-1), alert 8 stored (c-2), alert 7
    // repeated twice (c-3). The later line of 7 is its current state; ctl
    // drops neither line and keeps the agent's order.
    let first = changed_alert(7, "c-1", 1);
    let other = changed_alert(8, "c-2", 1);
    let later = changed_alert(7, "c-3", 3);
    let reply = format!("{first}{other}{later}{}", end_line("complete", Some("c-3")));

    let (code, out, err) = against_fake("list-changed", &["alerts", "list"], &reply);
    assert_eq!(code, Some(0), "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(lines[0].starts_with(&format!("{BOOT}/7 ")), "{out}");
    assert!(lines[0].contains(" count=1 "), "{out}");
    assert!(lines[1].starts_with(&format!("{BOOT}/8 ")), "{out}");
    assert!(lines[2].starts_with(&format!("{BOOT}/7 ")), "{out}");
    assert!(lines[2].contains(" count=3 "), "{out}");

    let (code, out, _) = against_fake("list-changed-json", &["alerts", "list", "--json"], &reply);
    assert_eq!(code, Some(0));
    assert_eq!(
        out,
        format!("{first}{other}{later}"),
        "as received, in order"
    );

    // A full page ending with the repeat: the next page starts after it.
    let (code, _, err) = against_fake(
        "list-changed-full",
        &["alerts", "list", "--limit", "3"],
        &reply,
    );
    assert_eq!(code, Some(0));
    assert!(err.contains("alerts list --since 'c-3' --limit 3"), "{err}");
}

#[test]
fn alerts_show_prints_one_alert_with_its_events() {
    let id = format!("{BOOT}/7");
    let alert = alert_line(alert_item(7, Some(acked())));
    let event = sample_event_line(6);
    let end = end_line("complete", None);

    let (code, out, err) = against_fake(
        "show-text",
        &["alerts", "show", id.as_str()],
        &format!("{alert}{event}{end}"),
    );
    assert_eq!(code, Some(0), "{err}");
    for needle in [
        format!("alert           {id}\n"),
        "title           Shell \\x1b[2J from web\n".to_owned(),
        format!("state           acknowledged by root (uid 0) at {EPOCH}\n"),
        "\nhistory\n  (none)\n".to_owned(),
        format!("\ncited events\n  {EPOCH} file.create pid=1 - path=/tmp/x\n"),
    ] {
        assert!(out.contains(&needle), "{needle:?} in\n{out}");
    }

    let (code, out, _) = against_fake(
        "show-json",
        &["alerts", "show", "--json", id.as_str()],
        &format!("{alert}{event}{end}"),
    );
    assert_eq!(code, Some(0));
    assert_eq!(out, format!("{alert}{event}"), "the lines as received");

    let (code, out, _) = against_fake(
        "show-missing-event",
        &["alerts", "show", id.as_str()],
        &format!("{alert}{end}"),
    );
    assert_eq!(code, Some(0));
    assert!(
        out.contains(&format!("\n  {BOOT}/6 (not kept by the store)\n")),
        "{out}"
    );

    // A cited event of a kind newer than this ctl is named, and printed
    // as received with --json; the answer is complete.
    let newer = event.replace("file.create", "usb.attach");
    let reply = format!("{alert}{newer}{end}");
    let (code, out, err) =
        against_fake("show-newer-kind", &["alerts", "show", id.as_str()], &reply);
    assert_eq!(code, Some(0), "{err}");
    let named = format!("\n  {BOOT}/6 (of a kind this ctl does not know; --json prints it)\n");
    assert!(out.contains(&named), "{out}");
    let (code, out, _) = against_fake(
        "show-newer-kind-json",
        &["alerts", "show", "--json", id.as_str()],
        &reply,
    );
    assert_eq!(code, Some(0));
    assert_eq!(out, format!("{alert}{newer}"));

    // A history the store cut to its latest 16 records: shown in audit
    // order after a marker, printed as received with --json.
    let records = (1..17)
        .map(|n| AlertAudit {
            at: WallTime::from_unix_nanos(1000 - n),
            action: AuditAction::Reopen,
            actor: ActorKind::Agent,
            user: None,
        })
        .collect();
    let state = AlertState {
        history: AlertHistory::latest(records, true).unwrap(),
        ..AlertState::default()
    };
    let windowed = alert_line(alert_item(7, Some(state)));
    assert!(windowed.contains(r#""history":{"items":["#), "{windowed}");
    assert!(windowed.contains(r#"],"truncated":true}"#), "{windowed}");
    let reply = format!("{windowed}{end}");
    let (code, out, err) = against_fake("show-history", &["alerts", "show", id.as_str()], &reply);
    assert_eq!(code, Some(0), "{err}");
    let first = "\nhistory\n  (earlier records left out)\n  1970-01-01T00:00:00.000Z alert.reopen by agent\n";
    assert!(out.contains(first), "{out}");
    assert_eq!(out.matches("alert.reopen by agent").count(), 16, "{out}");
    let (code, out, _) = against_fake(
        "show-history-json",
        &["alerts", "show", "--json", id.as_str()],
        &reply,
    );
    assert_eq!(code, Some(0));
    assert_eq!(out, windowed);
    // 17 records on the wire are refused, not cut to the oldest 16.
    let full = windowed
        .replace(
            r#""history":{"items":["#,
            r#""history":[{"at":"1","action":"alert.reopen","actor":"agent"},"#,
        )
        .replace(r#"],"truncated":true}"#, "]");
    let oversized = format!("{full}{end}");

    let other = alert_line(alert_item(8, None));
    let bad_event = event.replace("\"ts_wall\":\"200\"", "\"ts_wall\":\"x\"");
    let bad_alert = alert.replace("\"history\":[]", "\"history\":7");
    for (label, reply, code, message) in [
        (
            "oversized-history",
            oversized.clone(),
            5,
            "the agent sent a `alert` line this ctl cannot read".to_owned(),
        ),
        (
            "malformed-event",
            format!("{alert}{bad_event}{end}"),
            5,
            "the agent sent a `event` line this ctl cannot read".to_owned(),
        ),
        (
            "malformed-alert",
            format!("{bad_alert}{event}{end}"),
            5,
            "the agent sent a `alert` line this ctl cannot read".to_owned(),
        ),
        (
            "newer-kind-first",
            format!("{}{alert}{end}", event.replace("file.create", "usb.attach")),
            5,
            "the agent sent a `event` line this ctl cannot read".to_owned(),
        ),
        (
            "not-found",
            error_line("not_found", "no such alert"),
            1,
            "the agent answered not_found: no such alert".to_owned(),
        ),
        (
            "other-alert",
            format!("{other}{end}"),
            5,
            format!("the agent answered with alert {BOOT}/8, not {id}"),
        ),
        (
            "no-alert",
            end.clone(),
            5,
            "the agent ended its answer without the alert".to_owned(),
        ),
        (
            "event-first",
            format!("{event}{alert}{end}"),
            5,
            "unexpected `event` line from the agent".to_owned(),
        ),
        (
            "two-alerts",
            format!("{alert}{alert}{end}"),
            5,
            "unexpected `alert` line from the agent".to_owned(),
        ),
        (
            "shutdown",
            format!("{alert}{}", end_line("shutdown", None)),
            7,
            "the agent ended the answer early (the agent is shutting down)".to_owned(),
        ),
        (
            "unended",
            format!("{alert}{event}"),
            5,
            "closed the connection without an answer".to_owned(),
        ),
    ] {
        let (got, out, err) = against_fake(
            &format!("show-{label}"),
            &["alerts", "show", id.as_str()],
            &reply,
        );
        assert_eq!(got, Some(code), "{label}: {err}");
        assert_eq!(
            out, "",
            "{label}: nothing printed from an incomplete answer"
        );
        assert!(err.contains(&message), "{label}: {err}");
    }
}

#[test]
fn alerts_show_json_distinguishes_a_missing_target_from_a_failed_lookup() {
    let id = format!("{BOOT}/7");
    let missing = error_line("not_found", "not retained");
    let alert = alert_line(alert_item(7, Some(acked())));
    for (label, reply, expected) in [
        ("missing", missing.clone(), 17),
        ("unavailable", error_line("unavailable", "not_found"), 1),
        (
            "internal",
            error_line("internal", "not_found: not retained"),
            1,
        ),
        ("connection", missing.replace(r#""id":"1","#, ""), 1),
        ("after-alert", format!("{alert}{missing}"), 1),
        ("wrong-id", missing.replace(r#""id":"1""#, r#""id":"2""#), 5),
    ] {
        let (code, out, err) = against_fake(
            &format!("show-json-{label}"),
            &["alerts", "show", &id, "--json"],
            &reply,
        );
        assert_eq!(code, Some(expected), "{label}: {err}");
        assert!(out.is_empty(), "{label}: {out}");
        assert!(!err.is_empty(), "{label}");
    }
}

/// A fake agent that hands the request line it read to the test, then
/// answers `reply`.
fn fake_agent_seeing(tmp: &TempDir, reply: String) -> (PathBuf, Receiver<String>) {
    let path = tmp.0.join("fake.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (tx, seen) = mpsc::channel();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        let _ = tx.send(request);
        let mut stream = stream;
        let _ = stream.write_all(reply.as_bytes());
    });
    (path, seen)
}

#[test]
fn rules_list_requests_a_page_and_preserves_policy_and_execution_modes() {
    let reply = serde_json::json!({
        "v":1,"id":"1","type":"rules","body":{
            "boot_id":BOOT,"generation":"9007199254740993","configured_mode":"audit",
            "pack":{"id":"default","version":"3","manifest_sha256":"ab".repeat(32)},
            "pack_refused":false,"local_skipped":1,"diagnostics":2,"overrides":1,
            "offset":64,"next_offset":null,"total":65,"rules":[{
                "id":"LOCAL-EXAMPLE","title":"One\nline\u{1b}",
                "description":{"str":"Preview","truncated":true},
                "status":"stable","source":"local","techniques":["T1059.004"],
                "base_severity":"low","severity":"high",
                "overrides":{"mode":"protect","severity":"high","min_confidence":null,
                             "response_replaced":false},
                "policy_mode":"protect","effective_mode":"audit"
            }]
        }
    });
    let line = format!("{reply}\n");
    let tmp = TempDir::new("rules-page");
    let (path, seen) = fake_agent_seeing(&tmp, line.clone());
    let out = ctl(&path, &["rules", "list", "--offset", "64", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        next_line(&seen, "rules request"),
        "{\"v\":1,\"id\":\"1\",\"type\":\"rules.list\",\"body\":{\"offset\":64}}\n"
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body, reply["body"]);
    let (code, shown, err) =
        against_fake("rules-text", &["rules", "list", "--offset", "64"], &line);
    assert_eq!(code, Some(0), "{err}");
    assert!(shown.contains("One\\nline\\x1b"));
    assert!(shown.contains("Preview…"));
    assert!(shown.contains("severity=high policy=protect effective=audit"));
    assert!(shown.contains("T1059.004"));
    assert!(!shown.contains('\u{1b}'));
    let (code, stdout, _) = against_fake("wrong-config", &["config", "show", "--json"], &line);
    assert_eq!(code, Some(5));
    assert!(stdout.is_empty());
}

#[test]
fn allowlist_list_preserves_bytes_and_large_decimal_cursors() {
    let reply = serde_json::json!({
        "v":1,"id":"1","type":"allowlist","body":{
            "boot_id":BOOT,"next_before":"9007199254740993","entries":[{
                "id":"9007199254740993","scope":"path","value":{"hex":"2fff"},
                "rule":"rule\n1","expires":null,"added":"18446744073709551615",
                "added_by":{"id":"42"},"reason":"[redacted]"
            }]
        }
    });
    let line = format!("{reply}\n");
    let tmp = TempDir::new("allowlist-page");
    let (path, seen) = fake_agent_seeing(&tmp, line.clone());
    let out = ctl(&path, &["allowlist", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        next_line(&seen, "allowlist request"),
        "{\"v\":1,\"id\":\"1\",\"type\":\"allowlist.list\",\"body\":{}}\n"
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body, reply["body"]);
    let (code, shown, err) = against_fake("allowlist-text", &["allowlist", "list"], &line);
    assert_eq!(code, Some(0), "{err}");
    assert!(shown.contains("path /\\xff rule=rule\\n1"));
    assert!(shown.contains("Next page: allowlist list --before 9007199254740993"));
}

fn incident_row(event_id: u64, cursor: &str, closed: bool) -> serde_json::Value {
    let closed = closed.then(|| serde_json::json!({"at":"2000000000","reason":"idle"}));
    serde_json::json!({
        "id":{"boot_id":BOOT,"event_id":event_id.to_string()},"cursor":cursor,
        "severity":"high","first_seen":"1000000000","last_seen":"2000000000",
        "root":{"pid":42,"start_ns":"9007199254740993"},"session":null,
        "closed":closed,"alert_count":"18446744073709551615"
    })
}

#[test]
fn incidents_list_and_show_request_pages_and_check_the_answer() {
    let page = serde_json::json!({
        "v":1,"id":"1","type":"incidents","body":{
            "boot_id":BOOT,"cursor":"c9","more":true,
            "incidents":[incident_row(7, "c8", true), incident_row(8, "c9", false)]
        }
    });
    let line = format!("{page}\n");
    let tmp = TempDir::new("incidents-page");
    let (path, seen) = fake_agent_seeing(&tmp, line.clone());
    let out = ctl(
        &path,
        &[
            "incidents",
            "list",
            "--since",
            "c3",
            "--limit",
            "2",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        next_line(&seen, "incidents request"),
        "{\"v\":1,\"id\":\"1\",\"type\":\"incidents.list\",\"body\":{\"since\":\"c3\",\"limit\":2}}\n"
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body, page["body"]);
    assert!(
        text(&out.stderr)
            .contains("more incidents may follow: incidents list --since 'c9' --limit 2"),
        "{}",
        text(&out.stderr)
    );
    let (code, shown, err) = against_fake("incidents-text", &["incidents", "list"], &line);
    assert_eq!(code, Some(0), "{err}");
    let lines: Vec<&str> = shown.lines().collect();
    assert_eq!(lines.len(), 2, "{shown}");
    assert!(
        lines[0].starts_with(&format!(
            "{BOOT}/7 high     closed:idle      alerts=18446744073709551615 "
        )),
        "{shown}"
    );
    assert!(
        lines[1].contains(" open ") && lines[1].ends_with(" root=42"),
        "{shown}"
    );
    // More than asked for is not the agent's answer.
    let (code, stdout, _) = against_fake(
        "incidents-over",
        &["incidents", "list", "--limit", "1"],
        &line,
    );
    assert_eq!(code, Some(5));
    assert!(stdout.is_empty());
    let empty = format!(
        "{}\n",
        serde_json::json!({"v":1,"id":"1","type":"incidents","body":{
            "boot_id":BOOT,"cursor":null,"more":false,"incidents":[]}})
    );
    let (code, shown, err) = against_fake("incidents-empty", &["incidents", "list"], &empty);
    assert_eq!(
        (code, shown.as_str(), err.as_str()),
        (Some(0), "no incidents\n", "")
    );

    let detail = serde_json::json!({
        "v":1,"id":"1","type":"incident","body":{
            "boot_id":BOOT,"incident":incident_row(7, "c8", true),
            "alerts":[{"boot_id":BOOT,"event_id":"7"},{"boot_id":BOOT,"event_id":"12"}]
        }
    });
    let line = format!("{detail}\n");
    let id = format!("{BOOT}/7");
    let tmp = TempDir::new("incident-show");
    let (path, seen) = fake_agent_seeing(&tmp, line.clone());
    let out = ctl(&path, &["incidents", "show", id.as_str(), "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        next_line(&seen, "incident request"),
        format!(
            "{{\"v\":1,\"id\":\"1\",\"type\":\"incidents.show\",\"body\":{{\"incident\":{{\"boot_id\":\"{BOOT}\",\"event_id\":\"7\"}}}}}}\n"
        )
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body, detail["body"]);
    let (code, shown, err) =
        against_fake("incident-text", &["incidents", "show", id.as_str()], &line);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        shown.contains(&format!("incident        {BOOT}/7\n")),
        "{shown}"
    );
    assert!(shown.contains("state           closed at "), "{shown}");
    assert!(
        shown.contains("root process    pid=42 start=9007199254740993\n"),
        "{shown}"
    );
    assert!(shown.contains("session leader  -\n"), "{shown}");
    assert!(
        shown.ends_with(&format!("\n  {BOOT}/7\n  {BOOT}/12\n")),
        "{shown}"
    );
    let other = format!("{BOOT}/8");
    let (code, stdout, err) = against_fake(
        "incident-other",
        &["incidents", "show", other.as_str()],
        &line,
    );
    assert_eq!(code, Some(5), "{err}");
    assert!(stdout.is_empty());
    assert!(
        err.contains(&format!("answered with incident {BOOT}/7, not {other}")),
        "{err}"
    );
    let missing = error_line("not_found", "no incident with this id is stored");
    let (code, _, err) = against_fake(
        "incident-missing",
        &["incidents", "show", id.as_str()],
        &missing,
    );
    assert_eq!(code, Some(1));
    assert!(err.contains("not_found"), "{err}");
}

#[test]
fn incidents_against_the_real_agent_and_its_store() {
    let tmp = TempDir::new("incidents-real");
    let local = tmp.0.join("local");
    fs::create_dir(&local).unwrap();
    fs::set_permissions(&local, Permissions::from_mode(0o755)).unwrap();
    let rule = local.join("file.rules.yaml");
    fs::write(
        &rule,
        "format: 1\nid: LOCAL-FILE\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
         severity: low\nconfidence: low\nevent: file.create\nresponse: []\n",
    )
    .unwrap();
    fs::set_permissions(&rule, Permissions::from_mode(0o644)).unwrap();
    let rules = format!(
        "[rules]\npackaged_dir = \"{}\"\nlocal_dir = \"{}\"\n",
        tmp.0.join("pack").display(),
        local.display()
    );
    let trigger = tmp.0.join("burst");
    let agent = Agent::start_with(
        &tmp.config_with(&rules),
        Some("burst"),
        &[("SYTE_TEST_BURST", trigger.to_str().unwrap())],
    );
    let socket = tmp.socket();
    let out = ctl(&socket, &["incidents", "list"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "no incidents\n");
    burst(&trigger, 1);

    let deadline = Instant::now() + WAIT;
    let page = loop {
        let out = ctl(&socket, &["incidents", "list", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        let page: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        if page["incidents"].as_array().is_some_and(|i| !i.is_empty()) {
            break page;
        }
        assert!(Instant::now() < deadline, "no incident within {WAIT:?}");
        thread::sleep(Duration::from_millis(20));
    };
    let incident = &page["incidents"][0];
    assert_eq!(page["more"], false);
    assert_eq!(incident["closed"], serde_json::Value::Null);
    assert_eq!(incident["alert_count"], "1");
    assert_eq!(page["cursor"], incident["cursor"]);
    let id = format!(
        "{}/{}",
        incident["id"]["boot_id"].as_str().unwrap(),
        incident["id"]["event_id"].as_str().unwrap()
    );
    let alerts = text(&ctl(&socket, &["alerts", "list"]).stdout);
    assert!(
        alerts
            .lines()
            .any(|l| l.starts_with(&format!("{id} low ")) && l.contains(" LOCAL-FILE T")),
        "the opening alert: {alerts}"
    );

    let out = ctl(&socket, &["incidents", "show", id.as_str()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    assert!(shown.contains("state           open\n"), "{shown}");
    assert!(shown.contains("alert count     1\n"), "{shown}");
    assert!(shown.ends_with(&format!("\n  {id}\n")), "{shown}");
    let cursor = incident["cursor"].as_str().unwrap();
    let out = ctl(&socket, &["incidents", "list", "--since", cursor]);
    assert_eq!(text(&out.stdout), "no incidents after this cursor\n");

    let missing = format!("{BOOT}/7");
    let out = ctl(&socket, &["incidents", "show", missing.as_str()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("not_found"));
    let out = ctl(&socket, &["incidents", "list", "--since", "x1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("invalid_request"));
    drop(agent);
}

/// A rule file of one `file.create` rule `id`.
fn file_rule(id: &str) -> String {
    format!(
        "format: 1\nid: {id}\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
         severity: low\nconfidence: low\nevent: file.create\nresponse: []\n"
    )
}

/// Writes `text` to `dir/name`, mode 0644.
fn put_local(dir: &Path, name: &str, text: &str) {
    let path = dir.join(name);
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
}

/// The `policy_mode` and `severity` of rule `id` in `rules list --json`.
fn rule_policy(socket: &Path, id: &str) -> (String, String) {
    let out = ctl(socket, &["rules", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let list: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let rule = list["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("no rule {id}: {list}"));
    (
        rule["policy_mode"].as_str().unwrap().to_owned(),
        rule["severity"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn allowlist_rule_and_mode_changes_against_the_real_agent() {
    let tmp = TempDir::new("changes-real");
    let local = tmp.0.join("local");
    fs::create_dir(&local).unwrap();
    fs::set_permissions(&local, Permissions::from_mode(0o755)).unwrap();
    put_local(&local, "file.rules.yaml", &file_rule("LOCAL-FILE"));
    put_local(&local, "other.rules.yaml", &file_rule("LOCAL-OTHER"));
    put_local(
        &local,
        "hand.rules.yaml",
        "format: 1\noverride: LOCAL-OTHER\nseverity: high\n",
    );
    let rules = format!(
        "# operator notes stay\n[rules]\npackaged_dir = \"{}\"\nlocal_dir = \"{}\"\n",
        tmp.0.join("pack").display(),
        local.display()
    );
    let config = tmp.config_with(&rules);
    let trigger = tmp.0.join("burst");
    let agent = Agent::start_with(
        &config,
        Some("burst"),
        &[("SYTE_TEST_BURST", trigger.to_str().unwrap())],
    );
    let socket = tmp.socket();
    let local_alerts = || {
        let listed = text(&ctl(&socket, &["alerts", "list"]).stdout);
        listed
            .lines()
            .filter(|l| l.contains(" LOCAL-FILE T"))
            .count()
    };

    // Allowlist: refused input, then an entry in force at once.
    for (args, needle) in [
        (vec!["--scope", "user", "--value", "0"], "invalid entry"),
        (vec!["--scope", "path", "--value", "/"], "invalid entry"),
        (
            vec!["--scope", "rule", "--value", "agent:queue-loss"],
            "invalid entry",
        ),
    ] {
        let mut full = vec!["allowlist", "add", "--reason", "test"];
        full.extend(args);
        let out = ctl(&socket, &full);
        assert_eq!(out.status.code(), Some(1), "{full:?}");
        let err = text(&out.stderr);
        assert!(
            err.contains("invalid_request") && err.contains(needle),
            "{err}"
        );
    }
    let before = status_of(&socket);
    let out = ctl(
        &socket,
        &[
            "allowlist",
            "add",
            "--scope",
            "rule",
            "--value",
            "LOCAL-FILE",
            "--reason",
            "noisy test rule",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let changed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(changed["type"], "allowlist_changed");
    assert_eq!(changed["body"]["removed"], false);
    let id = changed["body"]["entry"]["id"].as_str().unwrap().to_owned();
    burst(&trigger, 1);
    let after = status_until(&socket, "suppressed", |s| {
        counter(s, "alerts.suppressed") == counter(&before, "alerts.suppressed") + 1
    });
    assert_eq!(local_alerts(), 0, "nothing raised while allowlisted");
    let listed = text(&ctl(&socket, &["allowlist", "list"]).stdout);
    assert!(
        listed.contains(&format!("{id} rule LOCAL-FILE")),
        "{listed}"
    );

    let out = ctl(&socket, &["allowlist", "remove", id.as_str()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).starts_with(&format!("removed allowlist entry {id}: rule LOCAL-FILE")),
        "{}",
        text(&out.stdout)
    );
    burst(&trigger, 1);
    let deadline = Instant::now() + WAIT;
    while local_alerts() == 0 {
        assert!(
            Instant::now() < deadline,
            "no alert after the removal within {WAIT:?}"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let later = status_of(&socket);
    assert_eq!(
        counter(&later, "alerts.suppressed"),
        counter(&after, "alerts.suppressed")
    );
    let out = ctl(&socket, &["allowlist", "remove", id.as_str()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("not_found"));
    let actions = text(&ctl(&socket, &["actions", "list"]).stdout);
    assert!(
        actions.contains(" allowlist.remove actor=operator "),
        "{actions}"
    );
    assert!(
        actions.contains(" allowlist.add actor=operator "),
        "{actions}"
    );

    // Rule overrides: refusals change nothing.
    let managed = local.join("ctl-LOCAL-FILE.rules.yaml");
    for (args, code, needle) in [
        (
            vec!["rules", "set", "LOCAL-NONE", "--mode", "off"],
            1,
            "not_found",
        ),
        (
            vec!["rules", "set", "LOCAL-OTHER", "--mode", "off"],
            1,
            "hand.rules.yaml",
        ),
    ] {
        let out = ctl(&socket, &args);
        assert_eq!(out.status.code(), Some(code), "{args:?}");
        assert!(
            text(&out.stderr).contains(needle),
            "{args:?}: {}",
            text(&out.stderr)
        );
    }
    // Nothing to reset: unchanged, not an error.
    let out = ctl(&socket, &["rules", "reset", "LOCAL-FILE"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).starts_with("ctl-LOCAL-FILE.rules.yaml unchanged"));
    std::os::unix::fs::symlink("/dev/null", &managed).unwrap();
    let out = ctl(&socket, &["rules", "set", "LOCAL-FILE", "--mode", "off"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("a symbolic link"),
        "{}",
        text(&out.stderr)
    );
    fs::remove_file(&managed).unwrap();
    assert_eq!(rule_policy(&socket, "LOCAL-FILE").0, "audit");

    let out = ctl(
        &socket,
        &[
            "rules",
            "set",
            "LOCAL-FILE",
            "--mode",
            "off",
            "--severity",
            "high",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    assert!(
        shown.starts_with("ctl-LOCAL-FILE.rules.yaml written"),
        "{shown}"
    );
    assert!(shown.contains("reloaded: in force now"), "{shown}");
    let written = fs::read_to_string(&managed).unwrap();
    assert!(written.starts_with("# Managed by ctl"), "{written}");
    assert_eq!(
        fs::metadata(&managed).unwrap().permissions().mode() & 0o022,
        0
    );
    assert_eq!(
        rule_policy(&socket, "LOCAL-FILE"),
        ("off".to_owned(), "high".to_owned())
    );
    let out = ctl(&socket, &["rules", "reset", "LOCAL-FILE", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let reset: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(reset["body"]["file_change"], "removed");
    assert_eq!(reset["body"]["reloaded"], true);
    assert!(!managed.exists());
    assert_eq!(
        rule_policy(&socket, "LOCAL-FILE"),
        ("audit".to_owned(), "low".to_owned())
    );

    // Protect permits manual approval, not automatic behavior rule actions.
    let out = ctl(
        &socket,
        &["mode", "protect", "--config", config.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    assert!(shown.contains("response.mode set to protect"), "{shown}");
    assert!(
        shown.contains("configured mode protect, effective mode audit (behavior rules only)"),
        "{shown}"
    );
    assert!(
        shown.contains("behavior rule engine does not enforce automatically"),
        "{shown}"
    );
    assert!(shown.contains("pre-exec denial is a separate opt-in; see `status`"));
    assert!(shown.contains("permits approved manual actions"), "{shown}");
    let file = fs::read_to_string(&config).unwrap();
    assert!(file.contains("# operator notes stay\n[rules]\n"), "{file}");
    assert!(
        file.ends_with("\n[response]\nmode = \"protect\"\n"),
        "{file}"
    );
    assert_eq!(
        fs::metadata(&config).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let shown = text(&ctl(&socket, &["config", "show"]).stdout);
    assert!(shown.contains("protect"), "{shown}");
    let out = ctl(
        &socket,
        &["mode", "audit", "--config", config.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .ends_with("mode = \"audit\"\n")
    );
    drop(agent);

    // No agent: saved for its next start.
    let out = ctl(
        &socket,
        &["mode", "off", "--config", config.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(12), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("saved, not in force"),
        "{}",
        text(&out.stderr)
    );
    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .ends_with("mode = \"off\"\n")
    );
    let out = ctl(
        &socket,
        &[
            "mode",
            "off",
            "--config",
            tmp.0.join("none.toml").to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(9));
}

#[test]
fn changes_report_refusals_and_unapplied_reloads_from_the_agent() {
    let denied = error_line(
        "permission_denied",
        "permission denied: `rules.set` needs root (uid 0)",
    );
    for args in [
        vec!["rules", "set", "LOCAL-X", "--mode", "off"],
        vec!["allowlist", "remove", "7"],
        vec![
            "allowlist",
            "add",
            "--scope",
            "rule",
            "--value",
            "X",
            "--reason",
            "r",
        ],
    ] {
        let (code, stdout, err) = against_fake("change-denied", &args, &denied);
        assert_eq!(code, Some(1), "{args:?}");
        assert!(stdout.is_empty());
        assert!(err.contains("permission_denied"), "{err}");
    }
    let refused = serde_json::json!({"v":1,"id":"1","type":"policy","body":{
        "boot_id":BOOT,"file":"ctl-LOCAL-X.rules.yaml","file_change":"written",
        "reloaded":false,"refused":"agent.toml: invalid","generation":"3"}});
    let tmp = TempDir::new("change-unapplied");
    let (path, seen) = fake_agent_seeing(&tmp, format!("{refused}\n"));
    let out = ctl(&path, &["rules", "set", "LOCAL-X", "--severity", "high"]);
    assert_eq!(out.status.code(), Some(12), "{}", text(&out.stderr));
    assert_eq!(
        next_line(&seen, "rules.set request"),
        "{\"v\":1,\"id\":\"1\",\"type\":\"rules.set\",\"body\":{\"rule\":\"LOCAL-X\",\"severity\":\"high\"}}\n"
    );
    let shown = text(&out.stdout);
    assert!(
        shown.contains("not in force: the reload was refused (agent.toml: invalid)"),
        "{shown}"
    );
    // An answer about another entry is not this request's.
    let other = serde_json::json!({"v":1,"id":"1","type":"allowlist_changed","body":{
        "boot_id":BOOT,"removed":true,"entry":{"id":"8","scope":"rule","value":"X",
        "rule":null,"expires":null,"added":"1","added_by":{"id":"0"},"reason":"r"}}});
    let (code, stdout, _) = against_fake(
        "change-other",
        &["allowlist", "remove", "7"],
        &format!("{other}\n"),
    );
    assert_eq!(code, Some(5));
    assert!(stdout.is_empty());
}

#[test]
fn respond_sends_only_the_reviewed_selectors_and_prints_typed_json() {
    let id = format!("{BOOT}/7");
    let alert = serde_json::json!({"boot_id":BOOT,"event_id":"7"});
    let mut reply = serde_json::json!({
        "v":1,"id":"1","type":"respond","body":{
            "boot_id":BOOT,"alert":alert,"action":"quarantine","seq":"9007199254740993",
            "dry_run":true,"outcome":{"outcome":"simulated"},"summary":"review file"
        }
    });
    let expected = reply["body"].clone();
    reply["body"]["extra"] = serde_json::json!("ignored");
    let tmp = TempDir::new("respond-preview");
    let (path, seen) = fake_agent_seeing(&tmp, format!("{reply}\n"));
    let out = ctl(&path, &["respond", "quarantine", &id, "--force", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let request: serde_json::Value = serde_json::from_str(&next_line(&seen, "preview")).unwrap();
    assert_eq!(request["type"], "respond");
    assert_eq!(
        request["body"],
        serde_json::json!({"alert":alert,"action":"quarantine","force":true})
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body, expected);

    let token = format!("{HOST}/11");
    reply["body"] = serde_json::json!({
        "boot_id":HOST,"alert":alert,"action":"restore","seq":"12",
        "dry_run":false,"outcome":{"outcome":"done"},"summary":"file restored"
    });
    let tmp = TempDir::new("respond-recovery");
    let (path, seen) = fake_agent_seeing(&tmp, format!("{reply}\n"));
    let out = ctl(
        &path,
        &[
            "respond",
            "restore",
            &id,
            "--receipt",
            "8",
            "--apply",
            &token,
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let request: serde_json::Value = serde_json::from_str(&next_line(&seen, "apply")).unwrap();
    assert_eq!(
        request["body"],
        serde_json::json!({
            "alert":alert,"action":"restore","receipt":"8",
            "apply":{"boot_id":HOST,"event_id":"11"}
        })
    );
    assert!(text(&out.stdout).contains("outcome=done seq=12"));
}

#[test]
fn respond_rejects_mismatches_and_never_advises_retry_on_lost_apply() {
    let id = format!("{BOOT}/7");
    let token = format!("{BOOT}/11");
    let args = ["respond", "suspend", &id, "--apply", &token, "--json"];
    let mut reply = serde_json::json!({
        "v":1,"id":"1","type":"respond","body":{
            "boot_id":BOOT,"alert":{"boot_id":BOOT,"event_id":"7"},"action":"suspend",
            "seq":"12","dry_run":false,"outcome":{"outcome":"done"},"summary":"reviewed"
        }
    });
    for (field, value) in [
        ("action", serde_json::json!("kill")),
        ("alert", serde_json::json!({"boot_id":BOOT,"event_id":"8"})),
        ("boot_id", serde_json::json!(HOST)),
        ("seq", serde_json::json!("11")),
        ("dry_run", serde_json::json!(true)),
        ("outcome", serde_json::json!({"outcome":"simulated"})),
        ("summary", serde_json::json!({"str":"cut","truncated":true})),
    ] {
        let mut bad = reply.clone();
        bad["body"][field] = value;
        let (code, shown, err) = against_fake(field, &args, &format!("{bad}\n"));
        assert_eq!(code, Some(5), "{field}: {err}");
        assert!(shown.is_empty() && err.contains("outcome unknown"));
    }
    // Matching the token alone is insufficient: a forward success must
    // also be from the alert's boot, with or without --apply.
    let mut other = reply.clone();
    other["body"]["boot_id"] = serde_json::json!(HOST);
    let other_token = format!("{HOST}/11");
    let (code, shown, err) = against_fake(
        "respond-wrong-boot",
        &["respond", "suspend", &id, "--apply", &other_token],
        &format!("{other}\n"),
    );
    assert_eq!(code, Some(5));
    assert!(shown.is_empty() && err.contains("outcome unknown"));
    other["body"]["dry_run"] = serde_json::json!(true);
    other["body"]["outcome"] = serde_json::json!({"outcome":"simulated"});
    let (code, shown, _) = against_fake(
        "respond-wrong-preview-boot",
        &["respond", "suspend", &id, "--json"],
        &format!("{other}\n"),
    );
    assert_eq!(code, Some(5));
    assert!(shown.is_empty());

    let mut bad_preview = reply.clone();
    bad_preview["body"]["dry_run"] = serde_json::json!(true);
    let (code, shown, _) = against_fake(
        "respond-bad-preview",
        &["respond", "suspend", &id],
        &format!("{bad_preview}\n"),
    );
    assert_eq!(code, Some(5));
    assert!(shown.is_empty());

    let foreign = error_line("permission_denied", "denied").replace("\"id\":\"1\"", "\"id\":\"2\"");
    let (code, shown, err) = against_fake("respond-foreign", &args, &foreign);
    assert_eq!(code, Some(5));
    assert!(shown.is_empty() && err.contains("outcome unknown"));
    let (code, shown, err) = against_fake("respond-busy", &args, &error_line("busy", "busy"));
    assert_eq!(code, Some(10));
    assert!(shown.is_empty() && err.contains("outcome unknown"));
    assert!(!err.contains("try again"));

    for (outcome, expected) in [
        (
            serde_json::json!({"outcome":"refused","guard":"critical_process"}),
            14,
        ),
        (
            serde_json::json!({"outcome":"failed","reason":"failed"}),
            15,
        ),
    ] {
        reply["body"]["outcome"] = outcome;
        let (code, shown, err) = against_fake("respond-error", &args, &format!("{reply}\n"));
        assert_eq!(code, Some(expected), "{err}");
        let body: serde_json::Value = serde_json::from_str(&shown).unwrap();
        assert_eq!(body, reply["body"]);
    }
}

#[test]
fn actions_list_requests_an_exclusive_sequence_and_only_prints_metadata() {
    let mut reply = serde_json::json!({
        "v":1,"id":"1","type":"actions","body":{
            "boot_id":BOOT,"next_before":null,"actions":[{
                "seq":"9007199254740993","at":"1","action":"alert.acknowledge",
                "actor":"operator","outcome":"ok","dry_run":false,
                "alert":{"boot_id":BOOT,"event_id":"18446744073709551615"},"allowlist":null
            },{
                "seq":"2","at":"3","action":"allowlist.expire","actor":"agent",
                "outcome":"ok","dry_run":false,"alert":null,"allowlist":{"id":"7","scope":"user"}
            }]
        }
    });
    let expected = reply["body"].clone();
    reply["body"]["actions"][0]["actor_user"] = serde_json::json!({"name":"private-name"});
    reply["body"]["actions"][1]["allowlist"]["reason"] = serde_json::json!("private-note");
    let line = format!("{reply}\n");
    let tmp = TempDir::new("actions-page");
    let (path, seen) = fake_agent_seeing(&tmp, line.clone());
    let out = ctl(
        &path,
        &["actions", "list", "--json", "--before", "9007199254740994"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        next_line(&seen, "actions request"),
        concat!(
            r#"{"v":1,"id":"1","type":"actions.list","body":{"before":"9007199254740994"}}"#,
            "\n"
        )
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body, expected);
    let (code, shown, err) = against_fake("actions-text", &["actions", "list"], &line);
    assert_eq!(code, Some(0), "{err}");
    assert!(shown.contains("alert.acknowledge actor=operator outcome=ok dry_run=false"));
    assert!(shown.contains("allowlist=7 scope=user"));
    assert!(!shown.contains("private-") && !shown.contains("Next page"));
    let (code, shown, _) = against_fake("wrong-list", &["allowlist", "list", "--json"], &line);
    assert_eq!(code, Some(5));
    assert!(shown.is_empty());
}

#[test]
fn config_show_prints_only_typed_running_settings() {
    let mut reply = serde_json::json!({
        "v":1,"id":"1","type":"config","body":{
            "boot_id":BOOT,"generation":"0","configured_mode":"protect",
            "effective_mode":"audit","enforcement_supported":false,"log_level":"info",
            "queue_capacity":16384,"queue_bytes":25165824,"client_buffer_bytes":2097152,
            "capabilities":[{"name":"namespace.pid.initial","available":true}]
        }
    });
    let expected = reply["body"].clone();
    reply["body"]["state_dir"] = serde_json::json!("/srv/private-state");
    let line = format!("{reply}\n");
    let tmp = TempDir::new("config-show");
    let (path, seen) = fake_agent_seeing(&tmp, line.clone());
    let out = ctl(&path, &["config", "show", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        next_line(&seen, "config request"),
        "{\"v\":1,\"id\":\"1\",\"type\":\"config.show\",\"body\":{}}\n"
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body, expected);
    let (code, shown, err) = against_fake("config-text", &["config", "show"], &line);
    assert_eq!(code, Some(0), "{err}");
    assert!(shown.contains("Configured mode: protect\nEffective mode: audit"));
    assert!(shown.contains("Effective mode: audit (behavior rules only)"));
    assert!(shown.contains("Enforcement supported: false (behavior rules only)"));
    assert!(shown.contains("pre-exec denial: separate opt-in; see `status`"));
    assert!(!shown.contains("private-state"));
    let (code, stdout, _) = against_fake("wrong-rules", &["rules", "list", "--json"], &line);
    assert_eq!(code, Some(5));
    assert!(stdout.is_empty());
}

#[test]
fn processes_json_and_tree_keep_full_keys_and_report_limits() {
    let rows = serde_json::json!([
        {"key":{"pid":5,"start_ns":"9007199254740993"},"parent":{"pid":2,"start_ns":"7"},
         "name":"a\n\u{1b}","exe":{"str":"/a","truncated":true},"uid":"42","tty":"pts/3",
         "has_tty":true,"observed_ns":"9007199254740999"},
        {"key":{"pid":2,"start_ns":"4"},"observed_ns":"5"},
        {"key":{"pid":2,"start_ns":"7"},"name":"creator","observed_ns":"8"},
        {"key":{"pid":8,"start_ns":"9"},"parent":{"pid":8,"start_ns":"9"},"observed_ns":"9"}
    ]);
    let reply = serde_json::json!({
        "v":1,"id":"1","type":"processes","body":{
            "boot_id":BOOT,"seeding":true,"incomplete":false,
            "processes":{"items":rows,"truncated":true}
        }
    });
    let line = format!("{reply}\n");
    let tmp = TempDir::new("processes-json");
    let (path, seen) = fake_agent_seeing(&tmp, line.clone());
    let out = ctl(&path, &["processes", "--json"]);
    assert_eq!(
        next_line(&seen, "process request"),
        "{\"v\":1,\"id\":\"1\",\"type\":\"processes.list\",\"body\":{}}\n"
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["boot_id"], BOOT);
    assert_eq!(result["truncated"], true);
    assert_eq!(result["seeding"], true);
    assert_eq!(result["incomplete"], false);
    assert_eq!(result["processes"][0], rows[0]);
    let (code, tree, err) = against_fake("processes-tree", &["processes"], &line);
    assert_eq!(code, Some(0), "{err}");
    assert!(tree.contains("Startup scan pending\nList truncated to 4 processes"));
    assert!(tree.contains("2@4 ?"));
    let creator = tree.find("2@7 creator").unwrap();
    assert!(tree[creator..].lines().nth(1).unwrap().starts_with("  5@9007199254740993 a\\n\\x1b  parent=2@7 uid=42 tty=pts/3 observed_ns=9007199254740999 exe=/a…"));
    assert_eq!(tree.matches("8@9 ?").count(), 1);
    assert!(!tree.contains('\u{1b}'));
}

#[test]
fn processes_reject_wrong_answers_and_unknown_options() {
    let (code, stdout, _) = against_fake(
        "processes-bad",
        &["processes", "--json"],
        &end_line("complete", None),
    );
    assert_eq!(code, Some(5));
    assert!(stdout.is_empty());
    let out = output(Command::new(CTL).args(["processes", "--reconnect"]));
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn observations_keep_both_gap_groups_and_refuse_cut_or_partial_answers() {
    let gaps = serde_json::json!({
        "missing":0,"denied":0,"failed":0,"malformed":0,"stale":0,"limited":0,
        "other_namespace":0,"unmatched":0
    });
    let mut socket_gaps = gaps.clone();
    socket_gaps["denied"] = serde_json::json!(2);
    let owner = serde_json::json!({"pid":5,"start_ns":"9007199254740993"});
    let body = serde_json::json!({
        "boot_id":BOOT,"observed_ns":"9007199254740993","age_ns":"1500000000",
        "stale":true,"incomplete":true,"eligible":130,"offered":128,
        "processes":[
            {"key":owner,"state":"S","cpu_ticks":"18446744073709551615","rss_bytes":"4096",
             "service":null,"executable":{"id":"2049:12","path":"/opt/example/a\u{1b}",
             "size_bytes":"9007199254740993","mode":33261,"mtime_secs":"-1"}},
            {"key":{"pid":6,"start_ns":"7"},"state":"R","cpu_ticks":"0","rss_bytes":"0",
             "service":"web.service","executable":null}
        ],
        "sockets":[
            {"owner":owner,"inode":"41","connection":{"protocol":"tcp","local":"192.0.2.1:8080"},
             "listening":true},
            {"owner":owner,"inode":"42","connection":{"protocol":"udp",
             "local":"[2001:db8::1]:53","remote":"[2001:db8::2]:5353"},"listening":false},
            {"owner":owner,"inode":"43","connection":{"protocol":"udp","local":"192.0.2.1:53"},
             "listening":true},
            {"owner":owner,"inode":"44","connection":{"protocol":"tcp","local":"192.0.2.1:80",
             "remote":"192.0.2.2:4567"},"listening":false,"tcp_state":"syn_recv"},
            {"owner":owner,"inode":"45","connection":{"protocol":"tcp","local":"192.0.2.1:80"},
             "listening":false}
        ],
        "gaps":gaps,"socket_gaps":socket_gaps
    });
    let reply = serde_json::json!({"v":1,"id":"1","type":"observations","body":body});
    let line = format!("{reply}\n");
    let tmp = TempDir::new("observations-json");
    let (path, seen) = fake_agent_seeing(&tmp, line.clone());
    let out = ctl(&path, &["observations", "--json"]);
    assert_eq!(
        next_line(&seen, "observations request"),
        "{\"v\":1,\"id\":\"1\",\"type\":\"observations\",\"body\":{}}\n"
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result, body);
    let (code, shown, err) = against_fake("observations-text", &["observations"], &line);
    assert_eq!(code, Some(0), "{err}");
    for needle in [
        "Offered 128 of 130 live processes\nStale: ",
        "Coverage incomplete\n",
        "Process gaps: missing=0 denied=0 failed=0",
        "Socket gaps: missing=0 denied=2 failed=0",
        "5@9007199254740993 state=S cpu_ticks=18446744073709551615 rss_bytes=4096 service=? \
         exe=/opt/example/a\\x1b id=2049:12 size=9007199254740993 mode=100755 mtime=-1\n",
        "6@7 state=R cpu_ticks=0 rss_bytes=0 service=web.service exe=?\n",
        "5@9007199254740993 tcp local=192.0.2.1:8080 peer=- tcp_state=unknown listening inode=41\n",
        "udp local=[2001:db8::1]:53 peer=[2001:db8::2]:5353 inode=42\n",
        "udp local=192.0.2.1:53 peer=- inode=43\n",
        "tcp local=192.0.2.1:80 peer=192.0.2.2:4567 tcp_state=syn_recv inode=44\n",
        "tcp local=192.0.2.1:80 peer=- tcp_state=unknown inode=45\n",
    ] {
        assert!(shown.contains(needle), "{needle}\n{shown}");
    }
    assert!(!shown.contains('\u{1b}'));
    assert!(!shown.contains(" -> "));
    for (index, state) in [(0, "established"), (1, "close"), (3, "listen")] {
        let mut bad = reply.clone();
        bad["body"]["sockets"][index]["tcp_state"] = serde_json::json!(state);
        for args in [&["observations"][..], &["observations", "--json"]] {
            let (code, stdout, _) = against_fake("bad-state", args, &format!("{bad}\n"));
            assert_eq!(code, Some(5), "{state}");
            assert!(stdout.is_empty(), "{state}");
        }
    }
    let mut cut = reply.clone();
    cut["body"]["sockets"] = serde_json::json!({"items":[],"truncated":true});
    let mut partial = reply.clone();
    partial["body"]["socket_gaps"] = serde_json::json!({"missing":0});
    let mut unknown_count = reply.clone();
    unknown_count["body"]["offered"] = serde_json::Value::Null;
    for (label, bad) in [("cut", cut), ("partial", partial), ("null", unknown_count)] {
        let (code, stdout, _) = against_fake(
            &format!("observations-{label}"),
            &["observations", "--json"],
            &format!("{bad}\n"),
        );
        assert_eq!(code, Some(5), "{label}");
        assert!(stdout.is_empty(), "{label}");
    }
    let (code, stdout, _) = against_fake(
        "observations-none",
        &["observations"],
        &error_line("unavailable", "no observation sample is available"),
    );
    assert_eq!(code, Some(1));
    assert!(stdout.is_empty());
    let out = output(Command::new(CTL).args(["observations", "--before", "1"]));
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn observations_validate_recent_activity_before_printing_text_or_json() {
    let gaps = syte_common::ObservationGaps::default();
    let process = serde_json::json!({"pid":5,"start_ns":"1"});
    let reply = serde_json::json!({"v":1,"id":"1","type":"observations","body":{
        "boot_id":BOOT,"observed_ns":"10","age_ns":"0","stale":false,"incomplete":false,
        "eligible":0,"offered":0,"processes":[],"sockets":[],"gaps":gaps,"socket_gaps":gaps,
        "tcp_flows":[
            {"process":process,"remote":"[2001:db8::1]:443","started":"6","established":"7",
             "closed":"9","failed":false,"sent":"18446744073709551615","received":"0"},
            {"process":process,"remote":"192.0.2.2:80","started":"5","closed":"8","failed":false},
            {"process":process,"remote":"192.0.2.3:80","started":"4","closed":"6","failed":true},
            {"process":process,"remote":"192.0.2.4:80","started":"2",
             "established":"3","failed":false}
        ],
        "udp_activity":[
            {"local":"192.0.2.1:45678","remote":"192.0.2.5:53","outbound":true,
             "at":"8","bytes":29,"query":"example.com"},
            {"local":"192.0.2.1:45678","remote":"192.0.2.5:53","outbound":false,
             "at":"7","bytes":0}
        ]
    }});
    let line = format!("{reply}\n");
    let (code, shown, err) = against_fake("activity-text", &["observations"], &line);
    assert_eq!(code, Some(0), "{err}");
    for needle in [
        "independent of sampled holders",
        "TCP flows: 4",
        "closed connector=5@1 remote=[2001:db8::1]:443 started_ns=6 established_ns=7 \
         closed_ns=9 sent_bytes=18446744073709551615 received_bytes=0",
        "closed connector=5@1 remote=192.0.2.2:80 started_ns=5 established_ns=? closed_ns=8",
        "failed connector=5@1 remote=192.0.2.3:80",
        "establishment observed; close not observed connector=5@1 remote=192.0.2.4:80",
        "closed_ns=? sent_bytes=? received_bytes=?",
        "UDP packets: 2",
        "outbound local=192.0.2.1:45678 remote=192.0.2.5:53 at_ns=8 payload_bytes=29 \
         dns_query=example.com\n",
        "inbound local=192.0.2.1:45678 remote=192.0.2.5:53 at_ns=7 payload_bytes=0\n",
    ] {
        assert!(shown.contains(needle), "{needle}: {shown}");
    }
    let (code, out, err) = against_fake("activity-json", &["observations", "--json"], &line);
    assert_eq!(code, Some(0), "{err}");
    let printed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(printed, reply["body"]);

    let mut bad_flow = reply.clone();
    bad_flow["body"]["tcp_flows"][0]["failed"] = serde_json::json!(true);
    let mut bad_query = reply.clone();
    bad_query["body"]["udp_activity"][0]["query"] = serde_json::json!("Example.com");
    let mut cut = reply;
    cut["body"]["udp_activity"] = serde_json::json!({"items":[],"truncated":true});
    for bad in [bad_flow, bad_query, cut] {
        for args in [&["observations"][..], &["observations", "--json"]] {
            let (code, stdout, _) = against_fake("bad-activity", args, &format!("{bad}\n"));
            assert_eq!(code, Some(5));
            assert!(stdout.is_empty());
        }
    }
}

#[test]
fn observations_against_the_real_agent() {
    let tmp = TempDir::new("observations-real");
    let agent = Agent::start(&tmp, Some("tick"));
    let status = status_of(&tmp.socket());
    let initial = status
        .capabilities
        .items()
        .iter()
        .filter(|c| c.name.as_str().starts_with("namespace."))
        .all(|c| c.available);
    let out = ctl(&tmp.socket(), &["observations", "--json"]);
    if !initial {
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
        drop(agent);
        return;
    }
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let sample: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sample["boot_id"], status.boot_id.to_string());
    assert_eq!(sample["stale"], false);
    // The mock sensor builds no tree and there is no startup walk: the
    // empty window must say so.
    assert_eq!(sample["incomplete"], true);
    assert_eq!(sample["offered"], sample["eligible"]);
    assert!(sample["gaps"]["missing"].is_u64());
    assert!(sample["socket_gaps"]["unmatched"].is_u64());
    let again = ctl(&tmp.socket(), &["observations", "--json"]);
    let again: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(
        again["observed_ns"], sample["observed_ns"],
        "one sample per interval"
    );
    drop(agent);
}

#[test]
fn alerts_requests_have_the_protocol_form() {
    let id = format!("{BOOT}/7");
    for (args, request) in [
        (
            vec!["alerts", "list"],
            "{\"v\":1,\"id\":\"1\",\"type\":\"alerts.list\",\"body\":{}}\n".to_owned(),
        ),
        (
            vec![
                "alerts",
                "list",
                "--unacked",
                "--limit",
                "20",
                "--since",
                "c-41",
            ],
            "{\"v\":1,\"id\":\"1\",\"type\":\"alerts.list\",\"body\":{\"since\":\"c-41\",\
             \"limit\":20,\"acknowledged\":false}}\n"
                .to_owned(),
        ),
        (
            vec!["alerts", "show", id.as_str()],
            format!(
                "{{\"v\":1,\"id\":\"1\",\"type\":\"alerts.get\",\"body\":{{\"alert\":\
                 {{\"boot_id\":\"{BOOT}\",\"event_id\":\"7\"}}}}}}\n"
            ),
        ),
        (
            // Only the key: the agent takes the operator from the peer.
            vec!["alerts", "ack", id.as_str()],
            format!(
                "{{\"v\":1,\"id\":\"1\",\"type\":\"alerts.ack\",\"body\":{{\"alert\":\
                 {{\"boot_id\":\"{BOOT}\",\"event_id\":\"7\"}}}}}}\n"
            ),
        ),
    ] {
        let tmp = TempDir::new("request-form");
        let (path, seen) = fake_agent_seeing(&tmp, end_line("complete", None));
        let out = ctl(&path, &args);
        assert_eq!(next_line(&seen, "the request line"), request, "{args:?}");
        assert!(out.status.code().is_some(), "{args:?}");
    }
}

#[test]
fn alerts_list_from_a_silent_agent_times_out() {
    let tmp = TempDir::new("alerts-silent");
    let path = fake_agent(&tmp, "", WAIT);
    let out = output(
        Command::new(CTL)
            .env("SYTE_CTL_TEST_TIMEOUT_MS", "300")
            .arg("--socket")
            .arg(&path)
            .args(["alerts", "list"]),
    );
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("no answer from the agent in time"));
}

/// `ctl` against the real agent and its store: a health alert (a local
/// rule file that does not parse) is stored before any alert request;
/// list, show, acknowledge twice, filters and errors. The alert is found
/// by its rule id: a missing rule pack may raise another one.
#[test]
fn alerts_against_the_real_agent_and_its_store() {
    let tmp = TempDir::new("alerts-real");
    let local = tmp.0.join("local");
    fs::create_dir(&local).unwrap();
    fs::set_permissions(&local, Permissions::from_mode(0o755)).unwrap();
    let bad = local.join("bad.rules.yaml");
    fs::write(&bad, "format: 1\nid: [\n").unwrap();
    fs::set_permissions(&bad, Permissions::from_mode(0o644)).unwrap();
    let rules = format!(
        "[rules]\npackaged_dir = \"{}\"\nlocal_dir = \"{}\"\n",
        tmp.0.join("pack").display(),
        local.display()
    );
    let agent = Agent::start_config(&tmp.config_with(&rules), Some("tick"));
    let socket = tmp.socket();

    let deadline = Instant::now() + WAIT;
    let id = loop {
        let out = ctl(&socket, &["alerts", "list", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        let found = text(&out.stdout).lines().find_map(|line| {
            let Ok(Decoded::Message(ResponseLine {
                response: Response::Alert(item),
                ..
            })) = ResponseLine::decode(line.as_bytes())
            else {
                panic!("not an alert line: {line}");
            };
            let rule = item.alert.alert()?.rule_id.as_bytes().to_vec();
            (rule == b"agent:local-rules-skipped").then(|| item.alert.key().to_string())
        });
        if let Some(id) = found {
            break id;
        }
        assert!(Instant::now() < deadline, "no health alert within {WAIT:?}");
        thread::sleep(Duration::from_millis(20));
    };

    let out = ctl(&socket, &["alerts", "show", id.as_str()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    assert!(
        shown.contains("rule            agent:local-rules-skipped\n"),
        "{shown}"
    );
    assert!(
        shown.contains("state           open: not acknowledged\n"),
        "{shown}"
    );
    assert!(shown.contains("\nhistory\n  (none)\n"), "{shown}");

    let first = ctl(&socket, &["alerts", "ack", id.as_str()]);
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));
    let acked = text(&first.stdout);
    assert!(
        acked.starts_with(&format!("{id} acknowledged by ")),
        "{acked}"
    );
    let again = ctl(&socket, &["alerts", "ack", id.as_str()]);
    assert_eq!(again.status.code(), Some(0));
    assert_eq!(
        text(&again.stdout),
        acked,
        "the first acknowledgement stays"
    );

    let out = ctl(&socket, &["alerts", "show", id.as_str()]);
    let shown = text(&out.stdout);
    assert!(
        shown.contains("state           acknowledged by "),
        "{shown}"
    );
    assert_eq!(
        shown.matches("alert.acknowledge by operator").count(),
        1,
        "{shown}"
    );
    let open = text(&ctl(&socket, &["alerts", "list", "--unacked"]).stdout);
    assert!(!open.contains(&id), "{open}");
    let all = text(&ctl(&socket, &["alerts", "list"]).stdout);
    let line = all
        .lines()
        .find(|l| l.starts_with(&id))
        .unwrap_or_else(|| panic!("{all}"));
    assert!(line.contains(" acknowledged "), "{line}");

    let missing = format!("{BOOT}/7");
    for args in [
        vec!["alerts", "show", missing.as_str()],
        vec!["alerts", "ack", missing.as_str()],
    ] {
        let out = ctl(&socket, &args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(text(&out.stderr).contains("not_found"), "{args:?}");
    }
    let out = ctl(&socket, &["alerts", "show", &missing, "--json"]);
    assert_eq!(out.status.code(), Some(17), "{}", text(&out.stderr));
    assert!(out.stdout.is_empty());
    assert!(text(&out.stderr).contains("not_found"));
    let out = ctl(&socket, &["alerts", "list", "--since", "x1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("invalid_request"));
    drop(agent);
}

/// The `subscribed` line of `alerts.tail` for request 1.
fn alerts_subscribed(cursor: &str) -> String {
    format!(
        "{{\"v\":1,\"id\":\"1\",\"type\":\"subscribed\",\"body\":{{\"boot_id\":\"{BOOT}\",\"cursor\":\"{cursor}\"}}}}\n"
    )
}

/// A case of `alerts tail`: label, arguments after `alerts tail`, the
/// reply, exit code, stdout, text on stderr, text never on stderr.
type TailCase<'a> = (
    &'a str,
    &'a [&'a str],
    String,
    i32,
    String,
    &'a [&'a str],
    &'a [&'a str],
);

#[test]
fn alerts_tail_prints_changes_and_names_where_to_resume() {
    let a7 = alert_line(alert_item(7, Some(AlertState::default())));
    let a8 = alert_line(alert_item(8, Some(acked())));
    let line_7 = format!(
        "{BOOT}/7 high     open         count=1 first={EPOCH} last={EPOCH} LNX-0001 \
         Shell \\x1b[2J from web\n"
    );
    let not_alert = {
        let mut item = alert_item(7, None);
        item.alert = event_line(&sample_event_line(5));
        alert_line(item)
    };
    let sub = alerts_subscribed("c-5");
    let lost = "{\"v\":1,\"id\":\"1\",\"type\":\"lost\",\"body\":{\"count\":\"2\"}}\n";
    let note = "{\"v\":1,\"id\":\"1\",\"type\":\"note\",\"body\":{}}\n";
    let lost_1 = "{\"v\":1,\"id\":\"1\",\"type\":\"lost\",\"body\":{\"count\":\"1\"}}\n";
    let a9 = alert_line(alert_item(9, Some(AlertState::default())));
    let shutdown = end_line("shutdown", None);
    let resume_7 = "to resume: alerts tail --since 'c-7'";
    let line_8 = line_7
        .replace("/7 ", "/8 ")
        .replace("open        ", "acknowledged");
    let cases: [TailCase<'_>; 16] = [
        // A cursor past the store's last change: refused before
        // `subscribed`, so there is nothing to resume from.
        (
            "future-cursor",
            &["--since", "c999"],
            error_line("invalid_request", "the cursor is past the last change"),
            1,
            String::new(),
            &["the agent answered invalid_request: the cursor is past the last change"],
            &["to resume"],
        ),
        // Two losses: the first fixes the checkpoint at alert 7 for every
        // advice after it; --json prints the lost records in order.
        (
            "losses-json",
            &["--json"],
            format!("{sub}{a7}{lost}{a8}{lost_1}{a9}{shutdown}"),
            0,
            format!("{a7}{lost}{a8}{lost_1}{a9}"),
            &[
                "dropped 2 alert changes for this client",
                "dropped 1 alert changes for this client",
                "alerts list --since 'c-7'",
                resume_7,
            ],
            &["'c-8'", "'c-9'", "'c-5'"],
        ),
        (
            "losses-closed",
            &["--json"],
            format!("{sub}{a7}{lost}{a8}"),
            5,
            format!("{a7}{lost}{a8}"),
            &["closed the stream without ending it", resume_7],
            &["'c-8'", "'c-5'"],
        ),
        (
            "losses-too-slow",
            &[],
            format!("{sub}{a7}{lost}{a8}{}", end_line("too_slow", None)),
            7,
            format!("{line_7}{line_8}"),
            &["this client read too slowly", resume_7],
            &["'c-8'", "'c-5'"],
        ),
        // A loss before the first replayed alert: --since stays the
        // checkpoint, not a later alert and not the live boundary.
        (
            "loss-before-replay",
            &["--json", "--since", "c-3"],
            format!("{sub}{lost}{a7}{shutdown}"),
            0,
            format!("{lost}{a7}"),
            &[
                "alerts list --since 'c-3'",
                "to resume: alerts tail --since 'c-3'",
            ],
            &["'c-7'", "'c-5'"],
        ),
        // Without --since the stream starts at the live boundary.
        (
            "loss-at-boundary",
            &["--json"],
            format!("{sub}{lost}{a7}{shutdown}"),
            0,
            format!("{lost}{a7}"),
            &["to resume: alerts tail --since 'c-5'"],
            &["'c-7'"],
        ),
        (
            "no-loss",
            &[],
            format!("{sub}{a7}{a8}{shutdown}"),
            0,
            format!("{line_7}{line_8}"),
            &["to resume: alerts tail --since 'c-8'"],
            &["dropped"],
        ),
        (
            "text",
            &[],
            format!("{sub}{a7}{END_COMPLETE}"),
            0,
            line_7.clone(),
            &[],
            &[],
        ),
        // A line type newer than this ctl is skipped, also before
        // `subscribed`.
        (
            "newer-type",
            &["--json"],
            format!("{note}{sub}{note}{a7}{END_COMPLETE}"),
            0,
            a7.clone(),
            &[],
            &[],
        ),
        (
            "unended",
            &[],
            sub.clone(),
            5,
            String::new(),
            &[
                "closed the stream without ending it",
                "to resume: alerts tail --since 'c-5'",
            ],
            &[],
        ),
        (
            "event-line",
            &[],
            format!("{sub}{}", sample_event_line(3)),
            5,
            String::new(),
            &["unexpected `event` line", "alerts tail --since 'c-5'"],
            &[],
        ),
        (
            "not-an-alert",
            &[],
            format!("{sub}{not_alert}"),
            5,
            String::new(),
            &["carries a file.create event", "alerts tail --since 'c-5'"],
            &[],
        ),
        // The `events.tail` acknowledgement has no cursor.
        (
            "no-cursor",
            &[],
            ack_line(7),
            5,
            String::new(),
            &["acknowledged the alert stream without a cursor"],
            &["--since"],
        ),
        (
            "alert-first",
            &[],
            format!("{a7}{END_COMPLETE}"),
            5,
            String::new(),
            &["unexpected `alert` line"],
            &["--since"],
        ),
        (
            "unavailable",
            &[],
            error_line("unavailable", "alert store not wired"),
            1,
            String::new(),
            &["this agent cannot serve the request: alert store not wired"],
            &["--since"],
        ),
        (
            "busy",
            &[],
            error_line("busy", "at a limit"),
            10,
            String::new(),
            &["the agent is busy, try again later: at a limit"],
            &["--since"],
        ),
    ];
    for (label, extra, reply, code, stdout, messages, absent) in cases {
        let args = [&["alerts", "tail"][..], extra].concat();
        let (status, out, err) = against_fake(&format!("tail-{label}"), &args, &reply);
        assert_eq!(status, Some(code), "{label}: {err}");
        assert_eq!(out, stdout, "{label}");
        if messages.is_empty() {
            assert_eq!(err, "", "{label}");
        }
        for message in messages {
            assert!(err.contains(message), "{label}: {err}");
        }
        for message in absent {
            assert!(!err.contains(message), "{label}: {err}");
        }
    }
    // No `subscribed` in time: a timeout, with nothing to continue from.
    let tmp = TempDir::new("tail-no-ack");
    let path = fake_agent(&tmp, "", Duration::from_secs(2));
    let out = output(
        Command::new(CTL)
            .env("SYTE_CTL_TEST_TIMEOUT_MS", "200")
            .arg("--socket")
            .arg(&path)
            .args(["alerts", "tail"]),
    );
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(6), "{err}");
    assert!(err.contains("no answer from the agent in time"), "{err}");
    assert!(!err.contains("--since"), "{err}");
}

/// Without a usable store (a directory where the database file must be)
/// the real agent answers `unavailable`, which `ctl` reports with exit 1;
/// nothing is acknowledged.
#[test]
fn alerts_against_the_real_agent_without_a_store() {
    let tmp = TempDir::new("alerts-nostore");
    let state = tmp.0.join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(state.join("store.db")).unwrap();
    let agent = Agent::start(&tmp, Some("tick"));
    let id = format!("{BOOT}/7");
    for args in [
        vec!["alerts", "list"],
        vec![
            "alerts",
            "list",
            "--unacked",
            "--limit",
            "5",
            "--since",
            "c1",
        ],
        vec!["alerts", "show", id.as_str()],
        vec!["alerts", "ack", id.as_str()],
        vec!["alerts", "tail", "--since", "c1"],
    ] {
        let out = ctl(&tmp.socket(), &args);
        let err = text(&out.stderr);
        // An acknowledgement's `unavailable` cannot tell "no store" from
        // "stopped after taking it": outcome unknown, exit 11.
        let code = if args[1] == "ack" { 11 } else { 1 };
        assert_eq!(out.status.code(), Some(code), "{args:?}: {err}");
        assert!(
            err.contains("this agent cannot serve the request"),
            "{args:?}: {err}"
        );
        assert_eq!(text(&out.stdout), "", "{args:?}");
    }
    drop(agent);
}

#[test]
fn alerts_ack_prints_the_acknowledged_alert_and_checks_the_answer() {
    let id = format!("{BOOT}/7");
    let acked_7 = alert_line(alert_item(7, Some(acked())));
    let end = end_line("complete", None);
    let reply = format!("{acked_7}{end}");

    let (code, out, err) = against_fake("ack-text", &["alerts", "ack", id.as_str()], &reply);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        format!("{id} acknowledged by root (uid 0) at {EPOCH}\n")
    );
    assert_eq!(err, "");
    let (code, out, _) = against_fake(
        "ack-json",
        &["alerts", "ack", "--json", id.as_str()],
        &reply,
    );
    assert_eq!(code, Some(0));
    assert_eq!(out, acked_7, "the alert line as received");

    // Acknowledging again: the agent keeps the first acknowledgement.
    let earlier = AlertState {
        acknowledged: Some(Acknowledged {
            at: WallTime::from_unix_nanos(100),
            by: User {
                id: Some("1000".parse().unwrap()),
                name: Some(NameText::from("eve\u{1b}[2J")),
            },
        }),
        ..AlertState::default()
    };
    let again = format!("{}{end}", alert_line(alert_item(7, Some(earlier))));
    let (code, out, _) = against_fake("ack-again", &["alerts", "ack", id.as_str()], &again);
    assert_eq!(code, Some(0));
    assert_eq!(
        out,
        format!("{id} acknowledged by eve\\x1b[2J (uid 1000) at {EPOCH}\n")
    );

    let open = alert_line(alert_item(7, Some(AlertState::default())));
    let stateless = alert_line(alert_item(7, None));
    let other = alert_line(alert_item(8, Some(acked())));
    for (label, reply, code, message) in [
        (
            "denied",
            error_line(
                "permission_denied",
                "permission denied: `alerts.ack` needs root (uid 0)",
            ),
            1,
            "the agent answered permission_denied: permission denied: `alerts.ack` needs root \
             (uid 0)"
                .to_owned(),
        ),
        (
            "not-found",
            error_line("not_found", "no such alert"),
            1,
            "the agent answered not_found: no such alert".to_owned(),
        ),
        (
            // A definitive no-write, never an unknown outcome.
            "stale",
            error_line("stale", "the alert changed since it was reviewed"),
            1,
            "the agent answered stale: the alert changed since it was reviewed".to_owned(),
        ),
        (
            "unavailable",
            error_line("unavailable", "alert store not wired"),
            11,
            "this agent cannot serve the request: alert store not wired".to_owned(),
        ),
        (
            // A connection error: the agent served no request.
            "busy-at-connect",
            "{\"v\":1,\"type\":\"error\",\"body\":{\"code\":\"busy\",\"message\":\"full\"}}\n"
                .to_owned(),
            10,
            "the agent is busy, try again later: full".to_owned(),
        ),
        (
            // With the request's id: perhaps after the store got it.
            "busy-with-id",
            error_line("busy", "the alert store did not answer in time"),
            11,
            "the agent is busy: the alert store did not answer in time".to_owned(),
        ),
        (
            "still-open",
            format!("{open}{end}"),
            11,
            format!("the agent answered with alert {id} not acknowledged"),
        ),
        (
            "no-state",
            format!("{stateless}{end}"),
            11,
            format!("the agent answered with alert {id} not acknowledged"),
        ),
        (
            "other-alert",
            format!("{other}{end}"),
            11,
            format!("the agent answered with alert {BOOT}/8, not {id}"),
        ),
        (
            "two-alerts",
            format!("{acked_7}{acked_7}{end}"),
            11,
            "unexpected `alert` line from the agent".to_owned(),
        ),
        (
            "cited-event",
            format!("{acked_7}{}{end}", sample_event_line(6)),
            11,
            "unexpected `event` line from the agent".to_owned(),
        ),
        (
            "no-alert",
            end.clone(),
            11,
            "the agent ended its answer without the alert".to_owned(),
        ),
        (
            "malformed",
            format!(
                "{}{end}",
                acked_7.replace("\"history\":[]", "\"history\":7")
            ),
            11,
            "the agent sent a `alert` line this ctl cannot read".to_owned(),
        ),
        (
            "shutdown",
            format!("{acked_7}{}", end_line("shutdown", None)),
            11,
            "the agent ended the answer early (the agent is shutting down)".to_owned(),
        ),
        (
            "unended",
            acked_7.clone(),
            11,
            "closed the connection without an answer".to_owned(),
        ),
    ] {
        let (got, out, err) = against_fake(
            &format!("ack-{label}"),
            &["alerts", "ack", id.as_str()],
            &reply,
        );
        assert_eq!(got, Some(code), "{label}: {err}");
        assert_eq!(out, "", "{label}: nothing printed");
        assert!(err.contains(&message), "{label}: {err}");
        // Unless the agent said it did not act, the outcome is unknown:
        // exit 11, no advice to try again, look at the alert first.
        let refused = matches!(label, "denied" | "not-found" | "stale" | "busy-at-connect");
        assert_eq!(code == 11, !refused, "{label}");
        let hint = format!("run `syte-ctl alerts show {id}` and review its state and history");
        assert_eq!(err.contains(&hint), !refused, "{label}: {err}");
        if !refused {
            assert!(!err.contains("try again"), "{label}: {err}");
            assert!(
                err.contains("do not acknowledge it again automatically"),
                "{label}: {err}"
            );
        }
    }

    // Bad ids never reach the agent.
    for (args, message) in [
        (&["alerts", "ack"][..], "`alerts ack` needs an alert id"),
        (&["alerts", "ack", "7"][..], "invalid alert id `7`"),
        (
            &["alerts", "ack", "--by", "root"][..],
            "unknown option --by",
        ),
    ] {
        let out = output(
            Command::new(CTL)
                .arg("--socket")
                .arg("/nonexistent")
                .args(args),
        );
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(text(&out.stderr).contains(message), "{args:?}");
    }
}

// --- `--reconnect` (P1.4.7) ---

/// A fake agent that serves `replies` in order, one connection each: it
/// reads the request line (sent on the returned channel), writes the
/// reply, calls `then` with the connection's index and closes the
/// connection. After the last one it stops listening (the socket file
/// stays: nothing listens on it).
fn fake_agent_script(
    tmp: &TempDir,
    replies: Vec<String>,
    then: impl Fn(usize) + Send + 'static,
) -> (PathBuf, Receiver<String>) {
    let path = tmp.0.join("fake.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (tx, seen) = mpsc::channel();
    thread::spawn(move || {
        for (i, reply) in replies.into_iter().enumerate() {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            let _ = reader.read_line(&mut request);
            let _ = tx.send(request);
            let mut stream = stream;
            let _ = stream.write_all(reply.as_bytes());
            then(i);
        }
    });
    (path, seen)
}

/// The `events.tail` request line `ctl` sends without `--kind`.
const EVENTS_TAIL: &str = "{\"v\":1,\"id\":\"1\",\"type\":\"events.tail\",\"body\":{}}\n";

const BUSY_CONNECTION: &str =
    "{\"v\":1,\"type\":\"error\",\"body\":{\"code\":\"busy\",\"message\":\"too many clients\"}}\n";

#[test]
fn reconnect_is_never_tried_on_first_contact() {
    let tmp = TempDir::new("reconnect-first");
    for args in [
        &["events", "tail", "--reconnect"][..],
        &["alerts", "tail", "--reconnect", "--since", "c1"][..],
    ] {
        let out = ctl(&tmp.socket(), args);
        assert_eq!(out.status.code(), Some(3), "{args:?}");
        let err = text(&out.stderr);
        assert!(err.contains("not running"), "{args:?}: {err}");
        assert!(!err.contains("reconnecting"), "{args:?}: {err}");
    }
    // A busy agent at the first contact: exit 10 after one connection.
    for (label, args) in [
        ("events", &["events", "tail", "--reconnect"][..]),
        ("alerts", &["alerts", "tail", "--reconnect"][..]),
    ] {
        let tmp = TempDir::new(&format!("reconnect-first-busy-{label}"));
        let (path, seen) = fake_agent_script(&tmp, vec![BUSY_CONNECTION.to_owned()], |_| {});
        let out = ctl(&path, args);
        assert_eq!(out.status.code(), Some(10), "{args:?}");
        assert!(!text(&out.stderr).contains("reconnecting"), "{args:?}");
        assert_eq!(seen.try_iter().count(), 1, "{args:?}");
    }
    if rustix::process::geteuid().is_root() {
        return; // root opens any socket
    }
    let path = tmp.0.join("denied.sock");
    let _listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o000)).unwrap();
    let out = ctl(&path, &["events", "tail", "--reconnect"]);
    assert_eq!(out.status.code(), Some(4));
    assert!(text(&out.stderr).contains("permission denied"));
}

/// A shutdown, a busy agent, a closed connection and a new agent run:
/// `ctl` subscribes again each time and says what it may have missed:
/// the ids, bounded from above only within one run and without `--kind`,
/// never an exact count.
#[test]
fn events_tail_reconnects_and_names_what_it_missed() {
    let boot_b = "11111111-2222-3333-4444-555555555555";
    let on_b = |id| sample_event_line(id).replace(BOOT, boot_b);
    let ack_b = ack_line(1).replace(BOOT, boot_b);
    let shutdown = end_line("shutdown", None);
    for (label, kinds, gap) in [
        (
            "all",
            &[][..],
            "reconnected to the same agent run; events with ids 8 to 9 were not received: at \
             most 2 events",
        ),
        (
            "kind",
            &["--kind", "file.create"][..],
            "reconnected to the same agent run; events with ids 8 to 9 were not received; how \
             many of them --kind selects is unknown",
        ),
    ] {
        let replies = vec![
            format!("{}{}{shutdown}", ack_line(7), sample_event_line(7)),
            BUSY_CONNECTION.to_owned(),
            // Closed without an end.
            format!("{}{}", ack_line(10), sample_event_line(10)),
            format!("{ack_b}{}{END_COMPLETE}", on_b(1)),
        ];
        let tmp = TempDir::new(&format!("reconnect-events-{label}"));
        let (path, seen) = fake_agent_script(&tmp, replies, |_| {});
        let args = [&["events", "tail", "--reconnect", "--json"][..], kinds].concat();
        let out = ctl(&path, &args);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{label}: {err}");
        assert_eq!(
            text(&out.stdout),
            [sample_event_line(7), sample_event_line(10), on_b(1)].concat(),
            "{label}"
        );
        let requests: Vec<String> = seen.try_iter().collect();
        assert_eq!(requests.len(), 4, "{label}: {requests:?}");
        assert!(
            requests.iter().all(|r| *r == requests[0]),
            "{label}: the same request each time: {requests:?}"
        );
        if kinds.is_empty() {
            assert_eq!(requests[0], EVENTS_TAIL);
        }
        let restarted = format!(
            "reconnected: the agent restarted (boot id {BOOT}, now {boot_b}); events of the \
             previous run from id 11 on and events of this run before id 1 were not received; \
             their number is unknown"
        );
        for needle in [
            "the agent is shutting down; reconnecting (--reconnect)",
            "the agent is busy, try again later: too many clients; reconnecting",
            gap,
            "the agent closed the stream without ending it; reconnecting",
            restarted.as_str(),
        ] {
            assert!(err.contains(needle), "{label}: {needle}: {err}");
        }
        assert_eq!(err.matches("reconnecting").count(), 3, "{label}: {err}");
    }
}

/// The request line of `alerts tail` with `since`.
fn alerts_tail_request(since: Option<&str>) -> String {
    let body = since.map_or_else(|| "{}".to_owned(), |c| format!("{{\"since\":\"{c}\"}}"));
    format!("{{\"v\":1,\"id\":\"1\",\"type\":\"alerts.tail\",\"body\":{body}}}\n")
}

/// A case of `alerts tail --reconnect`: label, the reply to the third
/// connection (`None`: the socket is denied before it), exit code,
/// stdout, text on stderr, text never on stderr, connections made.
type ReconnectCase<'a> = (
    &'a str,
    Option<String>,
    i32,
    String,
    &'a [&'a str],
    &'a [&'a str],
    usize,
);

/// Each reconnection asks for the changes after the checkpoint: the last
/// alert printed, frozen at the first loss of a connection. A replay that
/// closes the gap moves it on; a refused checkpoint or a denied socket
/// ends `ctl`.
#[test]
fn alerts_tail_reconnects_from_its_checkpoint() {
    let a7 = alert_line(alert_item(7, Some(AlertState::default())));
    let a8 = alert_line(alert_item(8, Some(acked())));
    let a9 = alert_line(alert_item(9, Some(AlertState::default())));
    let a10 = alert_line(alert_item(10, Some(AlertState::default())));
    let lost = "{\"v\":1,\"id\":\"1\",\"type\":\"lost\",\"body\":{\"count\":\"1\"}}\n";
    let shutdown = end_line("shutdown", None);
    let first = format!("{}{a7}{shutdown}", alerts_subscribed("c-5"));
    // Closed without an end, after a loss: the checkpoint stays at c-8.
    let second = format!("{}{a8}{lost}{a9}", alerts_subscribed("c-9"));
    let printed = format!("{a7}{a8}{lost}{a9}");
    let cases: [ReconnectCase<'_>; 3] = [
        (
            "replay",
            Some(format!(
                "{}{a9}{a10}{END_COMPLETE}",
                alerts_subscribed("c-10")
            )),
            0,
            format!("{printed}{a9}{a10}"),
            &[
                "the agent is shutting down; reconnecting (--reconnect)",
                "the agent closed the stream without ending it; reconnecting",
                "reconnected (agent boot id 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0); sending the \
                 latest state of each alert changed after 'c-7'",
                "changed after 'c-8'",
            ],
            &["to resume"],
            3,
        ),
        (
            "store-replaced",
            Some(error_line(
                "invalid_request",
                "the cursor is past the last change",
            )),
            1,
            printed.clone(),
            &[
                "the agent answered invalid_request: the cursor is past the last change",
                "the agent does not know the checkpoint 'c-8'",
            ],
            &["to resume"],
            3,
        ),
        (
            "denied",
            None,
            4,
            printed.clone(),
            &["permission denied", "to resume: alerts tail --since 'c-8'"],
            &[],
            2,
        ),
    ];
    for (label, third, code, stdout, messages, absent, connections) in cases {
        let deny = third.is_none();
        if deny && rustix::process::geteuid().is_root() {
            continue; // root opens any socket
        }
        let tmp = TempDir::new(&format!("reconnect-alerts-{label}"));
        let socket = tmp.0.join("fake.sock");
        let mut replies = vec![first.clone(), second.clone()];
        replies.extend(third);
        let (path, seen) = fake_agent_script(&tmp, replies, move |i| {
            // Denied before the second connection closes.
            if deny && i == 1 {
                fs::set_permissions(&socket, Permissions::from_mode(0o000)).unwrap();
            }
        });
        let out = ctl(&path, &["alerts", "tail", "--reconnect", "--json"]);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{label}: {err}");
        assert_eq!(text(&out.stdout), stdout, "{label}");
        for message in messages {
            assert!(err.contains(message), "{label}: {message}: {err}");
        }
        for message in absent {
            assert!(!err.contains(message), "{label}: {message}: {err}");
        }
        let requests: Vec<String> = seen.try_iter().collect();
        let expected = [
            alerts_tail_request(None),
            alerts_tail_request(Some("c-7")),
            alerts_tail_request(Some("c-8")),
        ];
        assert_eq!(requests, expected[..connections], "{label}");
    }
}

/// Reads the first stdout line of `child`, then closes stdout: `ctl`
/// must end quietly with 0 although it has nothing more to write.
fn close_after_first_line(child: KillOnDrop, stdout: ChildStdout, what: &str) {
    let reader = thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        (line, stdout)
    });
    let (line, stdout) = join_within(reader, &format!("{what}: the first line"));
    assert!(!line.is_empty(), "{what}");
    drop(stdout);
    let out = finish(child, what);
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{what}: {err}");
    assert!(!err.contains("cannot write"), "{what}: {err}");
}

#[test]
fn a_reader_that_goes_away_ends_a_waiting_stream() {
    // Waiting for a stopped agent: nothing listens after the shutdown.
    let tmp = TempDir::new("gone-backoff");
    let reply = format!(
        "{}{}{}",
        ack_line(7),
        sample_event_line(7),
        end_line("shutdown", None)
    );
    let (path, _seen) = fake_agent_script(&tmp, vec![reply], |_| {});
    let (child, stdout) = spawn_ctl(&path, &["events", "tail", "--reconnect", "--json"]);
    close_after_first_line(
        child,
        stdout,
        "events tail --reconnect waiting for the agent",
    );

    // A quiet stream, with and without --reconnect: the agent holds the
    // connection and sends nothing more.
    let a7 = alert_line(alert_item(7, Some(AlertState::default())));
    for (label, args) in [
        ("once", &["alerts", "tail", "--json"][..]),
        (
            "reconnect",
            &["alerts", "tail", "--json", "--reconnect"][..],
        ),
    ] {
        let tmp = TempDir::new(&format!("gone-quiet-{label}"));
        let path = fake_agent(&tmp, format!("{}{a7}", alerts_subscribed("c-5")), WAIT);
        let (child, stdout) = spawn_ctl(&path, args);
        close_after_first_line(child, stdout, &format!("{args:?} on a quiet stream"));
    }
}

/// `status --json` of the real agent.
fn status_of(socket: &Path) -> Status {
    let out = ctl(socket, &["status", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

fn counter(status: &Status, name: &str) -> u64 {
    status
        .pipeline
        .items()
        .iter()
        .find(|c| c.name.as_str() == name)
        .map(|c| c.value)
        .unwrap_or_else(|| panic!("no counter {name}"))
}

/// Asks for `status` until `done` holds, for at most [`WAIT`].
fn status_until(socket: &Path, what: &str, done: impl Fn(&Status) -> bool) -> Status {
    let deadline = Instant::now() + WAIT;
    loop {
        let status = status_of(socket);
        if done(&status) {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: not within {WAIT:?}; last status {status:?}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// The next line on `lines` containing `needle`, within [`WAIT`].
fn line_with(lines: &Receiver<String>, needle: &str) -> String {
    let deadline = Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = lines
            .recv_timeout(left)
            .unwrap_or_else(|e| panic!("no line with {needle:?} within {WAIT:?} ({e})"));
        if line.contains(needle) {
            return line;
        }
    }
}

/// A `ctl` process whose stdout and stderr lines the test reads, killed
/// and reaped when dropped.
fn spawn_ctl_lines(
    socket: &Path,
    args: &[&str],
) -> (KillOnDrop, Receiver<String>, Receiver<String>) {
    let (mut child, stdout) = spawn_ctl(socket, args);
    let stderr = lines_of(child.stderr.take().unwrap());
    (child, lines_of(stdout), stderr)
}

/// `events tail --reconnect` and the agent as separate processes: the
/// agent is killed (no `end`, a stale socket left), started again, and
/// the stream goes on with the new run, named as such.
#[test]
fn events_tail_follows_a_restarted_agent() {
    let tmp = TempDir::new("restart-events");
    let agent = Agent::start(&tmp, Some("tick"));
    let (mut child, out, err) =
        spawn_ctl_lines(&tmp.socket(), &["events", "tail", "--reconnect", "--json"]);
    let first = event_line(&next_line(&out, "an event of the first run"));
    let boot_a = first.boot_id;
    agent.signal(Signal::KILL);
    assert_eq!(agent.wait_exit(), None, "killed");
    line_with(&err, "; reconnecting (--reconnect)");
    assert!(
        child.try_wait().unwrap().is_none(),
        "ctl waits for the agent"
    );

    let _agent = Agent::start(&tmp, Some("tick"));
    let mut last = first.event_id.get();
    let boot_b = loop {
        let event = event_line(&next_line(&out, "an event of the second run"));
        if event.boot_id != boot_a {
            break event.boot_id;
        }
        assert!(event.event_id.get() > last, "ids grow within a run");
        last = event.event_id.get();
    };
    let notice = line_with(&err, "the agent restarted");
    assert!(
        notice.contains(&format!("(boot id {boot_a}, now {boot_b})")),
        "{notice}"
    );
    assert!(notice.contains("their number is unknown"), "{notice}");
    let next = event_line(&next_line(&out, "a later event of the second run"));
    assert_eq!(next.boot_id, boot_b);
    let _ = child.kill();
    let _ = child.wait();
}

/// The change position of a cursor of the real agent (`c` and a number).
fn position(cursor: &Cursor) -> u64 {
    cursor.as_str()[1..].parse().unwrap()
}

fn alert_item_of(line: &str) -> AlertItem {
    match ResponseLine::decode(line.trim_end().as_bytes()) {
        Ok(Decoded::Message(ResponseLine {
            response: Response::Alert(item),
            ..
        })) => *item,
        other => panic!("not an alert line: {other:?}: {line}"),
    }
}

fn rule_of(item: &AlertItem) -> Vec<u8> {
    item.alert.alert().unwrap().rule_id.as_bytes().to_vec()
}

const SKIPPED: &[u8] = b"agent:local-rules-skipped";

/// `alerts list --since <since> --json` of the real agent.
fn listed(socket: &Path, since: &str) -> Vec<AlertItem> {
    let out = ctl(socket, &["alerts", "list", "--json", "--since", since]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    text(&out.stdout).lines().map(alert_item_of).collect()
}

/// Lists until a change of the skipped-rules health alert after `since`
/// is stored; that change.
fn skipped_after(socket: &Path, since: &str) -> AlertItem {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(item) = listed(socket, since)
            .into_iter()
            .find(|i| rule_of(i) == SKIPPED)
        {
            return item;
        }
        assert!(
            Instant::now() < deadline,
            "no health alert after {since} within {WAIT:?}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// The next alert line `ctl` printed; its position goes to `printed`,
/// which only grows: no position comes twice.
fn take(out: &Receiver<String>, printed: &mut Vec<u64>, what: &str) -> AlertItem {
    let item = alert_item_of(&next_line(out, what));
    let at = position(&item.cursor);
    if let Some(last) = printed.last() {
        assert!(at > *last, "{what}: position {at} after {last}");
    }
    printed.push(at);
    item
}

/// `alerts tail --reconnect` and the agent as separate processes on one
/// state directory: the agent stops while `ctl` follows; the next run
/// stores a change while no client is attached (`ctl` stopped); `ctl`
/// catches up from its checkpoint, then receives a later live change (an
/// acknowledgement). No position comes twice and none the store lists is
/// skipped.
#[test]
fn alerts_tail_catches_up_across_a_restart_then_follows_live_changes() {
    let tmp = TempDir::new("restart-alerts");
    let local = tmp.0.join("local");
    fs::create_dir(&local).unwrap();
    fs::set_permissions(&local, Permissions::from_mode(0o755)).unwrap();
    let bad = local.join("bad.rules.yaml");
    fs::write(&bad, "format: 1\nid: [\n").unwrap();
    fs::set_permissions(&bad, Permissions::from_mode(0o644)).unwrap();
    let rules = format!(
        "[rules]\npackaged_dir = \"{}\"\nlocal_dir = \"{}\"\n",
        tmp.0.join("pack").display(),
        local.display()
    );
    let config = tmp.config_with(&rules);
    let socket = tmp.socket();
    let agent = Agent::start_config(&config, None);
    let stored = position(&skipped_after(&socket, "c0").cursor);

    let (mut child, out, err) = spawn_ctl_lines(
        &socket,
        &["alerts", "tail", "--reconnect", "--json", "--since", "c0"],
    );
    let mut printed = Vec::new();
    while position(&take(&out, &mut printed, "the replayed health alert").cursor) < stored {}

    agent.signal(Signal::TERM);
    assert_eq!(agent.wait_exit(), Some(0));
    line_with(&err, "; reconnecting (--reconnect)");
    // No client from here on until ctl continues.
    let raw = child.id();
    let pid = Pid::from_child(&child);
    rustix::process::kill_process(pid, Signal::STOP).unwrap();
    wait_state(raw, |s| s == 'T');

    let agent = Agent::start_config(&config, None);
    let checkpoint = format!("c{}", printed.last().unwrap());
    let caught = skipped_after(&socket, &checkpoint);
    let caught_at = position(&caught.cursor);
    rustix::process::kill_process(pid, Signal::CONT).unwrap();
    while position(&take(&out, &mut printed, "the change stored with no client").cursor) < caught_at
    {
    }
    assert!(printed.contains(&caught_at), "{printed:?}");
    let notice = line_with(&err, "reconnected (agent boot id");
    assert!(notice.contains("changed after 'c"), "{notice}");

    // A distinct, later change while ctl follows live.
    let id = caught.alert.key().to_string();
    let acked = ctl(&socket, &["alerts", "ack", id.as_str()]);
    assert_eq!(acked.status.code(), Some(0), "{}", text(&acked.stderr));
    loop {
        let item = take(&out, &mut printed, "the live acknowledgement");
        if item.alert.key().to_string() == id
            && item
                .state
                .as_ref()
                .is_some_and(|s| s.acknowledged.is_some())
        {
            break;
        }
    }
    // Every change the store lists since the start reached ctl.
    for item in listed(&socket, "c0") {
        let at = position(&item.cursor);
        while !printed.contains(&at) {
            take(&out, &mut printed, "a change the store lists");
        }
    }
    let status = status_of(&socket);
    assert_eq!(counter(&status, "control.alerts.lost"), 0);
    let _ = child.kill();
    let _ = child.wait();
    drop(agent);
}

/// An explicit `end` with `too_slow` is final, also with `--reconnect`:
/// one connection, exit 7, no retry. A connection closed without an `end`
/// cannot be told from an agent that went away, so it is retried, also
/// right after a `lost`: `events tail` names the ids from the last event
/// printed with the dropped ones among them (no bound, no count), and
/// `alerts tail` resumes from the checkpoint from before the loss.
#[test]
fn an_explicit_too_slow_end_is_final_and_a_bare_close_is_retried() {
    let lost = "{\"v\":1,\"id\":\"1\",\"type\":\"lost\",\"body\":{\"count\":\"1\"}}\n";
    let too_slow = end_line("too_slow", None);
    let event = sample_event_line(7);
    let events = format!("{}{event}{lost}", ack_line(7));
    for (label, first, code, connections, messages, absent) in [
        (
            "end",
            format!("{events}{too_slow}"),
            7,
            1,
            &["the agent ended the stream: this client read too slowly"][..],
            &["reconnecting", "reconnected"][..],
        ),
        (
            "close",
            events.clone(),
            0,
            2,
            &[
                "the agent closed the stream without ending it; reconnecting (--reconnect)",
                "reconnected to the same agent run; events with ids 8 to 9 were not received \
                 (the dropped events reported above are among them)",
            ][..],
            &["ended the stream", "at most"][..],
        ),
    ] {
        let tmp = TempDir::new(&format!("final-events-{label}"));
        let replies = vec![first, format!("{}{END_COMPLETE}", ack_line(10))];
        let (path, seen) = fake_agent_script(&tmp, replies, |_| {});
        let out = ctl(&path, &["events", "tail", "--reconnect", "--json"]);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{label}: {err}");
        assert_eq!(text(&out.stdout), event, "{label}");
        for message in messages {
            assert!(err.contains(message), "{label}: {message}: {err}");
        }
        for message in absent {
            assert!(!err.contains(message), "{label}: {message}: {err}");
        }
        assert_eq!(seen.try_iter().count(), connections, "{label}");
    }

    let a7 = alert_line(alert_item(7, Some(AlertState::default())));
    let a8 = alert_line(alert_item(8, Some(AlertState::default())));
    let alerts = format!("{}{a7}{lost}{a8}", alerts_subscribed("c-5"));
    for (label, first, code, connections, messages, absent) in [
        (
            "end",
            format!("{alerts}{too_slow}"),
            7,
            1,
            &[
                "the agent ended the stream: this client read too slowly",
                "to resume: alerts tail --since 'c-7'",
            ][..],
            &["reconnecting", "reconnected"][..],
        ),
        (
            "close",
            alerts.clone(),
            0,
            2,
            &[
                "the agent closed the stream without ending it; reconnecting (--reconnect)",
                "changed after 'c-7'",
            ][..],
            &["ended the stream", "to resume"][..],
        ),
    ] {
        let tmp = TempDir::new(&format!("final-alerts-{label}"));
        let replies = vec![first, format!("{}{END_COMPLETE}", alerts_subscribed("c-9"))];
        let (path, seen) = fake_agent_script(&tmp, replies, |_| {});
        let out = ctl(&path, &["alerts", "tail", "--reconnect", "--json"]);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{label}: {err}");
        assert_eq!(text(&out.stdout), format!("{a7}{lost}{a8}"), "{label}");
        for message in messages {
            assert!(err.contains(message), "{label}: {message}: {err}");
        }
        for message in absent {
            assert!(!err.contains(message), "{label}: {message}: {err}");
        }
        let requests: Vec<String> = seen.try_iter().collect();
        let expected = [alerts_tail_request(None), alerts_tail_request(Some("c-7"))];
        assert_eq!(requests, expected[..connections], "{label}");
    }
}
/// The length of the path of every `burst` event (`test_hooks::BURST_PATH_BYTES`
/// in the agent).
const BURST_PATH_BYTES: usize = 3072;

/// The path of `burst` event `n` (`test_hooks::burst_path` in the agent).
fn burst_path(n: u64) -> String {
    let head = format!("/tmp/burst-{n:010}-");
    let pad = BURST_PATH_BYTES.saturating_sub(head.len());
    format!("{head}{}", "x".repeat(pad))
}

/// Asks the `burst` mock sensor for exactly `count` events: written aside,
/// then renamed into place, so the sensor never reads half a count.
fn burst(trigger: &Path, count: u64) {
    let staged = trigger.with_extension("staged");
    fs::write(&staged, count.to_string()).unwrap();
    fs::rename(&staged, trigger).unwrap();
}

/// The number of a `burst` event (its monotonic time), checked against
/// its path.
fn burst_n(event: &Event) -> u64 {
    let n = event.ts_mono_ns.as_nanos();
    match &event.payload {
        EventPayload::FileCreate(file) => assert!(
            file.path.as_bytes() == burst_path(n).as_bytes(),
            "event {n}: not the path of burst event {n}"
        ),
        other => panic!("not a burst event: {other:?}"),
    }
    n
}

/// The per-subscriber buffer of the frozen-client test: the smallest
/// `control.client_buffer_bytes` the configuration accepts.
const CLIENT_BUFFER: u64 = 1 << 20;

/// The size of a burst that no frozen subscriber can hold, whatever the
/// timing: more bytes than its buffer (`CLIENT_BUFFER`), the agent's write
/// buffer of a subscription (one line, bounded here by 64 KiB) and what
/// the kernel takes into the socket (below twice its send buffer,
/// `net.core.wmem_default` for a unix socket; the agent does not change
/// it). Every line is longer than `BURST_PATH_BYTES`. 502 events (about
/// 1.6 MB) with the usual 208 KiB default; refused above 4 MiB, where it
/// would reach 3094, under the sensor's `BURST_MAX` of 4096.
fn overflowing_burst() -> u64 {
    let wmem: u64 = fs::read_to_string("/proc/sys/net/core/wmem_default")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        wmem <= 4 << 20,
        "net.core.wmem_default is {wmem}: a burst that overflows that socket buffer would \
         not be small"
    );
    let held = CLIENT_BUFFER + (64 << 10) + 2 * wmem;
    held / BURST_PATH_BYTES as u64 + 1
}

/// What a frozen raw subscriber received of a burst of `count` events
/// starting at number `first`, read to the end after the agent dropped it.
struct FrozenStream {
    received: u64,
    /// The sum of its `lost` lines.
    announced: u64,
    /// It ended with `end` `too_slow` rather than a bare close.
    ended: bool,
    last_id: u64,
}

/// Reads `reader` to its end and checks every line strictly: only lines of
/// request `id`; events in order, each gap announced exactly by the
/// `lost` lines before it; an `end` only with reason `too_slow` and only
/// as the very last bytes; without it, at most a cut line at the end
/// (the agent closed in the middle of a write).
fn frozen_stream(reader: &mut impl Read, id: u64, first: u64, count: u64) -> FrozenStream {
    let mut all = Vec::new();
    reader.read_to_end(&mut all).unwrap();
    let mut seen = FrozenStream {
        received: 0,
        announced: 0,
        ended: false,
        last_id: 0,
    };
    let mut next = first;
    let mut pending = 0;
    let mut rest = &all[..];
    while let Some(at) = rest.iter().position(|&b| b == b'\n') {
        let (line, after) = rest.split_at(at + 1);
        rest = after;
        assert!(!seen.ended, "a line after the end: {}", text(line));
        let message = match ResponseLine::decode(&line[..at]) {
            Ok(Decoded::Message(message)) => message,
            other => panic!("{other:?}: {}", text(line)),
        };
        assert_eq!(message.id.map(|i| i.get()), Some(id), "{}", text(line));
        match message.response {
            Response::Event(event) => {
                let n = burst_n(&event);
                assert_eq!(n, next + pending, "gaps are announced exactly");
                seen.received += 1;
                seen.last_id = event.event_id.get();
                next = n + 1;
                pending = 0;
            }
            Response::Lost(lost) => {
                assert!(lost.count > 0);
                pending += lost.count;
                seen.announced += lost.count;
            }
            Response::End(end) => {
                assert_eq!(end.reason, EndReason::TooSlow);
                seen.ended = true;
            }
            other => panic!("not a stream line: {other:?}"),
        }
    }
    assert!(
        rest.is_empty() || !seen.ended,
        "bytes after the end: {}",
        text(rest)
    );
    assert!(seen.received > 0, "no event before the overflow");
    assert!(next + pending <= first + count, "more than the burst");
    seen
}

/// Frozen clients never stall the agent, and their slots come back. A
/// raw subscriber that never reads and a `ctl events tail` stopped with
/// SIGSTOP (no pipe fill involved) are attached before an explicitly
/// triggered, finite burst ([`overflowing_burst`]) that neither can hold.
/// While both are still subscribed, every burst event passes the queue
/// and the tap, each frozen subscriber loses some, and status requests
/// are answered. Then both are dropped as `too_slow` (short server
/// deadlines through the test hooks) and every slot and buffered byte is
/// given back while they are still frozen. Read afterwards, the raw
/// stream is checked line by line; whether its `end` fit into the socket
/// before the close depends on whether the kernel buffer was full, so
/// both outcomes are accepted, each strictly. `ctl` (without
/// `--reconnect`) exits 7 for the explicit end and 5 for a bare close,
/// never retrying. A new subscriber then receives a second, small burst
/// complete and fresh.
#[test]
fn a_frozen_tail_never_stalls_the_agent_and_gives_its_slot_back() {
    let tmp = TempDir::new("frozen");
    let trigger = tmp.0.join("burst");
    let config = tmp.config_with(&format!("client_buffer_bytes = {CLIENT_BUFFER}\n"));
    let _agent = Agent::start_with(
        &config,
        Some("burst"),
        &[
            ("SYTE_TEST_BURST", trigger.to_str().unwrap()),
            ("SYTE_TEST_CONTROL", "too_slow=2000,write=300"),
        ],
    );
    let socket = tmp.socket();
    let count = overflowing_burst();

    let stream = UnixStream::connect(&socket).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    (&stream)
        .write_all(b"{\"v\":1,\"id\":\"5\",\"type\":\"events.tail\",\"body\":{}}\n")
        .unwrap();
    let mut raw = BufReader::new(stream);
    let mut ack = String::new();
    raw.read_line(&mut ack).unwrap();
    assert!(
        matches!(
            ResponseLine::decode(ack.trim_end().as_bytes()),
            Ok(Decoded::Message(ResponseLine {
                response: Response::Subscribed(_),
                ..
            }))
        ),
        "{ack}"
    );
    let (mut child, stdout) = spawn_ctl(&socket, &["events", "tail", "--json"]);
    status_until(&socket, "two subscribers", |s| {
        counter(s, "control.subscribers") == 2
    });
    let pid = Pid::from_child(&child);
    rustix::process::kill_process(pid, Signal::STOP).unwrap();
    wait_state(child.id(), |s| s == 'T');

    let base = status_of(&socket);
    let at = |name: &str| counter(&base, name);
    burst(&trigger, count);
    let held = status_until(
        &socket,
        "the whole burst through, both still subscribed",
        |s| {
            counter(s, "queue.consumed") == at("queue.consumed") + count
                && counter(s, "control.events.encoded") == at("control.events.encoded") + count
                && counter(s, "control.events.lost") >= at("control.events.lost") + 2
                && counter(s, "control.subscribers") == 2
        },
    );
    assert_eq!(
        counter(&held, "queue.accepted"),
        at("queue.accepted") + count
    );
    for name in [
        "queue.refused",
        "queue.evicted",
        "control.subscribers.too_slow",
    ] {
        assert_eq!(counter(&held, name), at(name), "{name}");
    }
    assert!(counter(&held, "control.buffered_high_water") <= 2 * CLIENT_BUFFER);

    let freed = status_until(&socket, "both dropped too_slow, every slot back", |s| {
        counter(s, "control.subscribers.too_slow") == at("control.subscribers.too_slow") + 2
            && counter(s, "control.subscribers") == 0
            && counter(s, "control.clients") == 1
    });
    assert_eq!(counter(&freed, "control.buffered_bytes"), 0);
    let lost = counter(&freed, "control.events.lost") - at("control.events.lost");
    assert_eq!(proc_state(child.id()), 'T', "ctl is still frozen");

    let seen = frozen_stream(&mut raw, 5, 0, count);
    rustix::process::kill_process(pid, Signal::CONT).unwrap();
    child.stdout = Some(stdout);
    let out = finish(child, "a frozen ctl events tail");
    let err = text(&out.stderr);
    match out.status.code() {
        Some(7) => {
            assert!(
                err.contains("the agent ended the stream: this client read too slowly"),
                "{err}"
            );
            assert!(!err.contains("without ending it"), "{err}");
        }
        Some(5) => {
            assert!(
                err.contains("the agent closed the stream without ending it")
                    || err.contains("the agent closed the connection in the middle of a line"),
                "{err}"
            );
            assert!(!err.contains("ended the stream"), "{err}");
        }
        other => panic!("exit {other:?}: {err}"),
    }
    assert!(!err.contains("reconnecting"), "{err}");
    let dropped: u64 = err
        .lines()
        .filter_map(|l| l.strip_prefix("syte-ctl: the agent dropped "))
        .map(|l| l.split(' ').next().unwrap().parse::<u64>().unwrap())
        .sum();
    let mut printed = 0;
    let mut next = 0;
    let mut last_id = seen.last_id;
    for line in text(&out.stdout).lines() {
        let event = event_line(line);
        let n = burst_n(&event);
        assert!(n >= next, "ctl printed {n} after {}", next - 1);
        printed += 1;
        next = n + 1;
        last_id = last_id.max(event.event_id.get());
    }
    assert!(printed > 0, "ctl printed no event: {err}");
    assert!(next - printed <= dropped, "every gap announced: {err}");
    assert!(printed + dropped <= count, "{err}");
    // Each burst event was buffered or dropped once per frozen subscriber.
    assert!(lost >= seen.announced + dropped);
    assert!(lost + seen.received + printed <= 2 * count);

    let (mut fresh, out, _err) = spawn_ctl_lines(&socket, &["events", "tail", "--json"]);
    status_until(&socket, "a new subscriber", |s| {
        counter(s, "control.subscribers") == 1
    });
    burst(&trigger, 8);
    for i in 0..8 {
        let event = event_line(&next_line(&out, "an event of the second burst"));
        assert_eq!(burst_n(&event), count + i);
        assert!(event.event_id.get() > last_id, "fresh");
        last_id = event.event_id.get();
    }
    let after = status_of(&socket);
    assert_eq!(
        counter(&after, "control.events.lost"),
        counter(&freed, "control.events.lost")
    );
    assert_eq!(
        counter(&after, "control.subscribers.too_slow"),
        counter(&freed, "control.subscribers.too_slow")
    );
    let _ = fresh.kill();
    let _ = fresh.wait();
}

/// Streams whose clients vanish (killed while subscribed, more of them
/// than the agent's 16 connections) give their slots back.
#[test]
fn abandoned_streams_give_their_slots_back() {
    let tmp = TempDir::new("abandoned");
    let _agent = Agent::start(&tmp, Some("tick"));
    let socket = tmp.socket();
    for i in 0..20 {
        let (mut child, stdout) = spawn_ctl(&socket, &["events", "tail", "--json"]);
        event_line(&next_line(
            &lines_of(stdout),
            &format!("an event for tail {i}"),
        ));
        let _ = child.kill();
        let _ = child.wait();
    }
    // Their stdout stays open: a quiet stream ends once its reader goes.
    let mut quiet: Vec<(KillOnDrop, ChildStdout)> = (0..3)
        .map(|_| spawn_ctl(&socket, &["alerts", "tail"]))
        .collect();
    status_until(&socket, "three alert subscribers", |s| {
        counter(s, "control.subscribers") == 3
    });
    for (child, _) in &mut quiet {
        let _ = child.kill();
        let _ = child.wait();
    }
    status_until(&socket, "every slot given back", |s| {
        counter(s, "control.subscribers") == 0 && counter(s, "control.clients") == 1
    });
    let (mut child, stdout) = spawn_ctl(&socket, &["events", "tail", "--json"]);
    event_line(&next_line(&lines_of(stdout), "an event for a new tail"));
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn scan_exit_distinguishes_missing_proof_limits_and_matches_even_with_loss() {
    use serde_json::json;

    let scan = |label, file: &serde_json::Value, summary: &serde_json::Value, expected| {
        let reply = format!(
            "{}\n{}\n{}",
            json!({"v":1,"id":"1","type":"scan_file","body":file}),
            json!({"v":1,"id":"1","type":"scan","body":summary}),
            end_line("complete", None)
        );
        let (code, out, err) = against_fake(label, &["scan", "/fixture"], &reply);
        assert_eq!(code, Some(expected), "{label}: {out} {err}");
        let (code, raw, err) = against_fake(
            &format!("{label}-json"),
            &["scan", "/fixture", "--json"],
            &reply,
        );
        assert_eq!(code, Some(expected), "{label}: {raw} {err}");
        let rows: Vec<serde_json::Value> = raw
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(rows.iter().all(|row| row["body"]["outcome"] != "clean"));
        assert_eq!(&rows.last().unwrap()["body"], summary);
        if file["outcome"] != "clean" {
            assert_eq!(rows.len(), 2);
            assert_eq!(&rows[0]["body"], file);
            assert!(out.contains("Overall scan incomplete."));
        }
        out
    };
    let mut file = json!({
        "path":"/fixture", "outcome":"clean", "matches":[],
        "sha256":syte_common::Sha256::from_bytes([1; 32])
    });
    let mut summary = json!({
        "boot_id":BOOT, "generation":"1", "ioc_hashes":"0", "yara_rules":"0",
        "files":1, "matched":0, "clean":1, "skipped":0, "timed_out":0,
        "bytes":"1", "elapsed_ns":"1"
    });
    let old = scan("legacy-scan", &file, &summary, 16);
    assert!(old.contains("unverified") && !old.contains("clean"));
    assert!(old.contains("digest=read ioc=unknown yara=unknown"));
    assert!(old.contains("complete=unknown  findings: queued=unknown dropped=unknown"));

    file["ioc_check"] = json!("unavailable");
    file["yara_check"] = json!("unavailable");
    summary["complete"] = json!(false);
    summary["findings_queued"] = json!(0);
    summary["findings_dropped"] = json!(0);
    let unavailable = scan("no-engines", &file, &summary, 16);
    assert!(unavailable.contains("unverified") && !unavailable.contains("clean"));
    assert!(unavailable.contains("ioc=unavailable yara=unavailable"));

    file["yara_check"] = json!("not_target");
    file["outcome"] = json!("skipped");
    file["reason"] = json!("no_detector");
    summary["skipped"] = json!(1);
    summary["clean"] = json!(0);
    let skipped = scan("no-detector", &file, &summary, 16);
    assert!(skipped.contains("(no_detector)") && !skipped.contains("clean"));
    assert!(skipped.contains("digest=read ioc=unavailable yara=not_target"));

    file["outcome"] = json!("timed_out");
    file["reason"] = json!(null);
    file["yara_check"] = json!("timed_out");
    summary["yara_rules"] = json!("1");
    summary["skipped"] = json!(0);
    summary["timed_out"] = json!(1);
    summary["stopped"] = json!("time_limit");
    let timed = scan("timeout", &file, &summary, 16);
    assert!(timed.contains("yara=timed_out") && !timed.contains("clean"));
    assert!(timed.contains("stopped early (time_limit)"));

    file["outcome"] = json!("matched");
    file["ioc_check"] = json!("checked");
    file["matches"] = json!(["ioc:fixture"]);
    summary["ioc_hashes"] = json!("1");
    summary["matched"] = json!(1);
    summary["timed_out"] = json!(0);
    summary["findings_dropped"] = json!(1);
    let dropped = scan("lost-finding", &file, &summary, 13);
    assert!(dropped.contains("matched    /fixture  ioc:fixture"));
    assert!(dropped.contains("ioc=checked yara=timed_out"));
    assert!(dropped.contains("queued=0 dropped=1 (queued does not mean committed)"));
    assert!(!dropped.contains("clean"));
}

#[test]
fn scan_prints_each_file_and_a_summary_and_exits_13_on_a_match() {
    use sha2::Digest;
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("scan");
    let known_bad = b"generated known-bad fixture\n";
    let digest: String = sha2::Sha256::digest(known_bad)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let local = tmp.0.join("rules.d");
    fs::create_dir(&local).unwrap();
    fs::set_permissions(&local, Permissions::from_mode(0o755)).unwrap();
    let list = local.join("scan.ioc.txt");
    fs::write(
        &list,
        format!(
            "#ioc-list 1\n#type: sha256\n#id: local-scan\n#source: in-house\n\
             #license: MIT OR Apache-2.0\n{digest} Fixture\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&list, Permissions::from_mode(0o644)).unwrap();
    let config = tmp.config_with(&format!(
        "[rules]\npackaged_dir = \"{}\"\nlocal_dir = \"{}\"\n",
        tmp.0.join("pack").display(),
        local.display()
    ));
    let _agent = Agent::start_config(&config, None);
    let dir = tmp.0.join("fixtures");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("bad.bin"), known_bad).unwrap();
    fs::write(dir.join("clean.txt"), b"nothing to see\n").unwrap();
    symlink(dir.join("bad.bin"), dir.join("link")).unwrap();
    let shown = dir.display().to_string();

    let out = ctl(&tmp.socket(), &["scan", &shown]);
    assert_eq!(out.status.code(), Some(13), "{}", text(&out.stderr));
    let printed = text(&out.stdout);
    for line in [
        format!("matched    {shown}/bad.bin  ioc:local-scan\n"),
        format!("clean      {shown}/clean.txt\n"),
        format!("skipped    {shown}/link  (symlink)\n"),
        "  digest=read ioc=checked yara=unavailable\n".to_owned(),
        "  digest=unknown ioc=skipped yara=skipped\n".to_owned(),
        "3 entries: 1 matched, 1 no match reported, 1 skipped, 0 timed out; ".to_owned(),
        "scan complete=false  findings: queued=1 dropped=0 (queued does not mean committed)"
            .to_owned(),
        "content: 1 IOC hashes, 0 YARA rules".to_owned(),
    ] {
        assert!(printed.contains(&line), "{line:?} in {printed}");
    }

    assert_eq!(printed.matches("digest=read ioc=checked").count(), 2);
    assert!(
        printed
            .contains("Overall scan incomplete. Per-file verdicts apply only to completed checks.")
    );
    let out = ctl(&tmp.socket(), &["scan", &shown, "--json"]);
    assert_eq!(out.status.code(), Some(13), "{}", text(&out.stderr));
    let mixed: Vec<serde_json::Value> = text(&out.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(mixed.len(), 4);
    assert_eq!(mixed[0]["body"]["outcome"], "matched");
    assert_eq!(mixed[1]["body"]["outcome"], "clean");
    assert_eq!(mixed[1]["body"]["ioc_check"], "checked");
    assert_eq!(mixed[2]["body"]["outcome"], "skipped");
    assert_eq!(mixed[2]["body"]["reason"], "symlink");
    assert_eq!(mixed[3]["body"]["complete"], false);
    assert_eq!(mixed[3]["body"]["findings_queued"], 1);
    assert_eq!(mixed[3]["body"]["findings_dropped"], 0);
    let clean = dir.join("clean.txt");
    let out = ctl(&tmp.socket(), &["scan", clean.to_str().unwrap(), "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let lines: Vec<Response> = text(&out.stdout)
        .lines()
        .map(|line| match ResponseLine::decode(line.as_bytes()) {
            Ok(Decoded::Message(message)) => message.response,
            other => panic!("{other:?}: {line}"),
        })
        .collect();
    assert!(
        matches!(&lines[..], [Response::ScanFile(f), Response::Scan(s)]
            if f.outcome.as_str() == "clean" && s.files == 1
                && f.sha256.is_some()
                && f.ioc_check.as_ref().unwrap().as_str() == "checked"
                && f.yara_check.as_ref().unwrap().as_str() == "unavailable"
                && s.complete == Some(true)
                && s.findings_queued == Some(0) && s.findings_dropped == Some(0)),
        "{lines:?}"
    );

    let link = dir.join("link");
    let out = ctl(&tmp.socket(), &["scan", link.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(16), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    assert!(shown.contains("(symlink)"));
    assert!(shown.contains("scan complete=false"));
    let status = status_of(&tmp.socket());
    let summary = status.coverage.unwrap().last_scan.unwrap();
    assert_eq!((summary.skipped, summary.complete), (1, Some(false)));

    let out = ctl(&tmp.socket(), &["scan", dir.join("gone").to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("not_found"),
        "{}",
        text(&out.stderr)
    );
}
