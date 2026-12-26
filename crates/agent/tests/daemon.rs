//! Runs the built binary: start, readiness, SIGHUP, SIGTERM, exit codes,
//! the service notifications with `NOTIFY_SOCKET` pointing at a socket
//! the test listens on, as systemd's would, and the startup namespace and
//! capability probes as `status` reports them. Unprivileged; every file lives in a
//! fresh temp directory; no namespace is created or changed.
#![cfg(test)]

mod support;

use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::process::Signal;
use support::{Agent, TempDir, WAIT, run, text};
use syte_agent::daemon::{EXIT_CONFIG, EXIT_STARTUP, EXIT_UNREADABLE, EXIT_USAGE, READY};
use syte_agent::pipeline::SHUTDOWN_DEADLINE;
use syte_agent::probe::features::{
    BPF_LSM_CAPABILITY, BTF_CAPABILITY, CGROUP_V2_CAPABILITY, FANOTIFY_CAPABILITY,
    FANOTIFY_MARK_EVICTABLE_CAPABILITY, FANOTIFY_MARK_IGNORE_CAPABILITY,
    FANOTIFY_PERMISSION_CAPABILITY, FANOTIFY_REPORT_TARGET_FID_CAPABILITY,
    KERNEL_VERSION_FLOOR_CAPABILITY, RING_BUFFER_CAPABILITY, SYSTEMD_CAPABILITY,
};
use syte_agent::probe::{self, PID_NS_CAPABILITY, PROC_VAR, RUN_VAR, SYS_VAR, TIME_NS_CAPABILITY};
use syte_common::{Decoded, Response, ResponseLine, Status};

#[test]
fn the_agent_starts_idles_and_stops_on_sigterm() {
    let tmp = TempDir::new("run");
    let config = tmp.config("[pipeline]\nqueue_capacity = 1024\n", 0o600);
    let mut agent = Agent::start(&config);
    agent.wait_for(READY);
    agent.signal(Signal::HUP);
    agent.wait_for("configuration reloaded from");
    agent.signal(Signal::TERM);
    let (code, lines, took) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    assert!(took < SHUTDOWN_DEADLINE, "{took:?}");
    assert!(lines.iter().all(|l| l.starts_with('<')), "{lines:#?}");
    assert!(lines.iter().any(|l| l.contains("SIGTERM: shutting down")));
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("<6>info") && l.contains("stopped:"))
    );
    for bad in ["did not stop", "did not finish", "unclean", "<3>"] {
        assert!(!lines.iter().any(|l| l.contains(bad)), "{bad}: {lines:#?}");
    }
    let ready = lines.iter().find(|l| l.contains(READY)).unwrap();
    assert!(ready.contains("0 sensors") && ready.contains("queue capacity 1024"));

    // The host id is kept across starts.
    let host_id = fs::read_to_string(tmp.0.join("state/host-id")).unwrap();
    let mut again = Agent::start(&config);
    again.wait_for(READY);
    assert!(again.seen.last().unwrap().contains(host_id.trim()));
    again.signal(Signal::INT);
    let (code, lines, _) = again.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    assert!(lines.iter().any(|l| l.contains("SIGINT: shutting down")));
}

#[test]
fn check_config_reports_good_and_bad_files() {
    let tmp = TempDir::new("check");
    let good = tmp.config("", 0o600);
    let out = run(&["--check-config", "--config", good.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("configuration is valid"));

    let bad = tmp.config("[pipeline]\nqueue_capacity = 5\n", 0o600);
    let out = run(&["--check-config", "--config", bad.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_CONFIG)));
    let err = text(&out.stderr);
    assert!(
        err.contains("line 6, key `pipeline.queue_capacity`: out of range"),
        "{err}"
    );

    let missing = tmp.0.join("missing.toml");
    let out = run(&["--check-config", "--config", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_UNREADABLE)));
    assert!(text(&out.stderr).contains("No such file"));
    // At startup an unreadable file is a refusal like any other.
    let out = run(&["--config", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_CONFIG)));
    if !rustix::process::geteuid().is_root() {
        let unreadable = tmp.config("", 0o000);
        let out = run(&["--check-config", "--config", unreadable.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(i32::from(EXIT_UNREADABLE)));
        assert!(text(&out.stderr).contains("Permission denied"));
        fs::set_permissions(&unreadable, Permissions::from_mode(0o600)).unwrap();
    }

    let writable = tmp.config("", 0o620);
    let out = run(&["--check-config", "--config", writable.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_CONFIG)));
    assert!(text(&out.stderr).contains("writable by group or others"));
}

#[test]
fn a_refused_configuration_stops_the_start() {
    let tmp = TempDir::new("refused");
    let bad = tmp.config("[pipeline]\nqueue_capacity = 5\n", 0o600);
    let out = run(&["--config", bad.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_CONFIG)));
    let err = text(&out.stderr);
    assert!(err.starts_with("<3>error "), "{err}");
    assert!(err.contains("key `pipeline.queue_capacity`"), "{err}");
    assert!(!tmp.0.join("state").exists(), "nothing is created");
}

#[test]
fn a_bad_state_directory_is_a_startup_error() {
    let tmp = TempDir::new("startup");
    let path = tmp.0.join("agent.toml");
    let state = tmp.0.join("no/such/state");
    fs::write(
        &path,
        format!("[agent]\nstate_dir = \"{}\"\n", state.display()),
    )
    .unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    let out = run(&["--config", path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_STARTUP)));
    assert!(text(&out.stderr).contains("cannot start"));
}

#[test]
fn version_and_usage() {
    let out = run(&["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        text(&out.stdout),
        format!("syte-agent {}\n", env!("CARGO_PKG_VERSION"))
    );
    let out = run(&["--frobnicate"]);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(text(&out.stderr).contains("usage:"));
}

/// Listens like the service manager: returns the socket and its path.
fn manager(tmp: &TempDir) -> (UnixDatagram, String) {
    let path = tmp.0.join("notify.sock");
    let socket = UnixDatagram::bind(&path).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    (socket, path.to_str().unwrap().to_owned())
}

fn next(socket: &UnixDatagram) -> Option<String> {
    let mut buf = [0u8; 4096];
    let n = socket.recv(&mut buf).ok()?;
    Some(String::from_utf8(buf[..n].to_vec()).unwrap())
}

/// The next notification; fails naming `what` was expected if none
/// arrives within [`WAIT`].
fn expect_next(socket: &UnixDatagram, what: &str) -> String {
    next(socket).unwrap_or_else(|| panic!("no {what} notification within {WAIT:?}"))
}

#[test]
fn ready_then_keep_alives_then_stopping() {
    let tmp = TempDir::new("notify");
    let (socket, path) = manager(&tmp);
    let config = tmp.config("", 0o600);
    let mut agent = Agent::start_with(
        &config,
        &[
            ("NOTIFY_SOCKET", &path),
            // 200 ms: a keep-alive every 50 ms while every thread progresses.
            ("WATCHDOG_USEC", "200000"),
            // A running sensor thread, the consumer and the control thread
            // must all show progress for the keep-alives to continue.
            ("SYTE_TEST_SENSOR", "tick"),
        ],
    );
    let ready = expect_next(&socket, "READY=1");
    assert_eq!(ready, "READY=1\nSTATUS=running, 1 sensors");
    agent.wait_for(READY);
    agent.wait_for("watchdog: keep-alive every 50ms");

    let started = Instant::now();
    for _ in 0..20 {
        assert_eq!(expect_next(&socket, "WATCHDOG=1"), "WATCHDOG=1");
    }
    // Twenty keep-alives at 50 ms each, with no stall in between.
    assert!(started.elapsed() < Duration::from_secs(10));

    agent.signal(Signal::TERM);
    let deadline = Instant::now() + WAIT;
    let stopping = loop {
        assert!(Instant::now() < deadline, "no STOPPING=1 within {WAIT:?}");
        let message = expect_next(&socket, "STOPPING=1");
        if message != "WATCHDOG=1" {
            break message;
        }
    };
    assert_eq!(stopping, "STOPPING=1\nSTATUS=shutting down");
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    assert!(
        !lines.iter().any(|l| l.contains("no progress from")),
        "{lines:#?}"
    );
    socket.set_nonblocking(true).unwrap();
    assert_eq!(next(&socket), None, "nothing after STOPPING=1");
}

#[test]
fn another_processs_watchdog_sends_no_keep_alives() {
    let tmp = TempDir::new("notify-pid");
    let (socket, path) = manager(&tmp);
    let config = tmp.config("", 0o600);
    let mut agent = Agent::start_with(
        &config,
        &[
            ("NOTIFY_SOCKET", &path),
            ("WATCHDOG_USEC", "200000"),
            ("WATCHDOG_PID", "1"),
        ],
    );
    let ready = expect_next(&socket, "READY=1");
    assert!(ready.starts_with("READY=1\n"), "{ready:?}");
    agent.wait_for(READY);
    agent.signal(Signal::TERM);
    let stopping = expect_next(&socket, "STOPPING=1");
    assert!(stopping.starts_with("STOPPING=1\n"), "{stopping:?}");
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    assert!(!lines.iter().any(|l| l.contains("watchdog")), "{lines:#?}");
}

#[test]
fn a_missing_notify_socket_never_stops_the_agent() {
    let tmp = TempDir::new("notify-missing");
    let config = tmp.config("", 0o600);
    let missing = tmp.0.join("absent.sock");
    let mut agent = Agent::start_with(
        &config,
        &[
            ("NOTIFY_SOCKET", missing.to_str().unwrap()),
            ("WATCHDOG_USEC", "200000"),
        ],
    );
    agent.wait_for("service notification failed");
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    let failures = lines
        .iter()
        .filter(|l| l.contains("service notification failed"))
        .count();
    assert_eq!(failures, 1, "logged once: {lines:#?}");
    assert!(lines.iter().any(|l| l.contains(READY)));
}

#[test]
fn no_watchdog_without_a_socket_or_with_a_bad_interval() {
    let tmp = TempDir::new("notify-none");
    let config = tmp.config("", 0o600);
    // An interval but nowhere to send keep-alives: no watchdog thread.
    let mut agent = Agent::start_with(&config, &[("WATCHDOG_USEC", "200000")]);
    agent.wait_for(READY);
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    assert!(!lines.iter().any(|l| l.contains("watchdog")), "{lines:#?}");

    let (socket, path) = manager(&tmp);
    let mut agent = Agent::start_with(&config, &[("NOTIFY_SOCKET", &path), ("WATCHDOG_USEC", "0")]);
    agent.wait_for("WATCHDOG_USEC=0 is not a usable interval; no watchdog keep-alives");
    let ready = expect_next(&socket, "READY=1");
    assert!(ready.starts_with("READY=1\n"), "{ready:?}");
    agent.signal(Signal::TERM);
    let stopping = expect_next(&socket, "STOPPING=1");
    assert!(stopping.starts_with("STOPPING=1\n"), "{stopping:?}");
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
}

/// `status` over the control socket at `path`.
fn status(path: &Path) -> Status {
    let mut stream = UnixStream::connect(path).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream
        .write_all(b"{\"v\":1,\"id\":\"1\",\"type\":\"status\",\"body\":{}}\n")
        .unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    match ResponseLine::decode(line.trim_end().as_bytes()) {
        Ok(Decoded::Message(ResponseLine {
            response: Response::Status(status),
            ..
        })) => status,
        other => panic!("{other:?}: {line}"),
    }
}

fn capabilities(status: &Status) -> Vec<(String, bool)> {
    status
        .capabilities
        .items()
        .iter()
        .map(|c| (c.name.as_str().to_owned(), c.available))
        .collect()
}

#[test]
fn status_reports_the_startup_namespace_probe() {
    let tmp = TempDir::new("namespaces");
    let config = tmp.config("", 0o600);
    let mut agent = Agent::start(&config);
    agent.wait_for(READY);
    // The agent runs in this test's namespaces, whichever they are.
    let expected = probe::namespaces(Path::new("/proc"));
    let listed = capabilities(&status(&tmp.socket()));
    let want: Vec<(String, bool)> = expected
        .capabilities()
        .iter()
        .map(|c| (c.name.as_str().to_owned(), c.available))
        .collect();
    assert_eq!(listed[..2], want, "{expected:?}");
    assert_eq!(listed.len(), 13);
    for line in ["namespaces: pid ", "capabilities: kernel.btf "] {
        assert!(
            agent.seen.iter().any(|l| l.contains(line)),
            "{line}: {:#?}",
            agent.seen
        );
    }
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
}

#[test]
fn an_unusable_proc_degrades_the_start_and_keeps_the_mock_sensor() {
    let tmp = TempDir::new("namespaces-unknown");
    let config = tmp.config("", 0o600);
    // No self/ns files: both namespaces are unknown, never initial.
    let empty = tmp.0.join("no-proc");
    fs::create_dir(&empty).unwrap();
    let mut agent = Agent::start_with(
        &config,
        &[
            (PROC_VAR, empty.to_str().unwrap()),
            ("SYTE_TEST_SENSOR", "tick"),
        ],
    );
    agent.wait_for(READY);
    let warned = agent
        .seen
        .iter()
        .any(|l| l.contains("unknown") && l.contains("not the initial pid and time namespaces"));
    assert!(warned, "{:#?}", agent.seen);
    assert!(agent.seen.last().unwrap().contains("1 sensors"));
    let status = status(&tmp.socket());
    assert_eq!(
        capabilities(&status)[..2],
        [
            (PID_NS_CAPABILITY.to_owned(), false),
            (TIME_NS_CAPABILITY.to_owned(), false),
        ]
    );
    assert!(
        status
            .sensors
            .items()
            .iter()
            .any(|s| s.name.as_str() == "mock"),
        "{:?}",
        status.sensors.items()
    );
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
}

#[test]
fn status_reports_the_capability_probe_of_the_given_host() {
    let tmp = TempDir::new("capabilities");
    let config = tmp.config("", 0o600);
    // A below-floor v1 cgroup host without BTF or systemd, with the BPF LSM active.
    let proc_root = tmp.0.join("fake-proc");
    fs::create_dir_all(proc_root.join("sys/kernel")).unwrap();
    fs::write(proc_root.join("sys/kernel/osrelease"), "5.13.0-test\n").unwrap();
    let sys = tmp.0.join("fake-sys");
    fs::create_dir_all(sys.join("kernel/security")).unwrap();
    fs::write(sys.join("kernel/security/lsm"), "capability,yama,bpf\n").unwrap();
    fs::create_dir_all(sys.join("fs/cgroup/memory")).unwrap();
    // Not `run`: the control socket's directory.
    let run = tmp.0.join("fake-run");
    fs::create_dir(&run).unwrap();
    let mut agent = Agent::start_with(
        &config,
        &[
            (PROC_VAR, proc_root.to_str().unwrap()),
            (SYS_VAR, sys.to_str().unwrap()),
            (RUN_VAR, run.to_str().unwrap()),
        ],
    );
    agent.wait_for(READY);
    let status = status(&tmp.socket());
    let features: Vec<_> = status.capabilities.items()[2..]
        .iter()
        .map(|c| {
            (
                c.name.as_str().to_owned(),
                c.available,
                c.required,
                c.detail.as_ref().map(ToString::to_string),
            )
        })
        .collect();
    let unavailable = |name: &str, detail: String| (name.to_owned(), false, false, Some(detail));
    let needs_root = "not determined: needs root".to_owned();
    assert_eq!(
        features,
        [
            unavailable(
                BTF_CAPABILITY,
                format!("no {}", sys.join("kernel/btf/vmlinux").display())
            ),
            unavailable(RING_BUFFER_CAPABILITY, needs_root.clone()),
            (BPF_LSM_CAPABILITY.to_owned(), true, false, None),
            unavailable(
                CGROUP_V2_CAPABILITY,
                format!(
                    "{} is not the cgroup v2 unified hierarchy",
                    sys.join("fs/cgroup").display()
                )
            ),
            unavailable(FANOTIFY_CAPABILITY, needs_root.clone()),
            unavailable(
                SYSTEMD_CAPABILITY,
                format!("no {}", run.join("systemd/system").display())
            ),
            unavailable(
                KERNEL_VERSION_FLOOR_CAPABILITY,
                "kernel 5.13 is below 5.14".to_owned()
            ),
            unavailable(FANOTIFY_PERMISSION_CAPABILITY, needs_root.clone()),
            unavailable(FANOTIFY_MARK_IGNORE_CAPABILITY, needs_root.clone()),
            unavailable(FANOTIFY_MARK_EVICTABLE_CAPABILITY, needs_root.clone()),
            unavailable(FANOTIFY_REPORT_TARGET_FID_CAPABILITY, needs_root),
        ]
    );
    // This build has no process sensor, so nothing is required.
    assert!(status.capabilities.items().iter().all(|c| !c.required));
    assert!(
        agent
            .seen
            .iter()
            .any(|l| l.contains("capabilities: ") && l.contains("bpf.lsm available")),
        "{:#?}",
        agent.seen
    );
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
}
