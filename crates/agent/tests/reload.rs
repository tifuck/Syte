//! Runs the built agent and reloads its configuration with SIGHUP while
//! `antimalware-ctl events tail --json` is attached to the mock sensor's
//! stream: the stream goes on without a gap, reloadable keys apply,
//! restart-only keys are reported and kept, bad files change nothing.
//! Unprivileged; every file lives in a fresh temp directory. Every wait
//! ends on the state it waits for and fails the test after
//! `support::WAIT`.
//!
//! The `ctl` binary is the one `cargo test --workspace` builds next to the
//! agent.
#![cfg(test)]

mod support;

use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::thread;
use std::time::{Duration, Instant};

use antimalware_agent::daemon::READY;
use antimalware_agent::pipeline::SHUTDOWN_DEADLINE;
use antimalware_common::{Decoded, Response, ResponseLine, Status};
use rustix::process::Signal;
use support::{Agent, BIN, TempDir, WAIT, lines_of, run, text};

fn ctl_bin() -> PathBuf {
    let path = Path::new(BIN).with_file_name("antimalware-ctl");
    assert!(
        path.exists(),
        "{} missing: run the workspace tests (cargo test --workspace)",
        path.display()
    );
    path
}

/// Writes the configuration: state and socket in `tmp`, plus `agent`
/// (lines of `[agent]`), `control` (lines of `[control]`) and `rest`.
fn write(tmp: &TempDir, agent: &str, control: &str, rest: &str) -> PathBuf {
    let path = tmp.0.join("agent.toml");
    let text = format!(
        "[agent]\nstate_dir = \"{}\"\n{agent}[control]\nsocket_path = \"{}\"\n{control}{rest}",
        tmp.0.join("state").display(),
        tmp.socket().display()
    );
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    path
}

fn start(config: &Path) -> Agent {
    let mut agent = Agent::start_with(config, &[("ANTIMALWARE_TEST_SENSOR", "tick")]);
    agent.wait_for(READY);
    agent
}

/// `status` over a raw connection, as `ctl status` sends it.
fn status(socket: &Path) -> Status {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream
        .write_all(b"{\"v\":1,\"id\":\"1\",\"type\":\"status\",\"body\":{}}\n")
        .unwrap();
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("no status answer within {WAIT:?}: {e}"));
    match ResponseLine::decode(line.trim_end().as_bytes()) {
        Ok(Decoded::Message(ResponseLine {
            response: Response::Status(status),
            ..
        })) => status,
        other => panic!("{other:?}: {line}"),
    }
}

fn counter(status: &Status, name: &str) -> u64 {
    status
        .pipeline
        .items()
        .iter()
        .find(|c| c.name.as_str() == name)
        .unwrap_or_else(|| panic!("no counter {name}"))
        .value
}

/// `ctl events tail --json`, read line by line.
struct Tail {
    child: Child,
    lines: Receiver<String>,
    last: Option<u64>,
}

impl Tail {
    fn attach(socket: &Path) -> Self {
        let mut child = Command::new(ctl_bin())
            .arg("--socket")
            .arg(socket)
            .args(["events", "tail", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let lines = lines_of(child.stdout.take().unwrap());
        Self {
            child,
            lines,
            last: None,
        }
    }

    /// Reads `n` events and checks every id follows the previous one.
    fn expect_consecutive(&mut self, n: usize) {
        for i in 0..n {
            let line = self.lines.recv_timeout(WAIT).unwrap_or_else(|e| {
                panic!(
                    "tail ended or silent: no event {i} of {n} within {WAIT:?} ({e}); last id {:?}",
                    self.last
                )
            });
            let event = match ResponseLine::decode(line.trim_end().as_bytes()) {
                Ok(Decoded::Message(ResponseLine {
                    response: Response::Event(event),
                    ..
                })) => event,
                other => panic!("{other:?}: {line}"),
            };
            let id = event.event_id.get();
            if let Some(last) = self.last {
                assert_eq!(id, last + 1, "no gap across reloads");
            }
            self.last = Some(id);
        }
    }
}

impl Drop for Tail {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Sends SIGHUP and waits for the line that ends the reload.
fn reload(agent: &mut Agent, outcome: &str) -> String {
    agent.signal(Signal::HUP);
    agent.wait_for(outcome);
    agent.seen.last().unwrap().clone()
}

const RELOADED: &str = "configuration reloaded from";
const REFUSED: &str = "reload: configuration refused:";

#[test]
fn a_reload_keeps_the_stream_and_applies_the_log_level() {
    let tmp = TempDir::new("reload-stream");
    let config = write(&tmp, "", "", "");
    let mut agent = start(&config);
    let before = status(&tmp.socket());
    assert_eq!(counter(&before, "config.reloads"), 0);
    let mut tail = Tail::attach(&tmp.socket());
    tail.expect_consecutive(5);

    // Unchanged file.
    let line = reload(&mut agent, RELOADED);
    assert!(
        line.contains("0 change(s) applied, 0 need a restart"),
        "{line}"
    );
    tail.expect_consecutive(10);
    let after = status(&tmp.socket());
    assert_eq!(counter(&after, "config.reloads"), 1);
    assert_eq!(counter(&after, "config.reload_failures"), 0);
    assert_eq!(after.boot_id, before.boot_id, "same agent run");
    assert!(after.uptime_ns > before.uptime_ns);
    assert!(counter(&after, "config.loaded_unix_s") >= counter(&before, "config.loaded_unix_s"));
    // Two `ctl status` connections at info level: no debug records.
    assert!(
        !agent.seen.iter().any(|l| l.starts_with("<7>")),
        "{:#?}",
        agent.seen
    );

    // The log level applies.
    write(&tmp, "log_level = \"debug\"\n", "", "");
    agent.signal(Signal::HUP);
    agent.wait_for("reload: agent.log_level changed from info to debug");
    agent.wait_for(RELOADED);
    status(&tmp.socket());
    agent.wait_for("<7>debug antimalware_agent::control::server: control socket: connection of");
    tail.expect_consecutive(10);
    assert_eq!(counter(&status(&tmp.socket()), "config.reloads"), 2);

    // And back: the file is the whole truth for reloadable keys.
    write(&tmp, "", "", "");
    agent.signal(Signal::HUP);
    agent.wait_for("reload: agent.log_level changed from debug to info");
    agent.wait_for(RELOADED);
    let seen = agent.seen.len();
    status(&tmp.socket());
    tail.expect_consecutive(5);
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
    assert!(
        !lines[seen..].iter().any(|l| l.starts_with("<7>")),
        "{:#?}",
        &lines[seen..]
    );
}

#[test]
fn restart_only_keys_are_reported_and_keep_their_values() {
    let tmp = TempDir::new("reload-restart");
    let config = write(&tmp, "", "", "[pipeline]\nqueue_capacity = 1024\n");
    let mut agent = start(&config);
    let mut tail = Tail::attach(&tmp.socket());
    tail.expect_consecutive(3);
    let other = tmp.0.join("run/other.sock");
    let text = format!(
        "[agent]\nstate_dir = \"{}\"\n[control]\nsocket_path = \"{}\"\n\
         [pipeline]\nqueue_capacity = 2048\n[response]\nmode = \"off\"\n",
        tmp.0.join("state").display(),
        other.display()
    );
    fs::write(&config, text).unwrap();
    agent.signal(Signal::HUP);
    agent.wait_for(
        "reload: change of pipeline.queue_capacity needs a restart (the queue is built once at \
         start); still using 1024",
    );
    agent.wait_for(RELOADED);
    let all = agent.seen.join("\n");
    assert!(
        all.contains(&format!(
            "<4>warn antimalware_agent::reload: reload: change of control.socket_path needs a \
             restart (the socket is bound once at start); still using {}",
            tmp.socket().display()
        )),
        "{all}"
    );
    assert!(
        all.contains("reload: response.mode changed from audit to off"),
        "{all}"
    );
    assert!(
        agent
            .seen
            .last()
            .unwrap()
            .contains("1 change(s) applied, 2 need a restart"),
        "{all}"
    );
    // The old socket still answers, no new one appeared, the queue keeps
    // its capacity.
    let after = status(&tmp.socket());
    assert!(!other.exists());
    assert_eq!(counter(&after, "queue.capacity"), 1024);
    assert_eq!(counter(&after, "config.reloads"), 1);
    tail.expect_consecutive(5);
}

#[test]
fn a_bad_file_changes_nothing_and_is_counted() {
    let tmp = TempDir::new("reload-bad");
    let config = write(&tmp, "", "", "");
    let mut agent = start(&config);
    let mut tail = Tail::attach(&tmp.socket());
    tail.expect_consecutive(3);

    // Invalid: the same text as --check-config, which names key and line.
    write(&tmp, "log_level = \"loud\"\n", "", "");
    let check = run(&["--check-config", "--config", config.to_str().unwrap()]);
    assert_eq!(check.status.code(), Some(3));
    let message = text(&check.stderr);
    let message = message
        .trim_end()
        .strip_prefix("configuration refused: ")
        .unwrap();
    assert!(
        message.contains("line 3, key `agent.log_level`: unknown name"),
        "{message}"
    );
    let line = reload(&mut agent, REFUSED);
    assert_eq!(
        line,
        format!(
            "<3>error antimalware_agent::reload: {REFUSED} {message}; keeping the running \
             configuration"
        )
    );
    let after = status(&tmp.socket());
    assert_eq!(
        (
            counter(&after, "config.reloads"),
            counter(&after, "config.reload_failures"),
            counter(&after, "config.last_reload_failed"),
        ),
        (0, 1, 1)
    );
    tail.expect_consecutive(5);
    // The log level did not change: the status connection logged nothing
    // at debug.
    assert!(!agent.seen.iter().any(|l| l.starts_with("<7>")));

    // Unsafe: writable by the group.
    write(&tmp, "", "", "");
    fs::set_permissions(&config, Permissions::from_mode(0o620)).unwrap();
    let line = reload(&mut agent, REFUSED);
    assert!(
        line.contains("mode 0620 is writable by group or others"),
        "{line}"
    );
    // Removed.
    fs::remove_file(&config).unwrap();
    let line = reload(&mut agent, REFUSED);
    assert!(line.contains("No such file"), "{line}");
    assert_eq!(counter(&status(&tmp.socket()), "config.reload_failures"), 3);
    tail.expect_consecutive(5);

    // A following valid file reloads cleanly.
    write(&tmp, "log_level = \"debug\"\n", "", "");
    agent.signal(Signal::HUP);
    agent.wait_for("reload: agent.log_level changed from info to debug");
    agent.wait_for(RELOADED);
    let after = status(&tmp.socket());
    assert_eq!(
        (
            counter(&after, "config.reloads"),
            counter(&after, "config.reload_failures"),
            counter(&after, "config.last_reload_failed"),
        ),
        (1, 3, 0)
    );
    tail.expect_consecutive(5);
}

#[test]
fn a_burst_of_signals_is_merged_and_nothing_stops() {
    let tmp = TempDir::new("reload-burst");
    let config = write(&tmp, "", "", "");
    let mut agent = start(&config);
    let mut tail = Tail::attach(&tmp.socket());
    tail.expect_consecutive(3);
    for _ in 0..20 {
        agent.signal(Signal::HUP);
    }
    agent.wait_for(RELOADED);
    // The burst ends with at most one reload after the one running; wait
    // until the counter stops moving across a fresh, separate reload.
    let deadline = Instant::now() + WAIT;
    let reloads = loop {
        let first = counter(&status(&tmp.socket()), "config.reloads");
        thread::sleep(Duration::from_millis(200));
        let second = counter(&status(&tmp.socket()), "config.reloads");
        if first == second {
            break second;
        }
        assert!(
            Instant::now() < deadline,
            "reloads still counting after {WAIT:?}: {second}"
        );
    };
    assert!((1..=20).contains(&reloads), "{reloads}");
    tail.expect_consecutive(10);
    // Read the burst's own lines first, so the next one is the marker's.
    let count = |agent: &Agent| agent.seen.iter().filter(|l| l.contains(RELOADED)).count();
    while u64::try_from(count(&agent)).unwrap() < reloads {
        agent.wait_for(RELOADED);
    }
    let marker = reload(&mut agent, RELOADED);
    assert!(marker.contains("0 change(s) applied"), "{marker}");
    let after = status(&tmp.socket());
    assert_eq!(counter(&after, "config.reloads"), reloads + 1);
    assert_eq!(counter(&after, "config.reload_failures"), 0);
    assert_eq!(u64::try_from(count(&agent)).unwrap(), reloads + 1);
    agent.signal(Signal::TERM);
    let (code, lines, _) = agent.wait_exit(SHUTDOWN_DEADLINE + WAIT);
    assert_eq!(code, Some(0), "{lines:#?}");
}

#[test]
fn a_restart_only_change_is_reported_on_every_reload_until_a_restart() {
    let tmp = TempDir::new("reload-again");
    let config = tmp.config("", 0o600);
    let mut agent = Agent::start(&config);
    agent.wait_for(READY);
    let changed = tmp.config("[pipeline]\nqueue_bytes = 4194304\n", 0o600);
    assert_eq!(changed, config);
    for _ in 0..2 {
        agent.signal(Signal::HUP);
        agent.wait_for("reload: change of pipeline.queue_bytes needs a restart");
        agent.wait_for(RELOADED);
    }
    let after = status(&tmp.socket());
    assert_eq!(counter(&after, "queue.bytes_budget"), 24 << 20);
    assert_eq!(counter(&after, "config.reloads"), 2);
    assert!(text(&run(&["--version"]).stdout).starts_with("antimalware-agent "));
}
