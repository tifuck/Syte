//! Runs the built binary: start, readiness, SIGHUP, SIGTERM, exit codes.
//! Unprivileged; every file lives in a fresh temp directory.

mod support;

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use antimalware_agent::daemon::{EXIT_CONFIG, EXIT_STARTUP, EXIT_USAGE, READY};
use antimalware_agent::pipeline::SHUTDOWN_DEADLINE;
use rustix::process::Signal;
use support::{Agent, TempDir, run, text};

#[test]
fn the_agent_starts_idles_and_stops_on_sigterm() {
    let tmp = TempDir::new("run");
    let config = tmp.config("[pipeline]\nqueue_capacity = 1024\n", 0o600);
    let mut agent = Agent::start(&config);
    agent.wait_for(READY);
    agent.signal(Signal::HUP);
    agent.wait_for("reload is not implemented");
    agent.signal(Signal::TERM);
    let (code, lines, took) = agent.wait_exit(SHUTDOWN_DEADLINE + Duration::from_secs(10));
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
    let (code, lines, _) = again.wait_exit(SHUTDOWN_DEADLINE + Duration::from_secs(10));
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
    assert_eq!(out.status.code(), Some(i32::from(EXIT_CONFIG)));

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
        format!("antimalware-agent {}\n", env!("CARGO_PKG_VERSION"))
    );
    let out = run(&["--frobnicate"]);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_USAGE)));
    assert!(text(&out.stderr).contains("usage:"));
}
