//! The systemd unit (`packaging/antimalware-agent.service`) and the code
//! agree: exit codes excluded from restarts, timeouts against the shutdown
//! deadline, directories and modes against the defaults and the checks of
//! the agent, the watchdog against its keep-alive tick.
#![cfg(test)]

use std::path::Path;
use std::time::Duration;

use antimalware_agent::daemon::{EXIT_CONFIG, EXIT_STARTUP, EXIT_UNCLEAN, EXIT_USAGE};
use antimalware_agent::pipeline::SHUTDOWN_DEADLINE;
use antimalware_agent::service::watchdog::tick;
use antimalware_common::Config;

const UNIT: &str = include_str!("../../../packaging/antimalware-agent.service");

/// The value of `key` in `[section]`; panics unless set exactly once.
fn value(section: &str, key: &str) -> &'static str {
    let mut current = "";
    let mut found = Vec::new();
    for line in UNIT.lines().map(str::trim) {
        if line.starts_with('[') {
            current = line;
        } else if current == format!("[{section}]")
            && let Some((k, v)) = line.split_once('=')
            && k == key
        {
            found.push(v);
        }
    }
    assert_eq!(found.len(), 1, "{section}.{key}: {found:?}");
    found[0]
}

fn seconds(text: &str) -> Duration {
    Duration::from_secs(text.trim_end_matches('s').parse().unwrap())
}

fn megabytes(text: &str) -> u64 {
    text.strip_suffix('M').unwrap().parse().unwrap()
}

#[test]
fn restarts_skip_exactly_usage_and_configuration_errors() {
    assert_eq!(value("Service", "Restart"), "always");
    let prevented: Vec<u8> = value("Service", "RestartPreventExitStatus")
        .split(' ')
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(prevented, [EXIT_USAGE, EXIT_CONFIG]);
    for restarted in [0, EXIT_UNCLEAN, EXIT_STARTUP] {
        assert!(!prevented.contains(&restarted), "{restarted}");
    }
}

#[test]
fn readiness_and_the_watchdog_match_the_agent() {
    assert_eq!(value("Service", "Type"), "notify");
    assert_eq!(value("Service", "NotifyAccess"), "main");
    let watchdog = seconds(value("Service", "WatchdogSec"));
    assert_eq!(watchdog, Duration::from_secs(10));
    assert!(
        tick(watchdog) * 2 <= watchdog,
        "keep-alives at half or more often"
    );
    assert!(seconds(value("Service", "TimeoutStopSec")) > SHUTDOWN_DEADLINE);
    let burst: u32 = value("Unit", "StartLimitBurst").parse().unwrap();
    let window = seconds(value("Unit", "StartLimitIntervalSec"));
    let restart = seconds(value("Service", "RestartSec"));
    assert!(
        restart * burst < window,
        "a tight crash loop reaches the start limit"
    );
}

#[test]
fn directories_are_the_defaults_with_the_modes_the_agent_accepts() {
    let config = Config::default();
    let state = config.agent().state_dir.as_path();
    assert_eq!(
        Path::new("/var/lib").join(value("Service", "StateDirectory")),
        state
    );
    // identity.rs: the state directory has no bit for group or others.
    let state_mode = u32::from_str_radix(value("Service", "StateDirectoryMode"), 8).unwrap();
    assert_eq!(state_mode, 0o700);
    let socket = config.control().socket_path.path().as_path();
    assert_eq!(
        Path::new("/run").join(value("Service", "RuntimeDirectory")),
        socket.parent().unwrap()
    );
    // control/socket.rs: created 0711, refused if group- or world-writable.
    let run_mode = u32::from_str_radix(value("Service", "RuntimeDirectoryMode"), 8).unwrap();
    assert_eq!(run_mode, 0o711);
    assert_eq!(run_mode & 0o022, 0);
}

#[test]
fn reload_sends_sighup_and_works_from_systemd_249() {
    // Type=notify-reload needs systemd 253; the matrix starts at 249.
    assert_eq!(value("Service", "Type"), "notify");
    assert_eq!(value("Service", "ExecReload"), "/bin/kill -HUP $MAINPID");
}

#[test]
fn the_binary_runs_with_its_default_configuration_path() {
    assert_eq!(value("Service", "ExecStart"), "/usr/bin/antimalware-agent");
    assert_eq!(value("Install", "WantedBy"), "multi-user.target");
}

#[test]
fn memory_throttles_below_the_hard_cap() {
    let high = megabytes(value("Service", "MemoryHigh"));
    let max = megabytes(value("Service", "MemoryMax"));
    assert!(high >= 150 * 2, "twice the typical 150 MB: {high}");
    assert!(high < max, "{high} < {max}");
}
