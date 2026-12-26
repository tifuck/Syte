//! Hooks for the integration tests, which run the real binary: a mock
//! sensor, shorter control-socket timeouts and a stand-in `/proc` for the
//! namespace probe, chosen by environment variables.
//!
//! # Where they exist
//!
//! Only in debug builds with the `test-hooks` feature. The agent's
//! integration tests enable the feature through the crate's own
//! dev-dependency, so `cargo test` builds the binary with it; `cargo
//! build` does not, a release build ignores it (`debug_assertions` is
//! off), and packaging never enables it. Without both, `lib.rs` puts a
//! stub in this module's place that adds no sensor and keeps the
//! production limits, and the variables below are never read. No
//! production build can fabricate events or weaken a timeout.
//!
//! # Variables
//!
//! - [`SENSOR_VAR`] (`SYTE_TEST_SENSOR`): `tick` runs a sensor
//!   named `mock` that emits one event every 10 ms, cycling through six
//!   kinds; `flood` emits as fast as the queue takes them, in batches of
//!   256 with a 1 ms pause between batches; `burst` emits nothing until
//!   asked: see [`BURST_VAR`].
//! - [`BURST_VAR`] (`SYTE_TEST_BURST`): the trigger file of the
//!   `burst` sensor. Every 10 ms it looks for the file; when it is there,
//!   the sensor reads a count from it (0 to [`BURST_MAX`]), removes it and
//!   emits exactly that many events ([`burst_event`]), numbered on from
//!   the previous burst. A test writes the count to another file and
//!   renames it into place, so the sensor never reads half of it.
//! - [`CONTROL_VAR`] (`SYTE_TEST_CONTROL`): comma-separated
//!   `name=milliseconds` for `request`, `idle`, `write`, `too_slow` and
//!   `store`
//!   ([`Limits`]).
//! - [`SCAN_VAR`] (`SYTE_TEST_SCAN`): comma-separated
//!   `name=milliseconds` for `file` and `total`, the time limits of
//!   one file and of one scan ([`ScanBounds`]).
//! - `SYTE_TEST_PROC` (`probe::PROC_VAR`): the directory the
//!   startup namespace probe reads instead of `/proc` (`probe::proc_root`;
//!   gated there on the same build conditions, not by this module's stub).
//!   `SYTE_TEST_SYS` and `SYTE_TEST_RUN` (`probe::SYS_VAR`,
//!   `probe::RUN_VAR`) do the same for the capability probe's `/sys` and
//!   `/run`.
//!
//! The agent logs at warn level which hooks are active.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use syte_common::{
    Argv, AuthEvent, AuthService, Connection, Direction, EventKind, EventPayload, Exec, Exit,
    FileEvent, Ident, KernelModule, MonoTime, NameText, Outcome, PathText, ProcessKey, ProcessRef,
    ProcessSnapshot, Protocol, Sensor, SensorContext, SensorError, SensorEvent, User, WallTime,
};

use crate::control::Limits;
use crate::control::scan::ScanBounds;

/// Chooses the mock sensor.
pub const SENSOR_VAR: &str = "SYTE_TEST_SENSOR";

/// Shortens the control-socket timeouts.
pub const CONTROL_VAR: &str = "SYTE_TEST_CONTROL";

/// Shortens the scan time limits.
pub const SCAN_VAR: &str = "SYTE_TEST_SCAN";

/// The trigger file of the `burst` sensor.
pub const BURST_VAR: &str = "SYTE_TEST_BURST";

/// The most events one trigger of the `burst` sensor emits; a larger
/// count is ignored with a warning.
pub const BURST_MAX: u64 = 4096;

/// The length of the path in every `burst` event ([`burst_path`]), so
/// every line of one on the control socket is longer than this.
pub const BURST_PATH_BYTES: usize = 3072;

/// The kinds the mock sensor emits, in order.
pub const KINDS: [EventKind; 6] = [
    EventKind::ProcessExec,
    EventKind::ProcessExit,
    EventKind::FileCreate,
    EventKind::NetConnect,
    EventKind::AuthSudo,
    EventKind::KernelModuleLoad,
];

/// The mock sensor, if [`SENSOR_VAR`] asks for one.
pub fn sensors() -> Vec<Box<dyn Sensor>> {
    let flood = match std::env::var(SENSOR_VAR).as_deref() {
        Ok("tick") => false,
        Ok("flood") => true,
        Ok("burst") => return burst_sensor(),
        _ => return Vec::new(),
    };
    log::warn!(
        "test hooks: mock sensor `{}`",
        if flood { "flood" } else { "tick" }
    );
    match Ident::new("mock") {
        Ok(name) => vec![Box::new(MockSensor { name, flood })],
        Err(_) => Vec::new(),
    }
}

/// `limits` with the overrides of [`CONTROL_VAR`].
pub fn control_limits(mut limits: Limits) -> Limits {
    let Ok(spec) = std::env::var(CONTROL_VAR) else {
        return limits;
    };
    for part in spec.split(',') {
        let Some((name, ms)) = part.split_once('=') else {
            continue;
        };
        let Ok(ms) = ms.trim().parse::<u64>() else {
            continue;
        };
        let value = Duration::from_millis(ms);
        match name.trim() {
            "request" => limits.request_timeout = value,
            "idle" => limits.idle_timeout = value,
            "write" => limits.write_timeout = value,
            "too_slow" => limits.too_slow_after = value,
            "store" => limits.store_timeout = value,
            _ => {}
        }
    }
    log::warn!("test hooks: control limits {limits:?}");
    limits
}

/// `bounds` with the overrides of [`SCAN_VAR`].
pub fn scan_bounds(mut bounds: ScanBounds) -> ScanBounds {
    let Ok(spec) = std::env::var(SCAN_VAR) else {
        return bounds;
    };
    for part in spec.split(',') {
        let Some((name, ms)) = part.split_once('=') else {
            continue;
        };
        let Ok(ms) = ms.trim().parse::<u64>() else {
            continue;
        };
        let value = Duration::from_millis(ms);
        match name.trim() {
            "file" => bounds.file_timeout = value,
            "total" => bounds.total_timeout = value,
            _ => {}
        }
    }
    log::warn!("test hooks: scan bounds {bounds:?}");
    bounds
}

struct MockSensor {
    name: Ident,
    flood: bool,
}

/// The `burst` sensor, if [`BURST_VAR`] names its trigger file.
fn burst_sensor() -> Vec<Box<dyn Sensor>> {
    let Some(trigger) = std::env::var_os(BURST_VAR).map(PathBuf::from) else {
        log::warn!("test hooks: mock sensor `burst` needs {BURST_VAR}; none added");
        return Vec::new();
    };
    log::warn!(
        "test hooks: mock sensor `burst`, trigger {}",
        trigger.display()
    );
    match Ident::new("mock") {
        Ok(name) => vec![Box::new(BurstSensor { name, trigger })],
        Err(_) => Vec::new(),
    }
}

/// The path of `burst` event `n`: `/tmp/burst-<n, 10 digits>-` and
/// `x` up to [`BURST_PATH_BYTES`].
pub fn burst_path(n: u64) -> String {
    let head = format!("/tmp/burst-{n:010}-");
    let pad = BURST_PATH_BYTES.saturating_sub(head.len());
    format!("{head}{}", "x".repeat(pad))
}

/// Event `n` of the `burst` sensor: `file.create` of [`burst_path`]`(n)`,
/// with `n` as its monotonic time, so a test can tell which events of a
/// burst it received.
pub fn burst_event(n: u64) -> SensorEvent {
    let mut event = event(n);
    event.ts_mono_ns = MonoTime::from_nanos(n);
    event.payload = EventPayload::FileCreate(FileEvent {
        path: PathText::from(burst_path(n).as_str()),
        id: None,
        meta: None,
    });
    event
}

const BURST_KINDS: [EventKind; 1] = [EventKind::FileCreate];

struct BurstSensor {
    name: Ident,
    trigger: PathBuf,
}

impl BurstSensor {
    /// The count in the trigger file, which is removed, if it is there.
    fn take_trigger(&self) -> Option<u64> {
        let text = std::fs::read_to_string(&self.trigger).ok()?;
        let _ = std::fs::remove_file(&self.trigger);
        match text.trim().parse::<u64>() {
            Ok(count) if count <= BURST_MAX => Some(count),
            _ => {
                log::warn!("test hooks: burst trigger {text:?} ignored: expected 0 to {BURST_MAX}");
                None
            }
        }
    }
}

impl Sensor for BurstSensor {
    fn name(&self) -> &Ident {
        &self.name
    }

    fn kinds(&self) -> &[EventKind] {
        &BURST_KINDS
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        let mut n = 0u64;
        while !ctx.stop_requested() {
            for _ in 0..self.take_trigger().unwrap_or(0) {
                ctx.seen(1);
                if !ctx.emit(burst_event(n)) {
                    return Ok(());
                }
                n += 1;
            }
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

/// Event `n` of the mock sensor: kind `KINDS[n % 6]`, pid `1000 + n % 7`,
/// process name `mock-<n % 7>`.
pub fn event(n: u64) -> SensorEvent {
    let pid = 1000 + u32::try_from(n % 7).unwrap_or(0);
    let snapshot = ProcessSnapshot {
        name: Some(NameText::from(format!("mock-{}", n % 7).as_str())),
        exe: Some(PathText::from("/usr/bin/mock")),
        ..ProcessSnapshot::default()
    };
    let payload = match n % 6 {
        0 => EventPayload::ProcessExec(Exec {
            argv: Argv::from_args(["/usr/bin/mock", "--n", &n.to_string()]),
            requested_path: None,
            cwd: Some(PathText::from("/")),
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        }),
        1 => EventPayload::ProcessExit(Exit {
            code: Some(0),
            signal: None,
        }),
        2 => EventPayload::FileCreate(FileEvent {
            path: PathText::from(format!("/tmp/mock-{n}").as_str()),
            id: None,
            meta: None,
        }),
        3 => EventPayload::NetConnect(Connection {
            protocol: Protocol::Tcp,
            direction: Some(Direction::Outbound),
            local: None,
            remote: Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                443,
            )),
        }),
        4 => EventPayload::AuthSudo(AuthEvent {
            service: AuthService::Sudo,
            outcome: Outcome::Success,
            user: Some(User {
                id: None,
                name: Some(NameText::from("mock")),
            }),
            target_user: None,
            source: None,
            session: None,
            tty: None,
        }),
        _ => EventPayload::KernelModuleLoad(KernelModule {
            name: NameText::from("mock_mod"),
            path: None,
            id: None,
        }),
    };
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    SensorEvent {
        ts_mono_ns: MonoTime::from_nanos(n),
        ts_wall: WallTime::from_unix_nanos(wall),
        proc: Some(ProcessRef::with_snapshot(
            ProcessKey::new(pid, 1),
            Arc::new(snapshot),
        )),
        payload,
    }
}

impl Sensor for MockSensor {
    fn name(&self) -> &Ident {
        &self.name
    }

    fn kinds(&self) -> &[EventKind] {
        &KINDS
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        let mut n = 0u64;
        while !ctx.stop_requested() {
            let batch = if self.flood { 256 } else { 1 };
            for _ in 0..batch {
                ctx.seen(1);
                if !ctx.emit(event(n)) {
                    return Ok(());
                }
                n += 1;
            }
            let pause = if self.flood { 1 } else { 10 };
            thread::sleep(Duration::from_millis(pause));
        }
        Ok(())
    }
}
