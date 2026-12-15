//! The sensors this build runs, and the counters they add to `status`.
//!
//! # The process sensor (P1.3.1)
//!
//! The exec program is embedded at build time: `build.rs` takes the object
//! named by `ANTIMALWARE_EXEC_SENSOR_OBJECT`, checks it against the SHA-256
//! in `ANTIMALWARE_EXEC_SENSOR_SHA256` (the digest recorded when the object
//! was built and verified) and that it is an eBPF ELF object, and refuses
//! the build otherwise. The agent never reads an eBPF object from a path
//! at runtime, so no file on the host can replace the program.
//!
//! A build without the object (ordinary development and test builds, which
//! need no nightly toolchain) has no process sensor. It says so at startup
//! (warn level: `process.exec` is not covered) and in `status`
//! (`sensor.process.built_in` 0); it never claims the coverage. Test-hook
//! builds run the mock sensor instead (`test_hooks`).
//!
//! With the object the sensor is always registered; whether it runs shows
//! in the sensor's state (a run that cannot load or attach, or runs
//! unprivileged, fails with the reason logged at error level) and in
//! `sensor.process.attached`. The capability probe (P1.4.3) will choose
//! backends and check the initial pid and time namespaces the process
//! keys depend on (LINUX-SENSORS.md); until then a start inside other
//! namespaces gives keys that do not match the startup snapshot.

use std::fmt;
use std::sync::Arc;

use antimalware_common::{Counter, Ident, Sensor};
use antimalware_sensor_linux::exec::{ExecCounters, ExecCountersSnapshot, ExecSensor};

use crate::pipeline::CounterSource;
use crate::test_hooks;

/// The embedded exec program and its SHA-256, when the build had one.
#[cfg(exec_sensor_object)]
const EXEC_OBJECT: Option<(&[u8], &str)> = Some((
    include_bytes!(concat!(env!("OUT_DIR"), "/exec-sensor.o")),
    env!("ANTIMALWARE_EXEC_SENSOR_SHA256"),
));

/// The embedded exec program and its SHA-256, when the build had one.
#[cfg(not(exec_sensor_object))]
const EXEC_OBJECT: Option<(&[u8], &str)> = None;

/// The sensors to start, in start order, and their extra counters.
pub struct Registered {
    /// Handed to the pipeline.
    pub sensors: Vec<Box<dyn Sensor>>,
    /// Added to the pipeline's counters.
    pub counters: Vec<Arc<dyn CounterSource>>,
}

/// The sensors of this build: the test hooks' in test-hook builds, else
/// the process sensor when its program is embedded.
pub fn registered() -> Registered {
    let mock = test_hooks::sensors();
    if !mock.is_empty() {
        return Registered {
            sensors: mock,
            counters: Vec::new(),
        };
    }
    register(EXEC_OBJECT)
}

/// The process sensor for `object` (bytes and digest), or none.
fn register(object: Option<(&[u8], &str)>) -> Registered {
    let Some((bytes, digest)) = object else {
        log::warn!(
            "process sensor not built in (no exec-sensor object embedded at build time): \
             process.exec is not covered"
        );
        return Registered {
            sensors: Vec::new(),
            counters: vec![Arc::new(ProcessCounters(None))],
        };
    };
    match ExecSensor::new(bytes.to_vec()) {
        Ok(sensor) => {
            log::info!("process sensor: exec-sensor object sha256 {digest}");
            let counters = sensor.counters();
            Registered {
                sensors: vec![Box::new(sensor)],
                counters: vec![Arc::new(ProcessCounters(Some(counters)))],
            }
        }
        Err(e) => {
            log::error!("process sensor not registered: {e}");
            Registered {
                sensors: Vec::new(),
                counters: vec![Arc::new(ProcessCounters(None))],
            }
        }
    }
}

/// The process sensor's counters under `sensor.process.`; only
/// `built_in` (0) when the sensor is not in this build.
struct ProcessCounters(Option<Arc<ExecCounters>>);

impl fmt::Debug for ProcessCounters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ProcessCounters")
            .field(&self.0.is_some())
            .finish()
    }
}

impl CounterSource for ProcessCounters {
    fn counters(&self, out: &mut Vec<Counter>) {
        let Some(counters) = &self.0 else {
            push(out, "built_in", 0);
            return;
        };
        let ExecCountersSnapshot {
            malformed,
            no_key,
            ring_lost,
            assembly_lost,
            enriched,
            unverifiable,
            gone,
            reused,
            exe_changed,
            volume_unverified,
            superseded,
            busy,
            detach_failed,
            backlog_unknown,
            attached,
        } = counters.snapshot();
        for (name, value) in [
            ("built_in", 1),
            ("attached", attached),
            ("records.malformed", malformed),
            ("records.no_key", no_key),
            ("lost.ring", ring_lost),
            ("lost.assembly", assembly_lost),
            ("shutdown.detach_failed", detach_failed),
            ("shutdown.backlog_unknown", backlog_unknown),
            ("exe.enriched", enriched),
            ("exe.unverifiable", unverifiable),
            ("exe.gone", gone),
            ("exe.reused", reused),
            ("exe.changed", exe_changed),
            ("exe.volume_unverified", volume_unverified),
            ("exe.superseded", superseded),
            ("exe.busy", busy),
        ] {
            push(out, name, value);
        }
    }
}

fn push(out: &mut Vec<Counter>, name: &str, value: u64) {
    if let Ok(name) = Ident::new(&format!("sensor.process.{name}")) {
        out.push(Counter { name, value });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(source: &dyn CounterSource) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        source.counters(&mut out);
        out.into_iter()
            .map(|c| (c.name.as_str().to_owned(), c.value))
            .collect()
    }

    #[test]
    fn a_build_without_the_object_registers_nothing_and_says_so() {
        let registered = register(None);
        assert!(registered.sensors.is_empty());
        assert_eq!(registered.counters.len(), 1);
        assert_eq!(
            names(registered.counters[0].as_ref()),
            [("sensor.process.built_in".to_owned(), 0)]
        );
    }

    #[test]
    fn a_build_with_the_object_registers_the_process_sensor() {
        // Not loaded here: registration only hands the bytes over.
        let registered = register(Some((b"\x7fELF", "00")));
        assert_eq!(registered.sensors.len(), 1);
        let sensor = &registered.sensors[0];
        assert_eq!(sensor.name().as_str(), "process");
        assert_eq!(
            sensor.kinds(),
            [antimalware_common::EventKind::ProcessExec]
        );
        let counters = names(registered.counters[0].as_ref());
        assert_eq!(counters.len(), 16);
        assert_eq!(counters[0], ("sensor.process.built_in".to_owned(), 1));
        // Not running: not attached, nothing lost yet.
        assert!(counters[1..].iter().all(|(_, v)| *v == 0), "{counters:?}");
        let unique: std::collections::HashSet<_> = counters.iter().map(|(n, _)| n).collect();
        assert_eq!(unique.len(), counters.len());
    }
}
