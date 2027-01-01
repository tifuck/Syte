//! The sensors this build runs, and the counters they add to `status`.
//!
//! # The process sensor (P1.3.1)
//!
//! The exec program is embedded at build time: `build.rs` takes the object
//! named by `SYTE_EXEC_SENSOR_OBJECT`, checks it against the SHA-256
//! in `SYTE_EXEC_SENSOR_SHA256` (the digest recorded when the object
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
//! The daemon registers the embedded sensor when both namespace checks
//! pass. Registration lists possible kinds, not coverage. Only the attach
//! callback confirms exec startup and reports each optional hook's result.
//! `sensor.process.attached` tracks live exec coverage; `fork.attached`,
//! `exit.attached` and `connect.attached` (outbound TCP `net.connect`,
//! P2.2.1) under the same prefix track the other hooks.
//! With `agent.network_monitor` the same sensor also reports socket operations
//! ([`SocketTap`]). Those hooks are optional too; the network worker reports
//! their state (`network` module).
//! A failed optional hook leaves the others running. Each failure, including
//! running unprivileged or failing to load or attach, logs an error and
//! raises a stored health alert (`agent:sensor-failed`, [`HealthRelay`]). A
//! clean stop raises none; builds without the object, and mock sensors,
//! never raise it.
//!
//! Packaging builds use the `require-exec-sensor` feature: without a
//! verified object, or together with `test-hooks`, the build fails
//! (`build.rs`), so a package cannot ship without the process sensor.
//! The namespace gate and the capability gate below decide whether it is
//! attempted.
//!
//! # Namespaces (P1.4.10)
//!
//! Process keys join pids and start times from `/proc` with the kernel's
//! (LINUX-SENSORS.md); they match only in the initial pid and time
//! namespaces (`probe` module docs). The daemon probes them before it
//! registers sensors. Unless both are initial (or not built), the process
//! sensor is not registered at all, so neither its eBPF program nor the
//! startup `/proc` walk runs. The start is logged at error level, `status`
//! reports each namespace capability separately, `sensor.process.built_in`
//! 1 (the build has the sensor) with `sensor.process.attached` 0, and,
//! since the build promised the coverage, the health alert
//! `agent:sensor-failed` is raised. Builds without the object and the
//! test hooks' mock sensors do not depend on the namespaces and start as
//! before.
//!
//! # Capabilities (P1.4.3)
//!
//! The eBPF process sensor is the only backend for process events: it
//! needs the kernel's BTF and BPF ring buffers (`probe::features`). When
//! the startup probe knows either is missing, the sensor is left out as
//! for the namespaces: an error log, `attached` 0 and
//! `agent:sensor-failed`. When the probe could not tell (unprivileged,
//! an unexpected error), the sensor is attempted and its start decides.
//! [`Registered::requires`] names what the registered sensors need, which
//! `status` marks as required. Builds without the object and mock
//! sensors require nothing.

use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use syte_common::{Counter, EventKind, Ident, NetworkFact, Sensor, SensorContext, SensorError};
use syte_engine::alert::AgentAlert;
use syte_sensor_linux::exec::{
    ExecCounters, ExecCountersSnapshot, ExecSensor, NetworkOptions, ProcessAttachment,
};

use crate::pipeline::{CounterSource, PipelineStats};
use crate::probe::features::{BTF_CAPABILITY, RING_BUFFER_CAPABILITY};
use crate::probe::{Host, PID_NS_CAPABILITY, TIME_NS_CAPABILITY};
use crate::stage::lineage::startup::Startup;
use crate::test_hooks;

#[cfg(all(feature = "require-exec-sensor", not(exec_sensor_object)))]
compile_error!("feature require-exec-sensor needs the verified exec-sensor object (build.rs)");

/// The embedded exec program and its SHA-256, when the build had one.
#[cfg(exec_sensor_object)]
const EXEC_OBJECT: Option<(&[u8], &str)> = Some((
    include_bytes!(concat!(env!("OUT_DIR"), "/exec-sensor.o")),
    env!("SYTE_EXEC_SENSOR_SHA256"),
));

/// The embedded exec program and its SHA-256, when the build had one.
#[cfg(not(exec_sensor_object))]
const EXEC_OBJECT: Option<(&[u8], &str)> = None;

/// What the process sensor needs (module docs).
pub const PROCESS_REQUIRES: [&str; 4] = [
    PID_NS_CAPABILITY,
    TIME_NS_CAPABILITY,
    BTF_CAPABILITY,
    RING_BUFFER_CAPABILITY,
];

/// The sensors to start, in start order, and their extra counters.
pub struct Registered {
    /// Handed to the pipeline.
    pub sensors: Vec<Box<dyn Sensor>>,
    /// Added to the pipeline's counters.
    pub counters: Vec<Arc<dyn CounterSource>>,
    /// Shared with the observation sampler only for a registered process sensor.
    pub exec: Option<Arc<ExecCounters>>,
    /// Carries promised sensors' failures to the health flags; connect it
    /// once the pipeline runs ([`HealthRelay::connect`]).
    pub health: Arc<HealthRelay>,
    /// The capabilities the sensors this build promises need, also when
    /// one was left out for lack of them.
    pub requires: &'static [&'static str],
}

/// Raises `agent:sensor-failed` when a promised sensor fails. A failure
/// before [`connect`](Self::connect) is kept and raised on connect.
/// Raising sets a flag and wakes the consumer once
/// (`PipelineStats::raise_health`): bounded, never blocks on the store,
/// and the alert path never calls back into a sensor.
#[derive(Default)]
pub struct HealthRelay {
    stats: Mutex<Option<PipelineStats>>,
    pending: AtomicBool,
    process_startup: OnceLock<ProcessAttachment>,
    pub(crate) seed: Option<Arc<Startup>>,
}

impl fmt::Debug for HealthRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HealthRelay")
            .field("pending", &self.pending.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl HealthRelay {
    /// Starts delivering to `stats`; raises a failure seen before.
    pub fn connect(&self, stats: PipelineStats) {
        let mut slot = self.stats.lock().unwrap_or_else(PoisonError::into_inner);
        if self.pending.swap(false, Ordering::AcqRel) {
            stats.raise_health(AgentAlert::SensorFailed);
        }
        *slot = Some(stats);
    }

    /// The initial hook results, only after exec attached. `None` is not
    /// readiness: the sensor may be absent, still starting or failed.
    /// This is a startup report, not live coverage after the reader stops.
    pub fn process_startup(&self) -> Option<&ProcessAttachment> {
        self.process_startup.get()
    }

    fn process_attached(&self, report: ProcessAttachment) {
        log::info!(
            "process sensor attached: exec=true fork={} exit={} connect={}",
            report.fork.is_ok(),
            report.exit.is_ok(),
            report.connect.is_ok()
        );
        let optional = [
            ("process.fork", &report.fork),
            ("process.exit", &report.exit),
            ("net.connect", &report.connect),
        ];
        for (kind, result) in optional {
            if let Err(e) = result {
                log::error!("{kind} not attached: {e}; process.exec remains attached");
            }
        }
        if optional.iter().any(|(_, result)| result.is_err()) {
            self.sensor_failed();
        }
        let _ = self.process_startup.set(report);
        if let Some(seed) = &self.seed {
            seed.attached();
        }
    }

    fn sensor_failed(&self) {
        let slot = self.stats.lock().unwrap_or_else(PoisonError::into_inner);
        match slot.as_ref() {
            Some(stats) => stats.raise_health(AgentAlert::SensorFailed),
            None => self.pending.store(true, Ordering::Release),
        }
    }
}

/// A sensor whose coverage the build promises: its failure (an error or a
/// panic, not a clean stop) goes to the [`HealthRelay`]. The panic still
/// reaches the runner, which records it as before.
struct Promised {
    inner: Box<dyn Sensor>,
    health: Arc<HealthRelay>,
}

impl Sensor for Promised {
    fn name(&self) -> &Ident {
        self.inner.name()
    }

    fn kinds(&self) -> &[EventKind] {
        self.inner.kinds()
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        let result = panic::catch_unwind(AssertUnwindSafe(|| self.inner.run(ctx)));
        // Even a clean return may precede the attach callback.
        if let Some(seed) = &self.health.seed {
            seed.cancel();
        }
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.health.sensor_failed();
                Err(e)
            }
            Err(payload) => {
                self.health.sensor_failed();
                panic::resume_unwind(payload)
            }
        }
    }
}

/// Where and how the process sensor also reports socket operations. Present
/// only with `agent.network_monitor`; without it no further hook attaches.
pub type SocketTap = (NetworkOptions, SyncSender<NetworkFact>);

/// The sensors of this build: the test hooks' in test-hook builds, else
/// the process sensor when its program is embedded and `host` allows it
/// (module docs).
pub fn registered(host: &Host, sockets: Option<SocketTap>) -> Registered {
    let mock = test_hooks::sensors();
    if !mock.is_empty() {
        return Registered {
            sensors: mock,
            counters: Vec::new(),
            exec: None,
            health: Arc::default(),
            requires: &[],
        };
    }
    register(EXEC_OBJECT, host, sockets)
}

/// The process sensor for `object` (bytes and digest), or none.
fn register(object: Option<(&[u8], &str)>, host: &Host, sockets: Option<SocketTap>) -> Registered {
    let Some((bytes, digest)) = object else {
        log::warn!(
            "process sensor not built in (no exec-sensor object embedded at build time): \
             process.exec is not covered"
        );
        return Registered {
            sensors: Vec::new(),
            counters: vec![Arc::new(ProcessCounters(None))],
            exec: None,
            health: Arc::default(),
            requires: &[],
        };
    };
    let namespaces = &host.namespaces;
    let missing = host
        .features
        .missing(&[BTF_CAPABILITY, RING_BUFFER_CAPABILITY]);
    if !namespaces.is_initial() || !missing.is_empty() {
        let health = Arc::<HealthRelay>::default();
        // The build promised the sensor: its absence is a failure.
        if !namespaces.is_initial() {
            log::error!(
                "process sensor not started: pid namespace {}, time namespace {}; process \
                 keys from /proc would not match the kernel's, so process.exec is not covered",
                namespaces.pid,
                namespaces.time
            );
        } else {
            log::error!(
                "process sensor not started: the kernel lacks what it needs ({}), so \
                 process.exec is not covered",
                missing.join("; ")
            );
        }
        health.sensor_failed();
        return Registered {
            sensors: Vec::new(),
            counters: vec![Arc::new(ProcessCounters(Some(Arc::default())))],
            exec: None,
            health,
            requires: &PROCESS_REQUIRES,
        };
    }
    match ExecSensor::new(bytes.to_vec()) {
        Ok(sensor) => {
            log::info!("process sensor: exec-sensor object sha256 {digest}");
            let health = Arc::new(HealthRelay {
                seed: Some(Arc::default()),
                ..HealthRelay::default()
            });
            let relay = Arc::clone(&health);
            let sensor = match sockets {
                Some((options, tx)) => sensor.with_network(options, tx),
                None => sensor,
            };
            let sensor = sensor.on_attach(move |report| relay.process_attached(report));
            let counters = sensor.counters();
            Registered {
                sensors: vec![Box::new(Promised {
                    inner: Box::new(sensor),
                    health: Arc::clone(&health),
                })],
                counters: vec![Arc::new(ProcessCounters(Some(Arc::clone(&counters))))],
                exec: Some(counters),
                health,
                requires: &PROCESS_REQUIRES,
            }
        }
        Err(e) => {
            // The build promised the sensor: its absence is a failure.
            let health = Arc::<HealthRelay>::default();
            log::error!("process sensor not registered: {e}");
            health.sensor_failed();
            Registered {
                sensors: Vec::new(),
                counters: vec![Arc::new(ProcessCounters(Some(Arc::default())))],
                exec: None,
                health,
                requires: &PROCESS_REQUIRES,
            }
        }
    }
}

/// The process sensor's counters under `sensor.process.`; only
/// `built_in` (0) when the sensor is not in this build. A built-in sensor
/// kept out at startup reports its counters all zero (`attached` 0).
struct ProcessCounters(Option<Arc<ExecCounters>>);

impl fmt::Debug for ProcessCounters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ProcessCounters")
            .field(&self.0.is_some())
            .finish()
    }
}

impl CounterSource for ProcessCounters {
    fn successes(&self, times: &mut syte_common::CheckTimes) {
        if let Some(counters) = &self.0 {
            counters.successes(times);
        }
    }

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
            exe_id_unverified,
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
            ("exe.id_unverified", exe_id_unverified),
        ] {
            push(out, name, value);
        }
        let life = counters.lifecycle();
        for (kind, hook) in [("fork", life.fork), ("exit", life.exit)] {
            for (name, value) in [
                ("attached", hook.attached),
                ("attach_failed", hook.attach_failed),
                ("shutdown.detach_failed", hook.detach_failed),
                ("lost.ring", hook.ring_lost),
                ("records.threads", hook.threads),
                ("records.malformed", hook.malformed),
                ("records.no_key", hook.no_key),
                ("records.accepted", hook.accepted),
            ] {
                push(out, &format!("{kind}.{name}"), value);
            }
        }
        let connect = counters.connect();
        for (name, value) in [
            ("attached", connect.attached),
            ("attach_failed", connect.attach_failed),
            ("shutdown.detach_failed", connect.detach_failed),
            ("lost.ring", connect.ring_lost),
            ("lost.unreadable", connect.unreadable),
            ("records.kernel_threads", connect.kernel_threads),
            ("records.malformed", connect.malformed),
            ("records.accepted", connect.accepted),
        ] {
            push(out, &format!("connect.{name}"), value);
        }
        let [
            available,
            established,
            closed,
            failed,
            missed,
            lost,
            invalid,
        ] = counters.flow_counts();
        for (name, value) in [
            ("tcp.available", available),
            ("tcp.established", established),
            ("tcp.closed", closed),
            ("tcp.failed", failed),
            ("tcp.missed", missed),
            ("tcp.lost", lost),
            ("tcp.invalid", invalid),
            ("records.unknown_kind", life.unknown_kind),
            ("exit.last_thread_unknown", life.last_thread_unknown),
            // Records kept with one fact unknown or in doubt.
            (
                "records.partial",
                life.missing_creator
                    .saturating_add(life.parent_differs)
                    .saturating_add(life.duplicate)
                    .saturating_add(life.status_unknown),
            ),
            ("count_read_failed", life.count_read_failed),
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

/// Register only; the placeholder object must never be loaded.
#[cfg(test)]
pub(crate) fn with_embedded_object(host: &Host) -> Registered {
    register(Some((b"\x7fELF", "00")), host, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::features::{Features, Probed};
    use crate::probe::{Namespaces, NsState};

    fn initial() -> Host {
        Host {
            namespaces: Namespaces {
                pid: NsState::Initial,
                time: NsState::NotBuilt,
            },
            features: Features::all_available(),
        }
    }

    fn names(source: &dyn CounterSource) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        source.counters(&mut out);
        out.into_iter()
            .map(|c| (c.name.as_str().to_owned(), c.value))
            .collect()
    }

    /// A sensor that ends as told.
    struct Ends(Ident, fn() -> Result<(), SensorError>);

    impl Sensor for Ends {
        fn name(&self) -> &Ident {
            &self.0
        }

        fn kinds(&self) -> &[EventKind] {
            &[EventKind::ProcessExec]
        }

        fn run(&mut self, _ctx: SensorContext<'_>) -> Result<(), SensorError> {
            (self.1)()
        }
    }

    /// Runs `end` wrapped as a promised sensor; whether the relay has a
    /// failure pending (nothing connected).
    fn promised_fails(end: fn() -> Result<(), SensorError>) -> bool {
        use syte_common::{EventSink, SendError, SensorCounters, SensorEvent, StopSignal};
        struct Null;
        impl EventSink for Null {
            fn try_send(&self, _event: SensorEvent) -> Result<(), SendError> {
                Ok(())
            }
        }
        let health = with_embedded_object(&initial()).health;
        let mut sensor = Promised {
            inner: Box::new(Ends(Ident::new("process").unwrap(), end)),
            health: Arc::clone(&health),
        };
        let (counters, stop) = (SensorCounters::new(), StopSignal::new());
        let ctx = SensorContext::new(&Null, &counters, &stop);
        let _ = panic::catch_unwind(AssertUnwindSafe(|| sensor.run(ctx)));
        assert!(health.seed.as_ref().unwrap().cancelled());
        health.pending.load(Ordering::Acquire)
    }

    #[test]
    fn only_a_failure_of_a_promised_sensor_is_a_health_signal() {
        assert!(!promised_fails(|| Ok(())), "a clean stop");
        assert!(promised_fails(|| Err(SensorError::Unavailable(
            Ident::new("btf").unwrap()
        ))));
        assert!(promised_fails(|| panic!("boom")));
    }

    #[test]
    fn any_missing_optional_hook_raises_health_after_exec_attaches() {
        for (fork, exit, connect) in [
            (true, true, true),
            (true, false, true),
            (false, true, true),
            (true, true, false),
            (false, false, false),
        ] {
            let health = HealthRelay::default();
            let result = |ok: bool| {
                ok.then_some(())
                    .ok_or_else(|| SensorError::Unavailable(Ident::new("hook").unwrap()))
            };
            health.process_attached(ProcessAttachment {
                fork: result(fork),
                exit: result(exit),
                connect: result(connect),
            });
            let report = health.process_startup().unwrap();
            assert_eq!((report.fork.is_ok(), report.exit.is_ok()), (fork, exit));
            assert_eq!(report.connect.is_ok(), connect);
            let missing = !fork || !exit || !connect;
            assert_eq!(health.pending.load(Ordering::Acquire), missing);
        }
    }

    #[test]
    fn only_the_exec_callback_releases_the_walk_and_wakes_an_idle_consumer() {
        use std::time::Instant;

        use syte_common::{BootId, EventStamper, HostId};

        use crate::pipeline::Pipeline;
        use crate::stage::lineage::Lineage;
        use crate::stage::{CountingConsumer, Observed};
        use crate::test_support::{WAIT, seed_fixture, wait_until};

        let tmp = seed_fixture();
        for case in [
            "early failure",
            "never attached",
            "read error",
            "early attach",
            "attach",
        ] {
            // Discard the placeholder sensor without ever running it.
            let health = with_embedded_object(&initial()).health;
            let seed = health.seed.clone().unwrap();
            let lineage = Lineage::new(Some(Arc::clone(&seed)));
            let stats = lineage.stats();
            let count = |name| {
                names(&*stats)
                    .into_iter()
                    .find(|(n, _)| n == name)
                    .unwrap()
                    .1
            };
            let mut pipeline = Pipeline::start(
                4,
                vec![],
                EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16])),
                Box::new(Observed::new(CountingConsumer::new()).with_lineage(lineage)),
                Box::new(|| panic!("consumer failed")),
            )
            .unwrap();
            let attach = || {
                health.process_attached(ProcessAttachment {
                    fork: Err(SensorError::Unavailable(Ident::new("fork").unwrap())),
                    exit: Ok(()),
                    connect: Ok(()),
                })
            };
            if case == "early failure" {
                seed.cancel();
            } else if case == "early attach" {
                attach();
            }
            let root = if case == "read error" {
                tmp.path().join("missing")
            } else {
                tmp.path().to_owned()
            };
            pipeline.start_seed(Arc::clone(&seed), root);
            if matches!(case, "attach" | "read error") {
                assert_eq!(count("tree.seed_pending"), 1);
                assert!(health.process_startup().is_none());
                attach();
            }
            if case != "never attached" {
                wait_until(case, || count("tree.seed_pending") == 0);
            }
            let report = pipeline.shutdown(Instant::now() + WAIT);
            assert!(report.is_clean(), "{case}: {report:?}");
            let success = matches!(case, "early attach" | "attach");
            assert_eq!(count("tree.seed_pending"), 0);
            assert_eq!(count("tree.seed_incomplete"), u64::from(!success));
            assert_eq!(count("tree.seeded"), if success { 39 } else { 0 });
            assert_eq!(count("tree.seeds_rejected"), u64::from(success));
            assert_eq!(count("tree.live_events"), 0);
            assert_eq!(report.snapshot.queue.accepted, 0);
        }
    }

    #[test]
    fn registration_alone_raises_nothing() {
        assert!(
            !register(None, &initial(), None)
                .health
                .pending
                .load(Ordering::Acquire)
        );
        assert!(
            !with_embedded_object(&initial())
                .health
                .pending
                .load(Ordering::Acquire)
        );
    }

    #[test]
    fn a_build_without_the_object_registers_nothing_and_says_so() {
        let registered = register(None, &initial(), None);
        assert!(registered.sensors.is_empty());
        assert!(registered.exec.is_none());
        assert!(registered.health.seed.is_none());
        assert!(registered.health.process_startup().is_none());
        assert_eq!(registered.counters.len(), 1);
        assert_eq!(
            names(registered.counters[0].as_ref()),
            [("sensor.process.built_in".to_owned(), 0)]
        );
    }

    #[test]
    fn a_build_with_the_object_registers_the_process_sensor() {
        // Not loaded here: registration only hands the bytes over.
        let registered = with_embedded_object(&initial());
        assert_eq!(registered.sensors.len(), 1);
        assert!(registered.health.process_startup().is_none());
        let sensor = &registered.sensors[0];
        assert_eq!(sensor.name().as_str(), "process");
        assert_eq!(
            sensor.kinds(),
            [
                EventKind::ProcessExec,
                EventKind::ProcessFork,
                EventKind::ProcessExit,
                EventKind::NetConnect,
            ]
        );
        let counters = names(registered.counters[0].as_ref());
        assert_eq!(registered.exec.as_ref().unwrap().flow_counts(), [0; 7]);
        assert_eq!(counters.len(), 52);
        for gauge in [
            "attached",
            "fork.attached",
            "exit.attached",
            "connect.attached",
            "tcp.available",
            "tcp.established",
            "tcp.closed",
            "tcp.failed",
            "tcp.missed",
            "tcp.lost",
            "tcp.invalid",
        ] {
            assert!(counters.contains(&(format!("sensor.process.{gauge}"), 0)));
        }
        assert_eq!(counters[0], ("sensor.process.built_in".to_owned(), 1));
        // Not running: not attached, nothing lost yet.
        assert!(counters[1..].iter().all(|(_, v)| *v == 0), "{counters:?}");
        let unique: std::collections::HashSet<_> = counters.iter().map(|(n, _)| n).collect();
        assert_eq!(unique.len(), counters.len());
    }

    #[test]
    fn socket_events_need_the_monitoring_tap_and_add_their_own_counters() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let options = NetworkOptions {
            events: true,
            ..NetworkOptions::default()
        };
        let object = Some((&b"\x7fELF"[..], "00"));
        let with = register(object, &initial(), Some((options, tx)));
        let extra = [
            EventKind::NetListen,
            EventKind::NetAccept,
            EventKind::NetClose,
        ];
        let without = with_embedded_object(&initial());
        for kind in extra {
            assert!(with.sensors[0].kinds().contains(&kind));
            assert!(!without.sensors[0].kinds().contains(&kind));
        }
        let kinds = with.sensors[0].kinds();
        let connects = kinds.iter().filter(|k| **k == EventKind::NetConnect);
        assert_eq!(connects.count(), 1);
        assert_eq!(names(with.counters[0].as_ref()).len(), 52);
        drop(with);
        // The sensor held the only sender.
        assert!(matches!(
            rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn other_or_unknown_namespaces_keep_the_promised_sensor_out_and_raise_health() {
        let other = || NsState::NonInitial { ino: 4_026_532_900 };
        let unknown = || NsState::Unknown("unreadable".to_owned());
        for (pid, time) in [
            (other(), NsState::Initial),
            (NsState::Initial, other()),
            (unknown(), NsState::NotBuilt),
            (NsState::Initial, unknown()),
        ] {
            let namespaces = Namespaces { pid, time };
            let host = Host {
                namespaces: namespaces.clone(),
                features: Features::all_available(),
            };
            let registered = with_embedded_object(&host);
            assert!(registered.sensors.is_empty(), "{namespaces:?}");
            assert!(registered.health.seed.is_none());
            assert!(registered.health.process_startup().is_none());
            assert_eq!(registered.counters.len(), 1);
            let counters = names(registered.counters[0].as_ref());
            assert!(registered.exec.is_none());
            assert_eq!(counters.len(), 52, "{namespaces:?}");
            assert_eq!(counters[0], ("sensor.process.built_in".to_owned(), 1));
            assert_eq!(counters[1], ("sensor.process.attached".to_owned(), 0));
            assert!(counters[1..].iter().all(|(_, v)| *v == 0), "{counters:?}");
            assert!(
                registered.health.pending.load(Ordering::Acquire),
                "{namespaces:?}"
            );
            // Nothing was promised without the object: no health signal.
            let without = register(None, &host, None);
            assert!(without.sensors.is_empty());
            assert_eq!(
                names(without.counters[0].as_ref()),
                [("sensor.process.built_in".to_owned(), 0)]
            );
            assert!(!without.health.pending.load(Ordering::Acquire));
        }
    }

    #[test]
    fn optional_probes_do_not_gate_the_process_sensor() {
        let mut host = initial();
        host.features.kernel_version_floor = Probed::Missing("below 5.14".to_owned());
        host.features.fanotify_permission = Probed::Unknown("denied".to_owned());
        let registered = with_embedded_object(&host);
        assert_eq!(registered.sensors.len(), 1);
        assert!(!registered.health.pending.load(Ordering::Acquire));
    }

    #[test]
    fn a_known_missing_requirement_keeps_the_promised_sensor_out() {
        let missing = || Probed::Missing("absent".to_owned());
        let unknown = || Probed::Unknown("needs root".to_owned());
        let with = |btf, ring_buffer, bpf_lsm| {
            let mut host = initial();
            host.features = Features {
                btf,
                ring_buffer,
                bpf_lsm,
                ..Features::all_available()
            };
            host
        };
        // (host, whether the sensor is attempted)
        for (host, attempted) in [
            (with(missing(), Probed::Available, Probed::Available), false),
            (with(Probed::Available, missing(), Probed::Available), false),
            (with(missing(), missing(), Probed::Available), false),
            // Unknown requirements: the sensor's own start decides.
            (with(unknown(), unknown(), Probed::Available), true),
            // Not a requirement of the process sensor.
            (with(Probed::Available, Probed::Available, missing()), true),
        ] {
            let registered = with_embedded_object(&host);
            assert_eq!(registered.sensors.len(), usize::from(attempted), "{host:?}");
            assert_eq!(registered.exec.is_some(), attempted, "{host:?}");
            assert_eq!(registered.requires, PROCESS_REQUIRES);
            assert_eq!(
                registered.health.pending.load(Ordering::Acquire),
                !attempted,
                "{host:?}"
            );
            let counters = names(registered.counters[0].as_ref());
            assert_eq!(counters[0], ("sensor.process.built_in".to_owned(), 1));
            assert_eq!(counters[1], ("sensor.process.attached".to_owned(), 0));
            // Without the object nothing is required or raised.
            let without = register(None, &host, None);
            assert!(without.requires.is_empty());
            assert!(!without.health.pending.load(Ordering::Acquire));
        }
    }
}
