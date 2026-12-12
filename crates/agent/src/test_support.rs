//! Test helpers shared by the module tests: events of each priority, mock
//! sensors and temporary directories.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use antimalware_common::{
    Alert, BpfLoad, Category, Confidence, EventKind, EventPayload, Evidence, Exit, Fork, Ident,
    MonoTime, NameText, Priority, ProcessKey, ProcessRef, Sensor, SensorContext, SensorError,
    SensorEvent, Severity, TitleText, WallTime,
};

pub fn ident(name: &str) -> Ident {
    Ident::new(name).unwrap()
}

/// An event of `priority` carrying `n`, readable back with [`tag`].
pub fn event(priority: Priority, n: u32) -> SensorEvent {
    let payload = match priority {
        Priority::Low => EventPayload::ProcessFork(Fork {
            child: ProcessKey::new(n, 0),
        }),
        Priority::Normal => EventPayload::ProcessExit(Exit {
            code: Some(n),
            signal: None,
        }),
        Priority::High => EventPayload::KernelBpfLoad(BpfLoad {
            prog_id: Some(n),
            ..BpfLoad::default()
        }),
        Priority::Alert => EventPayload::AlertRaise(Alert {
            rule_id: NameText::from("TEST-0001"),
            title: TitleText::from("test"),
            category: Category::Behavior,
            severity: Severity::Low,
            confidence: Confidence::Low,
            attack: Default::default(),
            count: NonZeroU32::MIN,
            evidence: Evidence::default(),
        }),
    };
    SensorEvent {
        ts_mono_ns: MonoTime::from_nanos(u64::from(n)),
        ts_wall: WallTime::from_unix_nanos(u64::from(n)),
        proc: Some(ProcessRef::new(ProcessKey::new(1, 1))),
        payload,
    }
}

/// The priority and number of an event made by [`event`].
pub fn tag(event: &SensorEvent) -> (Priority, u32) {
    let n = u32::try_from(event.ts_mono_ns.as_nanos()).unwrap();
    (event.kind().priority(), n)
}

/// The number of a stamped event made from [`event`].
pub fn tag_of(event: &antimalware_common::Event) -> u32 {
    u32::try_from(event.ts_mono_ns.as_nanos()).unwrap()
}

/// Polls `done` until it holds or `limit` passes. For states only
/// observable through snapshots; the outcome does not depend on timing.
pub fn wait_until(limit: Duration, done: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(1));
    }
    done()
}

/// What a mock sensor does after emitting its events.
pub enum Then {
    /// Polls the stop signal and returns `Ok(())`.
    WaitForStop,
    /// Returns this error.
    Fail(SensorError),
    /// Panics.
    Panic,
    /// Ignores stop until the flag is set.
    IgnoreStop(Arc<AtomicBool>),
    /// Returns `Ok(())` without a stop request.
    Return,
}

/// A sensor that emits `events`, counts how many it emitted, then does
/// `then`.
pub struct MockSensor {
    pub name: Ident,
    pub kinds: Vec<EventKind>,
    pub events: Vec<SensorEvent>,
    pub then: Then,
    pub emitted: Arc<AtomicU64>,
}

impl MockSensor {
    pub fn new(name: &str, events: Vec<SensorEvent>, then: Then) -> Self {
        let mut kinds: Vec<EventKind> = events.iter().map(SensorEvent::kind).collect();
        kinds.dedup();
        if kinds.is_empty() {
            kinds.push(EventKind::ProcessExit);
        }
        Self {
            name: ident(name),
            kinds,
            events,
            then,
            emitted: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl Sensor for MockSensor {
    fn name(&self) -> &Ident {
        &self.name
    }

    fn kinds(&self) -> &[EventKind] {
        &self.kinds
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        for event in self.events.drain(..) {
            ctx.seen(1);
            let open = ctx.emit(event);
            self.emitted.fetch_add(1, Ordering::Relaxed);
            if !open {
                return Ok(());
            }
        }
        match &self.then {
            Then::WaitForStop => {
                while !ctx.stop_requested() {
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(())
            }
            Then::Fail(e) => Err(e.clone()),
            Then::Panic => panic!("mock sensor bug"),
            Then::IgnoreStop(release) => {
                while !release.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(())
            }
            Then::Return => Ok(()),
        }
    }
}

/// A fresh directory under the system temp dir, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "antimalware-agent-test-{}-{label}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
