//! Test helpers shared by the module tests: events of each priority, mock
//! sensors and temporary directories.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use std::thread::{self, JoinHandle};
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

/// How long a test waits for something a healthy agent does at once: a
/// state, a message, a thread to finish. It takes milliseconds, also with
/// eight copies of the suites running at once; 10 s is far above that and
/// well below the 30 s a mutation run gives a whole test run, so wrong
/// code fails a test with a message instead of hanging it.
pub const WAIT: Duration = Duration::from_secs(10);

/// Polls `done` until it holds; panics naming `what` after [`WAIT`]. For
/// states only observable through snapshots; the outcome does not depend
/// on timing.
pub fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < deadline, "{what}: not within {WAIT:?}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// The next message on `rx`; panics naming `what` after [`WAIT`] or if
/// every sender is gone.
pub fn recv_within<T>(rx: &Receiver<T>, what: &str) -> T {
    rx.recv_timeout(WAIT)
        .unwrap_or_else(|e| panic!("{what}: nothing received within {WAIT:?} ({e})"))
}

/// Joins `thread`, passing on its panic; panics naming `what` if it has
/// not finished after [`WAIT`] (the thread is left running).
pub fn join_within<T>(handle: JoinHandle<T>, what: &str) -> T {
    let deadline = Instant::now() + WAIT;
    while !handle.is_finished() {
        assert!(
            Instant::now() < deadline,
            "{what}: not finished within {WAIT:?}"
        );
        thread::sleep(Duration::from_millis(1));
    }
    handle
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Runs `f` on its own thread and returns its result, passing on its
/// panic; panics naming `what` if it has not returned after [`WAIT`]. For
/// code under test that would otherwise block or loop forever in the test
/// thread when it is wrong.
pub fn within<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    join_within(thread::spawn(f), what)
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

/// A proc root spanning three seed batches. Each pid starts at tick 1;
/// pid 1 is a zombie. Only stat is mandatory.
pub fn seed_fixture() -> TempDir {
    let tmp = TempDir::new("seed");
    for pid in 1..=40 {
        let dir = tmp.path().join(pid.to_string());
        let state = if pid == 1 { 'Z' } else { 'S' };
        std::fs::create_dir(&dir).unwrap();
        let stat = format!("{pid} (unit) {state} {}1\n", "0 ".repeat(18));
        std::fs::write(dir.join("stat"), stat).unwrap();
    }
    tmp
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
