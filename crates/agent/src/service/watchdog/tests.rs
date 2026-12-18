use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;
use std::sync::mpsc::Receiver;
use std::time::Instant;

use syte_common::{
    BootId, EventKind, EventStamper, HostId, Ident, Sensor, SensorContext, SensorError,
};

use super::*;
use crate::control::Limits;
use crate::control::server::{ControlServer, StatusSource};
use crate::control::socket::ControlSocket;
use crate::control::tap::Hub;
use crate::pipeline::Pipeline;
use crate::queue::Queue;
use crate::runner::SensorRunner;
use crate::stage::CountingConsumer;
use crate::test_support::{MockSensor, TempDir, Then, WAIT, ident, wait_until, within};

fn os(s: &str) -> &OsStr {
    OsStr::new(s)
}

fn count(name: &str, n: u64) -> Watched {
    Watched::new(name, Progress::Count(n))
}

fn progress_of(watch: &dyn Watch, name: &str) -> Progress {
    let mut out = Vec::new();
    watch.sample(&mut out);
    out.into_iter()
        .find(|w| w.name == name)
        .map(|w| w.progress)
        .unwrap()
}

#[test]
fn the_interval_is_read_as_sd_watchdog_enabled_does() {
    let me = 4242;
    assert_eq!(interval(None, None, me), Ok(None));
    assert_eq!(interval(None, Some(os("1")), me), Ok(None));
    assert_eq!(
        interval(Some(os("10000000")), None, me),
        Ok(Some(Duration::from_secs(10)))
    );
    assert_eq!(
        interval(Some(os("200000")), Some(os("4242")), me),
        Ok(Some(Duration::from_millis(200)))
    );
    assert_eq!(
        interval(Some(os("1")), None, me),
        Ok(Some(Duration::from_micros(1))),
        "the smallest interval"
    );
    assert_eq!(
        interval(Some(os("200000")), Some(os("1")), me),
        Ok(None),
        "another process's watchdog"
    );
    for bad in [
        "0",
        "",
        "-1",
        "1.5",
        " 10",
        "10s",
        "18446744073709551615",
        "99999999999999999999",
    ] {
        assert!(
            matches!(
                interval(Some(os(bad)), None, me),
                Err(IntervalError::Usec(_))
            ),
            "{bad:?}"
        );
    }
    assert!(matches!(
        interval(Some(os("1000")), Some(os("x")), me),
        Err(IntervalError::Pid(_))
    ));
    let huge = interval(Some(os("18446744073709551614")), None, me).unwrap();
    assert_eq!(huge, Some(Duration::from_micros(u64::MAX - 1)));
    assert_eq!(tick(huge.unwrap()), Duration::from_micros(u64::MAX - 1) / 4);
    let err = interval(Some(os("1\n<3>x")), None, me).unwrap_err();
    assert_eq!(
        err.to_string(),
        "WATCHDOG_USEC=1\\n<3>x is not a usable interval"
    );
}

#[test]
fn the_tick_is_a_quarter_of_the_interval() {
    assert_eq!(tick(Duration::from_secs(10)), Duration::from_millis(2500));
}

#[test]
fn threads_that_all_progress_give_keep_alives() {
    let mut checker = Checker::new();
    assert!(
        checker
            .check(&[count("consumer", 0), count("control", 0)])
            .is_empty()
    );
    assert!(
        checker
            .check(&[count("consumer", 1), count("control", 7)])
            .is_empty()
    );
    assert!(
        checker
            .check(&[
                count("consumer", 2),
                count("control", 7u64.wrapping_add(u64::MAX))
            ])
            .is_empty(),
        "a wrapped count still moved"
    );
}

#[test]
fn one_stalled_thread_stops_keep_alives_until_it_moves() {
    let mut checker = Checker::new();
    checker.check(&[
        count("consumer", 5),
        count("sensor-a", 1),
        count("control", 1),
    ]);
    let stalled = checker.check(&[
        count("consumer", 5),
        count("sensor-a", 2),
        count("control", 2),
    ]);
    assert_eq!(stalled, ["consumer"]);
    let stalled = checker.check(&[
        count("consumer", 5),
        count("sensor-a", 2),
        count("control", 3),
    ]);
    assert_eq!(stalled, ["consumer", "sensor-a"]);
    assert!(
        checker
            .check(&[
                count("consumer", 6),
                count("sensor-a", 3),
                count("control", 4)
            ])
            .is_empty()
    );
}

#[test]
fn ended_unknown_and_new_threads_are_not_stalls() {
    let mut checker = Checker::new();
    checker.check(&[count("sensor-a", 1), count("sensor-b", 1)]);
    let samples = [
        Watched::new("sensor-a", Progress::Ended),
        Watched::new("sensor-b", Progress::Unknown),
        count("control", 3),
    ];
    assert!(checker.check(&samples).is_empty());
    assert!(checker.check(&samples).contains(&"control".to_owned()));
    let samples = [
        Watched::new("sensor-a", Progress::Ended),
        count("control", 4),
    ];
    assert!(checker.check(&samples).is_empty());
}

#[test]
fn heartbeats_count_and_end() {
    let beat = Heartbeat::new();
    assert_eq!(beat.progress(), Progress::Count(0));
    beat.beat();
    beat.beat();
    assert_eq!(beat.progress(), Progress::Count(2));
    beat.end();
    assert_eq!(beat.progress(), Progress::Ended);
}

#[test]
fn an_idle_consumer_beats_only_when_probed() {
    let pipeline = Pipeline::start(
        1024,
        Vec::new(),
        EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16])),
        Box::new(CountingConsumer::new()),
        Box::new(|| {}),
    )
    .unwrap();
    let stats = pipeline.stats();
    // Wait until the consumer is blocked in its condition variable.
    thread::sleep(Duration::from_millis(50));
    let before = progress_of(&stats, "consumer");
    thread::sleep(Duration::from_millis(50));
    assert_eq!(
        progress_of(&stats, "consumer"),
        before,
        "idle: no CPU, no beat"
    );
    stats.poke();
    wait_until("a beat of the poked consumer", || {
        progress_of(&stats, "consumer") != before
    });
    let mut checker = Checker::new();
    for _ in 0..3 {
        let mut samples = Vec::new();
        stats.sample(&mut samples);
        assert!(checker.check(&samples).is_empty(), "{samples:?}");
        stats.poke();
        thread::sleep(Duration::from_millis(20));
    }
    assert!(pipeline.shutdown(Instant::now() + WAIT).is_clean());
    assert_eq!(progress_of(&stats, "consumer"), Progress::Ended);
}

/// A sensor that blocks on a channel without a timeout: the hang the
/// watchdog must see.
struct Blocked {
    name: Ident,
    release: Mutex<Receiver<()>>,
    blocked: Arc<AtomicBool>,
}

impl Sensor for Blocked {
    fn name(&self) -> &Ident {
        &self.name
    }

    fn kinds(&self) -> &[EventKind] {
        &[EventKind::FileCreate]
    }

    fn run(&mut self, _ctx: SensorContext<'_>) -> Result<(), SensorError> {
        self.blocked.store(true, Ordering::Relaxed);
        let _ = self.release.lock().unwrap().recv();
        Ok(())
    }
}

#[test]
fn sensors_progress_by_their_waits_unless_blocked_or_ended() {
    let queue = Arc::new(Queue::new(64, 3));
    let (release, rx) = mpsc::channel();
    let blocked = Arc::new(AtomicBool::new(false));
    let sensors: Vec<Box<dyn Sensor>> = vec![
        Box::new(MockSensor::new("polling", vec![], Then::WaitForStop)),
        Box::new(Blocked {
            name: ident("blocked"),
            release: Mutex::new(rx),
            blocked: Arc::clone(&blocked),
        }),
        Box::new(MockSensor::new(
            "failed",
            vec![],
            Then::Fail(SensorError::Unavailable(ident("fanotify"))),
        )),
    ];
    let runner = SensorRunner::start(&queue, sensors).unwrap();
    let stats = runner.stats();
    wait_until("the blocked sensor blocks", || {
        blocked.load(Ordering::Relaxed)
    });
    wait_until("the failed sensor ended", || {
        let mut out = Vec::new();
        stats.sample(&mut out);
        out[2].progress == Progress::Ended
    });
    thread::sleep(Duration::from_millis(50));
    let mut checker = Checker::new();
    let mut first = Vec::new();
    stats.sample(&mut first);
    assert!(matches!(first[0].progress, Progress::Count(_)), "{first:?}");
    assert!(matches!(first[1].progress, Progress::Count(_)), "{first:?}");
    checker.check(&first);
    thread::sleep(Duration::from_millis(100));
    let mut second = Vec::new();
    stats.sample(&mut second);
    assert_eq!(
        second.iter().map(|w| w.name.as_str()).collect::<Vec<_>>(),
        ["sensor-polling", "sensor-blocked", "sensor-failed"]
    );
    assert_eq!(checker.check(&second), ["sensor-blocked"]);
    drop(release);
    assert!(runner.stop(Instant::now() + WAIT).is_empty());
}

#[test]
fn thread_ids_and_switch_counts_come_from_procfs() {
    let tid = current_tid().unwrap();
    assert_eq!(
        tid == std::process::id(),
        thread::current().name() == Some("main")
    );
    let before = voluntary_switches(tid).unwrap();
    thread::sleep(Duration::from_millis(5));
    assert!(voluntary_switches(tid).unwrap() > before);
    assert_eq!(voluntary_switches(u32::MAX), None);
}

#[test]
fn the_control_thread_beats_when_poked() {
    let dir = TempDir::new("watchdog-control");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let euid = rustix::process::geteuid().as_raw();
    let socket = ControlSocket::bind(&dir.path().join("ctl.sock"), euid, None).unwrap();
    let pipeline = Pipeline::start(
        1024,
        Vec::new(),
        EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16])),
        Box::new(CountingConsumer::new()),
        Box::new(|| {}),
    )
    .unwrap();
    let status = StatusSource {
        stats: pipeline.stats(),
        host_id: HostId::from_bytes([2; 16]),
        boot_id: BootId::from_bytes([1; 16]),
        started: Instant::now(),
        config: std::sync::Arc::new(crate::reload::ConfigState::new(
            syte_common::Config::default(),
            syte_trusted_files::config_file::Origin::File,
            crate::rules::Rules::empty(),
        )),
        alerts: None,
        capabilities: Vec::new(),
        observer: None,
        policy: None,
        scanner: None,
    };
    let hub = Arc::new(Hub::new(1 << 20, 1 << 22).unwrap());
    let server = ControlServer::start(socket, hub, None, status, Limits::default(), euid).unwrap();
    let watch = server.watch();
    thread::sleep(Duration::from_millis(50));
    let before = progress_of(&watch, "control");
    thread::sleep(Duration::from_millis(50));
    assert_eq!(progress_of(&watch, "control"), before, "idle in poll");
    watch.poke();
    wait_until("a beat of the poked control thread", || {
        progress_of(&watch, "control") != before
    });
    assert!(server.shutdown(Instant::now() + WAIT));
    assert_eq!(progress_of(&watch, "control"), Progress::Ended);
    assert!(pipeline.shutdown(Instant::now() + WAIT).is_clean());
}

/// A watched thread the test can stall: the poke beats unless stalled.
struct Fake {
    beat: Arc<Heartbeat>,
    stalled: Arc<AtomicBool>,
}

impl Watch for Fake {
    fn poke(&self) {
        if !self.stalled.load(Ordering::Relaxed) {
            self.beat.beat();
        }
    }

    fn sample(&self, out: &mut Vec<Watched>) {
        out.push(Watched::new("fake", self.beat.progress()));
    }
}

#[test]
fn the_first_keep_alive_is_at_once_and_the_next_after_a_tick() {
    let dir = TempDir::new("watchdog-first");
    let path = dir.path().join("notify.sock");
    let socket = UnixDatagram::bind(&path).unwrap();
    let notifier = Arc::new(Notifier::new(Some(path.as_os_str())));
    let fake = Fake {
        beat: Arc::new(Heartbeat::new()),
        stalled: Arc::new(AtomicBool::new(false)),
    };
    // A 40 s interval: a tick of 10 s.
    let started = Instant::now();
    let watchdog =
        Watchdog::start(notifier, Duration::from_secs(40), vec![Box::new(fake)]).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(
        next(&socket).as_deref(),
        Some("WATCHDOG=1"),
        "the first keep-alive within {WAIT:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5), "at once");
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    assert_eq!(next(&socket), None, "not before the tick");
    let stopping = Instant::now();
    within("the watchdog thread stops", move || watchdog.stop());
    assert!(
        stopping.elapsed() < Duration::from_secs(5),
        "a stop does not wait for the tick"
    );
}

fn drain(socket: &UnixDatagram) -> usize {
    socket.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 64];
    let mut n = 0;
    let deadline = Instant::now() + WAIT;
    while socket.recv(&mut buf).is_ok() {
        n += 1;
        assert!(
            Instant::now() < deadline,
            "datagrams still arriving after {WAIT:?}: {n}"
        );
    }
    socket.set_nonblocking(false).unwrap();
    n
}

fn next(socket: &UnixDatagram) -> Option<String> {
    let mut buf = [0u8; 64];
    let n = socket.recv(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

#[test]
fn the_watchdog_thread_sends_keep_alives_only_while_threads_progress() {
    let dir = TempDir::new("watchdog-thread");
    let path = dir.path().join("notify.sock");
    let socket = UnixDatagram::bind(&path).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let notifier = Arc::new(Notifier::new(Some(path.as_os_str())));
    let stalled = Arc::new(AtomicBool::new(false));
    let fake = Fake {
        beat: Arc::new(Heartbeat::new()),
        stalled: Arc::clone(&stalled),
    };
    let interval = Duration::from_millis(200);
    let watchdog = Watchdog::start(notifier, interval, vec![Box::new(fake)]).unwrap();
    for n in 0..3 {
        assert_eq!(
            next(&socket).as_deref(),
            Some("WATCHDOG=1"),
            "keep-alive {n} within {WAIT:?}"
        );
    }

    stalled.store(true, Ordering::Relaxed);
    // At most two keep-alives are in flight when the stall starts.
    thread::sleep(tick(interval) * 3);
    drain(&socket);
    socket.set_read_timeout(Some(tick(interval) * 6)).unwrap();
    assert_eq!(next(&socket), None, "no keep-alive while stalled");

    stalled.store(false, Ordering::Relaxed);
    socket.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(next(&socket).as_deref(), Some("WATCHDOG=1"), "resumed");

    let started = Instant::now();
    within("the watchdog thread stops", move || watchdog.stop());
    assert!(started.elapsed() < WAIT);
    drain(&socket);
    socket.set_read_timeout(Some(tick(interval) * 3)).unwrap();
    assert_eq!(next(&socket), None, "nothing after stop");
}
