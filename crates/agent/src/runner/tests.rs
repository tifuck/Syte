use std::sync::atomic::{AtomicBool, Ordering};

use antimalware_common::Priority;

use super::*;
use crate::test_support::{MockSensor, Then, WAIT, event, ident, tag, wait_until, within};

fn start(queue: &Arc<Queue>, sensors: Vec<MockSensor>) -> SensorRunner {
    let sensors: Vec<Box<dyn Sensor>> = sensors
        .into_iter()
        .map(|s| Box::new(s) as Box<dyn Sensor>)
        .collect();
    SensorRunner::start(queue, sensors).unwrap()
}

#[test]
fn sensors_stop_cleanly_within_the_deadline() {
    let queue = Arc::new(Queue::new(64, 2));
    let runner = start(
        &queue,
        vec![
            MockSensor::new(
                "process",
                vec![event(Priority::Normal, 1)],
                Then::WaitForStop,
            ),
            MockSensor::new("file", vec![event(Priority::Normal, 2)], Then::WaitForStop),
        ],
    );
    wait_until("both events queued", || queue.len() == 2);
    let snapshot = runner.snapshot();
    assert!(snapshot.iter().all(SensorSnapshot::covers));
    let stats = runner.stats();
    let started = Instant::now();
    let hung = runner.stop(Instant::now() + WAIT);
    assert!(hung.is_empty());
    assert!(started.elapsed() < Duration::from_secs(10));
    let after = stats.snapshot();
    assert_eq!(
        after.iter().map(|s| s.state.clone()).collect::<Vec<_>>(),
        [SensorState::Stopped, SensorState::Stopped]
    );
    assert_eq!(after[0].counters.name, ident("process"));
    assert_eq!((after[0].counters.seen, after[0].counters.sent), (1, 1));
}

#[test]
fn failed_and_panicking_sensors_are_recorded_and_others_keep_running() {
    let queue = Arc::new(Queue::new(64, 3));
    let runner = start(
        &queue,
        vec![
            MockSensor::new(
                "file",
                vec![event(Priority::Normal, 1)],
                Then::Fail(SensorError::Unavailable(ident("fanotify"))),
            ),
            MockSensor::new("auth", vec![event(Priority::High, 2)], Then::Panic),
            MockSensor::new("process", vec![], Then::WaitForStop),
        ],
    );
    wait_until("the failing and the panicking sensor ended", || {
        let s = runner.snapshot();
        s[0].state != SensorState::Running && s[1].state != SensorState::Running
    });
    let snapshot = runner.snapshot();
    assert_eq!(
        snapshot[0].state,
        SensorState::Failed(SensorError::Unavailable(ident("fanotify")))
    );
    assert_eq!(
        snapshot[1].state,
        SensorState::Panicked(MessageText::from("mock sensor bug"))
    );
    assert_eq!(snapshot[1].state.to_string(), "panicked: mock sensor bug");
    assert!(!snapshot[0].covers() && !snapshot[1].covers());
    assert_eq!(snapshot[1].kinds, [EventKind::KernelBpfLoad]);
    assert!(snapshot[2].covers());

    // Their events still reach the queue, and the survivor still runs.
    let popped = Arc::clone(&queue);
    let mut got = within("their two events in the queue", move || {
        vec![tag(&popped.pop().unwrap().1), tag(&popped.pop().unwrap().1)]
    });
    got.sort();
    assert_eq!(got, [(Priority::Normal, 1), (Priority::High, 2)]);
    let stats = runner.stats();
    assert!(runner.stop(Instant::now() + WAIT).is_empty());
    let after = stats.snapshot();
    assert_eq!(after[2].state, SensorState::Stopped);
    assert!(matches!(after[0].state, SensorState::Failed(_)));
}

#[test]
fn a_sensor_that_ignores_stop_is_reported_after_the_deadline() {
    let queue = Arc::new(Queue::new(64, 2));
    let release = Arc::new(AtomicBool::new(false));
    let runner = start(
        &queue,
        vec![
            MockSensor::new("stuck", vec![], Then::IgnoreStop(Arc::clone(&release))),
            MockSensor::new("process", vec![], Then::WaitForStop),
        ],
    );
    let stats = runner.stats();
    let wait = Duration::from_millis(300);
    let started = Instant::now();
    let hung = within("the stop of a sensor that ignores it", move || {
        runner.stop(started + wait)
    });
    let took = started.elapsed();
    assert_eq!(hung, [ident("stuck")]);
    assert!(took >= wait, "{took:?}");
    assert!(took < WAIT, "{took:?}");
    let after = stats.snapshot();
    assert_eq!(after[0].state, SensorState::Hung);
    assert_eq!(after[1].state, SensorState::Stopped);
    release.store(true, Ordering::Relaxed);
}

#[test]
fn a_sensor_returning_on_its_own_is_recorded_as_stopped() {
    let queue = Arc::new(Queue::new(64, 1));
    let runner = start(&queue, vec![MockSensor::new("once", vec![], Then::Return)]);
    wait_until("the sensor stopped on its own", || {
        runner.snapshot()[0].state == SensorState::Stopped
    });
    assert!(!runner.snapshot()[0].covers());
    assert!(runner.stop(Instant::now() + WAIT).is_empty());
}

#[test]
fn evictions_are_attributed_to_the_sensor_and_folded_into_dropped() {
    let queue = Arc::new(Queue::new(2, 2));
    let lows = (0..5).map(|n| event(Priority::Low, n)).collect();
    let highs = vec![event(Priority::High, 10)];
    let a = MockSensor::new("low", lows, Then::WaitForStop);
    let emitted = Arc::clone(&a.emitted);
    let runner = start(&queue, vec![a]);
    wait_until("five events emitted", || {
        emitted.load(Ordering::Relaxed) == 5
    });
    let snapshot = runner.snapshot();
    // Five sent into a queue of two: three evicted by the tie rule.
    assert_eq!((snapshot[0].counters.sent, snapshot[0].evicted), (5, 3));
    let status = snapshot[0].status();
    assert_eq!((status.sent, status.dropped), (5, 3));
    assert!(runner.stop(Instant::now() + WAIT).is_empty());

    // A sensor whose index the queue does not know cannot start.
    let small = Arc::new(Queue::new(2, 0));
    let sensors: Vec<Box<dyn Sensor>> =
        vec![Box::new(MockSensor::new("high", highs, Then::WaitForStop))];
    assert!(SensorRunner::start(&small, sensors).is_err());
}

/// Emits as fast as the queue takes events, never sleeping, until stopped.
struct Spinning(Ident, Arc<AtomicBool>);

impl Sensor for Spinning {
    fn name(&self) -> &Ident {
        &self.0
    }

    fn kinds(&self) -> &[EventKind] {
        &[EventKind::ProcessExit]
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        self.1.store(true, Ordering::Relaxed);
        let mut n = 0;
        while !ctx.stop_requested() {
            ctx.seen(1);
            ctx.emit(event(Priority::Normal, n));
            n = n.wrapping_add(1);
        }
        Ok(())
    }
}

/// Which counter a [`OneCounter`] sensor moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Moves {
    Seen,
    Filtered,
    Sent,
    Dropped,
}

/// Spins without sleeping and moves exactly one of its counters.
struct OneCounter(Ident, Moves, Arc<AtomicBool>);

impl Sensor for OneCounter {
    fn name(&self) -> &Ident {
        &self.0
    }

    fn kinds(&self) -> &[EventKind] {
        &[EventKind::ProcessFork]
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        self.2.store(true, Ordering::Relaxed);
        let mut n = 0;
        while !ctx.stop_requested() {
            match self.1 {
                Moves::Seen => ctx.seen(1),
                Moves::Filtered => ctx.filtered(1),
                // A low event always fits (the tie rule evicts the oldest).
                Moves::Sent => {
                    ctx.emit(event(Priority::Low, n));
                }
                // The queue holds an alert and refuses every other one.
                Moves::Dropped => {
                    ctx.emit(event(Priority::Alert, n));
                }
            }
            n = n.wrapping_add(1);
        }
        Ok(())
    }
}

#[test]
fn each_event_counter_alone_shows_a_busy_sensor_alive() {
    for moves in [Moves::Seen, Moves::Filtered, Moves::Sent, Moves::Dropped] {
        let queue = Arc::new(Queue::new(1, 1));
        if moves == Moves::Dropped {
            queue.try_send(0, event(Priority::Alert, 0)).unwrap();
        }
        let running = Arc::new(AtomicBool::new(false));
        let sensors: Vec<Box<dyn Sensor>> = vec![Box::new(OneCounter(
            ident("one"),
            moves,
            Arc::clone(&running),
        ))];
        let runner = SensorRunner::start(&queue, sensors).unwrap();
        let stats = runner.stats();
        wait_until("the sensor runs", || running.load(Ordering::Relaxed));
        let sample = || {
            let mut out = Vec::new();
            stats.sample(&mut out);
            out[0].progress
        };
        let first = sample();
        assert!(matches!(first, Progress::Count(_)), "{moves:?}: {first:?}");
        wait_until(&format!("{moves:?}: progress"), || sample() != first);
        let c = runner.snapshot()[0].counters.clone();
        let moved = [c.seen > 0, c.filtered > 0, c.sent > 0, c.dropped > 0];
        let expected = [
            moves == Moves::Seen,
            moves == Moves::Filtered,
            moves == Moves::Sent,
            moves == Moves::Dropped,
        ];
        assert_eq!(moved, expected, "{moves:?}: {c:?}");
        assert!(runner.stop(Instant::now() + WAIT).is_empty());
    }
}

#[test]
fn a_busy_sensor_that_never_sleeps_progresses_through_its_counters() {
    // No consumer: the queue never blocks the sender, so the sensor thread
    // makes no voluntary context switch; only its counters move.
    let queue = Arc::new(Queue::new(64, 1));
    let running = Arc::new(AtomicBool::new(false));
    let sensors: Vec<Box<dyn Sensor>> =
        vec![Box::new(Spinning(ident("busy"), Arc::clone(&running)))];
    let runner = SensorRunner::start(&queue, sensors).unwrap();
    let stats = runner.stats();
    wait_until("the sensor runs", || running.load(Ordering::Relaxed));
    let sample = || {
        let mut out = Vec::new();
        stats.sample(&mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "sensor-busy");
        out[0].progress
    };
    let first = sample();
    assert!(matches!(first, Progress::Count(_)), "{first:?}");
    wait_until("progress of the busy sensor", || sample() != first);
    assert!(runner.stop(Instant::now() + WAIT).is_empty());
    assert_eq!(sample(), Progress::Ended);
}
