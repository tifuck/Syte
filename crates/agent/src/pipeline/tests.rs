use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;

use antimalware_common::{BootId, Event, HostId, Priority};

use super::*;
use crate::stage::CountingConsumer;
use crate::test_support::{MockSensor, Then, WAIT, event, recv_within, wait_until};

const BOOT: BootId = BootId::from_bytes([7; 16]);
const HOST: HostId = HostId::from_bytes([9; 16]);

fn boxed(sensors: Vec<MockSensor>) -> Vec<Box<dyn Sensor>> {
    sensors
        .into_iter()
        .map(|s| Box::new(s) as Box<dyn Sensor>)
        .collect()
}

fn no_failure() -> Box<dyn FnOnce() + Send> {
    Box::new(|| panic!("the consumer must not fail"))
}

#[test]
fn events_are_stamped_in_consumer_order_with_both_ids() {
    let (tx, rx) = mpsc::channel::<Event>();
    let tx = Mutex::new(tx);
    let sensors = boxed(vec![
        MockSensor::new(
            "process",
            (0..50).map(|n| event(Priority::Normal, n)).collect(),
            Then::WaitForStop,
        ),
        MockSensor::new(
            "kernel",
            (100..150).map(|n| event(Priority::High, n)).collect(),
            Then::WaitForStop,
        ),
    ]);
    let pipeline = Pipeline::start(
        1024,
        sensors,
        EventStamper::new(BOOT, HOST),
        Box::new(move |e: Event| tx.lock().unwrap().send(e).unwrap()),
        no_failure(),
    )
    .unwrap();
    let events: Vec<Event> = (0..100)
        .map(|n| recv_within(&rx, &format!("consumed event {n}")))
        .collect();
    let ids: Vec<u64> = events.iter().map(|e| e.event_id.get()).collect();
    assert_eq!(ids, (0..100).collect::<Vec<_>>());
    assert!(
        events
            .iter()
            .all(|e| e.boot_id == BOOT && e.host_id == HOST)
    );
    // Each sensor's own order survives.
    let process: Vec<u64> = events
        .iter()
        .filter(|e| e.kind().priority() == Priority::Normal)
        .map(|e| e.ts_mono_ns.as_nanos())
        .collect();
    assert_eq!(process, (0..50).collect::<Vec<_>>());

    let report = pipeline.shutdown(Instant::now() + WAIT);
    assert!(report.is_clean(), "{report:?}");
    let statuses = report.snapshot.sensor_statuses();
    assert_eq!(statuses.iter().map(|s| s.sent).sum::<u64>(), 100);
    assert_eq!(report.snapshot.queue.consumed, 100);
    let names: Vec<String> = report
        .snapshot
        .counters()
        .iter()
        .map(|c| c.name.to_string())
        .collect();
    assert!(names.contains(&"queue.evicted".to_owned()));
    assert!(names.contains(&"consumer.unstamped".to_owned()));
}

#[test]
fn shutdown_drains_what_is_queued() {
    let consumer = CountingConsumer::new();
    let slow = {
        let mut consumer = consumer.clone();
        move |e: Event| {
            thread::sleep(Duration::from_millis(1));
            crate::stage::Consumer::consume(&mut consumer, e);
        }
    };
    let sensor = MockSensor::new(
        "process",
        (0..200).map(|n| event(Priority::Normal, n)).collect(),
        Then::WaitForStop,
    );
    let emitted = Arc::clone(&sensor.emitted);
    let pipeline = Pipeline::start(
        1024,
        boxed(vec![sensor]),
        EventStamper::new(BOOT, HOST),
        Box::new(slow),
        no_failure(),
    )
    .unwrap();
    wait_until("200 events emitted", || {
        emitted.load(std::sync::atomic::Ordering::Relaxed) == 200
    });
    let report = pipeline.shutdown(Instant::now() + WAIT);
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(consumer.count(), 200);
    assert_eq!(report.snapshot.queue.length, 0);
}

#[test]
fn a_panicking_consumer_is_reported_and_never_blocks_sensors() {
    let (failed_tx, failed) = mpsc::channel();
    let sensor = MockSensor::new(
        "process",
        (0..5000).map(|n| event(Priority::Normal, n)).collect(),
        Then::WaitForStop,
    );
    let emitted = Arc::clone(&sensor.emitted);
    let pipeline = Pipeline::start(
        1024,
        boxed(vec![sensor]),
        EventStamper::new(BOOT, HOST),
        Box::new(|_: Event| panic!("consumer bug")),
        Box::new(move || failed_tx.send(()).unwrap()),
    )
    .unwrap();
    recv_within(&failed, "the consumer's failure");
    wait_until("5000 events emitted", || {
        emitted.load(std::sync::atomic::Ordering::Relaxed) == 5000
    });
    let stats = pipeline.stats();
    let queue = stats.snapshot().queue;
    assert_eq!(queue.consumed, 1, "the consumer died on its first event");
    assert_eq!(
        queue.accepted,
        queue.consumed + queue.evicted + queue.length as u64
    );
    assert!(queue.length <= 1024);
    let report = pipeline.shutdown(Instant::now() + WAIT);
    assert!(report.consumer_failed && !report.is_clean());
    assert!(report.hung_sensors.is_empty());
    let failed_counter = report
        .snapshot
        .counters()
        .into_iter()
        .find(|c| c.name.as_str() == "consumer.failed")
        .unwrap();
    assert_eq!(failed_counter.value, 1);
}

#[test]
fn an_idle_pipeline_with_no_sensors_stops_cleanly() {
    let pipeline = Pipeline::start(
        1024,
        Vec::new(),
        EventStamper::new(BOOT, HOST),
        Box::new(CountingConsumer::new()),
        no_failure(),
    )
    .unwrap();
    let started = Instant::now();
    let report = pipeline.shutdown(Instant::now() + SHUTDOWN_DEADLINE);
    assert!(report.is_clean());
    assert!(started.elapsed() < SHUTDOWN_DEADLINE);
    assert!(report.snapshot.sensors.is_empty());
}

#[test]
fn the_byte_budget_reaches_the_queue() {
    let start = |budget: Option<usize>| {
        let (stamper, consumer) = (EventStamper::new(BOOT, HOST), CountingConsumer::new());
        match budget {
            Some(budget) => Pipeline::start_with_budget(
                2048,
                budget,
                Vec::new(),
                stamper,
                Box::new(consumer),
                no_failure(),
            ),
            None => Pipeline::start(2048, Vec::new(), stamper, Box::new(consumer), no_failure()),
        }
        .unwrap()
    };
    for (budget, expected) in [(Some(5 << 20), 5 << 20), (None, 24 << 20)] {
        let pipeline = start(budget);
        let queue = pipeline.stats().snapshot().queue;
        assert_eq!((queue.capacity, queue.budget), (2048, expected));
        let counters = pipeline.stats().snapshot().counters();
        let budget = counters
            .iter()
            .find(|c| c.name.as_str() == "queue.bytes_budget")
            .unwrap();
        assert_eq!(budget.value, to_u64(expected));
        assert!(pipeline.shutdown(Instant::now() + WAIT).is_clean());
    }
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap()
}
