use std::sync::Barrier;
use std::sync::mpsc;
use std::thread;

use antimalware_common::{
    PathText, ProcessKey, ProcessRef, ProcessSnapshot, SensorContext, SensorCounters, StopSignal,
};

use super::*;
use crate::test_support::{event, tag};

const L: Priority = Priority::Low;
const N: Priority = Priority::Normal;
const H: Priority = Priority::High;
const A: Priority = Priority::Alert;

fn queue(capacity: usize) -> Queue {
    Queue::new(capacity, 2)
}

fn send(q: &Queue, priority: Priority, n: u32) -> Result<(), SendError> {
    q.try_send(0, event(priority, n))
}

/// The size estimate of an event made by [`event`].
fn size(priority: Priority) -> u64 {
    to_u64(event(priority, 0).size_estimate())
}

/// An event of `priority` carrying `n` whose process snapshot holds a
/// path of `pad` bytes (at most 4096), so its size grows by `pad`.
fn padded(priority: Priority, n: u32, pad: usize) -> SensorEvent {
    let snapshot = ProcessSnapshot {
        exe: Some(PathText::from_bytes(&vec![b'p'; pad])),
        ..ProcessSnapshot::default()
    };
    SensorEvent {
        proc: Some(ProcessRef::with_snapshot(
            ProcessKey::new(1, 1),
            Arc::new(snapshot),
        )),
        ..event(priority, n)
    }
}

/// The size estimate of a [`padded`] event.
fn padded_size(priority: Priority, pad: usize) -> usize {
    padded(priority, 0, pad).size_estimate()
}

/// Pops everything queued, as (priority, number).
fn drain(q: &Queue) -> Vec<(Priority, u32)> {
    let mut out = Vec::new();
    while !q.is_empty() {
        let (_, e) = q.pop().unwrap();
        out.push(tag(&e));
    }
    out
}

#[test]
fn one_class_is_fifo() {
    let q = queue(16);
    for n in 0..10 {
        send(&q, N, n).unwrap();
    }
    let got: Vec<u32> = drain(&q).into_iter().map(|(_, n)| n).collect();
    assert_eq!(got, (0..10).collect::<Vec<_>>());
}

#[test]
fn events_leave_in_arrival_order_across_classes() {
    let q = queue(16);
    for (n, p) in [L, N, H, A, L, H, N].into_iter().enumerate() {
        send(&q, p, u32::try_from(n).unwrap()).unwrap();
    }
    assert_eq!(
        drain(&q),
        [(L, 0), (N, 1), (H, 2), (A, 3), (L, 4), (H, 5), (N, 6)]
    );
}

#[test]
fn a_full_queue_evicts_the_oldest_of_the_lowest_class() {
    let q = queue(4);
    q.try_send(0, event(N, 0)).unwrap();
    q.try_send(1, event(L, 1)).unwrap();
    q.try_send(1, event(L, 2)).unwrap();
    q.try_send(0, event(H, 3)).unwrap();
    // Normal arrives: the oldest low event (1) goes.
    send(&q, N, 4).unwrap();
    // High arrives: the next low event (2) goes.
    send(&q, H, 5).unwrap();
    // Normal arrives, normal is the lowest present: tie rule, 0 goes.
    send(&q, N, 6).unwrap();
    let snap = q.snapshot();
    assert_eq!((snap.evicted, snap.refused, snap.length), (3, 0, 4));
    assert_eq!(snap.evicted_by_source, [1, 2]);
    assert_eq!(drain(&q), [(H, 3), (N, 4), (H, 5), (N, 6)]);
}

#[test]
fn the_tie_rule_keeps_the_newest_of_one_class() {
    let q = queue(3);
    for n in 0..3 {
        send(&q, L, n).unwrap();
    }
    send(&q, L, 3).unwrap();
    send(&q, L, 4).unwrap();
    assert_eq!(drain(&q), [(L, 2), (L, 3), (L, 4)]);
    assert_eq!(q.snapshot().evicted, 2);
}

#[test]
fn an_event_below_everything_queued_is_refused() {
    let q = queue(2);
    send(&q, N, 0).unwrap();
    send(&q, H, 1).unwrap();
    assert_eq!(send(&q, L, 2), Err(SendError::Full));
    let snap = q.snapshot();
    assert_eq!((snap.refused, snap.evicted, snap.accepted), (1, 0, 2));
    assert_eq!(drain(&q), [(N, 0), (H, 1)]);
}

#[test]
fn alerts_are_never_evicted() {
    let q = queue(3);
    for n in 0..3 {
        send(&q, A, n).unwrap();
    }
    for p in [L, N, H, A] {
        assert_eq!(send(&q, p, 9), Err(SendError::Full), "{p:?}");
    }
    assert_eq!(q.snapshot().refused, 4);
    assert_eq!(drain(&q), [(A, 0), (A, 1), (A, 2)]);

    // With one low event among alerts, an alert evicts it; then a high
    // event finds only alerts and is refused.
    send(&q, A, 10).unwrap();
    send(&q, L, 11).unwrap();
    send(&q, A, 12).unwrap();
    send(&q, A, 13).unwrap();
    assert_eq!(send(&q, H, 14), Err(SendError::Full));
    assert_eq!(drain(&q), [(A, 10), (A, 12), (A, 13)]);
}

#[test]
fn counters_follow_every_operation() {
    let q = queue(3);
    assert_eq!(q.snapshot().high_water, 0);
    send(&q, L, 0).unwrap();
    send(&q, L, 1).unwrap();
    q.pop().unwrap();
    send(&q, N, 2).unwrap();
    send(&q, N, 3).unwrap();
    send(&q, N, 4).unwrap(); // evicts L1
    assert_eq!(send(&q, L, 5), Err(SendError::Full));
    let snap = q.snapshot();
    assert_eq!(
        (
            snap.accepted,
            snap.refused,
            snap.evicted,
            snap.consumed,
            snap.length,
            snap.high_water,
            snap.capacity
        ),
        (5, 1, 1, 1, 3, 3, 3)
    );
    assert!(snap.losing);
    assert_eq!(snap.accepted, snap.consumed + snap.evicted + 3);
    let (sl, sn) = (size(L), size(N));
    let names: Vec<(String, u64)> = snap
        .counters()
        .into_iter()
        .map(|c| (c.name.to_string(), c.value))
        .collect();
    assert_eq!(
        names,
        [
            ("queue.capacity".to_owned(), 3),
            ("queue.length".to_owned(), 3),
            ("queue.high_water".to_owned(), 3),
            ("queue.accepted".to_owned(), 5),
            ("queue.refused".to_owned(), 1),
            ("queue.evicted".to_owned(), 1),
            ("queue.consumed".to_owned(), 1),
            ("queue.losing".to_owned(), 1),
            ("queue.bytes_budget".to_owned(), 24 << 20),
            ("queue.bytes".to_owned(), 3 * sn),
            (
                "queue.bytes_high_water".to_owned(),
                (sl + 2 * sn).max(3 * sn)
            ),
            ("queue.bytes_accepted".to_owned(), 2 * sl + 3 * sn),
            ("queue.bytes_evicted".to_owned(), sl),
            ("queue.bytes_consumed".to_owned(), sl),
            ("queue.bytes_full".to_owned(), 0),
        ]
    );
    assert_eq!(
        snap.bytes_accepted,
        snap.bytes_consumed + snap.bytes_evicted + to_u64(snap.bytes)
    );
}

#[test]
fn a_queue_without_losses_is_not_losing_and_warnings_are_rate_limited() {
    let q = queue(4);
    send(&q, L, 0).unwrap();
    assert!(!q.snapshot().losing);
    let health = Health::new();
    assert!(!health.losing());
    assert_eq!(health.loss(|| 1), Some(1));
    assert!(health.losing());
    assert_eq!(health.loss(|| 2), None);
    assert_eq!(health.loss(|| 3), None);
}

#[test]
fn a_closed_queue_refuses_and_drains() {
    let q = queue(4);
    send(&q, N, 0).unwrap();
    send(&q, N, 1).unwrap();
    q.close();
    q.close();
    assert_eq!(send(&q, A, 2), Err(SendError::Closed));
    assert_eq!(tag(&q.pop().unwrap().1), (N, 0));
    assert_eq!(tag(&q.pop().unwrap().1), (N, 1));
    assert!(q.pop().is_none());
    assert!(q.pop().is_none());
    assert_eq!(q.snapshot().refused, 0, "a closed send is no loss");
}

#[test]
fn close_and_send_wake_a_waiting_consumer() {
    let q = Arc::new(queue(4));
    let (tx, rx) = mpsc::channel();
    let consumer = {
        let q = Arc::clone(&q);
        thread::spawn(move || {
            while let Some((source, e)) = q.pop() {
                tx.send((source, tag(&e))).unwrap();
            }
        })
    };
    q.try_send(1, event(H, 7)).unwrap();
    assert_eq!(rx.recv_timeout(Duration::from_secs(30)), Ok((1, (H, 7))));
    q.close();
    // The consumer returns from pop and drops its sender.
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(30)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    consumer.join().unwrap();
}

#[test]
fn sinks_exist_only_for_known_sources() {
    let q = Arc::new(Queue::new(8, 2));
    assert!(q.sink(1).is_some());
    assert!(q.sink(2).is_none());
    assert_eq!(Queue::new(0, 0).capacity(), 1);
}

/// A queue for 100 events and `budget` bytes, from two sensors.
fn bytes_queue(budget: usize) -> Queue {
    Queue::with_budget(100, budget, 2)
}

/// Checks that every accepted event and byte is consumed, evicted or
/// queued.
fn assert_conserved(q: &Queue) {
    let s = q.snapshot();
    assert_eq!(s.accepted, s.consumed + s.evicted + to_u64(s.length));
    assert_eq!(
        s.bytes_accepted,
        s.bytes_consumed + s.bytes_evicted + to_u64(s.bytes)
    );
}

#[test]
fn the_budget_has_a_default_and_a_floor() {
    assert_eq!(default_budget(), 24 << 20);
    assert_eq!(Queue::new(8, 0).budget(), 24 << 20);
    assert_eq!(Queue::with_budget(8, 5000, 0).budget(), 5000);
    assert_eq!(Queue::with_budget(8, 0, 0).budget(), 1);
    let q = Arc::new(Queue::with_budget(0, 5000, 3));
    assert_eq!(q.capacity(), 1);
    assert!(q.sink(2).is_some() && q.sink(3).is_none());
    assert_eq!(q.snapshot().budget, 5000);
}

#[test]
fn an_event_that_fits_exactly_is_accepted_and_one_byte_more_is_not() {
    let s = padded_size(L, 100);
    assert_eq!(padded_size(L, 101), s + 1);
    let q = bytes_queue(2 * s + 1);
    q.try_send(0, padded(L, 0, 100)).unwrap();
    q.try_send(1, padded(L, 1, 101)).unwrap();
    let snap = q.snapshot();
    assert_eq!(
        (
            snap.bytes,
            snap.evicted,
            snap.bytes_full,
            snap.bytes_high_water
        ),
        (2 * s + 1, 0, 0, 2 * s + 1)
    );

    // One byte short: the tie rule evicts the oldest of the class.
    let q = bytes_queue(2 * s);
    q.try_send(0, padded(L, 0, 100)).unwrap();
    q.try_send(1, padded(L, 1, 101)).unwrap();
    let snap = q.snapshot();
    assert_eq!(
        (snap.bytes, snap.length, snap.evicted, snap.refused),
        (s + 1, 1, 1, 0)
    );
    assert_eq!((snap.bytes_full, snap.bytes_evicted), (1, to_u64(s)));
    assert_eq!(snap.evicted_by_source, [1, 0]);
    assert_eq!(drain(&q), [(L, 1)]);
    assert_eq!(q.snapshot().bytes, 0);
    assert_conserved(&q);
}

#[test]
fn an_event_larger_than_the_budget_is_refused_and_evicts_nothing() {
    let budget = padded_size(H, 4000);
    let q = bytes_queue(budget);
    q.try_send(0, padded(H, 9, 4000)).unwrap();
    assert_eq!(drain(&q), [(H, 9)], "the whole budget on an empty queue");
    q.try_send(0, padded(L, 0, 0)).unwrap();
    q.try_send(1, padded(L, 1, 0)).unwrap();
    assert_eq!(q.try_send(0, padded(H, 2, 4001)), Err(SendError::Full));
    let snap = q.snapshot();
    assert_eq!(
        (snap.refused, snap.evicted, snap.bytes_full, snap.length),
        (1, 0, 1, 2)
    );
    assert!(snap.losing);
    assert_eq!(drain(&q), [(L, 0), (L, 1)]);
    assert_conserved(&q);
}

#[test]
fn eviction_for_bytes_takes_as_many_events_as_needed() {
    let small = padded_size(L, 0);
    let big = padded_size(N, 2000);
    let k = big.div_ceil(small);
    assert!((2..6).contains(&k), "{k}");
    let q = bytes_queue(6 * small);
    for n in 0..6_u32 {
        q.try_send(usize::try_from(n % 2).unwrap(), padded(L, n, 0))
            .unwrap();
    }
    q.try_send(0, padded(N, 6, 2000)).unwrap();
    let snap = q.snapshot();
    assert_eq!(
        (snap.evicted, snap.refused, snap.bytes_full),
        (to_u64(k), 0, 1)
    );
    assert_eq!(
        snap.evicted_by_source,
        [to_u64(k.div_ceil(2)), to_u64(k / 2)]
    );
    assert_eq!(snap.bytes_evicted, to_u64(k * small));
    assert_eq!(snap.bytes, (6 - k) * small + big);
    let left: Vec<_> = (u32::try_from(k).unwrap()..6).map(|n| (L, n)).collect();
    assert_eq!(drain(&q), [left, vec![(N, 6)]].concat());
    assert_conserved(&q);
}

#[test]
fn eviction_for_bytes_keeps_the_policy_and_arrival_order() {
    let small = padded_size(L, 0);
    assert_eq!(padded_size(H, 0), small);
    assert_eq!(padded_size(N, 1), small + 1);
    let q = bytes_queue(3 * small);
    q.try_send(0, padded(L, 0, 0)).unwrap();
    q.try_send(1, padded(H, 1, 0)).unwrap();
    q.try_send(1, padded(L, 2, 0)).unwrap();
    // Needs two events' room: both low events go, the high one stays.
    q.try_send(0, padded(N, 3, 1)).unwrap();
    let snap = q.snapshot();
    assert_eq!(
        (snap.evicted, snap.evicted_by_source.clone()),
        (2, vec![1, 1])
    );
    assert_eq!(drain(&q), [(H, 1), (N, 3)]);

    // Room only by evicting the high event too: refused, nothing evicted.
    let q = bytes_queue(2 * small);
    q.try_send(0, padded(L, 0, 0)).unwrap();
    q.try_send(0, padded(H, 1, 0)).unwrap();
    assert_eq!(q.try_send(0, padded(N, 2, 1)), Err(SendError::Full));
    let snap = q.snapshot();
    assert_eq!((snap.evicted, snap.refused, snap.bytes_full), (0, 1, 1));
    assert_eq!(drain(&q), [(L, 0), (H, 1)]);
    assert_conserved(&q);
}

#[test]
fn alerts_are_never_evicted_for_bytes() {
    let small = padded_size(L, 0);
    let alert = padded_size(A, 0);
    assert!(small < alert);
    let q = bytes_queue(3 * alert);
    for n in 0..3 {
        q.try_send(0, padded(A, n, 0)).unwrap();
    }
    assert_eq!(q.try_send(0, padded(A, 3, 0)), Err(SendError::Full));
    assert_eq!(q.try_send(0, padded(H, 4, 0)), Err(SendError::Full));
    let snap = q.snapshot();
    assert_eq!((snap.refused, snap.evicted, snap.bytes_full), (2, 0, 2));
    assert_eq!(drain(&q), [(A, 0), (A, 1), (A, 2)]);

    // A low event among alerts makes room for another alert.
    q.try_send(1, padded(L, 10, 0)).unwrap();
    q.try_send(0, padded(A, 11, 0)).unwrap();
    q.try_send(0, padded(A, 12, 0)).unwrap();
    q.try_send(0, padded(A, 13, 0)).unwrap();
    assert_eq!(q.snapshot().evicted_by_source, [0, 1]);
    assert_eq!(drain(&q), [(A, 11), (A, 12), (A, 13)]);
    assert_conserved(&q);
}

#[test]
fn both_bounds_hold_and_either_can_bind_first() {
    // Small events: the count bound binds.
    let q = Queue::with_budget(3, 1 << 20, 2);
    for n in 0..4 {
        send(&q, L, n).unwrap();
    }
    let snap = q.snapshot();
    assert_eq!((snap.length, snap.evicted, snap.bytes_full), (3, 1, 0));
    assert_eq!(snap.bytes, 3 * event(L, 0).size_estimate());

    // Large events: the byte bound binds.
    let big = padded_size(N, 4000);
    let q = Queue::with_budget(100, 2 * big, 2);
    for n in 0..3 {
        q.try_send(0, padded(N, n, 4000)).unwrap();
    }
    let snap = q.snapshot();
    assert_eq!((snap.length, snap.evicted, snap.bytes_full), (2, 1, 1));
    assert_eq!(snap.bytes, 2 * big);
    assert_eq!(drain(&q), [(N, 1), (N, 2)]);
    assert_eq!(q.snapshot().bytes, 0);
    assert_conserved(&q);
}

#[test]
fn ring_storage_stays_near_the_capacity_after_bursts() {
    for capacity in [1024, 10_000] {
        let q = Queue::with_budget(capacity, 1 << 30, 2);
        // Each class in turn fills the queue and evicts the one before.
        for p in [L, N, H, A] {
            for n in 0..u32::try_from(capacity).unwrap() {
                send(&q, p, n).unwrap();
            }
        }
        let snap = q.snapshot();
        assert_eq!(
            (snap.length, snap.evicted),
            (capacity, 3 * to_u64(capacity))
        );
        let slot_bytes = q.slots() * size_of::<Box<Entry>>();
        assert!(
            slot_bytes <= CLASSES * 2 * capacity * size_of::<usize>(),
            "{capacity}: {slot_bytes}"
        );
        if capacity > SHRINK_ABOVE {
            // Emptied rings gave their slots back.
            assert!(
                q.slots() <= 3 * SHRINK_ABOVE + 2 * capacity,
                "{}",
                q.slots()
            );
        }
        drain(&q);
        assert!(q.slots() <= CLASSES * SHRINK_ABOVE.max(2 * capacity));
    }
}

/// A queued event in the model: priority, number, source and size.
type Item = (Priority, u32, usize, usize);

/// The drop policy written as plainly as possible, for comparison.
struct Model {
    capacity: usize,
    budget: usize,
    items: Vec<Item>,
    evicted: [u64; 2],
}

impl Model {
    fn fits(&self, items: &[Item], size: usize) -> bool {
        items.len() < self.capacity
            && items.iter().map(|i| i.3).sum::<usize>() + size <= self.budget
    }

    fn send(&mut self, p: Priority, n: u32, source: usize, size: usize) -> Result<(), SendError> {
        if !self.fits(&self.items, size) {
            let allowed = |q: Priority| q < p || (q == p && p != A);
            let kept: Vec<Item> = self
                .items
                .iter()
                .filter(|i| !allowed(i.0))
                .copied()
                .collect();
            if !self.fits(&kept, size) {
                return Err(SendError::Full);
            }
            while !self.fits(&self.items, size) {
                let lowest = self.items.iter().map(|i| i.0).min().unwrap();
                let at = self.items.iter().position(|i| i.0 == lowest).unwrap();
                let victim = self.items.remove(at);
                self.evicted[victim.2] += 1;
            }
        }
        self.items.push((p, n, source, size));
        Ok(())
    }

    fn pop(&mut self) -> Option<(usize, (Priority, u32))> {
        (!self.items.is_empty()).then(|| {
            let (p, n, s, _) = self.items.remove(0);
            (s, (p, n))
        })
    }

    fn bytes(&self) -> usize {
        self.items.iter().map(|i| i.3).sum()
    }
}

#[test]
fn the_queue_matches_a_reference_model() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let small = padded_size(L, 0);
    let budgets = [
        (1, 1 << 20),
        (2, 1 << 20),
        (3, 1 << 20),
        (8, 1 << 20),
        (8, 3 * small),
        (50, 5 * small),
        (50, 20 * small),
    ];
    for (capacity, budget) in budgets {
        let q = Queue::with_budget(capacity, budget, 2);
        let mut model = Model {
            capacity,
            budget,
            items: Vec::new(),
            evicted: [0; 2],
        };
        for n in 0..20_000_u32 {
            let r = next();
            if r % 3 == 0 {
                let got = (!q.is_empty()).then(|| q.pop().unwrap());
                let got = got.map(|(s, e)| (s, tag(&e)));
                assert_eq!(got, model.pop(), "pop {n}");
            } else {
                let p = [L, L, L, N, N, N, H, A][usize::try_from((r >> 8) % 8).unwrap()];
                let source = usize::try_from((r >> 16) % 2).unwrap();
                let pad = [0, 0, 0, 1, 500, 2000, 4096][usize::try_from((r >> 24) % 7).unwrap()];
                let e = padded(p, n, pad);
                let size = e.size_estimate();
                let got = q.try_send(source, e);
                assert_eq!(got, model.send(p, n, source, size), "send {n} {p:?} {size}");
            }
            assert_eq!(q.len(), model.items.len());
            assert_eq!(q.snapshot().bytes, model.bytes());
            assert!(q.snapshot().bytes <= budget);
        }
        assert_eq!(q.snapshot().evicted_by_source, model.evicted);
        assert_conserved(&q);
    }
}

/// Emits `count` events of mixed priority through a sensor context.
fn flood(sink: &QueueSink, counters: &SensorCounters, count: u32, salt: u32) {
    let stop = StopSignal::new();
    let ctx = SensorContext::new(sink, counters, &stop);
    for n in 0..count {
        let p = match (n ^ salt) % 16 {
            0 => H,
            1..=7 => N,
            _ => L,
        };
        ctx.emit(event(p, n));
    }
}

#[test]
fn a_flood_with_a_slow_consumer_conserves_every_event() {
    const SENDERS: usize = 4;
    const EACH: u32 = 50_000;
    const CAPACITY: usize = 1024;
    let q = Arc::new(Queue::new(CAPACITY, SENDERS));
    let counters: Arc<Vec<SensorCounters>> =
        Arc::new((0..SENDERS).map(|_| SensorCounters::new()).collect());
    let start = Arc::new(Barrier::new(SENDERS + 1));
    let consumer = {
        let q = Arc::clone(&q);
        thread::spawn(move || {
            let mut consumed = 0_u64;
            let mut max_len = 0;
            while q.pop().is_some() {
                consumed += 1;
                max_len = max_len.max(q.len());
                if consumed.is_multiple_of(64) {
                    thread::sleep(Duration::from_micros(50));
                }
            }
            (consumed, max_len)
        })
    };
    let senders: Vec<_> = (0..SENDERS)
        .map(|i| {
            let sink = q.sink(i).unwrap();
            let counters = Arc::clone(&counters);
            let start = Arc::clone(&start);
            thread::spawn(move || {
                start.wait();
                flood(&sink, &counters[i], EACH, u32::try_from(i).unwrap());
            })
        })
        .collect();
    start.wait();
    for sender in senders {
        sender.join().unwrap();
    }
    q.close();
    let (consumed, max_len) = consumer.join().unwrap();

    let snap = q.snapshot();
    assert!(snap.high_water <= CAPACITY, "{}", snap.high_water);
    assert!(max_len <= CAPACITY);
    let statuses: Vec<_> = counters
        .iter()
        .map(|c| c.status(crate::test_support::ident("s")))
        .collect();
    let sent: u64 = statuses.iter().map(|s| s.sent).sum();
    let dropped: u64 = statuses.iter().map(|s| s.dropped).sum();
    assert_eq!(sent + dropped, u64::from(EACH) * SENDERS as u64);
    assert_eq!(sent, snap.accepted);
    assert_eq!(dropped, snap.refused);
    assert_eq!(snap.length, 0);
    assert_eq!(consumed, snap.consumed);
    assert_eq!(snap.accepted, snap.consumed + snap.evicted);
    assert_eq!(snap.evicted_by_source.iter().sum::<u64>(), snap.evicted);
}

#[test]
fn a_stalled_consumer_never_blocks_senders() {
    const SENDERS: usize = 4;
    const EACH: u32 = 20_000;
    const CAPACITY: usize = 1024;
    let q = Arc::new(Queue::new(CAPACITY, SENDERS));
    let (done_tx, done) = mpsc::channel();
    let counters: Arc<Vec<SensorCounters>> =
        Arc::new((0..SENDERS).map(|_| SensorCounters::new()).collect());
    for i in 0..SENDERS {
        let sink = q.sink(i).unwrap();
        let counters = Arc::clone(&counters);
        let done_tx = done_tx.clone();
        thread::spawn(move || {
            flood(&sink, &counters[i], EACH, 0);
            done_tx.send(()).unwrap();
        });
    }
    for _ in 0..SENDERS {
        done.recv_timeout(Duration::from_secs(60))
            .expect("senders finish while nobody consumes");
    }
    let snap = q.snapshot();
    assert_eq!(snap.length, CAPACITY);
    assert_eq!(snap.consumed, 0);
    assert_eq!(snap.accepted, snap.evicted + CAPACITY as u64);
    assert_eq!(
        snap.accepted + snap.refused,
        u64::from(EACH) * SENDERS as u64
    );
    assert!(snap.losing);
    // Low events go first, so none is left while higher ones arrive.
    let left = drain(&q);
    assert_eq!(left.len(), CAPACITY);
    assert!(
        left.iter().all(|&(p, _)| p >= N),
        "low events were evicted first"
    );
}
