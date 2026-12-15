use antimalware_common::{
    BootId, Decoded, EventStamper, HostId, Lost, Priority, Response, ResponseLine,
};

use super::*;
use crate::test_support;

fn stamped(priority: Priority, n: u32) -> Event {
    let mut stamper = EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16]));
    stamper.stamp(test_support::event(priority, n)).unwrap()
}

/// What one normal-priority event costs in a buffer of subscriber `id`.
fn cost(id: u64) -> usize {
    let line = ResponseLine {
        id: Some(RequestId::new(id)),
        response: Response::Event(Box::new(stamped(Priority::Normal, 1))),
    };
    line.encode().unwrap().len()
}

fn hub(limit: usize) -> Hub {
    Hub::new(limit, usize::MAX).unwrap()
}

fn signals(hub: &Hub) -> u64 {
    let mut buf = [0u8; 8];
    match rustix::io::read(hub.waker(), &mut buf) {
        Ok(8) => u64::from_ne_bytes(buf),
        _ => 0,
    }
}

fn line(sub: &Subscription, item: Item) -> Vec<u8> {
    match item {
        Item::Event(body) => body.line(sub.head()).unwrap(),
        Item::Lost(count) => ResponseLine {
            id: Some(sub.id()),
            response: Response::Lost(Lost { count }),
        }
        .encode()
        .unwrap(),
    }
}

#[test]
fn nothing_is_encoded_without_subscribers() {
    let hub = hub(1 << 20);
    for n in 0..100 {
        hub.observe(&stamped(Priority::Normal, n));
    }
    assert_eq!(hub.counters().encoded.load(Ordering::Relaxed), 0);
    assert_eq!(signals(&hub), 0);

    let sub = hub.subscribe(RequestId::new(1), None);
    hub.observe(&stamped(Priority::Normal, 1));
    assert_eq!(hub.counters().encoded.load(Ordering::Relaxed), 1);
    hub.unsubscribe(&sub);
    assert_eq!(hub.subscribers(), 0);
    assert_eq!(hub.buffered_bytes(), 0, "the buffer is freed");
    hub.observe(&stamped(Priority::Normal, 2));
    assert_eq!(hub.counters().encoded.load(Ordering::Relaxed), 1);
}

#[test]
fn the_kind_filter_applies_before_encoding() {
    let hub = hub(1 << 20);
    let filter = KindFilter::new([EventKind::ProcessExit]);
    let sub = hub.subscribe(RequestId::new(3), filter);
    hub.observe(&stamped(Priority::Low, 1));
    assert_eq!(hub.counters().encoded.load(Ordering::Relaxed), 0);
    assert_eq!(hub.pop(&sub), None);
    hub.observe(&stamped(Priority::Normal, 2));
    assert!(matches!(hub.pop(&sub), Some(Item::Event(_))));
    assert_eq!(hub.counters().encoded.load(Ordering::Relaxed), 1);
}

#[test]
fn one_encoding_is_shared_by_every_subscriber() {
    let hub = hub(1 << 20);
    let a = hub.subscribe(RequestId::new(7), None);
    let b = hub.subscribe(RequestId::new(u64::MAX), None);
    let event = stamped(Priority::Normal, 9);
    hub.observe(&event);
    let (Some(Item::Event(x)), Some(Item::Event(y))) = (hub.pop(&a), hub.pop(&b)) else {
        panic!("one event each");
    };
    assert!(Arc::ptr_eq(x.bytes(), y.bytes()), "encoded once, shared");
    assert_eq!(hub.counters().encoded.load(Ordering::Relaxed), 1);
    for (sub, body, id) in [(&a, x, 7), (&b, y, u64::MAX)] {
        let got = line(sub, Item::Event(body));
        assert_eq!(
            ResponseLine::decode(&got[..got.len() - 1]),
            Ok(Decoded::Message(ResponseLine {
                id: Some(RequestId::new(id)),
                response: Response::Event(Box::new(event.clone())),
            }))
        );
    }
}

#[test]
fn a_full_buffer_drops_the_newest_counts_and_recovers() {
    let c = cost(5);
    assert!(c > LOST_LINE_BYTES);
    let hub = hub(3 * c + LOST_LINE_BYTES);
    let sub = hub.subscribe(RequestId::new(5), None);
    for n in 0..5 {
        hub.observe(&stamped(Priority::Normal, n));
    }
    assert_eq!(hub.buffered_bytes(), 3 * c, "bounded by the limit");
    assert_eq!(hub.counters().lost.load(Ordering::Relaxed), 2);
    assert!(hub.overflowing_since(&sub).is_some());

    // Room for one event and the `lost` line: both go in, in order.
    assert!(matches!(hub.pop(&sub), Some(Item::Event(_))));
    hub.observe(&stamped(Priority::Normal, 5));
    assert_eq!(hub.overflowing_since(&sub), None);
    let mut items = Vec::new();
    while let Some(item) = hub.pop(&sub) {
        items.push(item);
        assert!(items.len() <= 100, "pop never runs dry");
    }
    assert!(matches!(
        items.as_slice(),
        [
            Item::Event(_),
            Item::Event(_),
            Item::Lost(2),
            Item::Event(_)
        ]
    ));
    let Item::Event(last) = &items[3] else {
        panic!()
    };
    let last = line(&sub, Item::Event(last.clone()));
    let Ok(Decoded::Message(ResponseLine {
        response: Response::Event(event),
        ..
    })) = ResponseLine::decode(&last[..last.len() - 1])
    else {
        panic!("an event line");
    };
    assert_eq!(
        test_support::tag_of(&event),
        5,
        "the newest event after the gap"
    );
    assert_eq!(hub.buffered_bytes(), 0);
    assert!(hub.counters().high_water.load(Ordering::Relaxed) <= 3 * c + LOST_LINE_BYTES);
}

#[test]
fn a_new_limit_applies_to_subscribers_that_attach_later() {
    let c = cost(5);
    let hub = hub(2 * c);
    let old = hub.subscribe(RequestId::new(5), None);
    hub.set_limit(4 * c);
    let new = hub.subscribe(RequestId::new(6), None);
    for n in 0..5 {
        hub.observe(&stamped(Priority::Normal, n));
    }
    let events = |sub: &Subscription| {
        std::iter::from_fn(|| hub.pop(sub))
            .filter(|item| matches!(item, Item::Event(_)))
            .count()
    };
    // The old subscriber keeps its limit.
    assert_eq!(events(&old), 2);
    assert_eq!(events(&new), 4);
    assert_eq!(hub.counters().lost.load(Ordering::Relaxed), 3 + 1);
}

#[test]
fn lost_is_reported_when_the_buffer_empties_without_new_events() {
    let c = cost(5);
    let hub = hub(2 * c);
    let sub = hub.subscribe(RequestId::new(5), None);
    for n in 0..10 {
        hub.observe(&stamped(Priority::Normal, n));
    }
    assert!(matches!(hub.pop(&sub), Some(Item::Event(_))));
    assert!(matches!(hub.pop(&sub), Some(Item::Event(_))));
    assert_eq!(hub.pop(&sub), Some(Item::Lost(8)));
    assert_eq!(hub.overflowing_since(&sub), None);
    assert_eq!(hub.pop(&sub), None);
    hub.observe(&stamped(Priority::Normal, 11));
    assert!(matches!(hub.pop(&sub), Some(Item::Event(_))));
}

#[test]
fn a_sustained_overflow_keeps_its_start() {
    let hub = hub(cost(5));
    let sub = hub.subscribe(RequestId::new(5), None);
    hub.observe(&stamped(Priority::Normal, 0));
    hub.observe(&stamped(Priority::Normal, 1));
    let first = hub.overflowing_since(&sub).unwrap();
    for n in 2..50 {
        hub.observe(&stamped(Priority::Normal, n));
    }
    assert_eq!(hub.overflowing_since(&sub), Some(first));
    assert_eq!(hub.counters().lost.load(Ordering::Relaxed), 49);
}

#[test]
fn the_global_budget_bounds_all_subscribers() {
    let c = cost(1);
    let hub = Hub::new(10 * c, 3 * c).unwrap();
    let a = hub.subscribe(RequestId::new(1), None);
    let b = hub.subscribe(RequestId::new(2), None);
    hub.observe(&stamped(Priority::Normal, 0));
    hub.observe(&stamped(Priority::Normal, 1));
    assert_eq!(hub.buffered_bytes(), 3 * c);
    assert_eq!(hub.counters().lost.load(Ordering::Relaxed), 1);
    hub.unsubscribe(&a);
    assert_eq!(hub.buffered_bytes(), c);
    hub.close_all();
    assert_eq!(hub.buffered_bytes(), 0);
    assert_eq!(hub.subscribers(), 0);
    hub.observe(&stamped(Priority::Normal, 2));
    assert_eq!(hub.pop(&b), None, "closed");
}

#[test]
fn taking_everything_adds_lost_only_after_a_loss() {
    let c = cost(1);
    let hub = hub(2 * c);
    let sub = hub.subscribe(RequestId::new(1), None);
    hub.observe(&stamped(Priority::Normal, 0));
    let items = hub.take_all(&sub);
    assert!(matches!(items.as_slice(), [Item::Event(_)]), "{items:?}");
    assert_eq!(hub.subscribers(), 0);

    let sub = hub.subscribe(RequestId::new(2), None);
    for n in 0..3 {
        hub.observe(&stamped(Priority::Normal, n));
    }
    let items = hub.take_all(&sub);
    assert!(
        matches!(
            items.as_slice(),
            [Item::Event(_), Item::Event(_), Item::Lost(1)]
        ),
        "{items:?}"
    );
    assert_eq!(hub.buffered_bytes(), 0);
}

#[test]
fn the_control_thread_is_woken_once_per_batch() {
    let hub = hub(1 << 20);
    let sub = hub.subscribe(RequestId::new(1), None);
    for n in 0..10 {
        hub.observe(&stamped(Priority::Normal, n));
    }
    assert_eq!(signals(&hub), 1);
    let mut popped = 0;
    while hub.pop(&sub).is_some() {
        popped += 1;
        assert!(popped <= 100, "pop never runs dry");
    }
    hub.observe(&stamped(Priority::Normal, 10));
    assert_eq!(signals(&hub), 1);
    assert_eq!(signals(&hub), 0);
}

#[test]
fn the_lost_budget_covers_the_longest_lost_line() {
    let longest = ResponseLine {
        id: Some(RequestId::new(u64::MAX)),
        response: Response::Lost(Lost { count: u64::MAX }),
    };
    let len = longest.encode().unwrap().len();
    assert!(len <= LOST_LINE_BYTES, "{len}");
}

#[test]
fn the_tap_is_an_observer() {
    let hub = Arc::new(hub(1 << 20));
    let sub = hub.subscribe(RequestId::new(1), None);
    let mut tap = EventTap::new(Arc::clone(&hub));
    tap.observe(&stamped(Priority::Normal, 1));
    assert!(matches!(hub.pop(&sub), Some(Item::Event(_))));
}

/// Events with ids `from..to` of one boot, as the consumer stamps them.
fn events(from: u64, to: u64) -> Vec<Event> {
    let mut stamper = EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16]));
    (0..to)
        .map(|n| {
            let priority = if n % 2 == 0 {
                Priority::Normal
            } else {
                Priority::Low
            };
            stamper
                .stamp(test_support::event(priority, u32::try_from(n).unwrap()))
                .unwrap()
        })
        .skip(usize::try_from(from).unwrap())
        .collect()
}

fn first_event_id(hub: &Hub, sub: &Subscription) -> Option<u64> {
    match hub.pop(sub)? {
        Item::Event(body) => match ResponseLine::decode(&line(sub, Item::Event(body))) {
            Ok(Decoded::Message(ResponseLine {
                response: Response::Event(event),
                ..
            })) => Some(event.event_id.get()),
            other => panic!("{other:?}"),
        },
        Item::Lost(n) => panic!("lost {n}"),
    }
}

#[test]
fn a_subscription_starts_at_the_next_event_id() {
    let hub = hub(1 << 20);
    let sub = hub.subscribe(RequestId::new(1), None);
    assert_eq!(sub.next_event_id(), EventId::new(0), "nothing stamped yet");
    hub.unsubscribe(&sub);
    // Without subscribers: nothing encoded, the position moves on.
    for event in events(0, 5) {
        hub.observe(&event);
    }
    assert_eq!(hub.counters().encoded.load(Ordering::Relaxed), 0);
    let all = hub.subscribe(RequestId::new(2), None);
    let exits = hub.subscribe(RequestId::new(3), KindFilter::new([EventKind::ProcessExit]));
    assert_eq!(all.next_event_id(), EventId::new(5));
    assert_eq!(exits.next_event_id(), EventId::new(5));
    // With subscribers: the position moves on under the lock.
    for event in events(5, 9) {
        hub.observe(&event);
    }
    let late = hub.subscribe(RequestId::new(4), None);
    assert_eq!(late.next_event_id(), EventId::new(9));
    assert_eq!(
        first_event_id(&hub, &all),
        Some(5),
        "exactly the acknowledged id"
    );
    // The filtered one starts at the first selected event at or after it.
    assert_eq!(first_event_id(&hub, &exits), Some(6));
    assert_eq!(first_event_id(&hub, &late), None);
    for event in events(9, 10) {
        hub.observe(&event);
    }
    assert_eq!(first_event_id(&hub, &late), Some(9));
}

#[test]
fn a_subscriber_that_saw_the_position_skips_the_raced_event() {
    let hub = hub(1 << 20);
    let evs = events(0, 7);
    // The consumer stored the position after event 5 before it found the
    // subscriber (module docs): the subscriber starts at 6.
    hub.next_id.store(6, Ordering::SeqCst);
    let sub = hub.subscribe(RequestId::new(1), None);
    assert_eq!(sub.next_event_id(), EventId::new(6));
    let subs = lock(&hub.subs).clone();
    hub.deliver(&evs[5], &subs, true);
    assert_eq!(hub.pop(&sub), None, "acknowledged as before the start");
    assert_eq!(hub.counters().encoded.load(Ordering::Relaxed), 0);
    hub.deliver(&evs[6], &subs, true);
    assert_eq!(first_event_id(&hub, &sub), Some(6));
    // Without the race every subscriber in the list takes the event.
    hub.deliver(&evs[5], &subs, false);
    assert_eq!(first_event_id(&hub, &sub), Some(5));
}

#[test]
fn a_subscriber_that_attached_during_the_check_gets_the_event() {
    let hub = hub(1 << 20);
    let evs = events(0, 6);
    for event in &evs[..5] {
        hub.observe(event);
    }
    // The consumer found no subscriber; one attaches before the consumer
    // stores the position, so it starts at event 5 and must get it.
    let mut sub = None;
    hub.observe_with(&evs[5], || {
        sub = Some(hub.subscribe(RequestId::new(1), None))
    });
    let sub = sub.unwrap();
    assert_eq!(sub.next_event_id(), EventId::new(5));
    assert_eq!(first_event_id(&hub, &sub), Some(5));
    assert_eq!(hub.next_id.load(Ordering::SeqCst), 6);
}

#[test]
fn the_position_holds_while_events_flow() {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    let hub = Arc::new(hub(64 << 20));
    let stop = Arc::new(AtomicBool::new(false));
    let consumer = {
        let hub = Arc::clone(&hub);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut stamper =
                EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16]));
            let mut n = 0u32;
            while !stop.load(Ordering::Relaxed) {
                let event = stamper
                    .stamp(test_support::event(Priority::Normal, n))
                    .unwrap();
                hub.observe(&event);
                n = n.wrapping_add(1);
                std::thread::yield_now();
            }
        })
    };
    for round in 0..100u64 {
        let sub = hub.subscribe(RequestId::new(round), None);
        // Short: a missing event must fail here, not hang the run.
        let deadline = Instant::now() + Duration::from_secs(5);
        let first = loop {
            if let Some(id) = first_event_id(&hub, &sub) {
                break id;
            }
            assert!(Instant::now() < deadline, "round {round}: no event");
            std::thread::yield_now();
        };
        assert_eq!(first, sub.next_event_id().get(), "round {round}");
        hub.unsubscribe(&sub);
    }
    stop.store(true, Ordering::Relaxed);
    test_support::join_within(consumer, "the consumer");
}

#[test]
fn alert_subscribers_take_published_changes_only() {
    let hub = hub(1 << 20);
    let events = hub.subscribe(RequestId::new(1), None);
    let alerts = hub.subscribe_alerts(RequestId::new(2));
    assert_eq!((hub.subscribers(), hub.alert_subscribers()), (2, 1));
    hub.observe(&stamped(Priority::Normal, 1));
    assert_eq!(
        hub.pop(&alerts),
        None,
        "the tap never feeds alert subscribers"
    );
    assert!(matches!(hub.pop(&events), Some(Item::Event(_))));
    assert_eq!(hub.pop(&events), None);
    let _ = signals(&hub);

    let body = SharedBody::event(&stamped(Priority::Normal, 2)).unwrap();
    hub.publish_alert(Some(&body));
    hub.publish_alert(None);
    assert_eq!(signals(&hub), 1, "one wake-up");
    assert_eq!(
        hub.pop(&events),
        None,
        "published changes reach alert subscribers only"
    );
    assert_eq!(hub.pop(&alerts), Some(Item::Event(body.clone())));
    assert_eq!(
        hub.pop(&alerts),
        Some(Item::Lost(1)),
        "an unreadable change"
    );
    assert_eq!(hub.pop(&alerts), None);
    assert_eq!(hub.counters().alerts_lost.load(Ordering::Relaxed), 1);
    assert_eq!(
        hub.counters().lost.load(Ordering::Relaxed),
        0,
        "events only"
    );

    hub.publish_alert(Some(&body));
    assert!(hub.buffered_bytes() > 0);
    hub.unsubscribe(&alerts);
    assert_eq!((hub.subscribers(), hub.alert_subscribers()), (1, 0));
    assert_eq!(hub.buffered_bytes(), 0, "the buffer is freed");
    hub.publish_alert(Some(&body));
    assert_eq!(hub.pop(&alerts), None);

    let again = hub.subscribe_alerts(RequestId::new(3));
    hub.close_all();
    assert_eq!(hub.subscribers(), 0);
    hub.publish_alert(Some(&body));
    assert_eq!(hub.pop(&again), None, "closed");
}
