use std::time::Duration;

use antimalware_common::{BootId, EventId, Subscribed};

use super::{BACKOFF_FIRST, BACKOFF_MAX, Backoff, Mark, events_gap};

const A: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const B: &str = "11111111-2222-3333-4444-555555555555";

fn boot(text: &str) -> BootId {
    text.parse().unwrap()
}

fn ack(boot_id: &str, next: u64) -> Subscribed {
    Subscribed {
        boot_id: boot(boot_id),
        next_event_id: Some(EventId::new(next)),
        cursor: None,
    }
}

fn mark(boot_id: &str, next: u64, lost_after: bool) -> Mark {
    Mark {
        boot_id: boot(boot_id),
        next: EventId::new(next),
        lost_after,
    }
}

#[test]
fn the_backoff_doubles_up_to_its_cap_and_starts_over_after_a_reset() {
    let mut backoff = Backoff::new();
    let mut waits = Vec::new();
    for _ in 0..9 {
        waits.push(backoff.step());
    }
    assert_eq!(waits[0], BACKOFF_FIRST);
    assert_eq!(waits[1], Duration::from_millis(200));
    assert_eq!(waits[5], Duration::from_millis(3200));
    assert!(waits.windows(2).all(|w| w[0] <= w[1]), "{waits:?}");
    assert_eq!(waits[6], BACKOFF_MAX);
    assert_eq!(waits[8], BACKOFF_MAX);
    backoff.reset();
    assert_eq!(backoff.step(), BACKOFF_FIRST);
}

#[test]
fn a_mark_points_past_the_last_event() {
    assert_eq!(Mark::after(boot(A), EventId::new(9)), mark(A, 10, false));
    assert_eq!(
        Mark::after(boot(A), EventId::new(u64::MAX)).next,
        EventId::new(u64::MAX)
    );
}

#[test]
fn the_gap_names_the_exact_ids_and_never_an_exact_count() {
    // Same run, no filter, no loss: the ids and an upper bound, since
    // health alerts take ids that never reach the stream.
    assert_eq!(
        events_gap(Some(mark(A, 8, false)), Some(&ack(A, 10)), false),
        "reconnected to the same agent run; events with ids 8 to 9 were not received: at most \
         2 events (ids also number the agent's health alerts, which this stream never carries)"
    );
    assert_eq!(
        events_gap(Some(mark(A, 8, false)), Some(&ack(A, 9)), false),
        "reconnected to the same agent run; events with id 8 were not received: at most 1 \
         event (ids also number the agent's health alerts, which this stream never carries)"
    );
    for text in [
        events_gap(Some(mark(A, 8, false)), Some(&ack(A, 10)), false),
        events_gap(Some(mark(A, 8, false)), Some(&ack(A, 9)), false),
    ] {
        assert!(!text.contains("events were"), "{text}");
        assert!(!text.contains("event was"), "{text}");
    }
    assert_eq!(
        events_gap(Some(mark(A, 8, false)), Some(&ack(A, 8)), false),
        "reconnected to the same agent run; no events were missed"
    );
    // A kind filter or an earlier `lost`: the ids, never a count.
    let filtered = events_gap(Some(mark(A, 8, false)), Some(&ack(A, 10)), true);
    assert_eq!(
        filtered,
        "reconnected to the same agent run; events with ids 8 to 9 were not received; how \
         many of them --kind selects is unknown"
    );
    let lost = events_gap(Some(mark(A, 8, true)), Some(&ack(A, 10)), false);
    assert!(
        lost.contains("events with ids 8 to 9 were not received"),
        "{lost}"
    );
    assert!(!lost.contains("2 events"), "{lost}");
    assert!(!lost.contains("at most"), "{lost}");
    assert!(!filtered.contains("at most"), "{filtered}");
}

#[test]
fn a_new_agent_run_is_named_and_not_counted() {
    for filtered in [false, true] {
        let text = events_gap(Some(mark(A, 8, false)), Some(&ack(B, 3)), filtered);
        assert_eq!(
            text,
            format!(
                "reconnected: the agent restarted (boot id {A}, now {B}); events of the \
                 previous run from id 8 on and events of this run before id 3 were not \
                 received; their number is unknown"
            )
        );
    }
    // Even when the new run's ids are past the old ones.
    let text = events_gap(Some(mark(A, 8, false)), Some(&ack(B, 100)), false);
    assert!(text.contains("their number is unknown"), "{text}");
    assert!(!text.contains("92"), "{text}");
}

#[test]
fn an_unknown_start_is_said_so() {
    let none = events_gap(Some(mark(A, 8, false)), None, false);
    assert!(none.contains("did not acknowledge"), "{none}");
    let no_id = Subscribed {
        next_event_id: None,
        ..ack(A, 0)
    };
    assert_eq!(
        events_gap(Some(mark(A, 8, false)), Some(&no_id), false),
        none
    );
    let fresh = events_gap(None, Some(&ack(B, 5)), false);
    assert_eq!(
        fresh,
        format!(
            "reconnected (agent boot id {B}); events before id 5 of this run were not \
             received; their number is unknown"
        )
    );
}
