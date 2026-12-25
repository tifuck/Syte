//! Classification and staleness; probes over sockets are in the binary's
//! own tests (`session/tests.rs`), next to its fixtures.

use super::*;

fn reading(paused: bool, open: Option<bool>, limit: Option<Limit>) -> Reading {
    Reading {
        paused,
        open,
        limit,
    }
}

#[test]
fn only_confirmed_full_coverage_is_watching() {
    use Indication::*;
    for (r, expected) in [
        (reading(false, Some(false), None), Watching),
        (
            reading(false, Some(true), None),
            Alert {
                paused: false,
                limited: false,
            },
        ),
        (
            reading(true, Some(true), Some(Limit::Coverage)),
            Alert {
                paused: true,
                limited: true,
            },
        ),
        (reading(true, Some(false), None), Paused),
        (reading(true, Some(false), Some(Limit::Coverage)), Paused),
        (
            reading(false, Some(false), Some(Limit::Coverage)),
            Limited(Limit::Coverage),
        ),
        (reading(false, None, None), Limited(Limit::Store)),
        (
            reading(false, Some(false), Some(Limit::Failed)),
            Limited(Limit::Failed),
        ),
    ] {
        assert_eq!(r.indication(), expected, "{r:?}");
    }
}

#[test]
fn labels_are_distinct_and_never_claim_watching_otherwise() {
    use Indication::*;
    let all = [
        Watching,
        Alert {
            paused: false,
            limited: false,
        },
        Paused,
        Limited(Limit::Coverage),
        Limited(Limit::Store),
        Limited(Limit::Review),
        Limited(Limit::Failed),
        Stale,
        Unavailable(Why::Checking),
        Unavailable(Why::Stopped),
        Unavailable(Why::Denied),
        Unavailable(Why::Incompatible),
        Unavailable(Why::NotResponding),
    ];
    let labels: std::collections::HashSet<_> = all.iter().map(|i| i.label()).collect();
    assert_eq!(labels.len(), all.len());
    for i in all {
        assert_eq!(i.label().starts_with("Watching"), i == Watching, "{i:?}");
    }
}

#[test]
fn failures_are_stale_only_briefly_after_a_confirmed_read() {
    let mut monitor = Monitor::default();
    let now = Instant::now();
    let refused = || Err(io::Error::from(ErrorKind::ConnectionRefused));
    assert_eq!(
        monitor.observe(Ok(Err(Stop::Link)), now),
        Indication::Unavailable(Why::NotResponding)
    );
    let ok = reading(false, Some(false), None);
    assert_eq!(monitor.observe(Ok(Ok(ok)), now), Indication::Watching);
    assert_eq!(monitor.observe(Ok(Err(Stop::Busy)), now), Indication::Stale);
    assert_eq!(
        monitor.observe(Ok(Err(Stop::Link)), now + STALE_LIMIT),
        Indication::Unavailable(Why::NotResponding)
    );
    assert_eq!(monitor.observe(Ok(Ok(ok)), now), Indication::Watching);
    assert_eq!(
        monitor.observe(refused(), now),
        Indication::Unavailable(Why::Stopped)
    );
    // A stopped agent forgets the confirmed read: no stale "watching".
    assert_eq!(
        monitor.observe(Ok(Err(Stop::Link)), now),
        Indication::Unavailable(Why::NotResponding)
    );
    assert_eq!(
        monitor.observe(Err(ErrorKind::PermissionDenied.into()), now),
        Indication::Unavailable(Why::Denied)
    );
    assert_eq!(
        monitor.observe(Ok(Err(Stop::Denied)), now),
        Indication::Unavailable(Why::Denied)
    );
    assert_eq!(
        monitor.observe(Ok(Err(Stop::Protocol)), now),
        Indication::Unavailable(Why::Incompatible)
    );
}

#[test]
fn only_a_resumable_capped_probe_shortens_the_wait() {
    for limit in [Limit::Review, Limit::Failed] {
        let capped = Ok(Ok(reading(false, None, Some(limit))));
        assert_eq!(probe_delay(&capped, true), PROBE_GAP);
        assert_eq!(probe_delay(&capped, false), PROBE_INTERVAL);
    }
    for open in [true, false] {
        let complete = Ok(Ok(reading(false, Some(open), None)));
        assert_eq!(probe_delay(&complete, true), PROBE_INTERVAL);
    }
    assert_eq!(probe_delay(&Ok(Err(Stop::Busy)), false), PROBE_INTERVAL);
}

#[test]
fn watch_publishes_then_ends_with_its_sender() {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    drop(tx);
    let mut shown = Vec::new();
    watch(
        || Err(ErrorKind::NotFound.into()),
        &rx,
        |state| shown.push(state),
    );
    assert_eq!(shown, [Indication::Unavailable(Why::Stopped)]);
}
