//! Classification and staleness; probes over sockets are in the binary's
//! own tests (`session/tests.rs`), next to its fixtures.

use super::*;
use crate::tests::{fixture, policy};

fn reading(default_off: bool, open: Option<bool>, limit: Option<Limit>) -> Reading {
    Reading {
        policy: policy(if default_off { Mode::Off } else { Mode::Audit }),
        open,
        limit,
    }
}

#[test]
fn only_confirmed_full_coverage_is_watching() {
    use Indication::*;
    for (r, expected) in [
        (
            reading(false, Some(false), None),
            Watching(policy(Mode::Audit)),
        ),
        (
            reading(false, Some(true), None),
            Alert {
                policy: policy(Mode::Audit),
                limit: None,
            },
        ),
        (
            reading(true, Some(true), Some(Limit::Coverage)),
            Alert {
                policy: policy(Mode::Off),
                limit: Some(Limit::Coverage),
            },
        ),
        (
            reading(true, Some(false), None),
            DefaultOff(policy(Mode::Off)),
        ),
        (
            reading(true, Some(false), Some(Limit::Coverage)),
            Limited(Limit::Coverage, policy(Mode::Off)),
        ),
        (
            reading(false, Some(false), Some(Limit::Coverage)),
            Limited(Limit::Coverage, policy(Mode::Audit)),
        ),
        (
            reading(false, None, None),
            Limited(Limit::Store, policy(Mode::Audit)),
        ),
        (
            reading(false, Some(false), Some(Limit::Failed)),
            Limited(Limit::Failed, policy(Mode::Audit)),
        ),
    ] {
        assert_eq!(r.indication(), expected, "{r:?}");
    }
}

#[test]
fn labels_are_distinct_and_never_claim_watching_otherwise() {
    use Indication::*;
    let all = [
        Watching(policy(Mode::Audit)),
        Alert {
            policy: policy(Mode::Audit),
            limit: None,
        },
        DefaultOff(policy(Mode::Off)),
        Limited(Limit::Coverage, policy(Mode::Audit)),
        Limited(Limit::Generation, policy(Mode::Audit)),
        Limited(Limit::Delivery, policy(Mode::Audit)),
        Limited(Limit::Store, policy(Mode::Audit)),
        Limited(Limit::Review, policy(Mode::Audit)),
        Limited(Limit::Failed, policy(Mode::Audit)),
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
        assert!(!i.label().to_lowercase().contains("paused"));
        assert_eq!(
            i.label().starts_with("Watching"),
            matches!(i, Watching(_)),
            "{i:?}"
        );
    }
}

#[test]
fn rule_defaults_never_hide_limited_coverage_or_imply_a_privacy_switch() {
    for open in [Some(true), Some(false), None] {
        let label = reading(true, open, Some(Limit::Delivery))
            .indication()
            .label();
        assert!(label.contains("Rule default off"), "{label}");
        assert!(label.contains("collection may still run"), "{label}");
        assert!(label.contains("alert delivery degraded"), "{label}");
        assert!(!label.to_lowercase().contains("paused"));
    }
    let mut configured = policy(Mode::Protect);
    configured.overrides = Some(3);
    configured.armed = Some(false);
    let label = Indication::Watching(configured).label();
    assert!(label.contains("Rule default protect; effective audit (report only)"));
    assert!(label.contains("Overrides: 3. Pre-exec not armed"));
}

#[test]
fn tray_uses_the_common_assessment_even_if_exec_and_store_look_good() {
    use syte_common::{Counter, Ident, List};

    let good = fixture::healthy();
    assert_eq!(limit(&good), None);
    for case in 0..9 {
        let mut status = good.clone();
        let counters = status.pipeline.items();
        let fork = "sensor.process.fork.attached";
        match case {
            0 => status.coverage = None,
            1 => status.capabilities = List::new(),
            2 => status.coverage.as_mut().unwrap().checks = List::new(),
            3 => status.coverage.as_mut().unwrap().delivery = None,
            4 => {
                status.pipeline =
                    List::from_items(counters.iter().filter(|c| c.name.as_str() != fork).cloned());
            }
            5 => {
                status.pipeline = List::from_items(counters.iter().cloned().chain([Counter {
                    name: Ident::new(fork).unwrap(),
                    value: 1,
                }]));
            }
            6 => {
                status.pipeline = List::from_items(
                    counters
                        .iter()
                        .cloned()
                        .chain(std::iter::repeat_n(counters[0].clone(), 257)),
                );
                assert!(status.pipeline.is_truncated());
                assert_eq!(counter(&status, "sensor.process.attached"), None);
            }
            7 => {
                let mut coverage = status.coverage.take().unwrap();
                coverage.observe(&status, |name| name != "file");
                status.coverage = Some(coverage);
            }
            _ => status.rule_health = None,
        }
        assert!(!status.health_problems().is_empty(), "case {case}");
        assert!(limit(&status).is_some(), "case {case}");
    }
    let mut optional = good.clone();
    let mut coverage = optional.coverage.take().unwrap();
    coverage.requested.udp_monitor = true;
    coverage.observe(&optional, |_| true);
    optional.coverage = Some(coverage);
    assert_eq!(limit(&optional), None);
}

#[test]
fn the_first_observation_reports_a_prior_recovered_gap_once_per_boot() {
    use syte_common::DeliveryHealth;

    let mut status = fixture::healthy();
    status.coverage.as_mut().unwrap().delivery = Some(DeliveryHealth {
        episodes: 4,
        losses: 1,
        last_write_age_s: Some(30),
        ..DeliveryHealth::default()
    });
    let mut episodes = Episodes::default();
    let mut notices = Vec::new();
    for boot in [1, 1, 2, 2] {
        status.boot_id = BootId::from_bytes([boot; 16]);
        episodes.observe(&status, Instant::now(), |warning| {
            notices.push(warning);
            true
        });
    }
    assert_eq!(notices, [Warning::Gap, Warning::Gap]);
}

fn attempted_warning(
    episodes: &mut Episodes,
    status: &Status,
    now: Instant,
    submit: bool,
) -> Option<Warning> {
    let mut sent = None;
    episodes.observe(status, now, |warning| {
        sent = Some(warning);
        submit
    });
    sent
}

#[test]
fn unknown_delivery_does_not_turn_a_new_failure_into_a_gap() {
    use syte_common::DeliveryHealth;

    let mut status = fixture::healthy();
    let mut episodes = Episodes::default();
    let now = Instant::now();
    let mut sample = |delivery| {
        status.coverage.as_mut().unwrap().delivery = delivery;
        attempted_warning(&mut episodes, &status, now, true)
    };
    let mut health = DeliveryHealth {
        last_write_age_s: Some(30),
        ..DeliveryHealth::default()
    };
    assert_eq!(sample(Some(health)), None);
    assert_eq!(sample(None), None);

    health.episodes = 1;
    health.degraded = true;
    health.losses = 1;
    assert_eq!(sample(Some(health)), Some(Warning::Failure));
    assert_eq!(sample(Some(health)), None);
    assert_eq!(sample(None), None);
    assert_eq!(sample(Some(health)), None);

    health.degraded = false;
    health.last_write_age_s = Some(0);
    assert_eq!(sample(Some(health)), Some(Warning::Recovered));
    assert_eq!(sample(Some(health)), None);
}

#[test]
fn counter_only_warning_covers_the_first_numbered_outage_but_not_the_next() {
    use syte_common::{DeliveryHealth, List};

    for (name, value) in [("alerts.store_available", 0), ("alerts.failed", 1)] {
        let mut status = fixture::healthy();
        let mut unavailable = status.clone();
        let mut counters = status.pipeline.items().to_vec();
        counters
            .iter_mut()
            .find(|c| c.name.as_str() == name)
            .unwrap()
            .value = value;
        unavailable.pipeline = List::from_items(counters);
        unavailable.coverage.as_mut().unwrap().delivery = None;

        let mut episodes = Episodes::default();
        let now = Instant::now();
        let mut sample = |s: &Status| attempted_warning(&mut episodes, s, now, true);
        assert_eq!(sample(&unavailable), Some(Warning::Failure));
        assert_eq!(sample(&unavailable), None);
        let mut health = DeliveryHealth {
            degraded: true,
            episodes: 1,
            losses: 1,
            ..DeliveryHealth::default()
        };
        status.coverage.as_mut().unwrap().delivery = Some(health);
        assert_eq!(sample(&status), None);
        assert_eq!(sample(&unavailable), None);
        health.episodes += 1;
        health.losses += 1;
        status.coverage.as_mut().unwrap().delivery = Some(health);
        assert_eq!(sample(&status), Some(Warning::Failure));
        assert_eq!(sample(&status), None);
        health.degraded = false;
        health.last_write_age_s = Some(0);
        status.coverage.as_mut().unwrap().delivery = Some(health);
        assert_eq!(sample(&status), Some(Warning::Recovered));
        assert_eq!(sample(&status), None);
    }
}

#[test]
fn an_unsent_gap_waits_for_verified_delivery_to_retry() {
    use syte_common::DeliveryHealth;

    let mut status = fixture::healthy();
    let mut episodes = Episodes::default();
    let mut sample = |delivery, at, submit| {
        status.coverage.as_mut().unwrap().delivery = delivery;
        attempted_warning(&mut episodes, &status, at, submit)
    };
    let verified = Some(DeliveryHealth {
        episodes: 1,
        losses: 1,
        last_write_age_s: Some(0),
        ..DeliveryHealth::default()
    });
    let now = Instant::now();
    let retry = now + crate::NOTICE_INTERVAL;
    assert_eq!(sample(verified, now, false), Some(Warning::Gap));
    assert_eq!(sample(verified, now + PROBE_GAP, true), None);
    assert_eq!(sample(None, retry, true), None);
    assert_eq!(sample(verified, retry, true), Some(Warning::Gap));
    assert_eq!(sample(verified, retry, true), None);
}

#[test]
fn delivery_warnings_retry_once_per_episode_and_need_verified_recovery() {
    use syte_common::DeliveryHealth;

    let mut status = fixture::healthy();
    let mut episodes = Episodes::default();
    let now = Instant::now();
    episodes.observe(&status, now, |_| unreachable!());
    let mut health = DeliveryHealth {
        degraded: true,
        episodes: 1,
        losses: 2,
        retries: 1,
        ..DeliveryHealth::default()
    };
    let mut sent = Vec::new();
    let mut sample = |h, at, submit| {
        status.coverage.as_mut().unwrap().delivery = h;
        episodes.observe(&status, at, |warning| {
            sent.push(warning);
            submit
        });
    };
    sample(Some(health), now, false);
    sample(Some(health), now + PROBE_GAP, true);
    let retry = now + crate::NOTICE_INTERVAL;
    sample(Some(health), retry, true);
    health.retries = u64::MAX;
    sample(Some(health), retry, true);
    sample(None, retry, true);
    health.degraded = false;
    sample(Some(health), retry, true);
    health.last_write_age_s = Some(0);
    health.over_budget = true;
    sample(Some(health), retry, true);
    health.over_budget = false;
    sample(Some(health), retry, false);
    let next = retry + crate::NOTICE_INTERVAL;
    sample(Some(health), next, true);
    sample(Some(health), next, true);
    health.episodes += 1;
    health.degraded = true;
    sample(Some(health), next, true);
    sample(Some(health), next, true);
    assert_eq!(
        sent,
        [
            Warning::Failure,
            Warning::Failure,
            Warning::Recovered,
            Warning::Recovered,
            Warning::Failure,
        ]
    );
    // A new boot cannot verify recovery of a previous failure.
    let mut restarted = fixture::healthy();
    restarted.boot_id = BootId::from_bytes([8; 16]);
    episodes.observe(&restarted, next, |_| unreachable!());
    // A failure and successful write both happened between two reads.
    health.degraded = false;
    restarted.coverage.as_mut().unwrap().delivery = Some(health);
    let mut gap = Vec::new();
    for _ in 0..2 {
        episodes.observe(&restarted, next, |warning| {
            gap.push(warning);
            true
        });
    }
    assert_eq!(gap, [Warning::Gap]);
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
    assert_eq!(
        monitor.observe(Ok(Ok(ok)), now),
        Indication::Watching(policy(Mode::Audit))
    );
    assert_eq!(monitor.observe(Ok(Err(Stop::Busy)), now), Indication::Stale);
    assert_eq!(
        monitor.observe(Ok(Err(Stop::Link)), now + STALE_LIMIT),
        Indication::Unavailable(Why::NotResponding)
    );
    assert_eq!(
        monitor.observe(Ok(Ok(ok)), now),
        Indication::Watching(policy(Mode::Audit))
    );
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
        |_| unreachable!(),
    );
    assert_eq!(shown, [Indication::Unavailable(Why::Stopped)]);
}
