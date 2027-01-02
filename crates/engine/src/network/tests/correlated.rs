use super::*;
use syte_common::Fileless;

fn fileless(second: u64) -> Event {
    let mut image = exec(second);
    if let EventPayload::ProcessExec(exec) = &mut image.payload {
        exec.fileless = Some(Fileless::Memfd);
    }
    image
}

fn prior() -> PriorProfile {
    PriorProfile {
        samples: 4,
        typical_sent: Some(8 * MIB),
        ..PriorProfile::default()
    }
}

fn raised(outcome: AlertOutcome) -> syte_common::Alert {
    let AlertOutcome::Raise(raise) = outcome else {
        panic!()
    };
    let EventPayload::AlertRaise(alert) = raise.event.payload else {
        panic!()
    };
    alert
}

#[test]
fn polling_and_profile_novelty_are_silent_without_current_corroboration() {
    let mut d = NetworkDetector::new(BOOT);
    let active = ip();
    for t in [1, 21, 41, 61, 81, 101, 121] {
        let hit = match t {
            1 => Some(active),
            121 => Some(ActiveIndicator {
                expires: WALL,
                ..active
            }),
            _ => None,
        };
        let findings = d.observe_profiled(&fact(t, NetPhase::Attempt), WALL, hit, Some(prior()));
        if t == 1 {
            assert_eq!(
                rules(&findings),
                ["network:listed-peer", "network:first-peer"]
            );
            assert_eq!(findings[0].severity(), Severity::Medium);
        } else {
            assert!(findings.iter().all(NetworkFinding::transient));
        }
    }
    let mut hits = d.observe_with(&fact(141, NetPhase::Attempt), WALL, Some(active));
    assert_eq!(
        rules(&hits),
        ["network:listed-peer", "network:periodic", "network:beacon"]
    );
    let beacon = hits.pop().unwrap();
    assert_eq!(
        (beacon.severity(), beacon.confidence()),
        (Severity::High, Confidence::Medium)
    );
    assert!(beacon.current(at(142), WALL));
    assert!(!beacon.current(at(142), active.expires));
    assert!(!beacon.current(at(201), WALL));
    d.clear();
    assert!(!beacon.current(at(142), WALL));
}

#[test]
fn stable_beacon_key_merges_repeats_not_stronger_evidence_or_a_new_list() {
    let mut d = NetworkDetector::new(BOOT);
    let mut alerter = Alerter::new();
    for t in [1, 11, 21, 31, 41] {
        d.observe(&fact(t, NetPhase::Attempt));
    }
    d.observe_event(&read(50));
    let mut fire = |t, hit| {
        let finding = d
            .observe_with(&fact(t, NetPhase::Attempt), WALL, hit)
            .pop()
            .unwrap();
        assert_eq!(finding.rule_id(), "network:beacon");
        alerter.network(finding, at(t), WALL).unwrap()
    };
    let first = raised(fire(51, None));
    assert_eq!(first.severity, Severity::Medium);
    assert_eq!(first.evidence.events.items(), &[read(50).key()]);
    assert_eq!(fire(61, None), AlertOutcome::Merged);
    let next = raised(fire(71, Some(ip())));
    assert_eq!(
        (next.severity, next.confidence),
        (Severity::High, Confidence::High)
    );
    assert!(!next.evidence.dedupe.unwrap().object.is_truncated());
    assert_eq!(fire(81, Some(ip())), AlertOutcome::Merged);
    assert!(matches!(
        fire(
            91,
            Some(ActiveIndicator {
                generation: 9,
                ..ip()
            })
        ),
        AlertOutcome::Raise(_)
    ));
}

#[test]
fn fan_out_counts_first_addresses_in_one_namespace_not_ports_or_weak_sends() {
    let mut d = NetworkDetector::new(BOOT);
    d.observe_event(&fileless(1));
    for i in 1..=7 {
        let f = contact(2 * u64::from(i), KEY, i);
        assert_eq!(rules(&d.observe(&f)), ["network:first-peer"]);
        let mut repeat = contact(2 * u64::from(i) + 1, KEY, i);
        repeat.connection.remote.as_mut().unwrap().set_port(8443);
        assert!(d.observe(&repeat).is_empty());
    }
    let mut other = contact(16, KEY, 8);
    other.socket.as_mut().unwrap().netns += 1;
    assert_eq!(rules(&d.observe(&other)), ["network:first-peer"]);
    let hits = d.observe(&contact(17, KEY, 8));
    assert_eq!(rules(&hits), ["network:first-peer", "network:fan-out"]);
    assert_eq!(hits[1].severity(), Severity::Medium);
    assert!(
        matches!(hits[1].signal(), Signal::Correlated { pattern: Pattern::FanOut { start }, .. } if *start == at(2))
    );
    for i in 1..=8 {
        let mut send = fact(20 + u64::from(i), NetPhase::UdpSend);
        send.peer_source = Some(PeerSource::ConnectedSocket);
        send.connection.remote = contact(1, KEY, i).connection.remote;
        assert_eq!(rules(&d.observe(&send)), ["network:first-peer"]);
    }
}

#[test]
fn change_keeps_its_independent_alert_and_requires_recent_context_to_escalate() {
    for (read_at, samples, severity) in [
        (2, 4, None),
        (62, 3, Some(Severity::Medium)),
        (62, 4, Some(Severity::High)),
    ] {
        let mut d = NetworkDetector::new(BOOT);
        for t in [3, 12, 22, 63] {
            if t == read_at + 1 {
                d.observe_event(&read(read_at));
            }
            d.observe(&fact(t, NetPhase::Attempt));
        }
        let mut change = fact(64, NetPhase::Attempt);
        change.connection.remote.as_mut().unwrap().set_port(8443);
        let profile = PriorProfile {
            samples,
            peer_seen: true,
            ..prior()
        };
        let hits = d.observe_profiled(&change, WALL, None, Some(profile));
        assert_eq!(hits[0].rule_id(), "network:service-change");
        assert_eq!(hits[0].severity(), Severity::Low);
        assert_eq!(hits.get(1).map(NetworkFinding::severity), severity);
        if let Some(extra) = hits.get(1) {
            assert_eq!(extra.rule_id(), "network:unexpected-service");
        }
    }
}

#[test]
fn measured_upload_cites_the_verified_image_and_sensitive_open() {
    let mut d = NetworkDetector::new(BOOT);
    let events = [fileless(1), read(2)];
    for event in &events {
        d.observe_event(event);
    }
    let send = |t| transfer(t, ByteSource::Syscall, Some(32 * MIB), None);
    assert!(d.observe(&send(3)).is_empty());
    let finding = d.observe(&send(4)).pop().unwrap();
    assert_eq!(finding.rule_id(), "network:exfiltration");
    assert!(matches!(finding.signal(), Signal::Correlated {
        pattern: Pattern::Movement { start, upload: true, bytes },
        support: Corroboration { sensitive: true, fileless: Some(Fileless::Memfd), .. }
    } if *start == at(3) && *bytes == 64 * MIB));
    let alert = raised(Alerter::new().network(finding, at(4), WALL).unwrap());
    assert_eq!(
        (alert.severity, alert.confidence),
        (Severity::High, Confidence::High)
    );
    assert_eq!(
        alert.evidence.events.items(),
        &events.each_ref().map(Event::key)
    );
    assert!(
        alert
            .title
            .as_str()
            .unwrap()
            .contains("sensitive open, memfd")
    );
    assert!(!serde_json::to_string(&alert).unwrap().contains("document"));
    assert!(d.observe(&send(5)).is_empty());
}

#[test]
fn no_credit_for_pre_open_bytes_unidentified_images_or_socket_counters() {
    let mut d = NetworkDetector::new(BOOT);
    let mut image = fileless(1);
    image.proc = Some(ProcessRef::new(KEY));
    d.observe_event(&image);
    d.observe(&transfer(2, ByteSource::Syscall, Some(63 * MIB), None));
    d.observe_event(&read(3));
    assert!(
        d.observe(&transfer(4, ByteSource::Syscall, Some(MIB), Some(64 * MIB)))
            .is_empty()
    );
    for (t, bytes) in [(5, 1), (6, 128 * MIB)] {
        let f = transfer(t, ByteSource::SocketCounter, Some(bytes), None);
        assert!(d.observe_profiled(&f, WALL, None, Some(prior())).is_empty());
    }
    let mut loopback = transfer(7, ByteSource::Syscall, Some(64 * MIB), None);
    loopback.connection.remote = Some("127.0.0.1:443".parse().unwrap());
    assert!(
        d.observe_profiled(&loopback, WALL, None, Some(prior()))
            .is_empty()
    );
    d.observe_event(&exec(8));
    assert!(
        d.observe(&transfer(9, ByteSource::Syscall, Some(64 * MIB), None))
            .is_empty()
    );
}

#[test]
fn profile_peaks_require_mature_direction_specific_data_and_never_suppress_live_rules() {
    let f = transfer(1, ByteSource::Syscall, Some(64 * MIB), Some(64 * MIB));
    for prior in [
        PriorProfile {
            samples: 3,
            ..prior()
        },
        PriorProfile {
            peer_seen: true,
            ..prior()
        },
        PriorProfile {
            typical_sent: None,
            ..prior()
        },
        PriorProfile {
            typical_sent: Some(0),
            ..prior()
        },
        PriorProfile {
            typical_sent: Some(8 * MIB + 1),
            ..prior()
        },
    ] {
        let mut d = NetworkDetector::new(BOOT);
        assert!(d.observe_profiled(&f, WALL, None, Some(prior)).is_empty());
    }
    let mut d = NetworkDetector::new(BOOT);
    let hits = d.observe_profiled(&f, WALL, None, Some(prior()));
    assert_eq!(rules(&hits), ["network:exfiltration"]);
    assert_eq!(hits[0].severity(), Severity::Medium);
    d.clear();
    let incoming = PriorProfile {
        typical_sent: None,
        typical_received: Some(MIB),
        ..prior()
    };
    assert_eq!(
        rules(&d.observe_profiled(&f, WALL, None, Some(incoming))),
        ["network:download-surge"]
    );
    d.clear();
    for t in [1, 61, 121, 181] {
        d.observe(&transfer(t, ByteSource::Syscall, Some(MIB), None));
    }
    let expected = PriorProfile {
        peer_seen: true,
        service_seen: true,
        typical_sent: Some(u64::MAX),
        ..prior()
    };
    let hits = d.observe_profiled(
        &transfer(241, ByteSource::Syscall, Some(64 * MIB), None),
        WALL,
        None,
        Some(expected),
    );
    assert_eq!(rules(&hits), ["network:upload"]);
}

#[test]
fn listed_transfers_corroborate_without_spending_standalone_budget() {
    let mut d = NetworkDetector::new(BOOT);
    let hit = ip();
    for second in 1..=4 {
        let f = transfer(second, ByteSource::Syscall, Some(16 * MIB), None);
        let findings = d.observe_with(&f, WALL, Some(hit));
        if second < 4 {
            assert!(findings.is_empty());
        } else {
            assert_eq!(rules(&findings), ["network:exfiltration"]);
            assert_eq!(findings[0].severity(), Severity::High);
        }
    }
    assert_eq!(d.state.budgets[0].1, 0);
}

#[test]
fn movement_rechecks_the_eightfold_threshold_until_reported() {
    let mut d = NetworkDetector::new(BOOT);
    let profile = PriorProfile {
        typical_sent: Some(10 * MIB),
        ..prior()
    };
    let mut send = |at, bytes| {
        d.observe_profiled(
            &transfer(at, ByteSource::Syscall, Some(bytes), None),
            WALL,
            None,
            Some(profile),
        )
    };
    assert!(send(1, 64 * MIB).is_empty());
    assert_eq!(rules(&send(2, 16 * MIB)), ["network:exfiltration"]);
    assert!(send(3, (10 * 1024 - 80) * MIB).is_empty());
    assert_eq!(rules(&send(61, 80 * MIB)), ["network:exfiltration"]);
}

#[test]
fn accepted_socket_does_not_suppress_an_independent_outbound_upload() {
    let mut d = NetworkDetector::new(BOOT);
    d.observe_event(&fileless(1));
    d.observe_event(&read(2));
    let mut inbound = transfer(3, ByteSource::Syscall, Some(1), None);
    inbound.connection.direction = Some(Direction::Inbound);
    inbound.socket.as_mut().unwrap().lifetime = 2;
    assert!(d.observe(&inbound).is_empty());
    let hits = d.observe(&transfer(4, ByteSource::Syscall, Some(64 * MIB), None));
    assert_eq!(rules(&hits), ["network:exfiltration"]);
    assert!(matches!(hits[0].signal(), Signal::Correlated {
        pattern: Pattern::Movement { start, upload: true, bytes }, ..
    } if *start == at(4) && *bytes == 64 * MIB));
}

#[test]
fn mixed_connection_directions_do_not_share_a_profile_comparison() {
    let mut d = NetworkDetector::new(BOOT);
    d.observe(&transfer(1, ByteSource::Syscall, Some(32 * MIB), None));
    let mut inbound = transfer(2, ByteSource::Syscall, Some(32 * MIB), None);
    inbound.connection.direction = Some(Direction::Inbound);
    inbound.socket.as_mut().unwrap().lifetime = 2;
    assert!(
        d.observe_profiled(&inbound, WALL, None, Some(prior()))
            .is_empty()
    );
}

#[test]
fn correlations_share_the_other_alert_budget_not_the_listed_budget() {
    let mut d = NetworkDetector::new(BOOT);
    for i in 1..=65 {
        let mut send = transfer(1, ByteSource::Syscall, Some(64 * MIB), None);
        send.process = Some(ProcessKey::new(i, 1));
        send.socket.as_mut().unwrap().lifetime = i.into();
        let hits = d.observe_profiled(&send, WALL, None, Some(prior()));
        assert_eq!(hits.len(), usize::from(i <= 64));
    }
    assert_eq!(d.losses().refused, 1);
    let listed = d.observe_with(&fact(2, NetPhase::Attempt), WALL, Some(ip()));
    assert_eq!(
        rules(&listed),
        ["network:listed-peer", "network:first-peer"]
    );
}

#[test]
fn dns_correlations_keep_no_question_and_require_independent_evidence() {
    for direct in [false, true] {
        let mut d = NetworkDetector::new(BOOT);
        for t in 1..=10 {
            let name = if direct {
                format!("{t}abcdefghijkl123456.example")
            } else {
                format!("{t}abcdefghijklmnopqrstuvwxyz0123456789.example.com")
            };
            let q = dns(t, &name);
            let hit = (t == 10).then(|| hit(IndicatorValue::Domain(&name)));
            let mut findings = d.observe_dns(&q, q.at, WALL, hit);
            if t != 10 {
                assert!(findings.is_empty());
                continue;
            }
            let last = findings.pop().unwrap();
            assert_eq!(
                last.rule_id(),
                if direct {
                    "network:generated-domains"
                } else {
                    "network:dns-tunnel"
                }
            );
            assert_eq!(last.severity(), Severity::High);
            assert!(!last.current(q.at, hit.unwrap().expires));
            assert!(!format!("{last:?}").contains("abcdef"));
            let alert = raised(Alerter::new().network(last, q.at, WALL).unwrap());
            assert!(alert.evidence.connections.items().is_empty());
            let json = serde_json::to_string(&alert).unwrap();
            assert!(!json.contains("abcdef"));
            assert!(json.contains("local-demo"));
            assert!(!alert.evidence.dedupe.unwrap().object.is_truncated());
        }
    }
    let mut d = NetworkDetector::new(BOOT);
    for t in 1..=12 {
        let q = dns(t, &format!("{t}abcdefghijkl123456.example"));
        assert!(d.observe_dns(&q, q.at, WALL, None).is_empty());
    }
    d.clear();
    d.observe_event(&fileless(13));
    for t in 14..=27 {
        let q = dns(t, &format!("abcdefghijkl123456{t}.example"));
        assert!(d.observe_dns(&q, q.at, WALL, None).is_empty());
    }
}
