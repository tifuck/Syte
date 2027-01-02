use syte_common::{
    ByteSource, Connection, Direction, EventId, NameText, NetActor, ProcessKey, SocketKey, Traffic,
};

use super::*;

const BOOT: BootId = BootId::from_bytes([7; 16]);
const ON: &str = "[agent]\nnetwork_monitor = true\n";
const ALL: &str = "[agent]\nnetwork_monitor = true\nnetwork_accounting = true\nnetwork_detection = true\nudp_monitor = true\ndns_queries = true\n[store]\nnetwork_history_ms = 60000";

fn config(text: &str) -> Config {
    Config::from_toml_str(text).unwrap()
}

fn make(text: &str) -> Network {
    Network::new(
        BOOT,
        &config(text),
        Hooks::default(),
        MonoTime::from_nanos(1),
    )
}

fn attempt() -> NetworkFact {
    let (at, wall) = health_clock();
    NetworkFact {
        at,
        wall,
        phase: NetPhase::Attempt,
        socket: Some(SocketKey {
            netns: 5,
            lifetime: 6,
        }),
        connection: Connection {
            protocol: Protocol::Tcp,
            direction: Some(Direction::Outbound),
            local: Some("192.0.2.1:40000".parse().unwrap()),
            remote: Some("192.0.2.4:443".parse().unwrap()),
        },
        peer_source: None,
        process: Some(ProcessKey::new(7, 1)),
        actor: NetActor::Caller,
        cgroup: Some(7),
        ifindex: None,
        started: None,
        errno: None,
        traffic: None,
    }
}

fn measured(n: u64, source: ByteSource) -> Traffic {
    Traffic {
        source,
        sent: Some(n),
        received: None,
        sent_packets: None,
        received_packets: None,
    }
}

fn udp(n: u64) -> NetworkFact {
    let mut f = attempt();
    f.phase = NetPhase::UdpSend;
    f.connection.protocol = Protocol::Udp;
    f.traffic = Some(measured(n, ByteSource::Syscall));
    f
}

fn question() -> DnsEvidence {
    DnsEvidence {
        at: health_clock().0,
        local: "[2001:db8::1]:40000".parse().unwrap(),
        remote: "[2001:db8::2]:53".parse().unwrap(),
        netns: Some(5),
        question: NameText::from("example.com"),
        qtype: 1,
        answer: None,
        ttl_s: None,
        expires: None,
        requester: None,
    }
}

// Exercise the production queue and consumer deterministically without sleeping.
fn drain(net: &Network) {
    loop {
        let next = net.0.inbox.lock().unwrap().pending.pop_front();
        if next.is_none() {
            break;
        }
        net.consume(next, health_clock());
    }
}

fn page(net: &Network) -> NetworkPage {
    net.page(Default::default()).unwrap()
}

#[test]
fn requires_exact_opt_ins_and_verified_udp_scope() {
    let disabled = make("agent.udp_monitor = true\nagent.dns_queries = true");
    assert!(!disabled.try_send(attempt()));
    assert!(!disabled.set_udp_verified(true));
    assert!(!disabled.try_dns(question()));
    assert!(!page(&disabled).coverage.enabled);
    let tcp = make(ON);
    assert!(!tcp.try_send(udp(9)));
    assert!(!tcp.set_udp_verified(true));
    assert!(!tcp.try_dns(question()));
    let net = make(&format!("{ON}udp_monitor = true"));
    assert!(!net.try_send(udp(9)));
    assert!(!page(&net).coverage.udp);
    assert!(net.set_udp_verified(true));
    assert!(!net.try_dns(question()));
    assert!(net.try_send(udp(7)));
    let mut transfer = udp(8);
    transfer.phase = NetPhase::Transfer;
    assert!(!net.try_send(transfer));
    drain(&net);
    let snapshot = page(&net);
    assert!(snapshot.coverage.udp && !snapshot.coverage.accounting);
    assert!(snapshot.records.items()[0].fact.traffic.is_none());
    assert!(snapshot.traffic.items().is_empty());
    assert!(
        snapshot
            .coverage
            .checks
            .items()
            .iter()
            .all(|check| check.state.as_str() != "live")
    );
    assert!(net.set_udp_verified(false));
    assert!(page(&net).records.items().is_empty());
}

#[test]
fn malformed_facts_future_times_and_wrong_boot_never_enter() {
    let net = make(ON);
    let mut f = attempt();
    f.actor = NetActor::Unknown;
    assert!(!net.try_send(f));
    let mut f = attempt();
    f.at = MonoTime::from_nanos(u64::MAX);
    assert!(!net.try_send(f));
    let mut f = attempt();
    f.wall = WallTime::from_unix_nanos(u64::MAX);
    assert!(!net.try_send(f));
    let mut f = attempt();
    f.process = None;
    f.cgroup = None;
    f.actor = NetActor::Unknown;
    assert!(!net.try_linked(f, None, Some(FileId::new(4, 8))));
    let key = EventKey {
        boot_id: BootId::from_bytes([8; 16]),
        event_id: EventId::new(4),
    };
    assert!(!net.try_linked(attempt(), Some(key), None));
    assert_eq!(page(&net).gaps.invalid, Some(5));
    assert!(net.0.inbox.lock().unwrap().pending.is_empty());
}

#[test]
fn loss_updates_saturate_and_full_queue_does_not_wait() {
    let net = make(ON);
    for _ in 0..INBOX_MAX {
        assert!(net.try_send(attempt()));
    }
    assert!(!net.try_send(attempt()));
    net.gaps(NetworkGaps {
        tracking: Some(u64::MAX),
        ..Default::default()
    });
    net.gaps(NetworkGaps {
        tracking: Some(1),
        ring: Some(0),
        ..Default::default()
    });
    let report = page(&net);
    assert_eq!(report.gaps.queue, Some(1));
    assert_eq!(report.gaps.tracking, Some(u64::MAX));
    assert_eq!(report.gaps.ring, Some(0));
    assert_eq!(report.gaps.dns, None);
    assert!(report.context.is_none());
}

#[test]
fn pagination_deduplicates_and_reports_lost_continuations() {
    let net = make(ON);
    let duplicate = attempt();
    for i in 1..=4 {
        let mut f = duplicate.clone();
        f.socket.as_mut().unwrap().lifetime = i;
        assert!(net.try_send(f.clone()));
        f.wall = health_clock().1;
        assert!(net.try_send(f));
    }
    drain(&net);
    let mut params = NetworkParams {
        before: None,
        limit: 2,
    };
    let first = net.page(params).unwrap();
    assert_eq!(first.next_before, Some(3));
    params.before = first.next_before;
    let second = net.page(params).unwrap();
    assert!(second.continues(&first, &params));
    assert_eq!(second.next_before, None);
    assert_eq!(second.records.items()[1].seq, 1);
    assert!(net.pause(true));
    assert!(net.pause(false));
    assert!(net.try_send(attempt()));
    drain(&net);
    let reset = net.page(params).unwrap();
    assert!(!reset.continues(&first, &params));
    assert!(reset.gaps.cursor_lost && reset.records.items().is_empty());
    assert_eq!(page(&net).records.items()[0].seq, 5);
    params.before = Some(0);
    assert!(net.page(params).is_none());
}

#[test]
fn questions_and_matched_answers_expire_independently() {
    let net = make(ALL);
    net.set_udp_verified(true);
    let mut d = question();
    assert!(net.try_dns(d.clone()));
    d.answer = Some("192.0.2.34".parse().unwrap());
    d.ttl_s = Some(1);
    assert!(!net.try_dns(d.clone()));
    d.expires = Some(MonoTime::from_nanos(d.at.as_nanos() + SECOND));
    d.requester = Some(ProcessKey::new(9, 1));
    assert!(net.try_dns(d.clone()));
    drain(&net);
    let snapshot = page(&net);
    assert_eq!(snapshot.dns.items()[0], d);
    assert_eq!(snapshot.dns.items()[1].requester, None);
    let wall = snapshot.wall;
    net.consume(None, (d.expires.unwrap(), wall));
    assert_eq!(page(&net).dns.items().len(), 1);
    net.consume(
        None,
        (MonoTime::from_nanos(d.at.as_nanos() + MEMORY_NS), wall),
    );
    assert!(page(&net).dns.items().is_empty());
}

fn bucket_page(net: &Network, at: u64) -> NetworkPage {
    let scope = net.0.scope.read().unwrap();
    net.0
        .journal
        .lock()
        .unwrap()
        .page(
            &net.0,
            &scope,
            Default::default(),
            Default::default(),
            (MonoTime::from_nanos(at), health_clock().1),
            None,
        )
        .unwrap()
        .0
}

fn record(net: &Network, f: NetworkFact, image: Option<FileId>) {
    let now = (f.at, f.wall);
    let generation = net.generation();
    net.consume(Some((generation, Input::Fact(f, None, image))), now);
}

#[test]
fn operation_windows_separate_keys_images_peers_directions_and_namespaces() {
    let net = make(ALL);
    net.set_udp_verified(true);
    let mut f = udp(5);
    let sec = f.at.as_nanos() / SECOND * SECOND + SECOND;
    let image = FileId::new(4, 10);
    f.at = MonoTime::from_nanos(sec + 1);
    record(&net, f.clone(), Some(image));
    record(&net, f.clone(), Some(image));
    for i in 2..=8 {
        let mut next = f.clone();
        next.at = MonoTime::from_nanos(sec + i);
        let mut file = Some(image);
        match i {
            2 => next.traffic.as_mut().unwrap().sent = Some(7),
            3 => file = Some(FileId::new(4, 11)),
            4 => next.process = Some(ProcessKey::new(7, 2)),
            5 => next.connection.remote = Some("192.0.2.6:80".parse().unwrap()),
            6 => next.socket.as_mut().unwrap().netns = 3,
            7 => {
                next.phase = NetPhase::UdpReceive;
                next.connection.direction = Some(Direction::Inbound);
                let t = next.traffic.as_mut().unwrap();
                t.received = t.sent.take();
            }
            _ => {
                file = None;
                next.actor = NetActor::Unknown;
                next.process = None;
                next.cgroup = None;
            }
        }
        record(&net, next, file);
    }
    assert!(bucket_page(&net, sec + 9).traffic.items().is_empty());
    let snapshot = bucket_page(&net, sec + SECOND);
    let rows = snapshot.traffic.items();
    assert_eq!(rows.len(), 7);
    assert_eq!(rows[6].traffic.sent, Some(12));
    assert_eq!(rows[6].traffic.sent_packets, None);
    assert_eq!(rows[1].traffic.received, Some(5));
    assert_eq!((rows[0].process, rows[0].executable), (None, None));
    assert!(
        rows.iter()
            .all(|b| b.end.as_nanos() - b.start.as_nanos() == SECOND)
    );
    f.at = MonoTime::from_nanos(sec + SECOND + 1);
    record(&net, f.clone(), Some(image));
    f.at = MonoTime::from_nanos(sec + SECOND + 2);
    f.traffic.as_mut().unwrap().sent = Some(u64::MAX);
    record(&net, f, Some(image));
    let history = bucket_page(&net, sec + 2 * SECOND);
    assert_eq!(history.traffic.items().len(), 8);
    assert_eq!(history.traffic.items()[0].traffic.sent, Some(5));
    assert_eq!(history.gaps.traffic, Some(1));
    let running = history.totals.as_ref().unwrap().items();
    assert_eq!(running.len(), 5);
    assert_eq!(running[0].process, Some(ProcessKey::new(7, 1)));
    assert_eq!(running[0].executable, Some(image));
    assert_eq!(
        (running[0].sent, running[0].received),
        (Some(u64::MAX), Some(5))
    );
    assert!(running[0].incomplete);
    assert_eq!((running[1].process, running[1].executable), (None, None));
    assert_eq!(running[2].netns, 3);
    assert_eq!(running[3].process, Some(ProcessKey::new(7, 2)));
    assert_eq!(running[4].executable, Some(FileId::new(4, 11)));
    assert_eq!(bucket_page(&net, sec + 62 * SECOND).totals, history.totals);
    assert!(
        bucket_page(&net, sec + 62 * SECOND)
            .traffic
            .items()
            .is_empty()
    );
}

#[test]
fn socket_counter_deltas_need_a_baseline_and_never_name_a_sender() {
    let net = make(&format!("{ON}network_accounting = true"));
    let mut f = attempt();
    f.at = MonoTime::from_nanos(10);
    f.phase = NetPhase::Established;
    f.actor = NetActor::Originator;
    f.traffic = Some(measured(100, ByteSource::SocketCounter));
    record(&net, f.clone(), Some(FileId::new(4, 8)));
    f.phase = NetPhase::Transfer;
    f.at = MonoTime::from_nanos(30);
    f.traffic = Some(measured(160, ByteSource::SocketCounter));
    record(&net, f.clone(), None);
    f.at = MonoTime::from_nanos(20);
    record(&net, f.clone(), None);
    f.at = MonoTime::from_nanos(40);
    f.traffic = Some(measured(7, ByteSource::SocketCounter));
    record(&net, f.clone(), None);
    f.at = MonoTime::from_nanos(45);
    f.traffic = Some(measured(160, ByteSource::SocketCounter));
    record(&net, f.clone(), None);
    f.at = MonoTime::from_nanos(50);
    f.phase = NetPhase::Closed;
    f.connection.remote = Some("192.0.2.3:443".parse().unwrap());
    record(&net, f.clone(), None);
    f.at = MonoTime::from_nanos(60);
    f.socket.as_mut().unwrap().netns = 4;
    record(&net, f, None);
    let snapshot = bucket_page(&net, 100);
    let buckets = snapshot.traffic.items();
    assert_eq!(buckets.len(), 1);
    let b = &buckets[0];
    assert_eq!((b.start.as_nanos(), b.end.as_nanos()), (10, 30));
    assert_eq!((b.process, b.executable), (None, None));
    assert_eq!(b.traffic, measured(60, ByteSource::SocketCounter));
    assert_eq!(snapshot.gaps.traffic, Some(5));
}

#[test]
fn reads_and_writes_on_one_tcp_connection_preserve_both_measurements() {
    let net = make(&format!("{ON}network_accounting = true"));
    let mut f = attempt();
    f.phase = NetPhase::Transfer;
    f.traffic = Some(measured(12, ByteSource::Syscall));
    f.at = MonoTime::from_nanos(10);
    record(&net, f.clone(), None);
    f.at = MonoTime::from_nanos(20);
    f.traffic = Some(Traffic {
        sent: None,
        received: Some(15),
        ..f.traffic.unwrap()
    });
    record(&net, f, None);
    let snapshot = bucket_page(&net, SECOND);
    let rows = snapshot.traffic.items();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[0].traffic.sent, rows[0].traffic.received),
        (None, Some(15))
    );
    assert_eq!(
        (rows[1].traffic.sent, rows[1].traffic.received),
        (Some(12), None)
    );
    assert!(snapshot.gaps.traffic.is_none());
}

#[test]
fn durable_rows_obey_effective_scope_retention_and_cursor_progress() {
    let net = make(ALL);
    let snapshot = |fact: NetworkFact, next: u64| {
        let row = NetworkRecord {
            boot_id: BOOT,
            seq: 4,
            fact,
            event: None,
            executable: None,
        };
        let rows = Retained {
            records: List::from_items([row]),
            next_before: Some(next),
            cursor_lost: false,
        };
        net.snapshot(
            NetworkParams {
                before: Some(80),
                limit: 1,
            },
            Some((0, rows)),
        )
    };
    assert!(snapshot(attempt(), 79).is_some());
    assert!(snapshot(attempt(), 80).is_none());
    assert!(snapshot(udp(1), 79).is_none());
    let mut expired = attempt();
    expired.wall = WallTime::from_unix_nanos(expired.wall.as_unix_nanos() - 60 * SECOND);
    assert!(snapshot(expired, 79).is_none());
    assert!(page(&net).records.items().is_empty());
}

#[test]
fn mixed_sources_do_not_double_count_and_udp_counters_do_not_invent_peers() {
    let net = make(ALL);
    net.set_udp_verified(true);
    let mut f = attempt();
    let start = f.at.as_nanos();
    f.phase = NetPhase::Transfer;
    f.traffic = Some(measured(19, ByteSource::Syscall));
    record(&net, f.clone(), None);
    f.actor = NetActor::Originator;
    for delta in 1..=2 {
        f.at = MonoTime::from_nanos(start + delta);
        f.traffic = Some(measured(19 * delta, ByteSource::SocketCounter));
        record(&net, f.clone(), None);
    }
    f.connection.protocol = Protocol::Udp;
    f.socket.as_mut().unwrap().lifetime += 1;
    for delta in 3..=4 {
        f.at = MonoTime::from_nanos(start + delta);
        f.traffic = Some(measured(19 * delta, ByteSource::SocketCounter));
        record(&net, f.clone(), None);
    }
    let snapshot = bucket_page(&net, start + SECOND);
    assert_eq!(snapshot.traffic.items().len(), 1);
    assert_eq!(
        snapshot.traffic.items()[0].traffic,
        measured(19, ByteSource::Syscall)
    );
    assert_eq!(snapshot.gaps.traffic, Some(4));
}

#[test]
fn transferred_tcp_calls_are_live_only_and_totalled_for_actual_callers() {
    let (detection, live) = mpsc::sync_channel(8);
    let (store, stored) = mpsc::sync_channel(2);
    let hooks = Hooks {
        detection: Some(detection),
        store: Some(store),
        history: None,
    };
    let since = MonoTime::from_nanos(1);
    let net = Network::new(BOOT, &config(ALL), hooks, since);
    let mut f = attempt();
    f.phase = NetPhase::Established;
    f.actor = NetActor::Originator;
    f.started = Some(f.at);
    f.traffic = Some(measured(0, ByteSource::SocketCounter));
    let mut close = f.clone();
    close.phase = NetPhase::Closed;
    close.traffic = Some(measured(100, ByteSource::SocketCounter));
    assert!(net.try_send(f.clone()));
    let image = FileId::new(4, 10);
    let caller = ProcessKey::new(8, 3);
    f.phase = NetPhase::Transfer;
    f.actor = NetActor::Caller;
    f.process = Some(caller);
    f.at = health_clock().0;
    f.traffic = Some(measured(12, ByteSource::Syscall));
    assert!(net.try_linked(f.clone(), None, Some(image)));
    assert!(net.try_linked(f.clone(), None, Some(image)));
    // Same timestamp and socket; a separate operation, not a duplicate.
    f.traffic = Some(Traffic {
        sent: None,
        received: Some(9),
        ..f.traffic.unwrap()
    });
    assert!(net.try_linked(f.clone(), None, Some(image)));
    f.process = Some(ProcessKey::new(8, 4));
    assert!(net.try_linked(f, None, Some(image)));
    close.at = health_clock().0;
    assert!(net.try_send(close.clone()));
    drain(&net);
    let current = page(&net);
    assert_eq!(current.records.items().len(), 5);
    assert_eq!(
        current.gaps,
        NetworkGaps {
            activity: Some(0),
            ..Default::default()
        }
    );
    let rows = current.totals.as_ref().unwrap().items();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[0].process, rows[0].sent, rows[0].received),
        (Some(ProcessKey::new(8, 4)), None, Some(9))
    );
    assert_eq!(
        (rows[1].process, rows[1].sent, rows[1].received),
        (Some(caller), Some(12), Some(9))
    );
    assert!(rows.iter().all(|t| t.executable == Some(image)
        && t.since == since
        && !t.incomplete
        && t.source == ByteSource::Syscall));
    let detected: Vec<_> = live
        .try_iter()
        .map(|item| {
            let Live::Fact(ticket) = item else {
                panic!("expected a socket fact")
            };
            ticket.take().unwrap()
        })
        .collect();
    assert!(detected.iter().rev().eq(current.records.items()));
    let written: Vec<_> = stored.try_iter().map(|t| t.take().unwrap()).collect();
    assert_eq!(written.len(), 2);
    assert_eq!(written[0].fact.phase, NetPhase::Established);
    assert_eq!(written[1].fact, close);

    let tmp = crate::test_support::TempDir::new("tcp-history");
    let mut db = syte_store::Store::open(&tmp.path().join("state")).unwrap();
    let cov = &current.coverage;
    assert_eq!(
        db.append_network(&written, cov, current.wall, u64::MAX)
            .unwrap(),
        syte_store::NetworkAppend::Stored { removed: 0 }
    );
    let read = |params| {
        let kept = db.list_network(&params, cov, current.wall).unwrap();
        let retained = Retained {
            records: kept.records,
            next_before: kept.next_before,
            cursor_lost: kept.cursor_lost,
        };
        net.snapshot(params, Some((current.generation, retained)))
            .unwrap()
            .0
    };
    let mut params = NetworkParams {
        before: None,
        limit: 1,
    };
    let first = read(params);
    assert_eq!(first.records.items(), &written[1..]);
    params.before = first.next_before;
    let older = read(params);
    assert!(older.continues(&first, &params));
    assert_eq!(older.records.items(), &written[..1]);
    assert_eq!(older.totals, current.totals);
    assert!(live.try_recv().is_err() && stored.try_recv().is_err());
    assert!(net.pause(true));
    assert!(page(&net).totals.is_none());
    assert!(net.pause(false));
    assert!(page(&net).totals.unwrap().items().is_empty());
    assert!(net.restrict(&config(ON)));
    assert!(page(&net).totals.is_none());
}

#[test]
fn uncovered_tcp_direction_marks_only_participating_totals_after_buckets_expire() {
    for (received, partial) in [(None, false), (Some(21), false), (Some(22), true)] {
        let net = make(&format!("{ON}network_accounting = true"));
        let mut f = attempt();
        f.phase = NetPhase::Established;
        f.actor = NetActor::Originator;
        f.started = Some(MonoTime::from_nanos(1));
        f.at = MonoTime::from_nanos(2);
        f.traffic = Some(Traffic {
            received: Some(20),
            ..measured(0, ByteSource::SocketCounter)
        });
        record(&net, f.clone(), None);
        let mut op = f.clone();
        op.phase = NetPhase::Transfer;
        op.actor = NetActor::Caller;
        op.traffic = Some(measured(10, ByteSource::Syscall));
        // Two callers on the same socket and an unrelated socket in the
        // same namespace. Reuse the first group to change recency order.
        for (at, pid, lifetime) in [(3, 8, 6), (4, 9, 6), (5, 10, 7), (6, 8, 6)] {
            op.at = MonoTime::from_nanos(at);
            op.process = Some(ProcessKey::new(pid, 1));
            op.socket.as_mut().unwrap().lifetime = lifetime;
            record(&net, op.clone(), Some(FileId::new(3, 4)));
        }
        f.phase = NetPhase::Closed;
        f.at = MonoTime::from_nanos(70 * SECOND);
        f.traffic = Some(Traffic {
            received,
            // Mismatched sizes in a sampled direction do not prove a missing call.
            ..measured(900, ByteSource::SocketCounter)
        });
        record(&net, f.clone(), None);
        let p = bucket_page(&net, 71 * SECOND);
        assert_eq!(p.records.items()[0].fact, f);
        assert_eq!(p.gaps.traffic, partial.then_some(1));
        assert!(p.traffic.items().is_empty());
        let totals = p.totals.unwrap();
        assert_eq!(totals.items().len(), 3);
        for row in totals.items() {
            let pid = row.process.unwrap().pid();
            assert_eq!(row.source, ByteSource::Syscall);
            assert_eq!(row.incomplete, partial && pid != 10);
            assert_eq!(row.sent, Some(if pid == 8 { 20 } else { 10 }));
            assert_eq!(row.received, None);
        }
        if partial {
            op.at = MonoTime::from_nanos(69 * SECOND);
            op.traffic = Some(Traffic {
                sent: None,
                received: Some(2),
                ..op.traffic.unwrap()
            });
            record(&net, op, None);
            let late = bucket_page(&net, 71 * SECOND);
            assert_eq!(late.totals, Some(totals));
            assert_eq!(late.gaps.traffic, Some(2));
        }
    }
}

#[test]
fn accepted_tcp_start_is_not_a_counter_baseline_or_a_transfer_caller() {
    for (sent, received, gap) in [
        (0, 1, None),
        (1, 0, None),
        (2, 1, Some(1)),
        (0, 19, Some(1)),
    ] {
        let net = make(&format!("{ON}network_accounting = true"));
        let mut f = attempt();
        f.phase = NetPhase::Accept;
        f.connection.direction = Some(Direction::Inbound);
        f.at = MonoTime::from_nanos(10);
        f.started = Some(f.at);
        record(&net, f.clone(), None);
        f.phase = NetPhase::Closed;
        f.at = MonoTime::from_nanos(20);
        f.actor = NetActor::Originator;
        f.traffic = Some(Traffic {
            received: Some(received),
            ..measured(sent, ByteSource::SocketCounter)
        });
        record(&net, f.clone(), None);
        let p = bucket_page(&net, SECOND);
        assert_eq!(p.gaps.traffic, gap);
        assert_eq!(p.records.items()[0].fact, f);
        assert!(p.totals.unwrap().items().is_empty());
        assert!(p.traffic.items().is_empty());
    }
}

#[test]
fn a_late_call_after_a_published_close_delta_is_not_counted_again() {
    let net = make(&format!("{ON}network_accounting = true"));
    let mut f = attempt();
    f.phase = NetPhase::Established;
    f.actor = NetActor::Originator;
    f.at = MonoTime::from_nanos(10);
    f.traffic = Some(measured(0, ByteSource::SocketCounter));
    record(&net, f.clone(), None);
    f.phase = NetPhase::Closed;
    f.at = MonoTime::from_nanos(30);
    f.traffic = Some(measured(23, ByteSource::SocketCounter));
    record(&net, f.clone(), None);
    f.phase = NetPhase::Transfer;
    f.actor = NetActor::Caller;
    f.at = MonoTime::from_nanos(20);
    f.traffic = Some(measured(23, ByteSource::Syscall));
    record(&net, f, None);
    let p = bucket_page(&net, SECOND);
    assert_eq!(p.gaps.traffic, Some(1));
    assert_eq!(p.records.items().len(), 3);
    assert_eq!(p.traffic.items().len(), 1);
    let totals = p.totals.unwrap();
    assert_eq!(totals.items().len(), 1);
    assert_eq!(totals.items()[0].process, None);
    assert_eq!(totals.items()[0].sent, Some(23));
}

#[test]
fn a_burst_of_tcp_samples_cannot_displace_pending_durable_transitions() {
    let (store, stored) = mpsc::sync_channel(2);
    let hooks = Hooks {
        store: Some(store),
        ..Hooks::default()
    };
    let net = Network::new(BOOT, &config(ALL), hooks, MonoTime::from_nanos(1));
    let mut f = attempt();
    let start = f.at.as_nanos() - SECOND;
    f.at = MonoTime::from_nanos(start);
    f.started = Some(f.at);
    record(&net, f.clone(), None);
    f.phase = NetPhase::Transfer;
    f.actor = NetActor::Originator;
    for i in 1..=1100 {
        f.at = MonoTime::from_nanos(start + i);
        f.traffic = Some(measured(i, ByteSource::SocketCounter));
        record(&net, f.clone(), None);
    }
    f.phase = NetPhase::Closed;
    f.at = MonoTime::from_nanos(start + 1101);
    record(&net, f, None);
    let p = page(&net);
    assert!(p.gaps.store.is_none());
    assert_eq!(p.gaps.history, Some(78));
    assert!(p.gaps.traffic.is_some());
    let totals = p.totals.unwrap();
    let [total] = totals.items() else {
        panic!("expected one unassigned counter total")
    };
    assert_eq!(
        (total.sent, total.process, total.executable),
        (Some(1099), None, None)
    );
    let phases: Vec<_> = stored
        .try_iter()
        .map(|t| t.take().unwrap().fact.phase)
        .collect();
    assert_eq!(phases, [NetPhase::Attempt, NetPhase::Closed]);
}

#[test]
fn udp_history_budget_preserves_boundaries_and_discloses_each_omission() {
    let (store, stored) = mpsc::sync_channel(80);
    let hooks = Hooks {
        store: Some(store),
        ..Hooks::default()
    };
    let net = Network::new(BOOT, &config(ALL), hooks, health_clock().0);
    assert!(net.set_udp_verified(true));
    let mut f = udp(2);
    let second = f.at.as_nanos() / SECOND + 1;
    let start = second * SECOND;
    for i in 1..=67 {
        f.at = MonoTime::from_nanos(start + i);
        record(&net, f.clone(), None);
    }
    let mut close = f.clone();
    close.phase = NetPhase::UdpClose;
    close.connection.direction = None;
    close.traffic = None;
    record(&net, close, None);
    f.socket.as_mut().unwrap().lifetime += 1;
    f.at = MonoTime::from_nanos(start + SECOND);
    record(&net, f, None);
    let p = bucket_page(&net, start + 2 * SECOND);
    assert_eq!(p.gaps.store, Some(3));
    assert!(p.gaps.traffic.is_none());
    assert_eq!(p.totals.unwrap().items()[0].sent, Some(136));
    let phases: Vec<_> = stored
        .try_iter()
        .map(|t| t.take().unwrap().fact.phase)
        .collect();
    assert_eq!(phases.len(), 66);
    assert_eq!(&phases[64..], [NetPhase::UdpClose, NetPhase::UdpSend]);
}

#[test]
fn coalescing_precedes_the_udp_budget_and_only_real_drops_degrade_history() {
    let (store, stored) = mpsc::sync_channel(65);
    let (history, _reads) = mpsc::sync_channel(1);
    let hooks = Hooks {
        store: Some(store),
        history: Some(history),
        ..Hooks::default()
    };
    let net = Network::new(BOOT, &config(ALL), hooks, health_clock().0);
    assert!(net.set_udp_verified(true));
    let mut send = udp(1);
    send.peer_source = Some(syte_common::PeerSource::Message);
    let start = (send.at.as_nanos() / SECOND + 1) * SECOND;
    let operation = |n, lifetime| {
        let mut f = send.clone();
        f.at = MonoTime::from_nanos(start + n);
        f.socket.as_mut().unwrap().lifetime = lifetime;
        record(&net, f, None);
    };
    for n in 1..=160 {
        operation(n, 1);
    }
    for n in 161..=220 {
        operation(n, n);
    }
    // The first stream used four slots, leaving sixty for distinct streams.
    operation(221, 1);
    assert_eq!(bucket_page(&net, start + 222).gaps.store, None);
    operation(222, 222);
    let mut close = send;
    close.at = MonoTime::from_nanos(start + 223);
    close.phase = NetPhase::UdpClose;
    close.connection.direction = None;
    close.traffic = None;
    close.peer_source = None;
    record(&net, close, None);
    let page = bucket_page(&net, start + SECOND);
    assert_eq!(page.gaps.store, Some(1));
    assert_eq!(page.totals.unwrap().items()[0].sent, Some(222));
    let rows: Vec<_> = stored.try_iter().map(|t| t.take().unwrap()).collect();
    assert_eq!(rows.len(), 65);
    assert_eq!((rows[3].seq, rows[4].seq, rows[63].seq), (4, 161, 220));
    assert_eq!(rows[64].fact.phase, NetPhase::UdpClose);
    let checks = net.output_checks();
    let check = checks
        .iter()
        .find(|c| c.name.as_str() == "network_history")
        .unwrap();
    assert_eq!(check.state.as_str(), "degraded");
    assert_eq!(check.reason.as_str(), "loss_since_start");
}

#[test]
fn a_stalled_store_keeps_a_page_for_transitions_across_udp_windows() {
    let (store, stored) = mpsc::sync_channel(RECORDS_MAX);
    let hooks = Hooks {
        store: Some(store),
        ..Hooks::default()
    };
    let net = Network::new(BOOT, &config(ALL), hooks, health_clock().0);
    assert!(net.set_udp_verified(true));
    let mut send = udp(1);
    send.peer_source = Some(syte_common::PeerSource::Message);
    let start = (send.at.as_nanos() / SECOND + 1) * SECOND;
    for n in 0..256 {
        send.at = MonoTime::from_nanos(start + (n / 64) * SECOND + n);
        send.socket.as_mut().unwrap().lifetime = n + 1;
        record(&net, send.clone(), None);
    }
    for n in 1..=64 {
        let mut f = attempt();
        f.at = MonoTime::from_nanos(start + 4 * SECOND + n);
        record(&net, f, None);
    }
    assert_eq!(bucket_page(&net, start + 5 * SECOND).gaps.store, Some(64));
    drop(stored.try_recv().unwrap());
    send.at = MonoTime::from_nanos(start + 5 * SECOND);
    record(&net, send, None);
    let rows: Vec<_> = stored.try_iter().map(|t| t.take().unwrap()).collect();
    assert_eq!(rows.len(), 256);
    assert!(
        rows[191..255]
            .iter()
            .all(|r| r.fact.phase == NetPhase::Attempt)
    );
    assert_eq!(rows[255].seq, 321);
}

#[test]
fn full_taps_do_not_block_history_or_silently_lose_data() {
    let (detection, _live) = mpsc::sync_channel(1);
    let (store, _pending) = mpsc::sync_channel(1);
    let hooks = Hooks {
        detection: Some(detection),
        store: Some(store),
        history: None,
    };
    let net = Network::new(BOOT, &config(ALL), hooks, health_clock().0);
    let mut f = attempt();
    for lifetime in 1..=1026 {
        f.socket.as_mut().unwrap().lifetime = lifetime;
        assert!(net.try_send(f.clone()));
        drain(&net);
    }
    let snapshot = page(&net);
    assert_eq!(snapshot.records.items().len(), 64);
    assert_eq!(snapshot.gaps.history, Some(2));
    assert_eq!(snapshot.gaps.store, Some(1025));
    assert_eq!(snapshot.gaps.queue, Some(1025));
    assert_eq!(net.upstream_loss_count(), 1025);
    net.gaps(NetworkGaps {
        queue: Some(u64::MAX - 1),
        ..Default::default()
    });
    assert_eq!(net.upstream_loss_count(), u64::MAX);
    let missing = net
        .page(NetworkParams {
            before: Some(2),
            limit: 8,
        })
        .unwrap();
    assert!(missing.gaps.cursor_lost && missing.next_before.is_none());
}

#[test]
fn pause_and_file_revocation_invalidate_queued_live_and_store_tickets() {
    let (detection, rx) = mpsc::sync_channel(4);
    let (store, stored) = mpsc::sync_channel(4);
    let hooks = Hooks {
        detection: Some(detection),
        store: Some(store),
        history: None,
    };
    let net = Network::new(BOOT, &config(ALL), hooks, health_clock().0);
    assert!(net.set_udp_verified(true));
    let f = udp(32);
    let key = EventKey {
        boot_id: BOOT,
        event_id: EventId::new(8),
    };
    let image = FileId::new(1, 9);
    assert!(net.try_linked(f.clone(), Some(key), Some(image)));
    assert!(net.try_dns(question()));
    drain(&net);
    let snapshot = page(&net);
    let stored_row = stored.try_recv().unwrap().take().unwrap();
    assert_eq!(stored_row, snapshot.records.items()[0]);
    assert_eq!(
        (stored_row.event, stored_row.executable),
        (Some(key), Some(image))
    );
    assert!(stored.try_recv().is_err(), "names must not reach the store");
    let Live::Fact(ticket) = rx.try_recv().unwrap() else {
        panic!("expected fact")
    };
    assert_eq!(ticket.generation(), snapshot.generation);
    assert_eq!(ticket.take().unwrap().fact, f);
    let Live::Dns(name) = rx.try_recv().unwrap() else {
        panic!("expected name")
    };
    assert!(rx.try_recv().is_err(), "page reads must not replay inputs");
    assert!(net.try_send(attempt()));
    drain(&net);
    assert!(net.try_send(udp(4)));
    let pending = net.0.inbox.lock().unwrap().pending.pop_front();
    assert!(net.try_dns(question()));
    assert!(net.pause(true));
    assert!(net.0.inbox.lock().unwrap().pending.is_empty());
    assert!(name.take().is_none());
    assert!(stored.try_recv().unwrap().take().is_none());
    assert!(!net.try_send(attempt()));
    assert!(net.pause(false));
    net.consume(pending, health_clock());
    assert!(page(&net).records.items().is_empty());
    assert!(!net.try_dns(question()));
    assert!(net.set_udp_verified(true));
    assert!(net.try_dns(question()));
    drain(&net);
    assert!(net.restrict(&config(ON)));
    assert!(!net.restrict(&config(ALL)));
    assert!(!net.try_dns(question()));
    assert!(!net.try_send(udp(2)));
    let final_page = page(&net);
    assert!(final_page.dns.items().is_empty() && !final_page.coverage.accounting);
    assert_eq!(final_page.coverage.history_ms, 0);
    assert!(net.restrict(&Config::default()));
    assert!(!net.try_send(attempt()));
}

#[test]
fn raw_delivery_allows_a_scope_writer_before_consumer_reentry() {
    let net = make(&format!("{ON}network_packets=true\nudp_monitor=true"));
    let writer = net.clone();
    let (tx, rx) = mpsc::channel();
    let initial = net.generation();
    net.deliver_raw(health_clock().0, || {
        let handle = thread::spawn(move || tx.send(writer.set_udp_verified(true)).unwrap());
        assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert_ne!(net.generation(), initial);
        handle.join().unwrap();
    });
    assert_ne!(net.generation(), initial);
}

#[test]
fn upstream_losses_include_kernel_gaps_but_not_raw_events() {
    let net = make(&format!("{ON}network_packets=true"));
    let delta = NetworkGaps {
        ring: Some(2),
        tracking: Some(3),
        invalid: Some(5),
        queue: Some(7),
        ..Default::default()
    };
    net.gaps(delta);
    net.raw_gaps(net.generation(), delta);
    assert_eq!(net.upstream_loss_count(), 17);
    let gaps = page(&net).gaps;
    assert_eq!(
        (gaps.ring, gaps.tracking, gaps.invalid, gaps.queue),
        (Some(4), Some(6), Some(10), Some(14))
    );
    net.gaps(NetworkGaps {
        ring: Some(u64::MAX),
        ..Default::default()
    });
    assert_eq!(net.upstream_loss_count(), u64::MAX);
}

#[test]
fn packets_only_opt_out_preserves_independent_evidence() {
    use syte_engine::network::NetworkDetector;
    let (tx, _rx) = mpsc::sync_channel(4);
    let hooks = Hooks {
        detection: Some(tx),
        ..Hooks::default()
    };
    let on = config(&ALL.replace("[agent]", "[agent]\nnetwork_packets=true"));
    let net = Network::new(BOOT, &on, hooks, MonoTime::from_nanos(1));
    assert!(net.set_udp_verified(true));
    let generation = net.generation();
    let mut f = attempt();
    f.connection.remote = Some("198.51.100.4:443".parse().unwrap());
    let mut detector = NetworkDetector::new(BOOT);
    let finding = detector.observe(&f).pop().unwrap();
    assert!(net.activity(Some(generation), &finding, Some(FileId::new(3, 4))));
    assert!(net.try_send(f));
    assert!(net.try_dns(question()));
    drain(&net);
    assert!(net.record_packets(generation, health_clock().0, 0, false, &[]));
    let (before, permit) = net.snapshot(Default::default(), None).unwrap();
    assert!(before.packets.is_some());
    assert_eq!(before.activity.unwrap().items().len(), 1);
    assert!(permit.while_current(|| ()).is_some());
    assert!(net.restrict(&config(ALL)));
    assert!(permit.while_current(|| ()).is_none());
    let after = page(&net);
    assert!(after.packets.is_none());
    assert_eq!(after.generation, generation);
    assert_eq!(after.records.items().len(), 1);
    assert_eq!(after.dns.items().len(), 1);
    assert_eq!(after.activity.unwrap().items().len(), 1);
}

#[test]
fn activity_needs_detection_and_is_revoked_with_its_scope() {
    use syte_engine::network::NetworkDetector;
    let (tx, _rx) = mpsc::sync_channel(4);
    let hooks = Hooks {
        detection: Some(tx),
        ..Hooks::default()
    };
    let net = Network::new(BOOT, &config(ALL), hooks, MonoTime::from_nanos(1));
    assert!(page(&net).activity.unwrap().items().is_empty());
    let mut f = attempt();
    f.connection.remote = Some("198.51.100.4:443".parse().unwrap());
    let mut detector = NetworkDetector::new(BOOT);
    let finding = detector.observe(&f).pop().unwrap();
    let image = Some(FileId::new(3, 4));
    assert!(net.activity(Some(net.generation()), &finding, image));
    let (shown, permit) = net.snapshot(Default::default(), None).unwrap();
    assert_eq!(permit.expires, f.at.as_nanos() + NETWORK_ACTIVITY_NS);
    assert_eq!(shown.activity.unwrap().items()[0].executable, image);
    assert_eq!(shown.gaps.activity, Some(0));
    let old = net.generation();
    assert!(net.pause(true));
    assert!(permit.while_current(|| ()).is_none());
    assert!(page(&net).activity.is_none());
    assert!(page(&net).gaps.activity.is_none());
    assert!(net.pause(false));
    assert!(net.activity(Some(old), &finding, image));
    assert!(page(&net).activity.unwrap().items().is_empty());
    assert!(net.activity(Some(net.generation()), &finding, image));
    assert!(net.restrict(&config(ON)));
    assert!(page(&net).activity.is_none());
    let missing = page(&make(ALL));
    assert!(missing.activity.is_none() && missing.gaps.activity.is_none());
}
