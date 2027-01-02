use super::*;
use crate::{Decoded, EventId, LineError, RequestId, RequestLine, Response, ResponseLine};

const BOOT: BootId = BootId::from_bytes([7; 16]);
const NOW: MonoTime = MonoTime::from_nanos(100);
const WALL: WallTime = WallTime::from_unix_nanos(1_000_000_000);

fn attempt() -> NetworkFact {
    NetworkFact {
        at: NOW,
        wall: WALL,
        phase: NetPhase::Attempt,
        socket: Some(SocketKey {
            netns: 1,
            lifetime: u64::MAX,
        }),
        connection: Connection {
            protocol: Protocol::Tcp,
            direction: Some(Direction::Outbound),
            local: None,
            remote: Some("192.0.2.4:443".parse().unwrap()),
        },
        peer_source: None,
        process: Some(ProcessKey::new(7, 50)),
        actor: NetActor::Caller,
        cgroup: None,
        ifindex: None,
        started: None,
        errno: None,
        traffic: None,
    }
}

fn record(seq: u64) -> NetworkRecord {
    NetworkRecord {
        boot_id: BOOT,
        seq,
        fact: attempt(),
        event: None,
        executable: None,
    }
}

fn page() -> NetworkPage {
    NetworkPage {
        boot_id: BOOT,
        at: NOW,
        wall: WALL,
        generation: 1,
        next_before: None,
        records: List::from_items([record(5)]),
        traffic: List::new(),
        totals: None,
        dns: List::new(),
        context: None,
        activity: None,
        packets: None,
        coverage: NetworkCoverage {
            enabled: true,
            ..Default::default()
        },
        gaps: NetworkGaps::default(),
    }
}

fn traffic() -> Traffic {
    Traffic {
        source: ByteSource::Syscall,
        sent: Some(0),
        received: None,
        sent_packets: None,
        received_packets: None,
    }
}

fn question() -> DnsEvidence {
    DnsEvidence {
        at: NOW,
        local: "[2001:db8::1]:40000".parse().unwrap(),
        remote: "[2001:db8::2]:53".parse().unwrap(),
        netns: Some(1),
        question: NameText::from("example.com"),
        qtype: 1,
        answer: None,
        ttl_s: None,
        expires: None,
        requester: attempt().process,
    }
}

#[test]
fn tcp_phases_need_matching_endpoints_actor_and_time() {
    let mut f = attempt();
    assert!(f.valid());
    f.connection.direction = Some(Direction::Inbound);
    assert!(!f.valid());
    f.phase = NetPhase::Accept;
    assert!(f.valid());
    f.phase = NetPhase::Listen;
    assert!(!f.valid());
    f.connection.local = Some("[::]:443".parse().unwrap());
    f.connection.remote = None;
    f.connection.direction = None;
    assert!(f.valid());
    f.actor = NetActor::Unknown;
    f.process = None;
    assert!(!f.valid());
    f.phase = NetPhase::Closed;
    assert!(f.valid());
    f.cgroup = Some(1);
    assert!(!f.valid());
    let mut f = attempt();
    f.phase = NetPhase::Established;
    assert!(!f.valid());
    f.actor = NetActor::Originator;
    f.started = Some(MonoTime::from_nanos(99));
    assert!(f.valid());
    f.errno = Some(111);
    assert!(!f.valid());
    f.phase = NetPhase::Failed;
    assert!(f.valid());
    f.errno = Some(0);
    assert!(!f.valid());
    f.errno = None;
    for start in [0, 49, 101] {
        f.started = Some(MonoTime::from_nanos(start));
        assert!(!f.valid());
    }
    for bad in ["192.0.2.3:0", "[::]:9", "[::ffff:0.0.0.0]:80"] {
        let mut f = attempt();
        f.connection.remote = Some(bad.parse().unwrap());
        assert!(!f.valid());
    }
    let mut row = record(1);
    row.event = Some(EventKey {
        boot_id: BootId::from_bytes([8; 16]),
        event_id: EventId::new(4),
    });
    assert!(!row.valid());
}

#[test]
fn udp_operations_are_directional_and_zero_is_not_unknown() {
    let mut f = attempt();
    f.phase = NetPhase::UdpSend;
    assert!(!f.valid());
    f.connection.protocol = Protocol::Udp;
    f.traffic = Some(traffic());
    assert!(f.valid());
    let json = serde_json::to_string(&f).unwrap();
    assert!(json.contains(
        r#""phase":"udp_send","socket":{"netns":"1","lifetime":"18446744073709551615"}"#
    ));
    assert!(json.contains(r#""traffic":{"source":"syscall","sent":"0"}"#));
    for bad in ["0", "\"00\"", "\"-1\""] {
        let invalid = json.replace(r#""0""#, bad);
        assert!(serde_json::from_str::<NetworkFact>(&invalid).is_err());
    }
    f.phase = NetPhase::UdpReceive;
    f.connection.direction = Some(Direction::Inbound);
    assert!(!f.valid());
    let mut t = Traffic {
        sent: None,
        ..traffic()
    };
    assert!(!t.valid());
    t.received = Some(8);
    f.traffic = Some(t);
    assert!(f.valid());
    t.received_packets = Some(0);
    assert!(!t.valid());
    f.traffic = None;
    f.connection.direction = None;
    f.connection.remote = None;
    for phase in [NetPhase::UdpOpen, NetPhase::UdpClose] {
        f.phase = phase;
        assert!(f.valid());
    }
    f.socket = None;
    assert!(!f.valid());
}

#[test]
fn udp_binds_need_a_local_endpoint_and_caller_but_no_peer_or_traffic() {
    let mut f = attempt();
    f.phase = NetPhase::UdpBind;
    f.connection = Connection {
        protocol: Protocol::Udp,
        direction: None,
        local: Some("[::]:5500".parse().unwrap()),
        remote: None,
    };
    assert!(f.valid());
    let json = serde_json::to_string(&f).unwrap();
    assert!(json.contains(r#""phase":"udp_bind""#));
    assert!(json.contains(r#""connection":{"protocol":"udp","local":"[::]:5500"}"#));
    assert_eq!(serde_json::from_str::<NetworkFact>(&json).unwrap(), f);
    for change in [
        (|f| f.connection.local = None) as fn(&mut NetworkFact),
        |f| f.connection.local = Some("[::]:0".parse().unwrap()),
        |f| f.connection.remote = Some("[2001:db8::2]:53".parse().unwrap()),
        |f| f.connection.direction = Some(Direction::Inbound),
        |f| f.connection.protocol = Protocol::Tcp,
        |f| (f.actor, f.process) = (NetActor::Unknown, None),
        |f| f.actor = NetActor::Originator,
        |f| f.traffic = Some(traffic()),
        |f| f.errno = Some(98),
    ] {
        let mut bad = f.clone();
        change(&mut bad);
        assert!(!bad.valid(), "{bad:?}");
    }
}

#[test]
fn an_unknown_udp_peer_is_absent_and_needs_a_socket_and_direction() {
    let mut f = attempt();
    f.phase = NetPhase::UdpSend;
    f.connection.protocol = Protocol::Udp;
    f.connection.remote = None;
    f.traffic = Some(traffic());
    assert!(f.valid());
    let json = serde_json::to_string(&f).unwrap();
    assert!(json.contains(r#""connection":{"protocol":"udp","direction":"outbound"}"#));
    assert_eq!(serde_json::from_str::<NetworkFact>(&json).unwrap(), f);
    for placeholder in ["0.0.0.0:0", "0.0.0.0:53", "[::]:0", "192.0.2.4:0"] {
        let mut bad = f.clone();
        bad.connection.remote = Some(placeholder.parse().unwrap());
        assert!(!bad.valid());
    }
    let bucket = TrafficBucket {
        start: MonoTime::from_nanos(60),
        end: NOW,
        socket: f.socket,
        connection: f.connection.clone(),
        peer_source: None,
        process: f.process,
        executable: None,
        traffic: traffic(),
    };
    assert!(bucket.valid());
    for change in [
        (|b| b.socket = None) as fn(&mut TrafficBucket),
        |b| b.connection.direction = None,
        |b| b.connection.protocol = Protocol::Tcp,
        |b| (b.process, b.traffic.source) = (None, ByteSource::SocketCounter),
    ] {
        let mut bad = bucket.clone();
        change(&mut bad);
        assert!(!bad.valid(), "{bad:?}");
    }
    for change in [
        (|f| f.socket = None) as fn(&mut NetworkFact),
        |f| f.connection.direction = None,
        |f| f.connection.direction = Some(Direction::Inbound),
        |f| f.phase = NetPhase::Transfer,
        |f| (f.phase, f.connection.protocol) = (NetPhase::Attempt, Protocol::Tcp),
    ] {
        let mut bad = f.clone();
        change(&mut bad);
        assert!(!bad.valid(), "{bad:?}");
    }
    f.phase = NetPhase::UdpReceive;
    f.connection.direction = Some(Direction::Inbound);
    f.traffic = None;
    assert!(f.valid());
}

#[test]
fn peer_source_is_optional_explicit_and_needs_a_udp_peer() {
    let mut f = attempt();
    f.phase = NetPhase::UdpSend;
    f.connection.protocol = Protocol::Udp;
    let json = serde_json::to_string(&f).unwrap();
    assert!(f.valid() && !json.contains("peer_source"));
    assert_eq!(serde_json::from_str::<NetworkFact>(&json).unwrap(), f);
    f.peer_source = Some(PeerSource::ConnectedSocket);
    let json = serde_json::to_string(&f).unwrap();
    assert!(json.contains(r#""peer_source":"connected_socket""#));
    assert_eq!(serde_json::from_str::<NetworkFact>(&json).unwrap(), f);
    assert!(f.valid() && f.peer_evidence() == f.connection.remote);
    let mut receive = f.clone();
    receive.phase = NetPhase::UdpReceive;
    receive.connection.direction = Some(Direction::Inbound);
    for (source, evidence) in [
        (None, None),
        (Some(PeerSource::ConnectedSocket), None),
        (Some(PeerSource::Message), f.connection.remote),
    ] {
        receive.peer_source = source;
        assert!(receive.valid());
        assert_eq!(receive.peer_evidence(), evidence);
    }
    for change in [
        (|f| f.connection.remote = None) as fn(&mut NetworkFact),
        |f| (f.phase, f.connection.protocol) = (NetPhase::Attempt, Protocol::Tcp),
        |f| (f.phase, f.traffic) = (NetPhase::Transfer, Some(traffic())),
    ] {
        let mut bad = f.clone();
        change(&mut bad);
        assert!(!bad.valid(), "{bad:?}");
        bad.peer_source = None;
        assert!(bad.valid(), "{bad:?}");
    }
}

#[test]
fn no_sender_claim_from_socket_counters() {
    let mut f = attempt();
    f.phase = NetPhase::Transfer;
    assert!(!f.valid());
    f.actor = NetActor::Originator;
    f.traffic = Some(traffic());
    assert!(!f.valid());
    let t = Traffic {
        source: ByteSource::SocketCounter,
        received: Some(u64::MAX),
        ..traffic()
    };
    f.traffic = Some(t);
    assert!(f.valid());
    let mut bucket = TrafficBucket {
        start: MonoTime::from_nanos(50),
        end: NOW,
        socket: f.socket,
        connection: f.connection,
        peer_source: None,
        process: f.process,
        executable: None,
        traffic: t,
    };
    assert!(!bucket.valid());
    bucket.process = None;
    assert!(bucket.valid());
    let mut p = page();
    p.traffic = List::from_items([bucket]);
    assert!(!p.valid());
    p.coverage.accounting = true;
    assert!(p.valid());
}

#[test]
fn dns_requires_canonical_questions_complete_answers_and_active_scope() {
    let mut d = question();
    assert!(d.valid_at(NOW));
    assert!(!d.valid_at(MonoTime::from_nanos(300_000_000_100)));
    d.question = NameText::from("Example.com");
    assert!(!d.valid());
    d = question();
    d.answer = Some("192.0.2.4".parse().unwrap());
    assert!(!d.valid());
    d.ttl_s = Some(1);
    d.expires = Some(MonoTime::from_nanos(1_000_000_101));
    assert!(!d.valid());
    d.expires = Some(MonoTime::from_nanos(1_000_000_100));
    assert!(d.valid_at(NOW));
    assert!(!d.valid_at(d.expires.unwrap()));
    let mut p = page();
    p.dns = List::from_items([d.clone()]);
    p.coverage.dns = true;
    assert!(!p.valid());
    p.coverage.udp = true;
    assert!(p.valid());
    p.coverage.paused = true;
    assert!(!p.valid());
    d.qtype = 28;
    assert!(!d.valid());
    d.answer = Some("2001:db8::1".parse().unwrap());
    assert!(d.valid());
    d.netns = None;
    assert!(!d.valid());
}

#[test]
fn pages_are_bounded_ordered_exclusive_and_retention_scoped() {
    let mut p = page();
    let mut params = NetworkParams {
        before: Some(6),
        limit: 1,
    };
    p.next_before = Some(5);
    assert!(p.valid_for(&params));
    params.before = Some(5);
    assert!(!p.valid_for(&params));
    let mut older = page();
    older.records = List::from_items([record(4)]);
    assert!(older.continues(&p, &params));
    older.generation += 1;
    assert!(!older.continues(&p, &params));
    older.generation = p.generation;
    older.gaps.cursor_lost = true;
    assert!(!older.continues(&p, &params));
    params.before = None;
    p.records = List::from_items([record(6), record(5)]);
    assert!(p.valid());
    assert!(!p.valid_for(&params));
    p.records = List::from_items([record(4), record(5)]);
    assert!(!p.valid());
    p.records = List::from_items((1..=65).rev().map(record));
    p.next_before = None;
    assert!(!p.valid());
    let mut old = record(1);
    old.boot_id = BootId::from_bytes([9; 16]);
    old.fact.wall = WallTime::from_unix_nanos(999_000_000);
    p.records = List::from_items([old]);
    assert!(!p.valid());
    p.coverage.history_ms = 1;
    assert!(!p.valid());
    p.coverage.history_ms = 2;
    p.next_before = Some(777);
    assert!(p.valid());
    p.gaps.cursor_lost = true;
    assert!(!p.valid());
}

#[test]
fn v1_network_wire_is_additive_but_rejects_out_of_scope_data() {
    let request =
        RequestLine::decode(br#"{"v":1,"id":"1","type":"network.list","body":{}}"#).unwrap();
    assert_eq!(
        request.request,
        crate::Request::NetworkList(NetworkParams::default())
    );
    let mut p = page();
    p.gaps.ring = Some(u64::MAX);
    let line = |p| ResponseLine {
        id: Some(RequestId::new(1)),
        response: Response::Network(Box::new(p)),
    };
    let expected = line(p.clone());
    let json = String::from_utf8(expected.encode().unwrap()).unwrap();
    assert!(json.starts_with(r#"{"v":1,"id":"1","type":"network","body":{"boot_id":"#));
    assert!(json.contains(r#""at":"100","wall":"1000000000","generation":"1","records":["#));
    assert!(json.contains(r#""gaps":{"cursor_lost":false,"ring":"18446744073709551615"}"#));
    let future = json.replacen(r#""body":{"#, r#""body":{"future":1,"#, 1);
    assert_eq!(
        ResponseLine::decode(future.as_bytes()),
        Ok(Decoded::Message(expected))
    );
    let denied = json.replace(r#""enabled":true"#, r#""enabled":false"#);
    assert_eq!(
        ResponseLine::decode(denied.as_bytes()),
        Err(LineError::InvalidBody)
    );
    p.coverage.enabled = false;
    assert_eq!(line(p).encode(), Err(LineError::InvalidBody));
}

#[test]
fn reload_can_narrow_but_never_expand_live_scope() {
    let enabled = Config::from_toml_str(
        "[agent]\nnetwork_monitor = true\nnetwork_accounting = true\nnetwork_detection = true\nudp_monitor = true\ndns_queries = true\n[store]\nnetwork_history_ms = 60000",
    ).unwrap();
    let restricted =
        Config::from_toml_str("agent.network_monitor = true\nstore.network_history_ms = 2000")
            .unwrap();
    let legacy =
        Config::from_toml_str("agent.udp_monitor = true\nagent.dns_queries = true").unwrap();
    let mut scope = NetworkCoverage::from(&enabled);
    assert!(scope.enabled && scope.udp && scope.dns && scope.accounting && scope.detection);
    assert_eq!(scope.history_ms, 60_000);
    assert!(scope.restrict(&restricted));
    assert_eq!(scope, NetworkCoverage::from(&restricted));
    assert!(!scope.restrict(&enabled));
    assert_eq!(scope.history_ms, 2_000);
    assert!(scope.restrict(&legacy));
    assert_eq!(scope, NetworkCoverage::default());
    assert!(!scope.restrict(&enabled));
    assert_eq!(scope, NetworkCoverage::default());
}

fn total(pid: u32) -> TrafficTotal {
    TrafficTotal {
        since: MonoTime::from_nanos(1),
        last: NOW,
        netns: u64::MAX,
        protocol: Protocol::Tcp,
        source: ByteSource::Syscall,
        process: Some(ProcessKey::new(pid, 4)),
        executable: Some(FileId::new(u64::MAX, u128::MAX)),
        sent: Some(u64::MAX),
        received: Some(u64::MAX),
        incomplete: true,
    }
}

#[test]
fn byte_totals_are_additive_scoped_and_unique() {
    let mut p = page();
    let old = serde_json::to_string(&p).unwrap();
    assert!(!old.contains("totals"));
    assert_eq!(serde_json::from_str::<NetworkPage>(&old).unwrap(), p);
    p.totals = Some(List::new());
    assert!(!p.valid());
    p.coverage.accounting = true;
    assert!(p.valid());
    p.records = List::new();
    p.coverage.paused = true;
    assert!(!p.valid());
    p.coverage.paused = false;
    let mut op = total(1);
    op.sent = Some(0);
    op.received = None;
    op.incomplete = false;
    let counter = TrafficTotal {
        source: ByteSource::SocketCounter,
        process: None,
        executable: None,
        ..op.clone()
    };
    p.totals = Some(List::from_items([op.clone(), counter.clone()]));
    assert!(p.valid());
    let json = serde_json::to_value(&p).unwrap();
    assert_eq!(json["totals"][0]["sent"], "0");
    assert!(json["totals"][0].get("received").is_none());
    assert_eq!(serde_json::from_value::<NetworkPage>(json).unwrap(), p);
    let mut bad = counter;
    bad.process = op.process;
    p.totals = Some(List::from_items([bad]));
    assert!(!p.valid());
    for change in [
        (|t| t.process = None) as fn(&mut TrafficTotal),
        |t| t.process = Some(ProcessKey::new(1, 101)),
        |t| t.executable = Some(FileId::new(1, 0)),
        |t| t.netns = 0,
        |t| t.since = MonoTime::from_nanos(0),
        |t| t.last = MonoTime::from_nanos(101),
        |t| t.sent = None,
    ] {
        let mut bad = op.clone();
        change(&mut bad);
        p.totals = Some(List::from_items([bad]));
        assert!(!p.valid());
    }
    let mut other = op.clone();
    other.sent = Some(4);
    p.totals = Some(List::from_items([op.clone(), other.clone()]));
    assert!(!p.valid());
    other.protocol = Protocol::Udp;
    p.totals = Some(List::from_items([op.clone(), other.clone()]));
    assert!(!p.valid());
    p.coverage.udp = true;
    assert!(p.valid());
    other.since = MonoTime::from_nanos(2);
    p.totals = Some(List::from_items([op, other]));
    assert!(!p.valid());
    p.totals = Some(List::from_items((1..=65).map(total)));
    assert!(!p.valid());
}

fn packet_check(state: &str) -> CoverageCheck {
    CoverageCheck {
        name: crate::Ident::new("network_packets").unwrap(),
        state: crate::Ident::new(state).unwrap(),
        reason: crate::Ident::new("fixed_headers").unwrap(),
        required: false,
        last_success_age_s: None,
    }
}

fn packets() -> PacketWindow {
    PacketWindow {
        since: MonoTime::from_nanos(1),
        checked: NOW,
        partial: false,
        kernel_dropped: 0,
        rejected: 0,
        omitted: 0,
        peers: List::from_items([PacketPeer {
            peer: "2001:db8::1".parse().unwrap(),
            ifindex: 7,
            protocol: 58,
            icmp: Some([128, 0]),
            direction: Direction::Outbound,
            count: 1,
        }]),
    }
}

#[test]
fn packet_windows_need_current_consent_unique_rows_and_real_counts() {
    let mut p = page();
    p.packets = Some(packets());
    assert!(!p.valid());
    p.coverage.checks = List::from_items([packet_check("live")]);
    assert!(p.valid());
    let row = packets().peers.items()[0];
    for bad in [
        PacketPeer { count: 0, ..row },
        PacketPeer { ifindex: 0, ..row },
        PacketPeer { protocol: 1, ..row },
        PacketPeer { icmp: None, ..row },
        PacketPeer { protocol: 6, ..row },
        PacketPeer {
            protocol: 17,
            icmp: None,
            ..row
        },
        PacketPeer {
            protocol: 44,
            icmp: None,
            ..row
        },
        PacketPeer {
            peer: "ff02::1".parse().unwrap(),
            ..row
        },
        PacketPeer {
            peer: "::ffff:192.0.2.1".parse().unwrap(),
            ..row
        },
    ] {
        p.packets.as_mut().unwrap().peers = List::from_items([bad]);
        assert!(!p.valid(), "{bad:?}");
    }
    p.packets.as_mut().unwrap().peers = List::from_items([row, PacketPeer { count: 2, ..row }]);
    assert!(!p.valid());
    p.packets = Some(packets());
    p.packets.as_mut().unwrap().kernel_dropped = 1;
    assert!(!p.valid());
    p.coverage.checks = List::from_items([packet_check("degraded")]);
    assert!(p.valid());
    p.coverage.paused = true;
    assert!(!p.valid());
    p.coverage.paused = false;
    p.at = MonoTime::from_nanos(packets().expires());
    assert!(!p.valid());
    p.at = NOW;
    p.coverage.checks = List::from_items([packet_check("degraded"), packet_check("off")]);
    assert!(!p.valid());
}

#[test]
fn full_pages_fit_one_line_and_display_matches_expire() {
    let label = NameText::from("\\".repeat(256).as_str());
    let mut item = PeerContext {
        peer: "192.0.2.4".parse().unwrap(),
        prefix: "192.0.2.0".parse().unwrap(),
        prefix_len: 24,
        source: label.clone(),
        generation: 9,
        published: WALL,
        expires: WallTime::from_unix_nanos(2_000_000_000),
        country: Some(label.clone()),
        country_code: None,
        asn: Some(64496),
        organization: Some(label),
    };
    assert!(!item.valid_at(item.expires));
    item.prefix_len = 32;
    assert!(!item.valid_at(WALL));
    item.prefix = item.peer;
    assert!(item.valid_at(WALL));
    let mut p = page();
    p.coverage.udp = true;
    p.coverage.dns = true;
    p.coverage.accounting = true;
    p.context = Some(List::from_items(vec![item; NETWORK_PAGE_SIZE]));
    p.coverage.checks = List::from_items([packet_check("live")]);
    let row = packets().peers.items()[0];
    p.packets = Some(PacketWindow {
        peers: List::from_items((1..=64).map(|ifindex| PacketPeer {
            ifindex,
            count: u64::MAX,
            ..row
        })),
        ..packets()
    });
    p.records = List::from_items((1..=64).rev().map(record));
    p.dns = List::from_items(vec![question(); NETWORK_PAGE_SIZE]);
    let bucket = TrafficBucket {
        start: MonoTime::from_nanos(2),
        end: NOW,
        socket: attempt().socket,
        connection: attempt().connection,
        peer_source: None,
        process: attempt().process,
        executable: None,
        traffic: traffic(),
    };
    p.traffic = List::from_items(vec![bucket; NETWORK_PAGE_SIZE]);
    p.totals = Some(List::from_items((1..=64).map(total)));
    p.coverage.detection = true;
    p.activity = Some(List::from_items(vec![
        NetworkActivity {
            executable: Some(FileId::new(u64::MAX, u128::MAX)),
            netns: u64::MAX,
            omitted: u64::MAX,
            incomplete: true,
            ..activity()
        };
        NETWORK_PAGE_SIZE
    ]));
    let line = ResponseLine {
        id: Some(RequestId::new(u64::MAX)),
        response: Response::Network(Box::new(p)),
    };
    let encoded = line.encode().unwrap();
    assert_eq!(ResponseLine::decode(&encoded), Ok(Decoded::Message(line)));
}

fn activity() -> NetworkActivity {
    NetworkActivity {
        kind: ActivityKind::Periodic,
        at: NOW,
        wall: WALL,
        process: ProcessKey::new(7, 50),
        executable: None,
        netns: 1,
        protocol: Protocol::Udp,
        peer: "192.0.2.4:443".parse().unwrap(),
        peer_source: Some(PeerSource::ConnectedSocket),
        started: Some(MonoTime::from_nanos(60)),
        interval_ns: Some(8),
        samples: Some(6),
        omitted: 0,
        incomplete: false,
    }
}

#[test]
fn activity_is_additive_detection_scoped_and_consistent_by_process() {
    let old = page();
    let json = serde_json::to_string(&old).unwrap();
    assert!(!json.contains("activity"));
    assert_eq!(serde_json::from_str::<NetworkPage>(&json).unwrap(), old);

    let first = NetworkActivity {
        kind: ActivityKind::FirstPeer,
        protocol: Protocol::Tcp,
        peer_source: None,
        started: None,
        interval_ns: None,
        samples: None,
        omitted: 3,
        ..activity()
    };
    let mut p = page();
    p.activity = Some(List::new());
    assert!(!p.valid());
    p.coverage.detection = true;
    assert!(p.valid());
    p.activity = Some(List::from_items([first.clone()]));
    assert!(p.valid());
    let json = serde_json::to_string(&p.activity).unwrap();
    assert!(json.starts_with(r#"[{"kind":"first_peer","at":"100","wall":"1000000000","#));
    assert!(
        json.ends_with(r#""netns":"1","protocol":"tcp","peer":"192.0.2.4:443","omitted":"3"}]"#)
    );
    p.activity = Some(List::from_items([activity(), first.clone()]));
    assert!(!p.valid());
    p.coverage.udp = true;
    assert!(p.valid());
    assert_eq!(
        serde_json::from_str::<NetworkPage>(&serde_json::to_string(&p).unwrap()).unwrap(),
        p
    );
    for change in [
        (|p| p.coverage.detection = false) as fn(&mut NetworkPage),
        |p| p.coverage.paused = true,
    ] {
        let mut bad = p.clone();
        bad.records = List::new();
        change(&mut bad);
        assert!(!bad.valid());
        bad.activity = None;
        assert!(bad.valid());
    }
    // Newest first, and one omitted count per process and kind.
    let earlier = NetworkActivity {
        at: MonoTime::from_nanos(99),
        ..first.clone()
    };
    p.activity = Some(List::from_items([earlier.clone(), first.clone()]));
    assert!(!p.valid());
    p.activity = Some(List::from_items([first.clone(), earlier.clone()]));
    assert!(p.valid());
    let other = NetworkActivity {
        omitted: 2,
        ..earlier
    };
    p.activity = Some(List::from_items([first, other]));
    assert!(!p.valid());
}

#[test]
fn activity_fields_match_their_kind_and_expire_with_the_detector() {
    let a = activity();
    assert!(a.valid_at(NOW));
    assert!(a.valid_at(MonoTime::from_nanos(99 + NETWORK_ACTIVITY_NS)));
    assert!(!a.valid_at(MonoTime::from_nanos(100 + NETWORK_ACTIVITY_NS)));
    assert!(!a.valid_at(MonoTime::from_nanos(99)));
    for change in [
        (|a| a.kind = ActivityKind::FirstPeer) as fn(&mut NetworkActivity),
        |a| a.samples = None,
        |a| a.samples = Some(1),
        |a| a.interval_ns = Some(0),
        |a| a.started = Some(a.at),
        |a| a.process = ProcessKey::new(7, 101),
        |a| a.netns = 0,
        |a| a.peer = "0.0.0.0:443".parse().unwrap(),
        |a| a.peer = "192.0.2.4:0".parse().unwrap(),
        |a| a.protocol = Protocol::Tcp,
    ] {
        let mut bad = a.clone();
        change(&mut bad);
        assert!(!bad.valid_at(NOW), "{bad:?}");
    }
}
