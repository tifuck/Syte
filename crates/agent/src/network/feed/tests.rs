use std::net::SocketAddr;

use syte_common::{
    Argv, BootId, ByteSource, Direction, EventStamper, Exec, Exit, HostId, MonoTime, NameText,
    ProcessRef, ProcessSnapshot, Protocol, SensorEvent, SocketKey, Traffic,
};
use syte_sensor_linux::exec::sensor::tcp::TcpStatus;
use syte_sensor_linux::procfs::parse::parse_stat;

use super::super::health::Health;
use super::*;
use crate::alerts::health_clock;
use crate::network::{Hooks, NetworkFact, NetworkPage};
use crate::test_support::WAIT;

const BOOT: BootId = BootId::from_bytes([7; 16]);
const ALL: &str = "[agent]\nnetwork_monitor = true\nnetwork_accounting = true\nudp_monitor = true\ndns_queries = true";

fn config(text: &str) -> Config {
    Config::from_toml_str(text).unwrap()
}

fn sources(host: bool) -> Sources {
    let datagrams = Datagrams::with_dns_answers();
    datagrams.activate_dns(5);
    Sources {
        exec: Some(Arc::default()),
        datagrams: Some(Arc::new(datagrams)),
        control: None,
        host,
        proc_root: "/proc".into(),
    }
}

fn start(text: &str, sources: Sources) -> (Feed, SyncSender<NetworkFact>, Tap) {
    let (network, worker) = Network::start(BOOT, &config(text), Hooks::default()).unwrap();
    let (inputs, facts, tap) = Inputs::new();
    let feed = Feed::start(network, worker, inputs, sources).unwrap();
    (feed, facts, tap)
}

fn stop(mut feed: Feed) -> bool {
    let deadline = Instant::now() + WAIT;
    feed.flush(deadline) && feed.finish(deadline)
}

fn page(network: &Network) -> NetworkPage {
    network.page(Default::default()).unwrap()
}

fn state(page: &NetworkPage, name: &str) -> (String, String) {
    let rows = page.coverage.checks.items();
    let mut found = rows.iter().filter(|c| c.name.as_str() == name);
    let row = found.next().unwrap_or_else(|| panic!("no {name}"));
    assert!(found.next().is_none(), "{name}");
    (row.state.as_str().into(), row.reason.as_str().into())
}

fn is(found: (String, String), state: &str, reason: &str) -> bool {
    found == (state.into(), reason.into())
}

fn me() -> ProcessKey {
    let pid = std::process::id();
    let stat = parse_stat(&std::fs::read("/proc/self/stat").unwrap()).unwrap();
    ProcessKey::new(pid, stat.start_ns().unwrap())
}

fn fact(phase: NetPhase) -> NetworkFact {
    let (at, wall) = health_clock();
    let listen = phase == NetPhase::Listen;
    let udp = phase == NetPhase::UdpSend;
    NetworkFact {
        at,
        wall,
        phase,
        socket: Some(SocketKey {
            netns: 5,
            lifetime: 6,
        }),
        connection: Connection {
            protocol: if udp { Protocol::Udp } else { Protocol::Tcp },
            direction: (!listen).then_some(Direction::Outbound),
            local: Some("192.0.2.1:40000".parse().unwrap()),
            remote: (!listen).then(|| "192.0.2.4:53".parse().unwrap()),
        },
        peer_source: udp.then_some(syte_common::PeerSource::Message),
        process: Some(me()),
        actor: NetActor::Caller,
        cgroup: None,
        ifindex: None,
        started: None,
        errno: None,
        traffic: udp.then_some(Traffic {
            source: ByteSource::Syscall,
            sent: Some(29),
            received: None,
            sent_packets: None,
            received_packets: None,
        }),
    }
}

fn wait_for(network: &Network, ready: impl Fn(&NetworkPage) -> bool) -> NetworkPage {
    let end = Instant::now() + WAIT;
    loop {
        let page = page(network);
        if ready(&page) {
            return page;
        }
        assert!(Instant::now() < end, "timed out");
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn an_opt_out_revokes_readers_sensors_and_packets_and_an_opt_in_waits() {
    let from = sources(true);
    let (exec, datagrams) = (from.exec.clone().unwrap(), from.datagrams.clone().unwrap());
    let (feed, facts, _tap) = start(ALL, from);
    let network = feed.network();
    facts.send(fact(NetPhase::UdpSend)).unwrap();
    let before = wait_for(&network, |p| !p.records.items().is_empty());
    assert!(before.coverage.udp && before.coverage.dns);
    assert!(!exec.udp().revoked && !exec.tcp_status().revoked);
    assert!(!feed.narrow(&config(ALL)));

    let no_dns = ALL.replace("dns_queries = true", "");
    assert!(feed.narrow(&config(&no_dns)));
    assert!(datagrams.dns_epoch().is_none());
    assert!(
        page(&network)
            .coverage
            .checks
            .items()
            .iter()
            .all(|c| c.name.as_str() != "dns_requester")
    );
    assert!(!exec.udp().revoked);
    let tcp = "[agent]\nnetwork_monitor = true";
    assert!(feed.narrow(&config(tcp)));
    let narrowed = page(&network);
    assert!(narrowed.records.items().is_empty());
    assert!(narrowed.generation > before.generation);
    assert!(!narrowed.coverage.udp && !narrowed.coverage.accounting);
    assert!(exec.udp().revoked && !exec.tcp_status().revoked);

    // Asking for more again changes nothing in this run.
    assert!(!feed.narrow(&config(ALL)));
    feed.reload(&config(ALL), false);
    let again = page(&network);
    assert_eq!(again.generation, narrowed.generation);
    for name in ["udp_monitor", "dns_queries", "network_accounting"] {
        assert!(
            is(state(&again, name), "restart_required", "still_off"),
            "{name}"
        );
    }
    assert!(feed.narrow(&Config::default()));
    assert!(exec.tcp_status().revoked);
    let off = page(&network);
    assert!(!off.coverage.enabled && off.records.items().is_empty());
    assert!(is(state(&off, "network_monitor"), "off", "disabled"));
    assert!(stop(feed));
    assert!(network.page(Default::default()).is_none());
}

#[test]
fn an_unverified_host_never_admits_udp_or_names_but_keeps_tcp() {
    let from = sources(false);
    let exec = from.exec.clone().unwrap();
    let (feed, facts, _tap) = start(ALL, from);
    let network = feed.network();
    assert!(exec.udp().revoked);
    facts.send(fact(NetPhase::UdpSend)).unwrap();
    facts.send(fact(NetPhase::Attempt)).unwrap();
    let page = wait_for(&network, |p| !p.records.items().is_empty());
    assert_eq!(page.records.items().len(), 1);
    assert_eq!(page.records.items()[0].fact.phase, NetPhase::Attempt);
    assert!(!page.coverage.udp && !page.coverage.dns);
    assert!(is(
        state(&page, "udp_monitor"),
        "unavailable",
        "host_unverified"
    ));
    // No hook ever attached here: admitted rows are not evidence of one.
    assert!(is(
        state(&page, "network_monitor"),
        "unavailable",
        "not_attached"
    ));
    assert!(stop(feed));
}

#[test]
fn packet_windows_revoke_names_without_touching_socket_records() {
    let from = sources(true);
    let datagrams = from.datagrams.clone().unwrap();
    let (network, _worker) = Network::start(BOOT, &config(ALL), Hooks::default()).unwrap();
    network.0.packets.set(Some(Arc::clone(&datagrams))).unwrap();
    assert!(network.set_udp_verified(true));
    // The first look at a window dates it.
    assert!(network.page(Default::default()).unwrap().coverage.dns);
    let question = || DnsEvidence {
        at: health_clock().0,
        local: "192.0.2.1:40000".parse().unwrap(),
        remote: "192.0.2.4:53".parse().unwrap(),
        netns: Some(5),
        question: NameText::from("example.com"),
        qtype: 1,
        answer: None,
        ttl_s: None,
        expires: None,
        requester: None,
    };
    let epoch = datagrams.dns_epoch().unwrap();
    assert!(network.try_send(fact(NetPhase::Attempt)));
    assert!(network.try_names(epoch, question()));
    wait_for(&network, |p| !p.dns.items().is_empty());
    let (shown, permit) = network.snapshot(Default::default(), None).unwrap();
    assert!(is(
        state(&shown, "dns_queries"),
        "unknown",
        "no_current_check"
    ));
    assert!(permit.while_current(|| ()).is_some());

    *lock(&network.0.health) = Some((
        boot_ns(),
        Sample {
            dns: true,
            capture: true,
            sends_complete: true,
            ..Sample::default()
        },
    ));
    assert!(is(
        state(&page(&network), "dns_requester"),
        "live",
        "sends_complete"
    ));
    datagrams.dns_gap();
    assert!(permit.while_current(|| ()).is_none(), "a buffered answer");
    assert!(!network.try_names(epoch, question()));
    let after = page(&network);
    assert!(after.dns.items().is_empty() && after.coverage.dns);
    assert!(is(
        state(&after, "dns_requester"),
        "unknown",
        "sends_incomplete"
    ));
    assert_eq!(after.records.items().len(), 1);
    assert_eq!(after.generation, shown.generation);

    datagrams.restrict(true, true, false);
    assert!(!network.try_dns(question()));
    let paused = page(&network);
    assert!(!paused.coverage.dns && paused.coverage.udp);
    assert_eq!(paused.records.items().len(), 1);
}

#[test]
fn a_replaced_context_revokes_only_pages_that_showed_it() {
    let (network, _worker) = Network::start(
        BOOT,
        &config("[agent]\nnetwork_monitor = true"),
        Hooks::default(),
    )
    .unwrap();
    let (plain, mut permit) = network.snapshot(Default::default(), None).unwrap();
    assert!(plain.context.is_none());
    assert!(is(
        state(&plain, "peer_context"),
        "off",
        "no_approved_source"
    ));
    permit.context = Some(lock(&network.0.context).epoch());
    assert!(permit.while_current(|| ()).is_some());
    lock(&network.0.context).revoke();
    assert!(permit.while_current(|| ()).is_none());
    permit.context = None;
    assert!(permit.while_current(|| ()).is_some());
}

#[test]
fn records_cite_only_their_own_event_and_an_image_seen_on_both_sides() {
    let (feed, facts, mut tap) = start("[agent]\nnetwork_monitor = true", sources(true));
    let network = feed.network();
    let mut ids = EventStamper::new(BOOT, HostId::from_bytes([2; 16]));
    let key = me();
    let exe = current(Path::new("/proc"), key).unwrap();
    let mut stamp = |at, proc, payload| {
        let event = SensorEvent {
            ts_mono_ns: at,
            ts_wall: health_clock().1,
            proc,
            payload,
        };
        ids.stamp(event).unwrap()
    };
    let snapshot = ProcessSnapshot {
        exe_id: Some(exe),
        ..ProcessSnapshot::default()
    };
    let exec = stamp(
        health_clock().0,
        Some(ProcessRef::with_snapshot(key, Arc::new(snapshot))),
        EventPayload::ProcessExec(Exec {
            argv: Argv::from_args(["example"]),
            requested_path: None,
            cwd: None,
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        }),
    );
    tap.observe(&exec);
    thread::sleep(Duration::from_millis(1));
    let mut first = fact(NetPhase::Listen);
    first.socket.as_mut().unwrap().lifetime = 1;
    // The event of another record at almost the same time comes first.
    let actor = || Some(ProcessRef::new(key));
    let other = stamp(
        MonoTime::from_nanos(first.at.as_nanos() - 1),
        actor(),
        EventPayload::NetListen(first.connection.clone()),
    );
    let own = stamp(
        first.at,
        actor(),
        EventPayload::NetListen(first.connection.clone()),
    );
    facts.send(first.clone()).unwrap();
    tap.observe(&other);
    tap.observe(&own);
    // No event ever arrives for this one. It is delayed, not lost.
    let mut second = fact(NetPhase::Listen);
    second.process = Some(ProcessKey::new(key.pid(), key.start_ns() - 10_000_000));
    second.socket.as_mut().unwrap().lifetime = 2;
    facts.send(second.clone()).unwrap();
    let page = wait_for(&network, |p| p.records.items().len() == 2);
    let [late, linked] = page.records.items() else {
        panic!("two rows")
    };
    assert_eq!(linked.fact, first);
    assert_eq!(
        (linked.event, linked.executable),
        (Some(own.key()), Some(exe))
    );
    assert_eq!(late.fact, second);
    assert_eq!((late.event, late.executable), (None, None));
    assert!(stop(feed));
}

#[test]
fn images_never_reach_back_before_they_were_seen() {
    let mut images = Images::new("/proc".into());
    images.reads = 4;
    let before = fact(NetPhase::Attempt);
    assert!(images.at(&before).is_none(), "first look");
    assert!(images.at(&before).is_none(), "still later than the fact");
    thread::sleep(Duration::from_millis(1));
    let after = fact(NetPhase::Attempt);
    assert!(images.at(&after).is_none(), "too soon to look again");
    thread::sleep(Duration::from_nanos(RECHECK));
    let own = images.at(&after).unwrap();
    assert!(own.is_some());
    assert_eq!(images.reads, 2);
    // Another file by exec: the process no longer matches it.
    images.exec(me(), after.at.as_nanos(), Some(FileId::new(1, 2)));
    thread::sleep(Duration::from_nanos(RECHECK));
    let third = fact(NetPhase::Attempt);
    assert_eq!(images.at(&third), Some(None));
    let mut moved = third;
    moved.actor = NetActor::Originator;
    assert_eq!(images.at(&moved), Some(None));
}

#[test]
fn a_tap_notes_connects_and_reports_overflow_without_waiting() {
    let (inputs, _facts, mut tap) = Inputs::new();
    let mut ids = EventStamper::new(BOOT, HostId::from_bytes([2; 16]));
    let mut observe = |payload| {
        let event = SensorEvent {
            ts_mono_ns: health_clock().0,
            ts_wall: health_clock().1,
            proc: Some(ProcessRef::new(me())),
            payload,
        };
        tap.observe(&ids.stamp(event).unwrap());
    };
    observe(EventPayload::NetConnect(fact(NetPhase::Attempt).connection));
    assert!(matches!(inputs.notes.try_recv(), Ok(Note::Cite(_))));
    for _ in 0..NOTES {
        observe(EventPayload::ProcessExit(Exit::default()));
    }
    assert!(!inputs.missed.load(Ordering::Acquire));
    observe(EventPayload::ProcessExit(Exit::default()));
    assert!(inputs.missed.load(Ordering::Acquire));
}

#[test]
fn only_complete_sends_can_name_a_requester() {
    let f = fact(NetPhase::UdpSend);
    let Send::Dns(sent) = send(&f) else {
        panic!("a DNS send")
    };
    assert_eq!((sent.bytes, sent.netns, sent.lifetime), (29, 5, 6));
    assert_eq!((sent.at, sent.requester), (f.at, Some(me())));
    let mut web = f.clone();
    web.connection.remote = Some("192.0.2.4:443".parse().unwrap());
    web.peer_source = Some(PeerSource::Message);
    assert!(matches!(send(&web), Send::Other));
    web.peer_source = Some(PeerSource::ConnectedSocket);
    assert!(matches!(send(&web), Send::Unknown));
    let wildcard: SocketAddr = "0.0.0.0:40000".parse().unwrap();
    for change in [
        (|f: &mut NetworkFact, _| f.connection.remote = None) as fn(&mut NetworkFact, SocketAddr),
        |f, _| f.traffic = None,
        |f, any| f.connection.local = Some(any),
        |f, _| f.connection.local = None,
    ] {
        let mut unknown = f.clone();
        change(&mut unknown, wildcard);
        assert!(matches!(send(&unknown), Send::Unknown));
    }
    let row = |answer: Option<std::net::IpAddr>, ambiguous| {
        evidence(dns::DnsEvidence {
            at: f.at,
            query_at: f.at,
            paired_at: None,
            netns: 5,
            local: f.connection.local.unwrap(),
            remote: f.connection.remote.unwrap(),
            question: NameText::from("example.com"),
            txid: 1,
            qtype: 1,
            answer,
            ttl_s: answer.map(|_| 9),
            expires: MonoTime::from_nanos(f.at.as_nanos() + SECOND),
            ambiguous,
            requester: Some(me()),
            lifetime: Some(6),
        })
    };
    let answer = row(Some("192.0.2.9".parse().unwrap()), false);
    assert!(answer.valid() && answer.expires.is_some() && answer.requester.is_some());
    let question = row(None, true);
    assert!(question.valid() && question.requester.is_none());
}

fn through(at: u64) -> udp::Snapshot {
    udp::Snapshot {
        attached: UDP_SENDS,
        drained: Some(at + SECOND / 2),
        sampled: Some(at + SECOND / 2),
        ..udp::Snapshot::default()
    }
}

/// A quiet system: nothing was ever sent, both stamps keep moving.
fn proven() -> SendProof {
    let mut p = SendProof::default();
    assert!(!p.check(through(SECOND), true, SECOND));
    for s in 2..=10 {
        assert!(!p.check(through(s * SECOND), true, s * SECOND));
        let end = p.watermark(s * SECOND).map(MonoTime::as_nanos);
        assert_eq!(end, (s >= 6).then_some(s * SECOND));
    }
    p
}

#[test]
fn only_complete_udp_hooks_can_corroborate_a_racing_dns_send() {
    let mut snapshot = through(SECOND);
    assert!(!receives(&snapshot));
    snapshot.attached |= UDP_SENDS << 1;
    assert!(receives(&snapshot));
    snapshot.revoked = true;
    assert!(!receives(&snapshot));
    let mut invalid = fact(NetPhase::UdpSend);
    invalid.actor = NetActor::Originator;
    assert!(matches!(send(&invalid), Send::Unknown));
    invalid.actor = NetActor::Caller;
    invalid.peer_source = None;
    assert!(matches!(send(&invalid), Send::Unknown));
}

#[test]
fn a_quiet_stream_proves_itself_and_a_stalled_one_stops_doing_so() {
    let mut p = proven();
    // Facts may still wait in the channel: nothing new is proven.
    assert!(!p.check(through(11 * SECOND), false, 11 * SECOND));
    let at = Some(MonoTime::from_nanos(10 * SECOND));
    assert_eq!(p.watermark(11 * SECOND), at);
    assert_eq!(p.watermark(14 * SECOND), at);
    assert_eq!(p.watermark(14 * SECOND + 1), None, "do not hold questions");
    let silent = udp::Snapshot {
        sampled: None,
        ..through(0)
    };
    let mut p = SendProof::default();
    for s in 1..=10 {
        assert!(!p.check(silent, true, s * SECOND));
        assert_eq!(p.watermark(s * SECOND), None);
    }
}

#[test]
fn late_delivery_invalidates_caller_proof_once_without_counting_a_socket_loss() {
    let mut proof = proven();
    let now = 11 * SECOND;
    let mut s = through(now);
    assert!(!proof.check(s, false, now));
    assert!(proof.watermark(now).is_some() && !proof.current(&s, now));
    assert!(!proof.check(s, true, now));
    assert!(proof.current(&s, now));
    s.late = 1;
    s.backlog_unknown = 1;
    assert!(!proof.current(&s, now), "a newer sample saw a late record");
    assert!(proof.check(s, true, now));
    assert!(!proof.check(s, true, now));
    assert!(proof.watermark(now).is_none());
    assert_eq!(
        health::measured(&TcpStatus::default(), s, 1),
        ([0, 0, 0, 0, 1], 0)
    );
    let later = now + SendProof::DOUBT;
    s = udp::Snapshot {
        late: 1,
        backlog_unknown: 1,
        ..through(later)
    };
    assert!(!proof.check(s, true, later));
    assert!(proof.current(&s, later));
    s.revoked = true;
    assert!(!proof.current(&s, later));
    assert!(!proof.check(s, true, later));
    assert!(proof.watermark(later).is_none());
}

#[test]
fn loss_and_hidden_sends_withdraw_the_watermark() {
    type Change = fn(&mut udp::Snapshot);
    let losses: [Change; 4] = [
        |s| s.ring_lost = 1,
        |s| s.unreadable = 1,
        |s| s.rejected = 1,
        |s| s.count_read_failed = 1,
    ];
    let hidden: [Change; 3] = [
        |s| s.hidden_sends = 1,
        |s| s.worker = 1,
        |s| s.attached = 1 << 2,
    ];
    let changes = losses.map(|c| (c, true)).into_iter();
    for (change, gap) in changes.chain(hidden.map(|c| (c, false))) {
        let mut p = proven();
        let mut s = through(11 * SECOND);
        change(&mut s);
        assert_eq!(p.check(s, true, 11 * SECOND), gap);
        assert!(p.watermark(11 * SECOND).is_none());
        assert!(!p.check(s, true, 12 * SECOND), "a loss counts once");
        assert!(p.watermark(12 * SECOND).is_none());
    }
}

#[test]
fn a_quiet_system_names_the_caller_of_an_exactly_matching_send() {
    let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";
    let now = boot_ns();
    let at = MonoTime::from_nanos(now - 3 * SECOND);
    // Older than the send, unlike this test.
    let caller = ProcessKey::new(7, 1);
    let ask = |change: &dyn Fn(&mut NetworkFact), proven: bool| {
        let datagrams = Datagrams::with_dns_answers();
        datagrams.activate_dns(5);
        let mut sent = fact(NetPhase::UdpSend);
        sent.at = at;
        sent.process = Some(caller);
        sent.peer_source = Some(PeerSource::ConnectedSocket);
        change(&mut sent);
        let mut proof = SendProof::default();
        for s in (0..=6).rev() {
            proof.check(through(now - s * SECOND), true, now - s * SECOND);
        }
        match send(&sent) {
            Send::Dns(send) => datagrams.observe_dns_send(send),
            Send::Other => {}
            Send::Unknown => proof.uncertain(&sent, now),
        }
        datagrams.asked(at, "192.0.2.1:40000", "192.0.2.4:53", query);
        let through = proof.watermark(now).filter(|_| proven);
        let (_, mut rows) = datagrams.drain_dns(through).unwrap();
        assert_eq!(rows.len(), 1, "the question itself is always shown");
        let row = rows.pop().unwrap();
        (!proof.contested(&row)).then_some(row.requester).flatten()
    };
    // The length of this query, as the sensor reports it without accounting.
    assert_eq!(query.len(), 29);
    assert_eq!(ask(&|_| (), true), Some(caller));
    assert_eq!(ask(&|_| (), false), None, "incomplete stream");
    let any: SocketAddr = "0.0.0.0:40000".parse().unwrap();
    let changes: [&dyn Fn(&mut NetworkFact); 7] = [
        &|f| f.traffic.as_mut().unwrap().sent = Some(30),
        &|f| f.traffic = None,
        &|f| f.connection.local = Some("192.0.2.9:40000".parse().unwrap()),
        &|f| f.connection.local = Some(any),
        &|f| f.connection.remote = Some("192.0.2.5:53".parse().unwrap()),
        &|f| f.at = MonoTime::from_nanos(at.as_nanos() + 1),
        &|f| f.socket.as_mut().unwrap().netns = 6,
    ];
    for change in changes {
        assert_eq!(ask(change, true), None);
    }
}

#[test]
fn an_uncertain_send_rules_out_only_its_own_port_and_namespace() {
    let mut p = proven();
    let mut other = fact(NetPhase::UdpSend);
    other.at = MonoTime::from_nanos(10 * SECOND);
    other.connection.remote = Some("192.0.2.4:443".parse().unwrap());
    other.peer_source = Some(PeerSource::ConnectedSocket);
    assert!(matches!(send(&other), Send::Unknown));
    p.uncertain(&other, 10 * SECOND);
    assert!(p.watermark(10 * SECOND).is_some());
    let question = |netns, port, query_at| dns::DnsEvidence {
        at: MonoTime::from_nanos(query_at),
        query_at: MonoTime::from_nanos(query_at),
        paired_at: None,
        netns,
        local: SocketAddr::from(([192, 0, 2, 1], port)),
        remote: "192.0.2.4:53".parse().unwrap(),
        question: NameText::from("example.com"),
        txid: 1,
        qtype: 1,
        answer: None,
        ttl_s: None,
        expires: MonoTime::from_nanos(query_at + SECOND),
        ambiguous: false,
        requester: Some(me()),
        lifetime: Some(6),
    };
    assert!(p.contested(&question(5, 40000, 10 * SECOND + 1)));
    assert!(p.contested(&question(5, 40000, 10 * SECOND + dns::SEND_SKEW)));
    let mut later = question(5, 40000, 10 * SECOND + dns::SEND_SKEW + 1);
    assert!(!p.contested(&later));
    later.paired_at = Some(MonoTime::from_nanos(10 * SECOND + 1));
    assert!(p.contested(&later));
    assert!(!p.contested(&question(5, 40001, 10 * SECOND)));
    assert!(!p.contested(&question(6, 40000, 10 * SECOND)));
    // Without its own address it could have been anything.
    other.connection.local = None;
    p.uncertain(&other, 10 * SECOND);
    assert!(p.watermark(10 * SECOND).is_none());
}

#[test]
fn losses_reach_the_page_as_increases_and_unmeasured_counts_stay_unknown() {
    let tcp = TcpStatus {
        state: true,
        tracking_refused: 1,
        missed: 2,
        ring_lost: 3,
        event_lost: 4,
        invalid: 5,
        malformed: 6,
        field_error: 7,
        sink_refused: 8,
        filtered: 1000,
        ..TcpStatus::default()
    };
    let packets = udp::Snapshot {
        ring_lost: 10,
        unreadable: 20,
        malformed: 30,
        unrepresented: 40,
        rejected: 50,
        worker: 60,
        excluded: 1000,
        ..udp::Snapshot::default()
    };
    let all = health::totals(&tcp, &packets, 9);
    assert_eq!(all, [63, 17, 108, 58, 9]);
    let (network, _worker) = Network::start(BOOT, &config(ALL), Hooks::default()).unwrap();
    network.gaps(health::gaps(
        &Totals::default(),
        &Totals::default(),
        false,
        false,
    ));
    let none = page(&network).gaps;
    assert_eq!((none.tracking, none.ring, none.queue), (None, None, None));
    network.set_udp_verified(true);
    network.gaps(health::gaps(&Totals::default(), &all, false, true));
    network.gaps(health::gaps(&all, &all, true, true));
    let gaps = page(&network).gaps;
    assert_eq!((gaps.tracking, gaps.ring), (Some(63), Some(17)));
    assert_eq!(
        (gaps.invalid, gaps.queue, gaps.dns),
        (Some(108), Some(58), Some(9))
    );
    let measured = health::gaps(&all, &all, true, false);
    assert_eq!(
        (measured.ring, measured.dns, measured.traffic),
        (Some(0), None, None)
    );
}

fn found(sample: &Sample, name: &str) -> (&'static str, &'static str) {
    let rows: Vec<Health> = health::checks(sample);
    rows.iter().find(|r| r.name == name).unwrap().state
}

#[test]
fn each_source_reports_its_own_hooks_and_nothing_of_the_other() {
    let mut s = Sample {
        registered: true,
        attached: true,
        was_attached: true,
        host: true,
        accounting: true,
        udp: true,
        dns: true,
        capture: false,
        sends_complete: true,
        tcp: TcpStatus {
            state: true,
            listen: true,
            send_sample: true,
            ..TcpStatus::default()
        },
        packets: udp::Snapshot {
            attached: (1 << udp::HOOKS.len()) - 1,
            ..udp::Snapshot::default()
        },
        ..Sample::default()
    };
    let missing = ("unavailable", "not_attached");
    let live = ("live", "attached");
    assert_eq!(found(&s, "network_monitor"), live);
    assert_eq!(found(&s, "tcp_listen"), live);
    assert_eq!(found(&s, "tcp_accept"), missing);
    assert_eq!(found(&s, "udp_monitor"), live, "capture has no say");
    assert_eq!(
        found(&s, "network_accounting"),
        ("degraded", "partial_hooks")
    );
    assert_eq!(found(&s, "dns_queries"), ("paused", "capture_suspended"));
    assert_eq!(found(&s, "dns_requester"), ("unknown", "sends_incomplete"));
    s.capture = true;
    s.capture_partial = true;
    assert_eq!(found(&s, "dns_queries"), ("degraded", "partial_topology"));
    assert_eq!(found(&s, "udp_monitor"), live, "socket hooks independent");
    s.capture_partial = false;
    s.packets.attached = UDP_SENDS;
    s.packets.ring_lost = 1;
    assert_eq!(found(&s, "udp_monitor"), ("degraded", "partial_hooks"));
    assert_eq!(found(&s, "dns_queries"), ("live", "capture_active"));
    assert_eq!(found(&s, "network_monitor"), live, "a UDP loss");
    s.tcp.sink_refused = 1;
    assert_eq!(found(&s, "tcp_listen"), ("degraded", "loss_since_start"));
    let gone = Sample {
        attached: false,
        tcp: TcpStatus::default(),
        packets: udp::Snapshot::default(),
        ..s
    };
    let stopped = ("unavailable", "sensor_stopped");
    for name in [
        "network_monitor",
        "tcp_accept",
        "udp_monitor",
        "network_accounting",
    ] {
        assert_eq!(found(&gone, name), stopped, "{name}");
    }
    let absent = Sample {
        registered: false,
        was_attached: false,
        ..gone
    };
    assert_eq!(
        found(&absent, "network_monitor"),
        ("unavailable", "sensor_unavailable")
    );
}

#[test]
fn shutdown_forwards_the_backlog_and_never_waits_for_a_stuck_sensor() {
    let (feed, facts, _tap) = start("[agent]\nnetwork_monitor = true", sources(true));
    let network = feed.network();
    for lifetime in 1..=8 {
        let mut f = fact(NetPhase::Attempt);
        f.socket.as_mut().unwrap().lifetime = lifetime;
        facts.send(f).unwrap();
    }
    wait_for(&network, |p| p.records.items().len() == 8);
    // The sender is still there, as with a sensor that did not stop.
    let begun = Instant::now();
    assert!(stop(feed));
    assert!(begun.elapsed() < WAIT);
    assert!(network.page(Default::default()).is_none());
    assert!(facts.send(fact(NetPhase::Attempt)).is_err());
}

#[test]
fn a_pause_drops_waiting_facts_and_udp_is_verified_again_afterwards() {
    let (feed, facts, _tap) = start(ALL, sources(true));
    let network = feed.network();
    facts.send(fact(NetPhase::Listen)).unwrap();
    assert!(network.pause(true));
    assert!(is(
        state(&page(&network), "udp_monitor"),
        "paused",
        "collection_paused"
    ));
    assert!(network.pause(false));
    let resumed = wait_for(&network, |p| p.coverage.udp);
    assert!(resumed.records.items().is_empty());
    facts.send(fact(NetPhase::UdpSend)).unwrap();
    wait_for(&network, |p| p.records.items().len() == 1);
    assert!(stop(feed));
}
