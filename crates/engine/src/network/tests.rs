mod correlated;

use std::net::Ipv4Addr;

use syte_common::{
    ActivityKind, Argv, AuthEvent, AuthService, Confidence, Connection, EventKey, Exec, Exit,
    FileId, HostId, NameText, Outcome, PathText, ProcessRef, ProcessSnapshot, SensitiveRead,
    Severity, Traffic,
};

use super::*;
use crate::alert::{AlertOutcome, Alerter};
use crate::allowlist::{Allowlist, Entry, EntryId};
use crate::ioc::{IocSetBuilder, parse_list};
use crate::rules::Source;

const BOOT: BootId = BootId::from_bytes([1; 16]);
const KEY: ProcessKey = ProcessKey::new(100, 1);
const WALL: WallTime = WallTime::from_unix_nanos(100);
const MIB: u64 = 1024 * 1024;

fn at(seconds: u64) -> MonoTime {
    MonoTime::from_nanos(seconds * SECOND)
}

fn fact(second: u64, phase: NetPhase) -> NetworkFact {
    let listen = matches!(phase, NetPhase::Listen | NetPhase::UdpBind);
    let inbound = matches!(phase, NetPhase::Accept | NetPhase::UdpReceive);
    let message = matches!(phase, NetPhase::UdpSend | NetPhase::UdpReceive);
    let protocol = if message || phase == NetPhase::UdpBind {
        Protocol::Udp
    } else {
        Protocol::Tcp
    };
    NetworkFact {
        at: at(second),
        wall: WALL,
        phase,
        socket: Some(SocketKey {
            netns: 7,
            lifetime: second,
        }),
        connection: Connection {
            protocol,
            direction: (!listen).then_some(if inbound {
                Direction::Inbound
            } else {
                Direction::Outbound
            }),
            local: Some("192.0.2.1:8080".parse().unwrap()),
            remote: (!listen).then(|| "198.51.100.4:443".parse().unwrap()),
        },
        peer_source: message.then_some(PeerSource::Message),
        process: Some(KEY),
        actor: NetActor::Caller,
        cgroup: None,
        ifindex: None,
        started: None,
        errno: None,
        traffic: None,
    }
}

fn dns(second: u64, name: &str) -> DnsEvidence {
    DnsEvidence {
        at: at(second),
        local: "[2001:db8::1]:40000".parse().unwrap(),
        remote: "[2001:db8::2]:53".parse().unwrap(),
        netns: Some(7),
        question: NameText::from(name),
        qtype: 1,
        answer: None,
        ttl_s: None,
        expires: None,
        requester: Some(KEY),
    }
}

fn hit(value: IndicatorValue<'_>) -> ActiveIndicator<'_> {
    ActiveIndicator {
        list: "local-demo",
        source: Source::Local,
        value,
        generation: 8,
        published: WallTime::from_unix_nanos(99),
        expires: WallTime::from_unix_nanos(101),
    }
}

fn ip() -> ActiveIndicator<'static> {
    let mut builder = IocSetBuilder::new();
    builder.add(parse_list(Source::Local, "demo.ioc.txt", b"#ioc-list 1\n#type: ip\n#id: local-demo\n#source: in-house\n#license: MIT OR Apache-2.0\n198.51.100.0/24 Example\n"));
    let set = builder.finish().into_set();
    let matched = set.lookup_ip("198.51.100.4".parse().unwrap()).unwrap();
    hit(IndicatorValue::Ip(matched.network()))
}

fn event(second: u64, payload: EventPayload) -> Event {
    Event {
        event_id: EventId::new(second),
        boot_id: BOOT,
        host_id: HostId::from_bytes([2; 16]),
        ts_mono_ns: at(second),
        ts_wall: WALL,
        proc: Some(ProcessRef::new(KEY)),
        payload,
    }
}

fn exec(second: u64) -> Event {
    let mut e = event(
        second,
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
    e.proc = Some(ProcessRef::with_snapshot(
        KEY,
        Arc::new(ProcessSnapshot {
            exe_id: Some(FileId::new(1, 2)),
            ..ProcessSnapshot::default()
        }),
    ));
    e
}

fn read(second: u64) -> Event {
    event(
        second,
        EventPayload::FileSensitiveRead(SensitiveRead {
            path: PathText::from("/srv/example/document"),
            id: Some(FileId::new(3, 4)),
            target: None,
        }),
    )
}

fn rules(findings: &[NetworkFinding]) -> Vec<&'static str> {
    findings.iter().map(NetworkFinding::rule_id).collect()
}

#[test]
fn attempts_and_udp_sends_are_not_visits_or_alerts() {
    let mut detector = NetworkDetector::new(BOOT);
    let mut alerter = Alerter::new();
    for (i, phase) in [(1, NetPhase::Attempt), (2, NetPhase::UdpSend)] {
        let input = fact(i, phase);
        let findings = detector.observe(&input);
        assert_eq!(rules(&findings), ["network:first-peer"]);
        let first = findings.into_iter().next().unwrap();
        assert_eq!(first.severity(), Severity::Info);
        assert_eq!(first.evidence().phase, Some(phase));
        assert!(alerter.network(first, input.at, WALL).is_none());
        assert!(detector.observe(&input).is_empty());
        let mut again = fact(i + 1, phase);
        again.connection.remote = Some("[::ffff:198.51.100.4]:80".parse().unwrap());
        again.connection.local = None;
        assert!(detector.observe(&again).is_empty());
    }
    assert!(alerter.is_empty());
    for phase in [NetPhase::Closed, NetPhase::Established, NetPhase::Failed] {
        let mut input = fact(5, phase);
        input.actor = NetActor::Originator;
        input.started = Some(at(1));
        assert!(input.valid());
        assert!(detector.observe(&input).is_empty());
    }
    let mut no_socket = fact(6, NetPhase::Attempt);
    no_socket.socket = None;
    assert!(detector.observe(&no_socket).is_empty());
    let mut unknown = fact(7, NetPhase::Attempt);
    unknown.process = None;
    unknown.actor = NetActor::Unknown;
    assert!(detector.observe(&unknown).is_empty());
    unknown.actor = NetActor::Caller;
    assert!(detector.observe(&unknown).is_empty());
    assert_eq!(detector.losses().invalid, 1);
}

#[test]
fn only_an_actual_service_change_after_learning_is_reported() {
    for (phase, id) in [
        (NetPhase::Listen, "network:listener-change"),
        (NetPhase::Accept, "network:inbound-change"),
        (NetPhase::Attempt, "network:service-change"),
        (NetPhase::UdpBind, "network:udp-bind-change"),
    ] {
        let mut d = NetworkDetector::new(BOOT);
        for t in [1, 4, 27, 60, 80] {
            let hits = d.observe(&fact(t, phase));
            assert!(hits.iter().all(|f| f.severity() == Severity::Info));
        }
        let changed = |t| {
            let mut f = fact(t, phase);
            if phase == NetPhase::Attempt {
                f.connection.remote.as_mut().unwrap().set_port(8888);
            } else {
                f.connection.local.as_mut().unwrap().set_port(8888);
            }
            f
        };
        let mut other = changed(81);
        other.socket.as_mut().unwrap().netns += 1;
        assert!(!rules(&d.observe(&other)).contains(&id));
        let mut reused = changed(82);
        reused.process = Some(ProcessKey::new(KEY.pid(), 10));
        assert!(!rules(&d.observe(&reused)).contains(&id));
        assert_eq!(rules(&d.observe(&changed(83))), [id]);
        assert!(d.observe(&changed(84)).is_empty());
        d.observe_event(&exec(85));
        assert!(!rules(&d.observe(&changed(86))).contains(&id));
    }
}

#[test]
fn regular_polling_is_transient_and_jitter_does_not_trigger() {
    let mut d = NetworkDetector::new(BOOT);
    let mut findings = Vec::new();
    for t in [1, 21, 40, 61, 81, 101, 121, 141] {
        findings.extend(d.observe(&fact(t, NetPhase::Attempt)));
    }
    assert_eq!(
        rules(&findings),
        [
            "network:first-peer",
            "network:periodic",
            "network:periodic",
            "network:periodic"
        ]
    );
    for (finding, samples) in findings[1..].iter().zip(6..) {
        assert_eq!(
            finding.signal(),
            &Signal::Periodic {
                start: at(1),
                interval_ns: 20 * SECOND,
                samples,
            }
        );
    }
    let periodic = findings.pop().unwrap();
    assert!(Alerter::new().network(periodic, at(142), WALL).is_none());
    for t in [142, 160, 201, 230, 243, 267, 315, 319, 331] {
        assert!(d.observe(&fact(t, NetPhase::Attempt)).is_empty());
    }
    for t in 1..=30 {
        let mut f = fact(400 + 30 * t, NetPhase::UdpSend);
        f.connection.remote.as_mut().unwrap().set_port(53);
        assert!(!rules(&d.observe(&f)).contains(&"network:periodic"));
    }
}

#[test]
fn five_explicit_failed_lifetimes_not_duplicates_or_cross_namespace() {
    let mut d = NetworkDetector::new(BOOT);
    let failed = |t| {
        let mut f = fact(t, NetPhase::Failed);
        f.actor = NetActor::Originator;
        f.started = Some(at(t - 1));
        f.errno = Some(111);
        f
    };
    for t in 2..=5 {
        assert!(d.observe(&failed(t)).is_empty());
    }
    let mut other = failed(6);
    other.socket.as_mut().unwrap().netns = 8;
    assert!(d.observe(&other).is_empty());
    let mut repeat = failed(7);
    repeat.socket = failed(2).socket;
    assert!(d.observe(&repeat).is_empty());
    let finding = d.observe(&failed(8)).pop().unwrap();
    assert_eq!(finding.signal(), &Signal::Failures { start: at(2) });
    assert_eq!(finding.evidence().errno, Some(111));
    let AlertOutcome::Raise(raise) = Alerter::new().network(finding, at(9), WALL).unwrap() else {
        panic!()
    };
    assert!(raise.event.proc.is_none());
    assert!(d.observe(&failed(9)).is_empty());
    for t in [70, 71, 72, 73, 130] {
        assert!(d.observe(&failed(t)).is_empty());
    }
}

#[test]
fn correlations_need_real_stamped_caller_evidence_in_time_order() {
    let mut d = NetworkDetector::new(BOOT);
    let auth = event(
        3,
        EventPayload::AuthLogin(AuthEvent {
            service: AuthService::Login,
            outcome: Outcome::Failure,
            user: None,
            target_user: None,
            source: None,
            session: None,
            tty: None,
        }),
    );
    let events = [exec(1), read(2), auth];
    for e in &events {
        d.observe_event(e);
    }
    d.observe_event(&events[1]);
    let mut findings = d.observe(&fact(4, NetPhase::Attempt));
    assert_eq!(
        rules(&findings),
        ["network:first-peer", "network:after-read"]
    );
    let finding = findings.pop().unwrap();
    let citations = &finding.evidence().citations;
    assert_eq!(citations[0].file, Some(FileId::new(1, 2)));
    assert_eq!(citations[1].file, Some(FileId::new(3, 4)));
    assert_eq!(citations[2].outcome, Some(Outcome::Failure));
    let AlertOutcome::Raise(raise) = Alerter::new().network(finding, at(5), WALL).unwrap() else {
        panic!()
    };
    let EventPayload::AlertRaise(alert) = &raise.event.payload else {
        panic!()
    };
    assert_eq!(
        alert.evidence.events.items(),
        &events.each_ref().map(Event::key)
    );
    assert_eq!(alert.evidence.processes.items()[0].key, KEY);
    assert!(alert.evidence.user.is_none());
    assert!(alert.evidence.login_ip.is_none());
    assert!(alert.evidence.files.items().is_empty());
    d.observe_event(&exec(6));
    let mut wrong = read(7);
    wrong.boot_id = BootId::from_bytes([3; 16]);
    d.observe_event(&wrong);
    let mut other = read(8);
    other.proc = Some(ProcessRef::new(ProcessKey::new(KEY.pid(), 2)));
    d.observe_event(&other);
    d.observe_event(&read(10));
    let findings = d.observe(&fact(9, NetPhase::Attempt));
    assert_eq!(rules(&findings), ["network:first-peer"]);
    assert_eq!(findings[0].evidence().citations.len(), 1);
    assert_eq!(
        rules(&d.observe(&fact(70, NetPhase::UdpSend))),
        ["network:first-peer"]
    );
    d.observe_event(&event(71, EventPayload::ProcessExit(Exit::default())));
    assert!(d.observe(&fact(72, NetPhase::Attempt)).is_empty());
    let listed = d.observe_with(&fact(73, NetPhase::Attempt), WALL, Some(ip()));
    assert_eq!(rules(&listed), ["network:listed-peer"]);
    assert_eq!(listed[0].evidence().actor, NetActor::Unknown);
    assert!(listed[0].evidence().process.is_none());
    d.clear();
    d.observe_event(&exec(74));
    let mut ambiguous = read(75);
    ambiguous.ts_mono_ns = at(74);
    d.observe_event(&ambiguous);
    assert_eq!(
        rules(&d.observe(&fact(76, NetPhase::Attempt))),
        ["network:first-peer"]
    );
}

mod lifetime {
    use super::*;

    fn exit(second: u64) -> Event {
        event(second, EventPayload::ProcessExit(Exit::default()))
    }

    #[test]
    fn a_held_operation_keeps_its_image_and_verified_write_after_exit() {
        let mut d = NetworkDetector::new(BOOT);
        let image = exec(1);
        let write = event(
            2,
            EventPayload::FileWriteClose(syte_common::FileEvent {
                path: PathText::from("/srv/example/document"),
                id: Some(FileId::new(3, 4)),
                meta: None,
            }),
        );
        d.observe_event(&image);
        d.observe_event(&write);
        d.observe_event(&exit(3));
        let mut held = fact(2, NetPhase::Attempt);
        held.at = MonoTime::from_nanos(at(3).as_nanos() - 250_000_000);
        let found = d.observe_with(&held, WALL, Some(ip()));
        assert_eq!(rules(&found), ["network:listed-peer", "network:first-peer"]);
        for finding in found {
            let ev = finding.evidence();
            assert_eq!(ev.process, Some(KEY));
            assert_eq!(ev.actor, NetActor::Caller);
            assert_eq!(ev.citations.len(), 2);
            assert_eq!(ev.citations[0].key, image.key());
            assert_eq!(ev.citations[1].key, write.key());
            assert_eq!(ev.citations[1].file, Some(FileId::new(3, 4)));
        }
        assert_eq!(d.losses(), NetworkLosses::default());
        d.expire(at(63));
        assert!(d.observe(&fact(2, NetPhase::UdpSend)).is_empty());
    }

    #[test]
    fn post_exit_outcomes_need_a_verified_pre_exit_origin() {
        let mut d = NetworkDetector::new(BOOT);
        d.observe_event(&exec(1));
        d.observe_event(&exit(7));
        let failed = |t, started| NetworkFact {
            actor: NetActor::Originator,
            started,
            errno: Some(111),
            ..fact(t, NetPhase::Failed)
        };
        for t in 2..6 {
            assert!(d.observe(&failed(t + 6, Some(at(t)))).is_empty());
        }
        let found = d.observe(&failed(12, Some(at(6))));
        assert_eq!(d.losses(), NetworkLosses::default());
        assert_eq!(rules(&found), ["network:failures"]);
        let ev = found[0].evidence();
        assert_eq!(ev.at, at(12));
        assert_eq!((ev.actor, ev.process), (NetActor::Originator, Some(KEY)));
        assert!(ev.citations.is_empty());

        for (t, start) in [(13, None), (14, Some(at(7))), (15, Some(at(8)))] {
            assert!(d.observe(&failed(t, start)).is_empty());
        }
        let mut caller = transfer(16, ByteSource::Syscall, Some(1), None);
        caller.started = Some(at(6));
        assert!(d.observe(&caller).is_empty());
        assert_eq!(d.losses().stale, 4);
    }

    #[test]
    fn exit_is_exclusive_even_after_another_exec_for_the_dead_key() {
        let mut d = NetworkDetector::new(BOOT);
        d.observe_event(&exec(1));
        d.observe_event(&read(2));
        d.observe_event(&exit(3));
        d.observe_event(&exec(4));
        for t in [3, 5, 6] {
            let mut late = fact(t, NetPhase::Attempt);
            if t == 6 {
                late.socket = None;
            }
            let found = d.observe_with(&late, WALL, Some(ip()));
            assert_eq!(rules(&found), ["network:listed-peer"]);
            let ev = found[0].evidence();
            assert_eq!(ev.actor, NetActor::Unknown);
            assert_eq!(ev.process, None);
            assert!(ev.citations.is_empty());
        }
        let reused = ProcessKey::new(KEY.pid(), at(7).as_nanos());
        let fresh = d.observe(&contact(8, reused, 4));
        assert_eq!(rules(&fresh), ["network:first-peer"]);
        assert!(fresh[0].evidence().citations.is_empty());
    }

    #[test]
    fn an_exit_does_not_backdate_the_last_exec_or_reset_its_windows() {
        let mut d = NetworkDetector::new(BOOT);
        d.observe_event(&exec(1));
        d.observe_event(&read(2));
        let image = exec(4);
        d.observe_event(&image);
        assert_eq!(
            rules(&d.observe(&contact(5, KEY, 4))),
            ["network:first-peer"]
        );
        d.observe_event(&exit(8));
        for t in [3, 4] {
            let found = d.observe_with(&contact(t, KEY, 5), WALL, Some(ip()));
            assert_eq!(rules(&found), ["network:listed-peer"]);
            assert!(found[0].evidence().citations.is_empty());
        }
        assert!(d.observe(&contact(6, KEY, 4)).is_empty());
        let held = d.observe(&contact(7, KEY, 5));
        assert_eq!(rules(&held), ["network:first-peer"]);
        let citations = &held[0].evidence().citations;
        assert_eq!(citations.len(), 1);
        assert_eq!(citations[0].key, image.key());
    }
}

fn transfer(t: u64, source: ByteSource, sent: Option<u64>, received: Option<u64>) -> NetworkFact {
    let mut f = fact(t, NetPhase::Transfer);
    f.socket.as_mut().unwrap().lifetime = 1;
    f.traffic = Some(Traffic {
        source,
        sent,
        received,
        sent_packets: None,
        received_packets: None,
    });
    if source == ByteSource::SocketCounter {
        f.actor = NetActor::Originator;
    }
    assert!(f.valid());
    f
}

#[test]
fn aggregate_upload_and_download_require_separate_measured_baselines() {
    let mut d = NetworkDetector::new(BOOT);
    for t in [1, 61, 121, 181] {
        assert!(
            d.observe(&transfer(t, ByteSource::Syscall, Some(MIB), Some(2 * MIB)))
                .is_empty()
        );
    }
    assert!(
        d.observe(&transfer(241, ByteSource::Syscall, Some(32 * MIB), None))
            .is_empty()
    );
    let mut other = transfer(242, ByteSource::Syscall, Some(512 * MIB), None);
    other.process = Some(ProcessKey::new(KEY.pid(), 2));
    assert!(d.observe(&other).is_empty());
    let more = transfer(243, ByteSource::Syscall, Some(32 * MIB), Some(64 * MIB));
    let findings = d.observe(&more);
    assert_eq!(rules(&findings), ["network:upload", "network:download"]);
    assert_eq!(
        findings[0].signal(),
        &Signal::Transfer {
            start: at(241),
            source: ByteSource::Syscall,
            upload: true,
            bytes: 64 * MIB,
            peak: MIB
        }
    );
    assert_eq!(findings[1].evidence().process, Some(KEY));
    assert!(d.observe(&more).is_empty());
    assert!(
        d.observe(&transfer(244, ByteSource::Syscall, Some(66 * MIB), None))
            .is_empty()
    );
    assert!(
        d.observe(&transfer(301, ByteSource::Syscall, Some(120 * MIB), None))
            .is_empty()
    );
    assert!(
        d.observe(&transfer(601, ByteSource::Syscall, Some(4096 * MIB), None))
            .is_empty()
    );
}

#[test]
fn caller_operations_do_not_replay_as_unassigned_tcp_close_spikes() {
    for measured in [false, true] {
        let mut d = NetworkDetector::new(BOOT);
        for t in [1, 61, 121, 181, 241] {
            let mut open = transfer(t, ByteSource::SocketCounter, Some(0), None);
            open.phase = NetPhase::Established;
            open.socket.as_mut().unwrap().lifetime = t;
            assert!(d.observe(&open).is_empty());
            let amount = if t == 241 { 128 * MIB } else { MIB };
            if measured && t == 241 {
                let mut op = transfer(t + 1, ByteSource::Syscall, Some(amount), None);
                op.socket = open.socket;
                op.process = Some(ProcessKey::new(8, 2));
                assert!(d.observe(&op).is_empty());
            }
            let mut close = transfer(t + 2, ByteSource::SocketCounter, Some(amount), None);
            close.phase = NetPhase::Closed;
            close.socket = open.socket;
            let alerts = d.observe(&close);
            if !measured && t == 241 {
                assert_eq!(rules(&alerts), ["network:upload"]);
                assert!(alerts[0].evidence().process.is_none());
            } else {
                assert!(alerts.is_empty());
            }
        }
        assert_eq!(d.losses(), NetworkLosses::default());
        if !measured {
            let mut late = transfer(242, ByteSource::Syscall, Some(128 * MIB), None);
            late.socket.as_mut().unwrap().lifetime = 241;
            assert!(d.observe(&late).is_empty());
            assert_eq!(d.losses().stale, 1);
        }
    }
}

#[test]
fn an_unmeasured_direction_invalidates_only_the_participating_volume_baselines() {
    for (received, partial) in [(None, false), (Some(1), false), (Some(2), true)] {
        let mut d = NetworkDetector::new(BOOT);
        let other_peer = |t, amount| {
            let mut op = transfer(t, ByteSource::Syscall, Some(amount), None);
            op.socket.as_mut().unwrap().lifetime = 2;
            op.connection.remote.as_mut().unwrap().set_port(8443);
            op
        };
        for t in [1, 61, 121, 181] {
            assert!(
                d.observe(&transfer(t, ByteSource::Syscall, Some(MIB), None))
                    .is_empty()
            );
            assert!(d.observe(&other_peer(t, MIB)).is_empty());
        }
        let mut close = transfer(183, ByteSource::SocketCounter, Some(5 * MIB), received);
        close.phase = NetPhase::Closed;
        close.started = Some(at(1));
        assert!(d.observe(&close).is_empty());
        assert_eq!(d.losses().accounting, u64::from(partial));
        assert!(
            d.observe(&transfer(182, ByteSource::Syscall, None, Some(2)))
                .is_empty()
        );
        assert_eq!(d.losses().stale, 1);
        let mut next = transfer(241, ByteSource::Syscall, Some(128 * MIB), None);
        next.socket.as_mut().unwrap().lifetime = 3;
        let findings = d.observe(&next);
        if partial {
            assert!(findings.is_empty());
        } else {
            assert_eq!(rules(&findings), ["network:upload"]);
        }
        assert_eq!(
            rules(&d.observe(&other_peer(241, 128 * MIB))),
            ["network:upload"]
        );
    }
}

#[test]
fn an_untracked_caller_cannot_seed_an_unverifiable_volume_baseline() {
    let mut d = NetworkDetector::new(BOOT);
    for pid in 1..=8 {
        let mut call = transfer(1, ByteSource::Syscall, Some(MIB), None);
        call.process = Some(ProcessKey::new(pid, 1));
        assert!(d.observe(&call).is_empty());
    }
    assert_eq!(d.losses(), NetworkLosses::default());
    for t in [2, 62, 122, 182, 242] {
        let amount = if t == 242 { 128 * MIB } else { MIB };
        assert!(
            d.observe(&transfer(t, ByteSource::Syscall, Some(amount), None))
                .is_empty()
        );
    }
    assert_eq!(d.losses().saturated, 5);
}

#[test]
fn accepted_socket_activity_without_a_baseline_is_a_gap_not_a_volume() {
    let mut d = NetworkDetector::new(BOOT);
    for t in [1, 61, 121, 181, 241] {
        let mut close = transfer(t + 1, ByteSource::SocketCounter, None, Some(128 * MIB));
        close.socket.as_mut().unwrap().lifetime = t;
        close.phase = NetPhase::Closed;
        close.connection.direction = Some(Direction::Inbound);
        close.started = Some(at(t));
        assert!(d.observe(&close).is_empty());
    }
    assert_eq!(d.losses().accounting, 5);
}

#[test]
fn concurrent_read_and_write_can_share_a_timestamp_without_losing_a_direction() {
    let mut d = NetworkDetector::new(BOOT);
    for t in [1, 61, 121, 181, 241] {
        let amount = if t == 241 { 128 * MIB } else { MIB };
        let send = d.observe(&transfer(t, ByteSource::Syscall, Some(amount), None));
        let read = d.observe(&transfer(t, ByteSource::Syscall, None, Some(amount)));
        if t == 241 {
            assert_eq!(rules(&send), ["network:upload"]);
            assert_eq!(rules(&read), ["network:download"]);
        } else {
            assert!(send.is_empty() && read.is_empty());
        }
    }
    assert_eq!(d.losses(), NetworkLosses::default());
}

#[test]
fn socket_deltas_never_attribute_totals_to_the_originator() {
    let mut d = NetworkDetector::new(BOOT);
    for (i, t) in [1, 2, 62, 122, 182].into_iter().enumerate() {
        let sample = transfer(
            t,
            ByteSource::SocketCounter,
            Some((8192 + i as u64) * MIB),
            None,
        );
        assert!(d.observe(&sample).is_empty());
    }
    assert!(
        d.observe(&transfer(240, ByteSource::Syscall, Some(512 * MIB), None))
            .is_empty()
    );
    let sample = transfer(242, ByteSource::SocketCounter, Some(8300 * MIB), None);
    let finding = d.observe(&sample).pop().unwrap();
    assert_eq!(
        finding.signal(),
        &Signal::Transfer {
            start: at(242),
            source: ByteSource::SocketCounter,
            upload: true,
            bytes: 104 * MIB,
            peak: MIB
        }
    );
    assert_eq!(finding.evidence().actor, NetActor::Unknown);
    assert!(finding.evidence().process.is_none());
    assert!(finding.evidence().citations.is_empty());
    let mut changed = transfer(243, ByteSource::SocketCounter, Some(u64::MAX), None);
    changed.connection.remote.as_mut().unwrap().set_port(444);
    assert!(d.observe(&changed).is_empty());
    changed.at = at(244);
    changed.traffic.as_mut().unwrap().sent = Some(42);
    assert!(d.observe(&changed).is_empty());
    assert_eq!(d.losses().accounting, 2);
    assert!(
        d.observe(&transfer(246, ByteSource::Syscall, Some(u64::MAX), None))
            .is_empty()
    );
    assert_eq!(d.losses().accounting, 3);
}

#[test]
fn udp_traffic_requires_per_operation_deltas_and_a_verified_caller() {
    let mut d = NetworkDetector::new(BOOT);
    for t in [1, 61, 121, 181, 241] {
        let bytes = if t == 241 { 128 * MIB } else { MIB };
        let mut counter = transfer(t, ByteSource::SocketCounter, Some(bytes), None);
        counter.connection.protocol = Protocol::Udp;
        assert!(counter.valid());
        assert!(d.observe(&counter).is_empty());
        let mut op = fact(t + 1, NetPhase::UdpReceive);
        op.traffic = Some(Traffic {
            source: ByteSource::Syscall,
            sent: None,
            received: Some(bytes),
            sent_packets: None,
            received_packets: None,
        });
        let mut unlinked = op.clone();
        unlinked.actor = NetActor::Unknown;
        unlinked.process = None;
        assert!(unlinked.valid());
        assert!(d.observe(&unlinked).is_empty());
        let findings = d.observe(&op);
        if t == 241 {
            assert_eq!(rules(&findings), ["network:download"]);
            assert_eq!(findings[0].evidence().process, Some(KEY));
        } else {
            assert!(findings.is_empty());
        }
    }
    assert_eq!(d.losses().accounting, 5);
}

#[test]
fn unknown_peers_never_feed_peer_service_timing_or_volume_evidence() {
    let mut d = NetworkDetector::new(BOOT);
    for i in 0..8 {
        let t = 1 + 60 * i;
        for phase in [NetPhase::UdpSend, NetPhase::UdpReceive] {
            let send = phase == NetPhase::UdpSend;
            let bytes = Some(if i > 4 { 128 * MIB } else { MIB });
            let mut f = fact(t + u64::from(send), phase);
            f.connection.remote = None;
            f.peer_source = None;
            f.traffic = Some(Traffic {
                source: ByteSource::Syscall,
                sent: bytes.filter(|_| send),
                received: bytes.filter(|_| !send),
                sent_packets: None,
                received_packets: None,
            });
            assert!(f.valid());
            assert!(d.observe(&f).is_empty());
        }
    }
    assert_eq!(d.losses(), NetworkLosses::default());
    // Nothing above established a baseline for the first known peer.
    assert_eq!(
        rules(&d.observe(&fact(500, NetPhase::UdpSend))),
        ["network:first-peer"]
    );
    let mut unknown = fact(501, NetPhase::UdpSend);
    unknown.connection.remote = None;
    unknown.peer_source = None;
    assert!(d.observe_with(&unknown, WALL, Some(ip())).is_empty());
    assert_eq!(d.losses().invalid, 1);
}

fn measured(second: u64, phase: NetPhase, source: PeerSource, bytes: u64) -> NetworkFact {
    let mut f = fact(second, phase);
    let send = phase == NetPhase::UdpSend;
    f.peer_source = Some(source);
    f.traffic = Some(Traffic {
        source: ByteSource::Syscall,
        sent: send.then_some(bytes),
        received: (!send).then_some(bytes),
        sent_packets: None,
        received_packets: None,
    });
    assert!(f.valid());
    f
}

#[test]
fn a_connected_socket_peer_is_never_evidence_of_who_sent_a_datagram() {
    for source in [Some(PeerSource::ConnectedSocket), None] {
        let mut d = NetworkDetector::new(BOOT);
        for t in [1, 61, 121, 181, 241] {
            let bytes = if t == 241 { 128 * MIB } else { MIB };
            let mut f = measured(t, NetPhase::UdpReceive, PeerSource::Message, bytes);
            f.peer_source = source;
            assert!(f.valid() && f.peer_evidence().is_none());
            assert!(d.observe_with(&f, WALL, Some(ip())).is_empty());
        }
        // An unusable association is not a malformed input.
        assert_eq!(d.losses(), NetworkLosses::default());
    }
    let mut d = NetworkDetector::new(BOOT);
    let named = fact(1, NetPhase::UdpReceive);
    assert_eq!(
        rules(&d.observe_with(&named, WALL, Some(ip()))),
        ["network:listed-peer"]
    );
}

#[test]
fn connected_sends_feed_evidence_but_stay_labelled_and_apart_from_named_peers() {
    let mut d = NetworkDetector::new(BOOT);
    let mut alerter = Alerter::new();
    let raise = |alerter: &mut Alerter, finding: NetworkFinding| {
        let t = finding.evidence().at;
        let Some(AlertOutcome::Raise(raise)) = alerter.network(finding, t, WALL) else {
            panic!("expected a new alert")
        };
        let EventPayload::AlertRaise(alert) = raise.event.payload else {
            panic!()
        };
        alert
    };
    let source = PeerSource::ConnectedSocket;
    let mut hits = d.observe_with(
        &measured(1, NetPhase::UdpSend, source, MIB),
        WALL,
        Some(ip()),
    );
    assert_eq!(rules(&hits), ["network:listed-peer", "network:first-peer"]);
    assert_eq!(hits[0].evidence().peer_source, Some(source));
    let alert = raise(&mut alerter, hits.remove(0));
    let title = alert.title.as_str().unwrap();
    assert!(title.starts_with("UDP send matched an indicator"));
    assert!(title.ends_with("(peer from the connected socket, not the message)"));
    let parts = &alert.evidence.dedupe.as_ref().unwrap().object;
    assert!(!parts.is_truncated() && !alert.title.is_truncated());
    assert!(
        parts
            .items()
            .iter()
            .any(|p| p.value.as_str() == Some("udp:198.51.100.4:443 connected_socket"))
    );
    // The same named peer is a separate alert, not another count of this one.
    let named = measured(2, NetPhase::UdpSend, PeerSource::Message, MIB);
    let mut hits = d.observe_with(&named, WALL, Some(ip()));
    assert_eq!(rules(&hits), ["network:listed-peer"]);
    let alert = raise(&mut alerter, hits.remove(0));
    assert!(!alert.title.as_str().unwrap().contains("connected socket"));

    // Volume baselines of one source never vouch for the other.
    let mut d = NetworkDetector::new(BOOT);
    d.observe(&measured(1, NetPhase::UdpSend, source, MIB));
    for t in [61, 121, 181] {
        assert!(
            d.observe(&measured(t, NetPhase::UdpSend, source, MIB))
                .is_empty()
        );
    }
    let named = measured(241, NetPhase::UdpSend, PeerSource::Message, 128 * MIB);
    assert!(d.observe(&named).is_empty());
    let findings = d.observe(&measured(242, NetPhase::UdpSend, source, 128 * MIB));
    assert_eq!(rules(&findings), ["network:upload"]);

    let mut d = NetworkDetector::new(BOOT);
    let mut findings = Vec::new();
    for t in [1, 21, 41, 61, 81, 101] {
        findings.extend(d.observe(&measured(t, NetPhase::UdpSend, source, 1)));
    }
    assert_eq!(rules(&findings), ["network:first-peer", "network:periodic"]);
}

#[test]
fn a_new_udp_port_is_informational_only_after_a_stable_baseline() {
    let mut d = NetworkDetector::new(BOOT);
    let bind = |t, local: &str| {
        let mut f = fact(t, NetPhase::UdpBind);
        f.connection.local = Some(local.parse().unwrap());
        assert!(f.valid());
        f
    };
    for t in [1, 20, 40, 65] {
        assert!(d.observe(&bind(t, "0.0.0.0:5500")).is_empty());
    }
    assert!(d.observe(&bind(66, "127.0.0.1:5600")).is_empty());
    let finding = d.observe(&bind(67, "0.0.0.0:5700")).pop().unwrap();
    assert_eq!(finding.rule_id(), "network:udp-bind-change");
    assert_eq!(finding.severity(), Severity::Info);
    let Some(AlertOutcome::Raise(raise)) = Alerter::new().network(finding, at(68), WALL) else {
        panic!()
    };
    let EventPayload::AlertRaise(alert) = raise.event.payload else {
        panic!()
    };
    assert_eq!(
        (alert.severity, alert.confidence),
        (Severity::Info, Confidence::Low)
    );
    assert_eq!(
        alert.title.as_str(),
        Some("UDP socket bound to a new port after 5 binds; no traffic implied")
    );
    let evidence = alert.evidence.connections.items();
    assert_eq!((evidence[0].remote, evidence[0].direction), (None, None));
    // A process that uses many ports has no stable baseline to change.
    let mut d = NetworkDetector::new(BOOT);
    for t in 0..20 {
        let f = bind(1 + 20 * t, &format!("0.0.0.0:{}", 40_000 + t));
        assert!(d.observe(&f).is_empty());
    }
}

#[test]
fn loopback_workload_and_retried_questions_do_not_raise_alerts() {
    let mut d = NetworkDetector::new(BOOT);
    for t in 1..=120 {
        for phase in [
            NetPhase::Attempt,
            NetPhase::Failed,
            NetPhase::Listen,
            NetPhase::Accept,
        ] {
            let mut operation = fact(t, phase);
            operation.connection.local = Some("[::1]:8000".parse().unwrap());
            if let Some(remote) = &mut operation.connection.remote {
                *remote = format!("[::1]:{}", 9000 + t % 2).parse().unwrap();
            }
            assert!(operation.valid());
            assert!(d.observe(&operation).is_empty());
        }
        let name = if t % 2 == 0 {
            "abcdefghijklmnopqrstuvwxyz0123456789.example.com".to_owned()
        } else {
            format!("service{t}.example.com")
        };
        let q = dns(t, &name);
        assert!(d.observe_dns(&q, q.at, WALL, None).is_empty());
    }
    assert_eq!(d.losses(), NetworkLosses::default());
}

#[test]
fn dns_burst_needs_distinct_labels_same_requester_and_parent_not_answers() {
    let mut d = NetworkDetector::new(BOOT);
    let question = |i| format!("abcdefghijklmnopqrstuvwxyz0123456789{i}.example.com");
    for i in 1..=9 {
        let q = dns(i, &question(i));
        assert!(d.observe_dns(&q, q.at, WALL, None).is_empty());
    }
    for q in [
        dns(10, &question(1)),
        dns(11, "simple.example.com"),
        dns(
            12,
            &question(12).replace("example.com", "other.example.com"),
        ),
    ] {
        assert!(d.observe_dns(&q, q.at, WALL, None).is_empty());
    }
    let mut other = dns(13, &question(13));
    other.requester = None;
    assert!(d.observe_dns(&other, other.at, WALL, None).is_empty());
    let mut answer = dns(14, &question(14));
    answer.answer = Some("192.0.2.2".parse().unwrap());
    answer.ttl_s = Some(1);
    answer.expires = Some(at(15));
    assert!(
        d.observe_dns(
            &answer,
            at(14),
            WALL,
            Some(hit(IndicatorValue::Domain(&question(14))))
        )
        .is_empty()
    );
    assert!(d.observe_dns(&answer, at(15), WALL, None).is_empty());
    assert_eq!(d.losses().invalid, 1);
    let q = dns(16, &question(16));
    let findings = d.observe_dns(&q, q.at, WALL, None);
    assert_eq!(findings[0].signal(), &Signal::DnsBurst { start: at(1) });
    assert!(!format!("{findings:?}").contains("example.com"));
    let q = dns(80, &question(80));
    assert!(d.observe_dns(&q, q.at, WALL, None).is_empty());
}

#[test]
fn domain_match_is_exact_transient_and_does_not_identify_a_visit() {
    let mut d = NetworkDetector::new(BOOT);
    let listed = hit(IndicatorValue::Domain("example.com"));
    let q = dns(1, "other.example.com");
    assert!(d.observe_dns(&q, q.at, WALL, Some(listed)).is_empty());
    let q = dns(2, "example.com");
    let mut findings = d.observe_dns(&q, q.at, WALL, Some(listed));
    assert_eq!(rules(&findings), ["network:listed-domain"]);
    let mut alerter = Alerter::new();
    let AlertOutcome::Raise(raise) = alerter
        .network(findings.pop().unwrap(), at(3), WALL)
        .unwrap()
    else {
        panic!()
    };
    let EventPayload::AlertRaise(alert) = &raise.event.payload else {
        panic!()
    };
    assert!(alert.evidence.connections.items().is_empty());
    let json = serde_json::to_string(&alert).unwrap();
    assert!(!json.contains("example.com"));
    assert!(json.contains("local-demo"));
    let q = dns(4, "example.com");
    let finding = d.observe_dns(&q, q.at, WALL, Some(listed)).pop().unwrap();
    assert!(alerter.network(finding, at(5), listed.expires).is_none());
}

#[test]
fn peer_lookup_rechecks_prefix_dates_and_preserves_independent_hits() {
    let mut d = NetworkDetector::new(BOOT);
    let active = ip();
    for (t, wall) in [(1, WallTime::from_unix_nanos(98)), (2, active.expires)] {
        d.clear();
        let input = fact(t, NetPhase::Attempt);
        assert_eq!(
            rules(&d.observe_with(&input, wall, Some(active))),
            ["network:first-peer"]
        );
    }
    let mut different = fact(3, NetPhase::Attempt);
    different.connection.remote = Some("203.0.113.1:443".parse().unwrap());
    assert_eq!(
        rules(&d.observe_with(&different, WALL, Some(active))),
        ["network:first-peer"]
    );
    for phase in [NetPhase::Listen, NetPhase::Failed] {
        assert!(
            d.observe_with(&fact(4, phase), WALL, Some(active))
                .is_empty()
        );
    }
    let mut input = fact(5, NetPhase::Attempt);
    input.connection.local = None;
    input.connection.remote = Some("[::ffff:198.51.100.4]:443".parse().unwrap());
    assert_eq!(
        rules(&d.observe_with(&input, WALL, Some(active))),
        ["network:listed-peer"]
    );
    let mut bad = active;
    bad.list = "local-not\ntext";
    assert!(
        d.observe_with(&fact(6, NetPhase::Accept), WALL, Some(bad))
            .is_empty()
    );
    assert_eq!(d.losses().invalid, 6);
}

#[test]
fn alerter_allowlist_dedupe_refresh_and_clear() {
    let mut d = NetworkDetector::new(BOOT);
    let active = ip();
    let mut alerter = Alerter::new();
    let find = |d: &mut NetworkDetector, t, active| {
        d.observe_with(&fact(t, NetPhase::Accept), WALL, Some(active))
            .pop()
            .unwrap()
    };
    let first = find(&mut d, 1, active);
    let rule = Entry::parse(
        EntryId::new(7),
        "rule",
        first.rule_id().as_bytes(),
        None,
        None,
    )
    .unwrap();
    alerter.set_allowlist(Arc::new(Allowlist::new(vec![rule]).unwrap()));
    assert_eq!(
        alerter.network(first, at(1), WALL),
        Some(AlertOutcome::Suppressed(EntryId::new(7)))
    );
    assert!(alerter.is_empty());
    alerter.set_allowlist(Arc::default());
    let next = find(&mut d, 2, active);
    let AlertOutcome::Raise(raise) = alerter.network(next, at(2), WALL).unwrap() else {
        panic!()
    };
    let EventPayload::AlertRaise(alert) = &raise.event.payload else {
        panic!()
    };
    assert_eq!(
        alert.evidence.connections.items()[0].direction,
        Some(Direction::Inbound)
    );
    let parts = &alert.evidence.dedupe.as_ref().unwrap().object;
    assert!(!parts.is_truncated());
    assert_eq!(
        parts.items()[3].value.as_str(),
        Some("Local:local-demo:8 198.51.100.0/24")
    );
    let key = EventKey {
        boot_id: BOOT,
        event_id: EventId::new(30),
    };
    assert!(alerter.bind(raise.ticket.unwrap(), key).is_none());
    let again = find(&mut d, 3, active);
    let AlertOutcome::Update(update) = alerter.network(again, at(3), WALL).unwrap() else {
        panic!()
    };
    assert_eq!(update.alert, key);
    assert_eq!(update.count.get(), 2);
    let next = find(
        &mut d,
        4,
        ActiveIndicator {
            generation: 9,
            ..active
        },
    );
    assert!(matches!(
        alerter.network(next, at(4), WALL),
        Some(AlertOutcome::Raise(_))
    ));
    let stale = find(&mut d, 5, active);
    d.clear();
    assert!(alerter.network(stale, at(6), WALL).is_none());
    let expired = find(&mut d, 6, active);
    assert!(alerter.network(expired, at(66), WALL).is_none());
}

#[test]
fn queued_findings_cannot_outlive_the_worker_or_its_scope() {
    let (tx, rx) = std::sync::mpsc::sync_channel(2);
    let mut d = NetworkDetector::new(BOOT);
    let active = ip();
    for t in 1..=2 {
        let finding = d
            .observe_with(&fact(t, NetPhase::Accept), WALL, Some(active))
            .pop()
            .unwrap();
        assert_eq!(finding.evidence().boot_id, BOOT);
        assert!(finding.current(at(t), WALL));
        tx.try_send(finding).unwrap();
        if t == 1 {
            d.clear();
        }
    }
    let mut alerter = Alerter::new();
    assert!(
        alerter
            .network(rx.try_recv().unwrap(), at(3), WALL)
            .is_none()
    );
    drop(d);
    assert!(
        alerter
            .network(rx.try_recv().unwrap(), at(3), WALL)
            .is_none()
    );
    assert!(alerter.is_empty());
}

#[test]
fn bounded_pressure_is_visible_and_cannot_starve_listed_matches() {
    let mut d = NetworkDetector::new(BOOT);
    let mut log = ActivityLog::default();
    for i in 1..=5000 {
        let mut f = fact(1, NetPhase::Attempt);
        f.process = Some(ProcessKey::new(i, 1));
        for finding in d.observe(&f) {
            assert!(log.push(&finding, None, f.at, WALL));
        }
    }
    assert_eq!(log.snapshot(at(1)).items().len(), 64);
    assert_eq!(log.losses(), 5000 - 64);
    // Activity never spends the budget of findings that can become alerts.
    assert_eq!(d.losses().refused, 0);
    let mut count = 0;
    for (t, port) in [
        (2, 5500),
        (3, 5500),
        (4, 5500),
        (5, 5500),
        (63, 5500),
        (64, 5600),
    ] {
        for i in 1..=100 {
            let mut f = fact(t, NetPhase::UdpBind);
            f.process = Some(ProcessKey::new(6000 + i, 1));
            f.connection.local = Some(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port));
            count += d.observe(&f).len();
        }
    }
    assert_eq!(count, 64);
    assert_eq!(d.losses().refused, 100 - 64);
    assert!(d.losses().evicted >= 5000 - 1024);
    assert_eq!(
        rules(&d.observe_with(&fact(65, NetPhase::Attempt), WALL, Some(ip()))),
        ["network:listed-peer", "network:first-peer"]
    );
    d.clear();
    let mut first = 0;
    for i in 1..=50 {
        let mut f = fact(i.into(), NetPhase::Attempt);
        f.connection.remote = Some(SocketAddr::new(Ipv4Addr::new(192, 0, 2, i).into(), 443));
        first += d.observe(&f).len();
    }
    // The 33rd address reports the limit once instead of a first contact.
    assert_eq!(first, 32 + 1);
    assert_eq!(d.losses().saturated, 18);
    d.expire(at(1850));
    assert!(d.observe(&fact(10, NetPhase::Attempt)).is_empty());
    assert_eq!(
        rules(&d.observe(&fact(1851, NetPhase::Attempt))),
        ["network:first-peer"]
    );
}

#[test]
fn boot_clock_near_max_never_wraps_into_fresh_evidence() {
    let mut d = NetworkDetector::new(BOOT);
    let mut f = fact(1, NetPhase::Attempt);
    f.at = MonoTime::from_nanos(u64::MAX - 5);
    let finding = d.observe(&f).pop().unwrap();
    assert_eq!(finding.expires().as_nanos(), u64::MAX);
    d.expire(MonoTime::from_nanos(u64::MAX));
    assert!(!finding.current(f.at, WALL));
    assert!(d.observe(&fact(2, NetPhase::Attempt)).is_empty());
    d.clear();
    assert_eq!(
        rules(&d.observe(&fact(2, NetPhase::Attempt))),
        ["network:first-peer"]
    );
}

fn contact(second: u64, process: ProcessKey, peer: u8) -> NetworkFact {
    let mut f = fact(second, NetPhase::Attempt);
    f.process = Some(process);
    f.connection.remote = Some(SocketAddr::new(
        Ipv4Addr::new(198, 51, 100, peer).into(),
        443,
    ));
    f
}

#[test]
fn activity_keeps_every_process_and_counts_what_one_of_them_omits() {
    let mut d = NetworkDetector::new(BOOT);
    let mut log = ActivityLog::default();
    let (quiet, browser) = (ProcessKey::new(7, 1), ProcessKey::new(8, 1));
    let image = Some(FileId::new(3, 4));
    let mut feed = |f: &NetworkFact, image| {
        for finding in d.observe(f) {
            assert!(finding.transient());
            assert!(log.push(&finding, image, f.at, WALL));
        }
    };
    feed(&contact(1, quiet, 9), None);
    for i in 1..=40 {
        feed(&contact(u64::from(i) + 1, browser, i), image);
    }
    assert_eq!(log.losses(), 0);
    let list = log.snapshot(at(50));
    let rows = list.items();
    assert_eq!(rows.len(), 9);
    assert!(rows.iter().all(|r| r.valid_at(at(50))));
    assert!(rows.windows(2).all(|w| w[0].at >= w[1].at));
    // 32 distinct peers were compared; 8 more could not be.
    for (row, peer) in rows[..8].iter().zip((25..=32).rev()) {
        assert_eq!(
            row.peer,
            SocketAddr::new(Ipv4Addr::new(198, 51, 100, peer).into(), 443)
        );
        assert_eq!((row.process, row.executable), (browser, image));
        assert_eq!((row.omitted, row.incomplete), (24, true));
        assert_eq!((row.kind, row.samples), (ActivityKind::FirstPeer, None));
    }
    assert_eq!((rows[8].process, rows[8].executable), (quiet, None));
    assert_eq!((rows[8].omitted, rows[8].incomplete), (0, false));

    // More busy processes than rows still leave each one visible.
    let mut log = ActivityLog::default();
    let mut d = NetworkDetector::new(BOOT);
    for peer in 1..=8 {
        for pid in 1..=20 {
            let f = contact(u64::from(peer), ProcessKey::new(pid, 1), peer);
            for finding in d.observe(&f) {
                assert!(log.push(&finding, None, f.at, WALL));
            }
        }
    }
    let list = log.snapshot(at(8));
    assert_eq!(list.items().len(), 64);
    for pid in 1..=20 {
        let rows: Vec<_> = list
            .items()
            .iter()
            .filter(|r| r.process.pid() == pid)
            .collect();
        assert!(rows.len() >= 3);
        assert!(rows.iter().all(|r| r.omitted == 8 - rows.len() as u64));
    }
    assert_eq!(log.losses(), 0);
}

#[test]
fn periodic_activity_updates_one_row_and_never_displaces_first_contacts() {
    let mut d = NetworkDetector::new(BOOT);
    let mut log = ActivityLog::default();
    let key = ProcessKey::new(7, 1);
    for turn in 0..10 {
        for peer in 1..=10 {
            let f = contact(1 + 20 * turn + u64::from(peer), key, peer);
            for finding in d.observe(&f) {
                assert!(log.push(&finding, None, f.at, WALL));
            }
        }
    }
    let now = at(200);
    let list = log.snapshot(now);
    let (periodic, first): (Vec<_>, Vec<_>) = list
        .items()
        .iter()
        .partition(|r| r.kind == ActivityKind::Periodic);
    assert_eq!((periodic.len(), first.len()), (8, 8));
    assert!(first.iter().all(|r| r.omitted == 2));
    for row in periodic {
        assert!(row.valid_at(now));
        assert_eq!(
            (row.samples, row.interval_ns),
            (Some(10), Some(20 * SECOND))
        );
        // Two displaced runs are counted once each, not once per operation.
        assert_eq!(row.omitted, 2);
        assert!(row.started.unwrap() < row.at);
    }
    // Each row lasts as long as the detector could remember it.
    let last = list.items()[0].at.as_nanos();
    assert!(
        !log.snapshot(MonoTime::from_nanos(last + HISTORY - 1))
            .items()
            .is_empty()
    );
    assert!(
        log.snapshot(MonoTime::from_nanos(last + HISTORY))
            .items()
            .is_empty()
    );
    log.clear();
    assert!(log.snapshot(now).items().is_empty());
}

#[test]
fn activity_leaves_alerts_alone_and_refuses_withdrawn_or_repeated_contacts() {
    let mut d = NetworkDetector::new(BOOT);
    let mut log = ActivityLog::default();
    let f = fact(1, NetPhase::Attempt);
    let mut findings = d.observe_with(&f, WALL, Some(ip()));
    assert_eq!(
        rules(&findings),
        ["network:listed-peer", "network:first-peer"]
    );
    let first = findings.pop().unwrap();
    assert!(!log.push(&findings[0], None, f.at, WALL));
    assert!(log.push(&first, None, f.at, WALL));
    assert!(log.push(&first, None, f.at, WALL));
    assert_eq!(log.snapshot(f.at).items().len(), 1);
    assert_eq!(log.losses(), 0);
    d.clear();
    assert!(log.push(&first, None, f.at, WALL));
    assert_eq!((log.snapshot(f.at).items().len(), log.losses()), (1, 1));
    log.clear();
    assert_eq!(log.losses(), 0);
    // The weaker source of a connected UDP peer stays visible.
    let udp = measured(5, NetPhase::UdpSend, PeerSource::ConnectedSocket, 1);
    let finding = d.observe(&udp).pop().unwrap();
    assert!(log.push(&finding, None, udp.at, WALL));
    let list = log.snapshot(udp.at);
    assert_eq!(
        list.items()[0].peer_source,
        Some(PeerSource::ConnectedSocket)
    );
}
