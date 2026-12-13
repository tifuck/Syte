use std::io::{BufRead, BufReader};
use std::time::Instant;

use antimalware_common::limits::STATUS_COUNTERS_MAX;
use antimalware_common::{Decoded, EventStamper, Priority};

use super::*;
use crate::pipeline::Pipeline;
use crate::stage::CountingConsumer;
use crate::test_support;

struct Fixture {
    _pipeline: Pipeline,
    status: StatusSource,
    hub: Hub,
    counters: Counters,
    limits: Limits,
}

impl Fixture {
    fn new() -> Self {
        let boot = BootId::from_bytes([3; 16]);
        let host = HostId::from_bytes([4; 16]);
        let pipeline = Pipeline::start(
            1024,
            Vec::new(),
            EventStamper::new(boot, host),
            Box::new(CountingConsumer::new()),
            Box::new(|| {}),
        )
        .unwrap();
        let status = StatusSource {
            stats: pipeline.stats(),
            host_id: host,
            boot_id: boot,
            started: Instant::now(),
            config: std::sync::Arc::new(crate::reload::ConfigState::new(
                antimalware_common::Config::default(),
                crate::config_file::Origin::File,
            )),
        };
        Self {
            _pipeline: pipeline,
            status,
            hub: Hub::new(1 << 20, 1 << 22).unwrap(),
            counters: Counters::default(),
            limits: Limits::default(),
        }
    }

    fn ctx(&self) -> Ctx<'_> {
        Ctx {
            hub: &self.hub,
            status: &self.status,
            counters: &self.counters,
            limits: &self.limits,
            clients: 1,
        }
    }
}

fn read_line(reader: &mut BufReader<UnixStream>) -> ResponseLine {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.ends_with('\n'), "{line:?}");
    match ResponseLine::decode(line.trim_end().as_bytes()) {
        Ok(Decoded::Message(message)) => message,
        other => panic!("{other:?}: {line}"),
    }
}

fn request(id: u64, ty: &str, body: &str) -> String {
    format!("{{\"v\":1,\"id\":\"{id}\",\"type\":\"{ty}\",\"body\":{body}}}\n")
}

fn error_code(line: &ResponseLine) -> ErrorCode {
    match &line.response {
        Response::Error(body) => body.code.clone(),
        other => panic!("not an error: {other:?}"),
    }
}

/// Writes requests to the server's side through a second pair: the
/// server reads what the test writes to the other end.
fn pair_with_writer(access: Access) -> (Client, UnixStream, BufReader<UnixStream>) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    ours.set_nonblocking(true).unwrap();
    theirs
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let writer = theirs.try_clone().unwrap();
    let peer = Peer {
        pid: 77,
        uid: 1000,
        gid: 1000,
    };
    (
        Client::new(ours, peer, access, Instant::now()),
        writer,
        BufReader::new(theirs),
    )
}

fn serve_input(client: &mut Client, writer: &UnixStream, fx: &Fixture, input: &[u8]) {
    let mut writer = writer;
    writer.write_all(input).unwrap();
    for _ in 0..16 {
        client.service(PollFlags::IN, &fx.ctx(), Instant::now());
    }
}

#[test]
fn admission_reserves_slots_for_root() {
    let shared = MAX_CLIENTS - PRIVILEGED_RESERVE;
    assert!(admits(0, 0, Access::ReadOnly));
    assert!(admits(shared - 1, shared - 1, Access::ReadOnly));
    assert!(
        !admits(shared, shared, Access::ReadOnly),
        "admin group full"
    );
    assert!(!admits(shared, shared, Access::None));
    assert!(admits(shared, shared, Access::Full), "root still gets in");
    assert!(admits(MAX_CLIENTS - 1, shared, Access::Full));
    assert!(!admits(MAX_CLIENTS, shared, Access::Full), "hard limit");
    assert!(admits(PRIVILEGED_RESERVE, 0, Access::ReadOnly));
}

#[test]
fn every_request_is_checked_against_the_role() {
    let fx = Fixture::new();
    let (mut c, w, mut r) = pair_with_writer(Access::None);
    serve_input(&mut c, &w, &fx, request(9, "status", "{}").as_bytes());
    let line = read_line(&mut r);
    assert_eq!(line.id, Some(RequestId::new(9)));
    assert_eq!(error_code(&line), ErrorCode::PermissionDenied);
    assert!(
        matches!(c.mode, Mode::Requests),
        "the connection stays usable"
    );
    serve_input(&mut c, &w, &fx, request(10, "events.tail", "{}").as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::PermissionDenied);
    assert_eq!(fx.hub.subscribers(), 0);
    assert_eq!(fx.counters.denied.load(Ordering::Relaxed), 2);
    assert_eq!(c.denied, 2);
    assert!(c.denied_logged.is_some());

    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_input(&mut c, &w, &fx, request(11, "status", "{}").as_bytes());
    let line = read_line(&mut r);
    assert!(matches!(line.response, Response::Status(_)), "{line:?}");
    // Every request type today is read-only; a change request (P5.1.x)
    // would be denied to the admin group by the same check.
    assert!(RequestType::ALL.iter().all(|t| t.role() == Role::Read));
    assert!(!Access::ReadOnly.allows(Role::Change));
}

#[test]
fn status_reports_identity_and_counters() {
    let fx = Fixture::new();
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    serve_input(&mut c, &w, &fx, request(1, "status", "{}").as_bytes());
    let line = read_line(&mut r);
    let Response::Status(status) = line.response else {
        panic!("{line:?}");
    };
    assert_eq!(
        status.agent_version.as_str(),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(status.schema_version, SCHEMA_VERSION);
    assert_eq!(status.host_id, fx.status.host_id);
    assert_eq!(status.boot_id, fx.status.boot_id);
    assert!(status.sensors.items().is_empty());
    assert!(status.capabilities.items().is_empty());
    let names: Vec<&str> = status
        .pipeline
        .items()
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    for name in [
        "queue.capacity",
        "queue.consumed",
        "consumer.failed",
        "control.clients",
        "control.requests.served",
        "control.events.encoded",
        "control.buffered_bytes",
    ] {
        assert!(names.contains(&name), "{name}: {names:?}");
    }
    let served = status
        .pipeline
        .items()
        .iter()
        .find(|c| c.name.as_str() == "control.requests.served")
        .unwrap();
    assert_eq!(served.value, 1, "counted before the answer is built");
}

#[test]
fn control_counter_names_are_valid_unique_and_fit() {
    let fx = Fixture::new();
    let counters = control_counters(&fx.hub, &fx.counters, 0);
    assert_eq!(counters.len(), 15, "every name is a valid Ident");
    let mut names: Vec<&str> = counters.iter().map(|c| c.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), counters.len());
    let all = fx.status.status(&fx.hub, &fx.counters, 0);
    assert!(all.pipeline.items().len() <= STATUS_COUNTERS_MAX);
    assert!(!all.pipeline.is_truncated());
    let config: Vec<&str> = all
        .pipeline
        .items()
        .iter()
        .map(|c| c.name.as_str())
        .filter(|name| name.starts_with("config."))
        .collect();
    assert_eq!(
        config,
        [
            "config.reloads",
            "config.reload_failures",
            "config.last_reload_failed",
            "config.loaded_unix_s"
        ]
    );
    let all: Vec<&str> = all
        .pipeline
        .items()
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    let mut unique = all.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), all.len(), "{all:?}");
}

#[test]
fn alert_requests_are_not_available_yet() {
    let fx = Fixture::new();
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    let key = r#"{"alert":{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","event_id":"1"}}"#;
    let input = [
        request(1, "alerts.list", "{}"),
        request(2, "alerts.get", key),
        request(3, "alerts.tail", "{}"),
        request(4, "status", "{}"),
    ]
    .concat();
    serve_input(&mut c, &w, &fx, input.as_bytes());
    for id in 1..=3 {
        let line = read_line(&mut r);
        assert_eq!(line.id, Some(RequestId::new(id)));
        let Response::Error(body) = &line.response else {
            panic!("{line:?}");
        };
        assert_eq!(body.code, ErrorCode::Internal, "the type is known");
        assert_eq!(body.message.as_str(), Some(ALERTS_UNAVAILABLE));
    }
    assert!(matches!(read_line(&mut r).response, Response::Status(_)));
    assert_eq!(fx.counters.unavailable.load(Ordering::Relaxed), 3);
}

#[test]
fn pipelined_requests_are_answered_in_order() {
    let fx = Fixture::new();
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    let input = [
        request(1, "status", "{}"),
        request(2, "frobnicate", "{}"),
        request(3, "status", r#"{"verbose":true}"#),
        "{\"v\":2,\"id\":\"4\",\"type\":\"status\",\"body\":{}}\n".to_owned(),
        request(5, "status", "{}"),
    ]
    .concat();
    serve_input(&mut c, &w, &fx, input.as_bytes());
    let lines: Vec<ResponseLine> = (0..5).map(|_| read_line(&mut r)).collect();
    let ids: Vec<u64> = lines.iter().map(|l| l.id.unwrap().get()).collect();
    assert_eq!(ids, [1, 2, 3, 4, 5]);
    assert!(matches!(lines[0].response, Response::Status(_)));
    assert_eq!(error_code(&lines[1]), ErrorCode::UnknownRequest);
    assert_eq!(error_code(&lines[2]), ErrorCode::InvalidRequest);
    assert_eq!(error_code(&lines[3]), ErrorCode::UnsupportedVersion);
    assert!(matches!(lines[4].response, Response::Status(_)));
    assert!(matches!(c.mode, Mode::Requests));
    assert_eq!(fx.counters.invalid.load(Ordering::Relaxed), 3);
}

#[test]
fn malformed_and_over_long_lines_close_the_connection() {
    let fx = Fixture::new();
    for input in [
        b"garbage\n".to_vec(),
        b"\xff\xfe\n".to_vec(),
        [vec![b'{'; REQUEST_LINE_MAX_BYTES + 10], b"\n".to_vec()].concat(),
    ] {
        let (mut c, w, mut r) = pair_with_writer(Access::Full);
        let mut later = input.clone();
        later.extend_from_slice(request(2, "status", "{}").as_bytes());
        let writer = w.try_clone().unwrap();
        let feeder = std::thread::spawn(move || (&writer).write_all(&later));
        let deadline = Instant::now() + Duration::from_secs(30);
        while !c.done && Instant::now() < deadline {
            c.service(PollFlags::IN, &fx.ctx(), Instant::now());
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(c.done, "closed after the error");
        drop(c);
        let _ = feeder.join().unwrap();
        let line = read_line(&mut r);
        assert_eq!(line.id, None);
        assert_eq!(error_code(&line), ErrorCode::Malformed);
        let mut rest = String::new();
        assert_eq!(r.read_line(&mut rest).unwrap(), 0, "nothing after: {rest}");
    }
}

#[test]
fn a_subscription_takes_the_connection_over() {
    let fx = Fixture::new();
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    let input = [
        request(1, "status", "{}"),
        request(2, "events.tail", r#"{"kinds":["process.exit"]}"#),
        request(3, "status", "{}"),
    ]
    .concat();
    serve_input(&mut c, &w, &fx, input.as_bytes());
    assert!(matches!(read_line(&mut r).response, Response::Status(_)));
    assert!(matches!(c.mode, Mode::Subscribed(_)));
    assert_eq!(fx.hub.subscribers(), 1);

    let mut stamper = EventStamper::new(fx.status.boot_id, fx.status.host_id);
    for (priority, n) in [
        (Priority::Low, 1),
        (Priority::Normal, 2),
        (Priority::Normal, 3),
    ] {
        fx.hub
            .observe(&stamper.stamp(test_support::event(priority, n)).unwrap());
    }
    serve_input(&mut c, &w, &fx, b"ignored\n");
    for n in [2, 3] {
        let line = read_line(&mut r);
        assert_eq!(line.id, Some(RequestId::new(2)));
        let Response::Event(event) = line.response else {
            panic!("{line:?}");
        };
        assert_eq!(test_support::tag_of(&event), n, "only process.exit");
    }
    drop(w);
    drop(r);
    for _ in 0..4 {
        c.service(PollFlags::IN, &fx.ctx(), Instant::now());
    }
    assert!(c.done, "the client went away");
    c.release(&fx.hub);
    assert_eq!(fx.hub.subscribers(), 0);
}

#[test]
fn deadlines_close_stalled_connections() {
    let fx = Fixture::new();
    let limits = fx.limits;
    let later = |d: Duration| Instant::now() + d + Duration::from_millis(1);

    let (mut c, w, _r) = pair_with_writer(Access::Full);
    serve_input(&mut c, &w, &fx, b"{\"v\":1,");
    assert!(c.partial_since.is_some());
    c.check(&fx.ctx(), later(limits.request_timeout / 2));
    assert!(!c.done);
    c.check(&fx.ctx(), later(limits.request_timeout));
    assert!(c.done, "a half-written request times out");

    let (mut c, _w, _r) = pair_with_writer(Access::Full);
    assert_eq!(
        c.deadline(&fx.hub, &limits),
        Some(c.last_activity + limits.idle_timeout)
    );
    c.check(&fx.ctx(), later(limits.idle_timeout));
    assert!(c.done, "an idle connection times out");

    let (mut c, _w, _r) = pair_with_writer(Access::Full);
    c.push(Chunk::Owned(b"x\n".to_vec()), Instant::now());
    c.check(&fx.ctx(), later(limits.write_timeout));
    assert!(c.done, "an answer nobody reads times out");
    assert_eq!(fx.counters.timeouts.load(Ordering::Relaxed), 3);
}

#[test]
fn a_client_that_never_reads_is_bounded() {
    let fx = Fixture::new();
    let (mut c, w, _r) = pair_with_writer(Access::Full);
    rustix::net::sockopt::set_socket_send_buffer_size(&c.stream, 4096).unwrap();
    let requests = request(1, "status", "{}").repeat(2000);
    let writer = w.try_clone().unwrap();
    let feeder = std::thread::spawn(move || {
        let _ = (&writer).write_all(requests.as_bytes());
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while c.out_bytes < OUT_SOFT_MAX_BYTES && Instant::now() < deadline {
        c.service(PollFlags::IN, &fx.ctx(), Instant::now());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(c.out_bytes >= OUT_SOFT_MAX_BYTES, "back-pressure reached");
    for _ in 0..500 {
        c.service(PollFlags::IN, &fx.ctx(), Instant::now());
    }
    assert!(
        c.out_bytes < OUT_SOFT_MAX_BYTES + (64 << 10),
        "answers buffered: {}",
        c.out_bytes
    );
    assert!(c.lines_pending, "reading stopped");
    c.check(
        &fx.ctx(),
        Instant::now() + fx.limits.write_timeout + Duration::from_millis(1),
    );
    assert!(c.done);
    drop(c);
    drop(w);
    let _ = feeder.join();
}

#[test]
fn chunks_survive_partial_writes() {
    let head: Arc<[u8]> = Arc::from(&b"HEAD"[..]);
    let body: Arc<[u8]> = Arc::from(&b"body\n"[..]);
    let chunk = Chunk::Shared(head, body);
    assert_eq!(chunk.len(), 9);
    let joined = |off| {
        chunk
            .slices(off)
            .iter()
            .flat_map(|s| s.iter().copied())
            .collect::<Vec<u8>>()
    };
    assert_eq!(joined(0), b"HEADbody\n");
    assert_eq!(joined(2), b"ADbody\n");
    assert_eq!(joined(4), b"body\n");
    assert_eq!(joined(7), b"y\n");
    assert_eq!(joined(9), b"");
    assert_eq!(joined(50), b"", "never panics");
    let owned = Chunk::Owned(b"abc".to_vec());
    assert_eq!(owned.slices(1)[0].len(), 2);
}

#[test]
fn the_busy_line_is_an_error_without_id() {
    let line = busy_line();
    assert_eq!(line.id, None);
    let bytes = line.encode().unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("\"code\":\"internal\""), "{text}");
    assert!(text.contains("too many clients"), "{text}");
}
