use std::io::{BufRead, BufReader};
use std::time::Instant;

use antimalware_common::limits::STATUS_COUNTERS_MAX;
use antimalware_common::{Decoded, EventStamper, Priority};

use super::*;
use crate::pipeline::Pipeline;
use crate::stage::CountingConsumer;
use crate::test_support::{self, WAIT, join_within};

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
                antimalware_trusted_files::config_file::Origin::File,
                crate::rules::Rules::empty(),
            )),
            alerts: None,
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
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("no answer line from the server within {WAIT:?}: {e}"));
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
    theirs.set_read_timeout(Some(WAIT)).unwrap();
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
    let Response::Error(body) = &line.response else {
        panic!("{line:?}");
    };
    assert_eq!(
        body.message.as_str(),
        Some("permission denied: `status` needs read access (root or the admin group)")
    );
    assert_eq!(role_text(Role::Change), "root (uid 0)");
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
    // Every request type is read-only except acknowledging an alert,
    // which the admin group is denied by the same check. No wildcard: a
    // new request type must choose its role here.
    for ty in RequestType::ALL {
        let role = match ty {
            RequestType::Status
            | RequestType::EventsTail
            | RequestType::AlertsList
            | RequestType::AlertsGet
            | RequestType::AlertsTail => Role::Read,
            RequestType::AlertsAck => Role::Change,
        };
        assert_eq!(ty.role(), role, "{}", ty.as_str());
    }
    assert!(!Access::ReadOnly.allows(Role::Change));
    let key = r#"{"alert":{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","event_id":"1"}}"#;
    serve_input(&mut c, &w, &fx, request(12, "alerts.ack", key).as_bytes());
    let line = read_line(&mut r);
    assert_eq!(line.id, Some(RequestId::new(12)));
    let Response::Error(body) = &line.response else {
        panic!("{line:?}");
    };
    assert_eq!(body.code, ErrorCode::PermissionDenied);
    assert_eq!(
        body.message.as_str(),
        Some("permission denied: `alerts.ack` needs root (uid 0)")
    );
    assert_eq!(fx.counters.unavailable.load(Ordering::Relaxed), 0);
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
        request(4, "alerts.ack", key),
        request(5, "status", "{}"),
    ]
    .concat();
    serve_input(&mut c, &w, &fx, input.as_bytes());
    // Root's acknowledgement passes the role check and is not served
    // until the alert store is wired in (P1.6.2): no fallback.
    for id in 1..=4 {
        let line = read_line(&mut r);
        assert_eq!(line.id, Some(RequestId::new(id)));
        let Response::Error(body) = &line.response else {
            panic!("{line:?}");
        };
        assert_eq!(body.code, ErrorCode::Unavailable, "the type is known");
        assert_eq!(body.message.as_str(), Some(ALERTS_UNAVAILABLE));
    }
    assert!(matches!(read_line(&mut r).response, Response::Status(_)));
    assert_eq!(fx.counters.unavailable.load(Ordering::Relaxed), 4);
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
        let deadline = Instant::now() + WAIT;
        while !c.done && Instant::now() < deadline {
            c.service(PollFlags::IN, &fx.ctx(), Instant::now());
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(c.done, "closed after the error");
        drop(c);
        let _ = join_within(feeder, "the request writer");
        let line = read_line(&mut r);
        assert_eq!(line.id, None);
        assert_eq!(error_code(&line), ErrorCode::Malformed);
        let mut rest = String::new();
        let end = r
            .read_line(&mut rest)
            .unwrap_or_else(|e| panic!("no end of the connection within {WAIT:?}: {e}"));
        assert_eq!(end, 0, "nothing after: {rest}");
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
    let ack = read_line(&mut r);
    assert_eq!(ack.id, Some(RequestId::new(2)));
    assert_eq!(
        ack.response,
        Response::Subscribed(Subscribed {
            boot_id: fx.status.boot_id,
            next_event_id: Some(antimalware_common::EventId::new(0)),
            cursor: None,
        })
    );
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
    let deadline = Instant::now() + WAIT;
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
    join_within(feeder, "the request writer");
}

#[test]
fn requests_over_the_rate_wait_for_the_next_second() {
    let fx = Fixture::new();
    let (mut c, w, _r) = pair_with_writer(Access::Full);
    let start = c.window_start;
    let n = MAX_REQUESTS_PER_SECOND + 50;
    // Small answers (unknown_request), so only the rate stops reading.
    let input: String = (0..n).map(|i| request(u64::from(i), "x", "{}")).collect();
    (&w).write_all(input.as_bytes()).unwrap();
    for _ in 0..64 {
        c.service(PollFlags::IN, &fx.ctx(), start);
    }
    let invalid = || fx.counters.invalid.load(Ordering::Relaxed);
    assert_eq!(invalid(), u64::from(MAX_REQUESTS_PER_SECOND));
    assert!(c.lines_pending, "the rest waits");
    let last = start + Duration::from_secs(1) - Duration::from_nanos(1);
    assert!(c.rate_paused(start) && c.rate_paused(last));
    assert!(!c.rate_paused(start + Duration::from_secs(1)));
    assert!(!c.busy(last), "no busy loop while paused");
    assert_eq!(
        c.deadline(&fx.hub, &fx.limits),
        Some(start + Duration::from_secs(1)),
        "woken when the next second starts"
    );
    for _ in 0..64 {
        c.service(PollFlags::IN, &fx.ctx(), last);
    }
    assert_eq!(invalid(), u64::from(MAX_REQUESTS_PER_SECOND));
    for _ in 0..64 {
        c.service(PollFlags::IN, &fx.ctx(), start + Duration::from_secs(1));
    }
    assert_eq!(invalid(), u64::from(n));
    assert!(!c.done);
}

#[test]
fn the_loop_comes_back_at_once_only_for_work_it_can_do() {
    let fx = Fixture::new();
    let now = Instant::now();
    let (mut c, _w, _r) = pair_with_writer(Access::Full);
    assert!(!c.busy(now), "nothing pending");
    c.lines_pending = true;
    assert!(c.busy(now));
    c.out_bytes = OUT_SOFT_MAX_BYTES - 1;
    assert!(c.busy(now));
    c.out_bytes = OUT_SOFT_MAX_BYTES;
    assert!(!c.busy(now), "waits for the client to read");
    c.out_bytes = 0;
    c.window_start = now;
    c.window_requests = MAX_REQUESTS_PER_SECOND;
    assert!(!c.busy(now), "waits for the next second");

    let sub = fx.hub.subscribe(RequestId::new(1), None);
    let (mut s, _w2, _r2) = pair_with_writer(Access::Full);
    s.mode = Mode::Subscribed(Arc::clone(&sub));
    assert!(!s.busy(now));
    s.more_stream = true;
    assert!(s.busy(now), "items left in the subscription");
    s.push(Chunk::Owned(b"x\n".to_vec()), now);
    assert!(!s.busy(now), "waits for the socket first");
    s.mode = Mode::Closing;
    s.out.clear();
    assert!(!s.busy(now));
    fx.hub.unsubscribe(&sub);
}

#[test]
fn poll_interest_follows_the_state() {
    let now = Instant::now();
    let (mut c, _w, _r) = pair_with_writer(Access::Full);
    assert_eq!(c.interest(), PollFlags::IN);
    c.lines_pending = true;
    assert_eq!(
        c.interest(),
        PollFlags::empty(),
        "no reading while lines wait"
    );
    c.lines_pending = false;
    c.read_closed = true;
    assert_eq!(c.interest(), PollFlags::empty(), "nothing more to read");
    c.push(Chunk::Owned(b"x\n".to_vec()), now);
    assert_eq!(c.interest(), PollFlags::OUT);
    c.read_closed = false;
    c.mode = Mode::Closing;
    assert_eq!(c.interest(), PollFlags::OUT, "closing reads nothing");
}

#[test]
fn each_deadline_is_its_own_timeout_after_its_start() {
    let limits = Limits {
        request_timeout: Duration::from_secs(1),
        idle_timeout: Duration::from_secs(2),
        write_timeout: Duration::from_secs(3),
        too_slow_after: Duration::from_secs(4),
    };
    let fx = Fixture::new();
    let t = Instant::now();
    let (mut c, _w, _r) = pair_with_writer(Access::Full);
    c.last_activity = t;
    assert_eq!(c.deadline(&fx.hub, &limits), Some(t + limits.idle_timeout));

    c.partial_since = Some(t);
    assert_eq!(
        c.deadline(&fx.hub, &limits),
        Some(t + limits.request_timeout)
    );
    c.partial_since = None;

    c.push(Chunk::Owned(b"x\n".to_vec()), t);
    assert_eq!(
        c.deadline(&fx.hub, &limits),
        Some(t + limits.write_timeout),
        "no idle timeout while an answer waits"
    );
    c.out.clear();

    c.lines_pending = true;
    c.window_start = t;
    c.window_requests = MAX_REQUESTS_PER_SECOND - 1;
    assert_eq!(c.deadline(&fx.hub, &limits), None, "busy, not waiting");
    c.window_requests = MAX_REQUESTS_PER_SECOND;
    assert_eq!(
        c.deadline(&fx.hub, &limits),
        Some(t + Duration::from_secs(1))
    );
    c.lines_pending = false;
    assert_eq!(c.deadline(&fx.hub, &limits), Some(t + limits.idle_timeout));

    // A subscriber: only its sustained overflow, from when it started.
    let hub = Hub::new(1, 1 << 20).unwrap();
    let sub = hub.subscribe(RequestId::new(1), None);
    let mut stamper = EventStamper::new(fx.status.boot_id, fx.status.host_id);
    hub.observe(
        &stamper
            .stamp(test_support::event(Priority::Normal, 1))
            .unwrap(),
    );
    let since = hub.overflowing_since(&sub).unwrap();
    c.mode = Mode::Subscribed(Arc::clone(&sub));
    assert_eq!(
        c.deadline(&hub, &limits),
        Some(since + limits.too_slow_after)
    );
    hub.unsubscribe(&sub);
}

#[test]
fn socket_errors_end_the_connection() {
    // On its own thread: a write error taken for EINTR is retried forever.
    test_support::within("the connection's end on a socket error", || {
        let fx = Fixture::new();
        for flags in [PollFlags::ERR, PollFlags::NVAL] {
            let (mut c, _w, _r) = pair_with_writer(Access::Full);
            c.service(flags, &fx.ctx(), Instant::now());
            assert!(c.done, "{flags:?}");
        }

        // The client went away without reading: the write fails at once.
        let (mut c, w, r) = pair_with_writer(Access::Full);
        drop((w, r));
        c.push(Chunk::Owned(b"x\n".to_vec()), Instant::now());
        c.flush(Instant::now());
        assert!(c.done, "a broken pipe is not a full buffer");

        // ...and a read of a connection reset by the client ends it too.
        let (mut c, w, r) = pair_with_writer(Access::Full);
        c.push(Chunk::Owned(b"never read\n".to_vec()), Instant::now());
        c.flush(Instant::now());
        assert!(!c.done && c.out.is_empty());
        drop((w, r));
        c.read(Instant::now());
        assert!(c.done, "reset by the peer");
    });
}

#[test]
fn reading_stops_while_lines_wait() {
    let (mut c, w, r) = pair_with_writer(Access::Full);
    (&w).write_all(request(1, "status", "{}").as_bytes())
        .unwrap();
    drop((w, r));
    c.read(Instant::now());
    assert!(c.lines_pending && !c.read_closed);
    c.read(Instant::now());
    assert!(
        !c.read_closed,
        "the end is not read before the lines are served"
    );
}

#[test]
fn denied_requests_are_logged_at_most_once_per_interval() {
    let (mut c, _w, _r) = pair_with_writer(Access::None);
    let t = Instant::now();
    c.note_denied(RequestType::Status, t);
    assert_eq!(c.denied_logged, Some(t));
    c.note_denied(RequestType::Status, t + DENIED_LOG_INTERVAL / 2);
    assert_eq!(c.denied_logged, Some(t), "not logged again");
    c.note_denied(RequestType::Status, t + DENIED_LOG_INTERVAL);
    assert_eq!(c.denied_logged, Some(t + DENIED_LOG_INTERVAL));
    assert_eq!(c.denied, 3);
}

#[test]
fn written_bytes_are_taken_off_the_buffer_exactly() {
    let now = Instant::now();
    let (mut c, _w, _r) = pair_with_writer(Access::Full);
    c.push(Chunk::Owned(vec![b'a'; 10]), now);
    c.push(Chunk::Owned(vec![b'b'; 5]), now);
    assert_eq!(c.out_bytes, 15);
    c.advance(4);
    assert_eq!((c.out.len(), c.out_off, c.out_bytes), (2, 4, 15));
    c.advance(6);
    assert_eq!((c.out.len(), c.out_off, c.out_bytes), (1, 0, 5));
    c.advance(2);
    assert_eq!((c.out.len(), c.out_off, c.out_bytes), (1, 2, 5));
    c.advance(3);
    assert_eq!((c.out.len(), c.out_off, c.out_bytes), (0, 0, 0));
}

#[test]
fn poll_timeouts_keep_seconds_and_nanoseconds() {
    let t = timespec(Duration::new(3, 250_000_000));
    assert_eq!((t.tv_sec, t.tv_nsec), (3, 250_000_000));
}

/// A server on a socket in `dir`, as `ControlServer::start` makes it,
/// for the agent user `euid` and the admin group `admin_gid`.
fn server(fx: &Fixture, dir: &test_support::TempDir, euid: u32, admin_gid: Option<u32>) -> Server {
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let me = rustix::process::geteuid().as_raw();
    let socket = ControlSocket::bind(&dir.path().join("ctl.sock"), me, None).unwrap();
    Server {
        socket: Some(socket),
        hub: Arc::new(Hub::new(1 << 20, 1 << 22).unwrap()),
        status: fx.status.clone(),
        limits: Limits::default(),
        counters: Counters::default(),
        clients: Vec::new(),
        euid,
        admin_gid,
        stop: Arc::new(Mutex::new(None)),
        accept_paused_until: None,
        reject_logged: None,
        beat: Arc::new(Heartbeat::new()),
    }
}

fn connect(srv: &Server) -> UnixStream {
    let path = srv.socket.as_ref().unwrap().path().to_path_buf();
    let stream = UnixStream::connect(path).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream
}

#[test]
fn accepting_with_nothing_pending_is_no_failure() {
    let fx = Fixture::new();
    let dir = test_support::TempDir::new("server-accept");
    let me = rustix::process::geteuid().as_raw();
    let mut srv = server(&fx, &dir, me, None);
    srv.accept(Instant::now());
    assert!(srv.clients.is_empty());
    assert_eq!(srv.accept_paused_until, None, "no pause");
    let _client = connect(&srv);
    srv.accept(Instant::now());
    assert_eq!(srv.clients.len(), 1);
    assert_eq!(srv.clients[0].access, Access::Full);
    assert_eq!(srv.accept_paused_until, None);
    assert_eq!(srv.counters.accepted.load(Ordering::Relaxed), 1);
}

#[test]
fn the_admin_group_cannot_take_the_slots_reserved_for_root() {
    let me = rustix::process::geteuid().as_raw();
    if me == 0 {
        return; // uid 0 always gets full access: no admin-group peer to test
    }
    let fx = Fixture::new();
    let dir = test_support::TempDir::new("server-reserve");
    // The agent runs as another user; this process is in its admin group.
    let gid = rustix::process::getegid().as_raw();
    let mut srv = server(&fx, &dir, me.wrapping_add(1), Some(gid));
    let now = Instant::now();
    let shared = MAX_CLIENTS - PRIVILEGED_RESERVE;
    let mut peers = Vec::new();
    for _ in 0..shared {
        let (c, w, r) = pair_with_writer(Access::ReadOnly);
        srv.clients.push(c);
        peers.push((w, r));
    }
    let refused = connect(&srv);
    srv.accept(now);
    assert_eq!(srv.clients.len(), shared, "a read-only peer is refused");
    assert_eq!(srv.counters.rejected.load(Ordering::Relaxed), 1);
    assert_eq!(srv.reject_logged, Some(now));
    let mut line = String::new();
    BufReader::new(refused)
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("no refusal within {WAIT:?}: {e}"));
    assert!(line.contains("too many clients"), "{line}");
    let _again = connect(&srv);
    srv.accept(now + DENIED_LOG_INTERVAL / 2);
    assert_eq!(srv.counters.rejected.load(Ordering::Relaxed), 2);
    assert_eq!(srv.reject_logged, Some(now), "logged once per interval");

    // Root's connections do not count against the admin group's share.
    srv.clients[0].access = Access::Full;
    let _admitted = connect(&srv);
    srv.accept(now);
    assert_eq!(srv.clients.len(), shared + 1);
    assert_eq!(srv.clients[shared].access, Access::ReadOnly);

    // The agent's own user still gets in, up to the hard limit.
    srv.euid = me;
    let mut held = Vec::new();
    for _ in srv.clients.len()..MAX_CLIENTS {
        held.push(connect(&srv));
        srv.accept(now);
    }
    assert_eq!(srv.clients.len(), MAX_CLIENTS, "the agent's user admitted");
    let _over = connect(&srv);
    srv.accept(now);
    assert_eq!(srv.clients.len(), MAX_CLIENTS);
    assert_eq!(srv.counters.rejected.load(Ordering::Relaxed), 3);
}

#[test]
fn shutdown_flushes_pending_answers_and_ends_when_done() {
    let fx = Fixture::new();
    let dir = test_support::TempDir::new("server-shutdown");
    let me = rustix::process::geteuid().as_raw();
    let mut srv = server(&fx, &dir, me, None);
    let big = 1 << 20;
    let mut readers = Vec::new();
    for pending in [big, 0] {
        let (mut c, w, mut r) = pair_with_writer(Access::Full);
        drop(w);
        if pending > 0 {
            c.push(Chunk::Owned(vec![b'x'; pending]), Instant::now());
        }
        srv.clients.push(c);
        readers.push(std::thread::spawn(move || {
            let mut all = Vec::new();
            r.get_mut().set_read_timeout(Some(WAIT)).unwrap();
            let _ = r.read_to_end(&mut all);
            all.len()
        }));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let srv = test_support::within("the shutdown with pending answers", move || {
        srv.shutdown(deadline);
        srv
    });
    assert!(
        Instant::now() + Duration::from_secs(1) < deadline,
        "ended when every answer was written, not at the deadline"
    );
    let got: Vec<usize> = readers
        .into_iter()
        .map(|t| join_within(t, "a client reading to the end"))
        .collect();
    assert_eq!(got, [big, 0]);
    assert!(srv.clients.is_empty());
    assert!(!dir.path().join("ctl.sock").exists(), "socket removed");
}

#[test]
fn an_idle_control_thread_sleeps_with_a_client_and_after_a_wake() {
    let fx = Fixture::new();
    let dir = test_support::TempDir::new("server-idle");
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let me = rustix::process::geteuid().as_raw();
    let path = dir.path().join("ctl.sock");
    let socket = ControlSocket::bind(&path, me, None).unwrap();
    let hub = Arc::new(Hub::new(1 << 20, 1 << 22).unwrap());
    let server = ControlServer::start(
        socket,
        Arc::clone(&hub),
        fx.status.clone(),
        Limits::default(),
        me,
    )
    .unwrap();
    let watch = server.watch();
    let beats = || {
        let mut out = Vec::new();
        watch.sample(&mut out);
        out[0].progress
    };
    let quiet = || {
        // No event for the thread: its count must stay put.
        let before = beats();
        std::thread::sleep(Duration::from_millis(100));
        beats() == before
    };
    // An idle client has a deadline (60 s idle timeout): the thread
    // sleeps until it, it does not spin.
    let _client = UnixStream::connect(&path).unwrap();
    test_support::wait_until("the control thread idle with a client", quiet);
    assert!(quiet(), "a connected idle client");
    let before = beats();
    hub.waker().wake();
    test_support::wait_until("a beat after the wake-up", || beats() != before);
    test_support::wait_until("the control thread idle after the wake-up", quiet);
    assert!(quiet(), "the wake-up is consumed");
    assert!(server.shutdown(Instant::now() + WAIT));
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
    assert!(text.contains("\"code\":\"busy\""), "{text}");
    assert!(text.contains("too many clients"), "{text}");
}

#[test]
fn a_line_without_an_id_ends_the_connection_after_the_answers_before_it() {
    let fx = Fixture::new();
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    let input = [
        request(1, "status", "{}"),
        request(2, "frobnicate", "{}"),
        "{\"v\":2,\"type\":\"status\",\"body\":{}}\n".to_owned(),
        request(4, "status", "{}"),
    ]
    .concat();
    (&w).write_all(input.as_bytes()).unwrap();
    let deadline = Instant::now() + WAIT;
    while !c.done && Instant::now() < deadline {
        c.service(PollFlags::IN, &fx.ctx(), Instant::now());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(c.done, "closed after the connection error");
    drop(c);
    let status = read_line(&mut r);
    assert_eq!(status.id, Some(RequestId::new(1)));
    assert!(matches!(status.response, Response::Status(_)));
    let unknown = read_line(&mut r);
    assert_eq!(unknown.id, Some(RequestId::new(2)));
    assert_eq!(error_code(&unknown), ErrorCode::UnknownRequest);
    let last = read_line(&mut r);
    assert_eq!(last.id, None);
    assert_eq!(error_code(&last), ErrorCode::Malformed);
    let mut rest = String::new();
    let end = r
        .read_line(&mut rest)
        .unwrap_or_else(|e| panic!("no end of the connection within {WAIT:?}: {e}"));
    assert_eq!(end, 0, "request 4 not served: {rest}");
}
