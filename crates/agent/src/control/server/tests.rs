use std::io::{BufRead, BufReader};
use std::net::Shutdown;
use std::time::Instant;

use syte_common::limits::STATUS_COUNTERS_MAX;
use syte_common::{
    ActionOutcome, Decoded, EventId, EventKey, EventStamper, ManualAction, MonoTime, Priority,
    RuleHealth, Severity, WallTime,
};
use syte_engine::alert::{AgentAlert, build_agent_alert};
use syte_store::{IncidentRecord, Store};

use super::*;
use crate::alerts::{AlertService, READS_MAX};
use crate::control::observe;
use crate::pipeline::Pipeline;
use crate::stage::CountingConsumer;
use crate::test_support::{self, TempDir, WAIT, join_within};

struct Fixture {
    _pipeline: Pipeline,
    status: StatusSource,
    network: Option<Network>,
    hub: Arc<Hub>,
    alerts: Option<AlertClient>,
    /// Dropped after `alerts`: the service ends once no client is left.
    _service: Option<AlertService>,
    _tmp: Option<TempDir>,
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
                syte_common::Config::default(),
                syte_trusted_files::config_file::Origin::File,
                crate::rules::Rules::empty(),
            )),
            alerts: None,
            capabilities: Vec::new(),
            observer: None,
            policy: None,
            scanner: None,
        };
        Self {
            _pipeline: pipeline,
            status,
            network: None,
            hub: Arc::new(Hub::new(1 << 20, 1 << 22).unwrap()),
            alerts: None,
            _service: None,
            _tmp: None,
            counters: Counters::default(),
            limits: Limits::default(),
        }
    }

    /// With an alert service over a store that holds `n` health alerts
    /// (queue loss, oldest first), and their keys. Its answers and
    /// `alerts.tail` subscribers use the fixture's hub, whose wake-ups no
    /// loop reads here: [`serve_until_answered`] polls.
    fn with_store(label: &str, n: u64) -> (Self, Vec<EventKey>) {
        Self::with_store_and(label, n, |_, _| {})
    }

    /// [`Fixture::with_store`], with `more` written to the store after
    /// the alerts, before the service owns it.
    fn with_store_and(
        label: &str,
        n: u64,
        more: impl FnOnce(&mut Store, &[EventKey]),
    ) -> (Self, Vec<EventKey>) {
        let tmp = TempDir::new(label);
        let state = tmp.path().join("state");
        let keys = {
            let mut store = Store::open(&state).unwrap();
            let mut stamper =
                EventStamper::new(BootId::from_bytes([3; 16]), HostId::from_bytes([4; 16]));
            let keys: Vec<EventKey> = (1..=n)
                .map(|i| {
                    let raised = build_agent_alert(
                        AgentAlert::QueueLoss,
                        MonoTime::from_nanos(i),
                        WallTime::from_unix_nanos(i),
                    );
                    let event = stamper.stamp(raised).unwrap();
                    store.store_alert(&event, &[]).unwrap();
                    event.key()
                })
                .collect();
            more(&mut store, &keys);
            keys
        };
        let (service, _path) = AlertService::start(&state, crate::alerts::KEEP_ALL).unwrap();
        let mut fx = Self::new();
        fx.alerts = Some(service.client(Some(Arc::clone(&fx.hub))));
        fx._service = Some(service);
        fx._tmp = Some(tmp);
        (fx, keys)
    }

    fn assert_stream_ages(&self, expected: &[&str]) {
        let status = self.status.status(&self.hub, &self.counters, 1);
        let coverage = status.coverage.unwrap();
        let rows = coverage.checks.items();
        for name in ["event_stream", "alert_stream"] {
            let row = rows.iter().find(|row| row.name.as_str() == name).unwrap();
            let known = row.last_success_age_s.is_some();
            assert_eq!(known, expected.contains(&name), "{name}");
        }
    }

    fn ctx(&self) -> Ctx<'_> {
        Ctx {
            hub: &self.hub,
            alerts: self.alerts.as_ref(),
            manual: None,
            network: self.network.as_ref(),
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

/// Sends `input` and serves `client` until every request in it is
/// answered and written, for at most [`WAIT`].
fn serve_until_answered(client: &mut Client, writer: &UnixStream, fx: &Fixture, input: &[u8]) {
    let mut writer = writer;
    writer.write_all(input).unwrap();
    let deadline = Instant::now() + WAIT;
    loop {
        client.service(PollFlags::IN, &fx.ctx(), Instant::now());
        if matches!(client.mode, Mode::Requests) && !client.lines_pending && client.out.is_empty() {
            return;
        }
        assert!(Instant::now() < deadline, "not answered within {WAIT:?}");
        thread::sleep(Duration::from_millis(1));
    }
}

fn alert_of(line: &ResponseLine) -> &AlertItem {
    match &line.response {
        Response::Alert(item) => item,
        other => panic!("not an alert: {other:?}"),
    }
}

fn end_of(line: &ResponseLine) -> &End {
    match &line.response {
        Response::End(end) => end,
        other => panic!("not an end: {other:?}"),
    }
}

fn key_body(key: EventKey) -> String {
    format!(
        r#"{{"alert":{{"boot_id":"{}","event_id":"{}"}}}}"#,
        key.boot_id, key.event_id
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
fn processes_read_only_clients_get_real_observed_lifetimes() {
    use crate::alerts::HealthFlags;
    use crate::stage::lineage::Lineage;
    use crate::stage::{Consumer, Observed};
    use syte_common::ProcessKey;

    let fx = Fixture::new();
    let boot = fx.status.boot_id;
    let lineage = Lineage::new(None).with_view(Arc::clone(&fx.hub), boot);
    let mut consumer = Observed::new(CountingConsumer::new()).with_lineage(lineage);
    let mut ids = EventStamper::new(boot, fx.status.host_id);
    consumer.consume(ids.stamp(test_support::event(Priority::Low, 23)).unwrap());
    consumer.health(&HealthFlags::default(), &mut ids);
    let input = request(9, "processes.list", "{}");
    let (mut c, w, mut r) = pair_with_writer(Access::None);
    serve_input(&mut c, &w, &fx, input.as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::PermissionDenied);
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_input(&mut c, &w, &fx, input.as_bytes());
    let line = read_line(&mut r);
    assert_eq!(line.id, Some(RequestId::new(9)));
    let Response::Processes(list) = line.response else {
        panic!("wrong response");
    };
    assert_eq!(list.boot_id, boot);
    assert!(list.incomplete);
    assert_eq!(list.processes.items().len(), 2);
    let child = &list.processes.items()[0];
    assert_eq!(child.key, ProcessKey::new(23, 0));
    assert_eq!(child.parent, Some(ProcessKey::new(1, 1)));
    assert_eq!(child.observed_ns.as_nanos(), 23);
    let first = fx.hub.processes().unwrap();
    let second = fx.hub.processes().unwrap();
    assert!(Arc::ptr_eq(first.bytes(), second.bytes()));
    fx.assert_stream_ages(&[]);
}

#[test]
fn operator_reads_share_the_published_generation_and_exclude_private_config() {
    use syte_common::{Config, LogLevel, Mode as ResponseMode};
    use syte_trusted_files::config_file::Origin;

    let mut fx = Fixture::new();
    let config = Config::from_toml_str(
        "[agent]\nstate_dir = '/srv/private-state'\nlog_level = 'warn'\n\
         [pipeline]\nqueue_capacity = 2048\n\
         [control]\nadmin_group = 'private-group'\nsocket_path = '/run/private-socket'\n\
         [rules]\npackaged_dir = '/srv/private-pack'\nlocal_dir = '/srv/private-local'\n",
    )
    .unwrap();
    fx.status.config = Arc::new(ConfigState::new(
        config,
        Origin::File,
        crate::rules::Rules::empty(),
    ));
    fx.status.capabilities.push(Capability {
        name: Ident::new("namespace.pid.initial").unwrap(),
        available: false,
        required: true,
        detail: Some(syte_common::MessageText::from("unknown: unreadable")),
    });
    let input = request(1, "config.show", "{}") + &request(2, "rules.list", "{}");
    let (mut c, w, mut r) = pair_with_writer(Access::None);
    serve_input(&mut c, &w, &fx, input.as_bytes());
    for _ in 0..2 {
        assert_eq!(error_code(&read_line(&mut r)), ErrorCode::PermissionDenied);
    }
    for access in [Access::ReadOnly, Access::Full] {
        let (mut c, w, mut r) = pair_with_writer(access);
        serve_input(&mut c, &w, &fx, input.as_bytes());
        let mut json = String::new();
        r.read_line(&mut json).unwrap();
        assert!(!json.contains("private-"), "{json}");
        let Decoded::Message(config) = ResponseLine::decode(json.as_bytes()).unwrap() else {
            panic!("skipped config");
        };
        assert_eq!(config.id, Some(RequestId::new(1)));
        let Response::Config(config) = config.response else {
            panic!("wrong config response");
        };
        assert_eq!(config.boot_id, fx.status.boot_id);
        assert_eq!(config.generation, 0);
        assert_eq!(config.configured_mode, ResponseMode::Audit);
        assert_eq!(config.effective_mode, ResponseMode::Audit);
        assert!(!config.enforcement_supported);
        assert_eq!(config.log_level, LogLevel::Warn);
        assert_eq!(config.queue_capacity, 2048);
        assert_eq!(
            config.capabilities.items(),
            fx.status.capabilities.as_slice()
        );
        let line = read_line(&mut r);
        assert_eq!(line.id, Some(RequestId::new(2)));
        let Response::Rules(page) = line.response else {
            panic!("wrong rules response");
        };
        assert_eq!(page.boot_id, config.boot_id);
        assert_eq!(page.generation, config.generation);
        assert!(page.rules.items().is_empty());
        assert_eq!(page.next_offset, None);
    }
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
    fx.assert_stream_ages(&[]);
    assert_eq!(c.denied, 2);
    assert!(c.denied_logged.is_some());

    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_input(&mut c, &w, &fx, request(11, "status", "{}").as_bytes());
    let line = read_line(&mut r);
    assert!(matches!(line.response, Response::Status(_)), "{line:?}");
    // Every request type is read-only except acknowledging an alert,
    // the local policy changes, scans and manual responses,
    // which the admin group is denied by the same check. No wildcard: a
    // new request type must choose its role here.
    for ty in RequestType::ALL {
        let role = match ty {
            RequestType::Status
            | RequestType::ProcessesList
            | RequestType::RulesList
            | RequestType::ConfigShow
            | RequestType::AllowlistList
            | RequestType::ActionsList
            | RequestType::Observations
            | RequestType::NetworkList
            | RequestType::EventsTail
            | RequestType::AlertsList
            | RequestType::AlertsGet
            | RequestType::AlertsTail
            | RequestType::IncidentsList
            | RequestType::IncidentsShow => Role::Read,
            RequestType::AlertsAck
            | RequestType::AllowlistAdd
            | RequestType::AllowlistRemove
            | RequestType::RulesSet
            | RequestType::RulesReset
            | RequestType::ConfigReload
            | RequestType::Scan
            | RequestType::Respond => Role::Change,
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
fn respond_requires_change_access_and_a_visible_root_peer_even_for_preview() {
    let fx = Fixture::new();
    let key = EventKey {
        boot_id: fx.status.boot_id,
        event_id: EventId::new(1),
    };
    for apply in [None, Some(key)] {
        let input = RequestLine {
            id: RequestId::new(1),
            request: Request::Respond(RespondParams {
                alert: key,
                action: ManualAction::Suspend,
                apply,
                receipt: None,
                force: false,
            }),
        }
        .encode()
        .unwrap();
        for (access, uid, pid, code) in [
            (Access::ReadOnly, 0, 77, ErrorCode::PermissionDenied),
            (Access::Full, 1000, 77, ErrorCode::PermissionDenied),
            (Access::Full, 0, 0, ErrorCode::PermissionDenied),
            (Access::Full, 0, 77, ErrorCode::Unavailable),
        ] {
            let (mut c, w, mut r) = pair_with_writer(access);
            c.peer.uid = uid;
            c.peer.pid = pid;
            serve_input(&mut c, &w, &fx, &input);
            assert_eq!(error_code(&read_line(&mut r)), code);
        }
    }
    assert_eq!(fx.counters.denied.load(Ordering::Relaxed), 6);
    assert_eq!(fx.counters.unavailable.load(Ordering::Relaxed), 2);
    assert_eq!(fx.counters.served.load(Ordering::Relaxed), 0);
}

#[test]
fn manual_answers_wait_without_polling_or_reading_another_request() {
    let fx = Fixture::new();
    let result = RespondResult {
        boot_id: fx.status.boot_id,
        alert: EventKey {
            boot_id: fx.status.boot_id,
            event_id: EventId::new(2),
        },
        action: ManualAction::Suspend,
        seq: 3,
        dry_run: true,
        outcome: ActionOutcome::Simulated,
        summary: MessageText::from("preview"),
    };
    for outcome in [Ok(result), Err((ErrorCode::Stale, "stale".to_owned()))] {
        let (mut c, _w, mut r) = pair_with_writer(Access::Full);
        let (tx, answer) = mpsc::sync_channel(1);
        let id = RequestId::new(7);
        let now = Instant::now();
        let until = now + MANUAL_WAIT;
        c.mode = Mode::Manual { id, answer, until };
        c.service(PollFlags::empty(), &fx.ctx(), now);
        assert!(!c.busy(now));
        assert!(c.interest().is_empty());
        assert_eq!(c.deadline(&fx.hub, &fx.limits), Some(until));
        tx.send(outcome.clone()).unwrap();
        c.service(PollFlags::empty(), &fx.ctx(), now);
        assert!(matches!(c.mode, Mode::Requests));
        let line = read_line(&mut r);
        assert_eq!(line.id, Some(id));
        match outcome {
            Ok(done) => assert_eq!(line.response, Response::Respond(done)),
            Err((code, _)) => assert_eq!(error_code(&line), code),
        }
    }
}

#[test]
fn manual_timeout_shutdown_or_lost_worker_never_reports_success() {
    let fx = Fixture::new();
    for (shutdown, disconnected, code) in [
        (false, false, ErrorCode::Busy),
        (true, false, ErrorCode::Unavailable),
        (false, true, ErrorCode::Unavailable),
    ] {
        let (mut c, _w, mut r) = pair_with_writer(Access::Full);
        let (tx, answer) = mpsc::sync_channel(1);
        let id = RequestId::new(8);
        let now = Instant::now();
        let until = now + MANUAL_WAIT;
        c.mode = Mode::Manual { id, answer, until };
        if disconnected {
            drop(tx);
            c.step_manual(&fx.ctx(), now);
        } else {
            if shutdown {
                c.shut_down(&fx.hub, now);
            } else {
                c.step_manual(&fx.ctx(), until);
            }
            assert!(tx.send(Err((ErrorCode::Internal, "late".into()))).is_err());
        }
        c.flush(now);
        let line = read_line(&mut r);
        assert_eq!(line.id, Some(id));
        assert_eq!(line, error_line(id, code, MANUAL_UNKNOWN));
    }
}

#[test]
fn manual_audit_rows_only_expose_public_action_and_alert_metadata() {
    let alert = EventKey {
        boot_id: BootId::from_bytes([3; 16]),
        event_id: EventId::new(1),
    };
    for &action in ManualAction::ALL {
        let row = action_row(ActionAuditRecord {
            seq: 2,
            at: WallTime::from_unix_nanos(3),
            action: AuditedAction::Manual { action, alert },
            actor_kind: "operator",
            outcome: "pending",
            dry_run: false,
        })
        .unwrap();
        assert_eq!(row.action.as_str(), format!("manual.{}", action.as_str()));
        assert_eq!(row.actor, ActorKind::Operator);
        assert_eq!(row.alert, Some(alert));
        assert_eq!(row.allowlist, None);
        assert_eq!(row.outcome.as_str(), "pending");
        assert!(!row.dry_run);
    }
}

fn empty_rule_health() -> RuleHealth {
    RuleHealth {
        ip_quality: Some(List::from_items(
            [
                "ioc.ip.local.lists",
                "ioc.ip.local.stale",
                "ioc.ip.local.future",
                "ioc.ip.local.undated",
            ]
            .map(|name| syte_common::Counter {
                name: syte_common::Ident::new(name).unwrap(),
                value: 0,
            }),
        )),
        ..RuleHealth::default()
    }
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
    assert_eq!(status.rule_health.as_deref(), Some(&empty_rule_health()));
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
fn status_uses_only_unambiguous_watch_rechecks() {
    #[derive(Debug)]
    struct History;

    impl crate::pipeline::CounterSource for History {
        fn counters(&self, _: &mut Vec<Counter>) {}

        fn watch_ages(&self) -> Option<syte_common::WatchAges> {
            Some(syte_common::WatchAges {
                etc: Some(0),
                ..Default::default()
            })
        }
    }

    let mut fx = Fixture::new();
    for n in 0..=2 {
        if n != 0 {
            fx._pipeline.add_counters(Arc::new(History));
            fx.status.stats = fx._pipeline.stats();
        }
        let status = fx.status.status(&fx.hub, &fx.counters, 0);
        let coverage = status.coverage.unwrap();
        let rows = coverage.checks.items();
        for name in ["ld_so_preload", "shell_startup"] {
            let row = rows.iter().find(|row| row.name.as_str() == name).unwrap();
            assert_eq!(row.last_success_age_s, (n == 1).then_some(0));
            assert_eq!(row.state.as_str(), "unknown"); // No file sensor.
        }
    }
}

#[test]
fn status_lists_the_namespace_probe() {
    use crate::probe::{Namespaces, NsState, PID_NS_CAPABILITY, TIME_NS_CAPABILITY};
    let cases = [
        (NsState::Initial, NsState::NotBuilt, [true, true]),
        (
            NsState::NonInitial { ino: 4_026_532_900 },
            NsState::Initial,
            [false, true],
        ),
        (
            NsState::Initial,
            NsState::Unknown("unreadable".to_owned()),
            [true, false],
        ),
    ];
    for (pid, time, available) in cases {
        let mut fx = Fixture::new();
        fx.status.capabilities = Namespaces { pid, time }.capabilities();
        let (mut c, w, mut r) = pair_with_writer(Access::Full);
        serve_input(&mut c, &w, &fx, request(1, "status", "{}").as_bytes());
        let line = read_line(&mut r);
        let Response::Status(status) = line.response else {
            panic!("{line:?}");
        };
        let listed: Vec<(&str, bool)> = status
            .capabilities
            .items()
            .iter()
            .map(|c| (c.name.as_str(), c.available))
            .collect();
        assert_eq!(
            listed,
            [
                (PID_NS_CAPABILITY, available[0]),
                (TIME_NS_CAPABILITY, available[1]),
            ]
        );
    }
}

#[test]
fn peer_credentials_are_checked_before_any_role() {
    let size = mem::size_of::<Ucred>();
    let cred = |pid| Ucred {
        pid,
        uid: 1000,
        gid: 1001,
    };
    assert_eq!(
        checked_peer(&cred(4321), size, size).unwrap(),
        Peer {
            pid: 4321,
            uid: 1000,
            gid: 1001,
        }
    );
    // Pid 0: a peer the agent's pid namespace cannot see.
    for pid in [0, -1, i32::MIN] {
        let e = checked_peer(&cred(pid), size, size).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidData, "{pid}: {e}");
    }
    // A short (or longer) answer is never read as credentials.
    for len in [0, 4, 8, size - 1, size + 1] {
        let e = checked_peer(&cred(4321), len, size).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidData, "{len}: {e}");
    }
}

#[test]
fn the_peer_of_a_real_connection_is_this_process() {
    let (a, _b) = UnixStream::pair().unwrap();
    let peer = peer_credentials(&a).unwrap();
    assert_eq!(peer.pid, std::process::id());
    assert_eq!(peer.uid, rustix::process::geteuid().as_raw());
    assert_eq!(peer.gid, rustix::process::getegid().as_raw());
}

#[test]
fn control_counter_names_are_valid_unique_and_fit() {
    let fx = Fixture::new();
    let counters = control_counters(&fx.hub, &fx.counters, 0);
    assert_eq!(counters.len(), 17, "every name is a valid Ident");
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
fn status_fits_the_process_sensor_pack_and_live_alert_service_together() {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    use sha2::Digest;
    use syte_common::{Config, Sha256};
    use syte_trusted_files::config_file::Origin;

    use crate::probe::features::Features;
    use crate::probe::{Host, Namespaces, NsState};

    // A verified pack adds a version counter that Rules::empty() lacks.
    let tmp = TempDir::new("status-pack");
    let root = tmp.path().join("pack");
    fs::create_dir(&root).unwrap();
    let content = b"# watchlist\n";
    let digest = Sha256::from_bytes(sha2::Sha256::digest(content).into());
    let manifest = format!(
        "#pack-manifest 1\n#pack: default\n#version: 1\n#min_agent: 0.0.0\n\
         #created: 2026-12-13\n#format_fim: 1\n\n{digest} {} fim/demo.yaml\n",
        content.len()
    );
    fs::create_dir(root.join("fim")).unwrap();
    fs::write(root.join("fim/demo.yaml"), content).unwrap();
    fs::write(root.join("pack.manifest"), manifest).unwrap();
    for path in ["", "fim", "fim/demo.yaml", "pack.manifest"] {
        let path = root.join(path);
        let mode = if path.is_dir() { 0o755 } else { 0o644 };
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }
    let config = Config::from_toml_str(&format!(
        "[rules]\npackaged_dir = {root:?}\nlocal_dir = {:?}\n",
        tmp.path().join("local")
    ))
    .unwrap();
    let rules = crate::rules::load(&config, None, &tmp.path().join("passwd")).unwrap();
    assert!(rules.pack().is_some());

    let (mut fx, _) = Fixture::with_store("status-full", 0);
    fx.status.alerts = fx._service.as_ref().map(AlertService::stats);
    fx.status.config = Arc::new(ConfigState::new(config, Origin::File, rules));
    let host = Host {
        namespaces: Namespaces {
            pid: NsState::Initial,
            time: NsState::Initial,
        },
        features: Features::all_available(),
    };
    // Use the daemon's real counter sources, never run the kernel programs.
    let registered = crate::sensors::with_embedded_object(&host);
    fx.status.capabilities = host.capabilities(registered.requires);
    let lineage = crate::stage::lineage::Lineage::new(registered.health.seed.clone());
    for source in registered.counters {
        fx._pipeline.add_counters(source);
    }
    fx._pipeline.add_counters(lineage.stats());
    fx.status.stats = fx._pipeline.stats();
    let (mut client, writer, mut reader) = pair_with_writer(Access::Full);
    serve_input(
        &mut client,
        &writer,
        &fx,
        request(1, "status", "{}").as_bytes(),
    );
    let Response::Status(mut status) = read_line(&mut reader).response else {
        panic!("expected status");
    };
    assert!(!status.pipeline.is_truncated());
    let counters = status.pipeline.items();
    assert_eq!(counters.len(), 180);
    assert!(counters.len() <= STATUS_COUNTERS_MAX);
    assert!(
        counters
            .iter()
            .any(|c| c.name.as_str() == "tree.seed_pending" && c.value == 1)
    );
    for name in [
        "sensor.process.fork.attached",
        "sensor.process.exit.attached",
        "sensor.process.connect.attached",
        "sensor.process.tcp.available",
        "sensor.process.tcp.established",
        "sensor.process.tcp.closed",
        "sensor.process.tcp.failed",
        "sensor.process.tcp.missed",
        "sensor.process.tcp.lost",
        "sensor.process.tcp.invalid",
        "alerts.download_checked",
        "alerts.download_missed",
        "alerts.download_saturated",
        "tree.live_events",
        "tree.exit_visible",
        "tree.expired",
        "tree.evicted",
        "tree.refused",
        "tree.seeded",
        "tree.seeds_rejected",
        "tree.guard_overflow",
        "tree.seed_pending",
        "tree.seed_incomplete",
        "rules.pack.default.version",
        "alerts.failed",
    ] {
        assert!(counters.iter().any(|c| c.name.as_str() == name), "{name}");
    }
    let required: Vec<&str> = status
        .capabilities
        .items()
        .iter()
        .filter(|c| c.required)
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(required, crate::sensors::PROCESS_REQUIRES);
    assert_eq!(status.capabilities.items().len(), 13);

    // The missing fixture home list was counted once, outside the full pipeline.
    let health = status.rule_health.as_mut().unwrap();
    assert_eq!(
        **health,
        RuleHealth {
            home_read_failures: 1,
            ..empty_rule_health()
        }
    );
    // Round-trip the full daemon snapshot with synthetic rule counters.
    health.homes_dropped = 1;
    health.homes_unresolved = 2;
    health.home_read_failures = 3;
    health.evaluations_exhausted = u64::MAX;
    health.content = Some(List::from_items([syte_common::Counter {
        name: syte_common::Ident::new("yara.rules").unwrap(),
        value: 42,
    }]));
    let line = ResponseLine {
        id: Some(RequestId::new(1)),
        response: Response::Status(status),
    };
    let encoded = line.encode().unwrap();
    assert_eq!(ResponseLine::decode(&encoded), Ok(Decoded::Message(line)));
}

#[test]
fn stored_records_require_read_access_and_an_available_store() {
    let fx = Fixture::new();
    let show = r#"{"incident":{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","event_id":"1"}}"#;
    let input = [
        request(1, "allowlist.list", "{}"),
        request(2, "actions.list", "{}"),
        request(3, "incidents.list", "{}"),
        request(4, "incidents.show", show),
    ]
    .concat();
    for (access, code) in [
        (Access::None, ErrorCode::PermissionDenied),
        (Access::ReadOnly, ErrorCode::Unavailable),
    ] {
        let (mut c, w, mut r) = pair_with_writer(access);
        serve_input(&mut c, &w, &fx, input.as_bytes());
        for id in 1..=4 {
            let line = read_line(&mut r);
            assert_eq!(line.id, Some(RequestId::new(id)));
            assert_eq!(error_code(&line), code);
        }
    }
}

#[test]
fn stored_records_page_by_id_and_sequence_without_private_audit_data() {
    let by = User {
        id: Some(UserId::from_uid(42)),
        name: Some(NameText::from("private-operator")),
    };
    let (fx, keys) = Fixture::with_store_and("records", 1, |store, keys| {
        for n in 1..=33 {
            let value = format!("/opt/example/{n}");
            let entry = syte_store::NewAllowlistEntry {
                scope: "path",
                value: value.as_bytes(),
                rule: None,
                expires: None,
                reason: "private-note",
            };
            store
                .add_allowlist_entry(&entry, &by, WallTime::from_unix_nanos(100 - n))
                .unwrap();
        }
        store
            .acknowledge_alert(keys[0], &by, WallTime::from_unix_nanos(3))
            .unwrap();
    });
    for access in [Access::ReadOnly, Access::Full] {
        let (mut c, w, mut r) = pair_with_writer(access);
        let input = [
            request(1, "allowlist.list", "{}"),
            request(2, "allowlist.list", r#"{"before":"9"}"#),
            request(3, "actions.list", "{}"),
            request(4, "actions.list", r#"{"before":"3"}"#),
        ]
        .concat();
        serve_until_answered(&mut c, &w, &fx, input.as_bytes());
        let Response::Allowlist(page) = read_line(&mut r).response else {
            panic!("expected allowlist page");
        };
        assert_eq!(page.boot_id, fx.status.boot_id);
        assert_eq!(page.next_before, Some(26));
        assert_eq!(page.entries.items().len(), 8);
        assert!(!page.entries.is_truncated());
        let first = &page.entries.items()[0];
        assert_eq!(first.id, 33);
        assert_eq!(first.value.as_str(), Some("/opt/example/33"));
        assert_eq!(first.added_by.id, by.id);
        if access == Access::ReadOnly {
            assert_eq!(first.added_by.name, None);
            assert_eq!(first.reason.as_str(), Some("[redacted]"));
        } else {
            assert_eq!(first.added_by, by);
            assert_eq!(first.reason.as_str(), Some("private-note"));
        }
        let Response::Allowlist(last) = read_line(&mut r).response else {
            panic!("expected final allowlist page");
        };
        assert_eq!(last.next_before, None);
        assert_eq!(last.entries.items().len(), 8);
        assert_eq!(last.entries.items()[0].id, 8);
        let mut json = String::new();
        r.read_line(&mut json).unwrap();
        assert!(!json.contains("private-") && !json.contains("/opt/example"));
        let Decoded::Message(line) = ResponseLine::decode(json.as_bytes()).unwrap() else {
            panic!("skipped action page");
        };
        let Response::Actions(page) = line.response else {
            panic!("expected actions page");
        };
        assert_eq!(page.boot_id, fx.status.boot_id);
        assert_eq!(page.next_before, Some(3));
        assert_eq!(page.actions.items().len(), 32);
        assert!(!page.actions.is_truncated());
        let first = &page.actions.items()[0];
        assert_eq!(first.seq, 34);
        assert_eq!(first.action, AuditAction::Acknowledge);
        assert_eq!(first.actor, ActorKind::Operator);
        assert_eq!(first.alert, Some(keys[0]));
        assert_eq!(first.allowlist, None);
        let second = &page.actions.items()[1];
        assert_eq!(second.action.as_str(), "allowlist.add");
        let subject = second.allowlist.as_ref().unwrap();
        assert_eq!(subject.id, 33);
        assert_eq!(subject.scope.as_str(), "path");
        let Response::Actions(last) = read_line(&mut r).response else {
            panic!("expected final actions page");
        };
        assert_eq!(last.actions.items().len(), 2);
        assert_eq!(last.actions.items()[0].seq, 2);
        assert_eq!(last.next_before, None);
    }
}

#[test]
fn incidents_page_by_change_position_and_show_their_alerts() {
    let root = syte_common::ProcessKey::new(7, 70);
    let (fx, keys) = Fixture::with_store_and("incidents", 4, |store, keys| {
        for (n, key) in keys.iter().take(3).enumerate() {
            let n = n as u64;
            let incident = IncidentRecord {
                id: *key,
                severity: Severity::Medium,
                first_seen: WallTime::from_unix_nanos(10 + n),
                last_seen: WallTime::from_unix_nanos(20 + n),
                root: Some(root),
                session: None,
                closed: None,
            };
            store.record_incident(&incident, Some(*key)).unwrap();
        }
        // The last alert joins the first incident, which then closes.
        let joined = IncidentRecord {
            id: keys[0],
            severity: Severity::High,
            first_seen: WallTime::from_unix_nanos(10),
            last_seen: WallTime::from_unix_nanos(30),
            root: Some(root),
            session: None,
            closed: Some(syte_store::IncidentClose {
                at: WallTime::from_unix_nanos(40),
                reason: "idle".to_owned(),
            }),
        };
        store.record_incident(&joined, Some(keys[3])).unwrap();
    });
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_until_answered(
        &mut c,
        &w,
        &fx,
        request(1, "incidents.list", r#"{"limit":2}"#).as_bytes(),
    );
    let Response::Incidents(page) = read_line(&mut r).response else {
        panic!("expected an incidents page");
    };
    assert_eq!(page.boot_id, fx.status.boot_id);
    assert!(page.more);
    // The service closed the two open incidents at start: they changed
    // last, after the joined one.
    let ids: Vec<_> = page.incidents.items().iter().map(|i| i.id).collect();
    assert_eq!(ids, [keys[0], keys[1]]);
    let joined = &page.incidents.items()[0];
    assert_eq!(joined.severity, Severity::High);
    assert_eq!(joined.alert_count, 2);
    assert_eq!(joined.root, Some(root));
    assert_eq!(joined.closed.as_ref().unwrap().reason.as_str(), "idle");
    assert_eq!(page.incidents.items()[1].alert_count, 1);
    assert_eq!(
        page.cursor.as_ref(),
        Some(&page.incidents.items()[1].cursor)
    );

    let next = format!(
        r#"{{"since":"{}","limit":2}}"#,
        page.cursor.unwrap().as_str()
    );
    serve_until_answered(
        &mut c,
        &w,
        &fx,
        request(2, "incidents.list", &next).as_bytes(),
    );
    let Response::Incidents(last) = read_line(&mut r).response else {
        panic!("expected the last incidents page");
    };
    assert!(!last.more);
    let [restarted] = last.incidents.items() else {
        panic!("{last:?}");
    };
    assert_eq!(restarted.id, keys[2]);
    assert_eq!(
        restarted.closed.as_ref().unwrap().reason.as_str(),
        "restart"
    );
    assert_eq!(last.cursor.as_ref(), Some(&restarted.cursor));

    // Past the last change: an empty page keeps the cursor.
    let after = format!(r#"{{"since":"{}"}}"#, restarted.cursor.as_str());
    serve_until_answered(
        &mut c,
        &w,
        &fx,
        request(3, "incidents.list", &after).as_bytes(),
    );
    let Response::Incidents(empty) = read_line(&mut r).response else {
        panic!("expected an empty page");
    };
    assert!(empty.incidents.items().is_empty() && !empty.more);
    assert_eq!(empty.cursor.as_ref(), Some(&restarted.cursor));

    let show = |key: EventKey| {
        format!(
            r#"{{"incident":{{"boot_id":"{}","event_id":"{}"}}}}"#,
            key.boot_id, key.event_id
        )
    };
    serve_until_answered(
        &mut c,
        &w,
        &fx,
        request(4, "incidents.show", &show(keys[0])).as_bytes(),
    );
    let Response::Incident(detail) = read_line(&mut r).response else {
        panic!("expected an incident");
    };
    assert_eq!(detail.incident, *joined);
    assert_eq!(detail.boot_id, fx.status.boot_id);
    assert_eq!(detail.alerts.items(), [keys[0], keys[3]]);
    assert!(!detail.alerts.is_truncated());

    serve_until_answered(
        &mut c,
        &w,
        &fx,
        request(5, "incidents.show", &show(keys[3])).as_bytes(),
    );
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::NotFound);
    serve_input(
        &mut c,
        &w,
        &fx,
        request(6, "incidents.list", r#"{"since":"x1"}"#).as_bytes(),
    );
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::InvalidRequest);
    assert!(
        matches!(c.mode, Mode::Requests),
        "the connection stays usable"
    );
}

#[test]
fn allowlist_changes_need_root_are_checked_and_audited_as_the_peer() {
    let (fx, _) = Fixture::with_store("allowlist-change", 0);
    let add = |body: &str| request(1, "allowlist.add", body);
    // The admin group may read but not change.
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    let body = r#"{"scope":"rule","value":"LOCAL-X","reason":"ticket 1"}"#;
    for line in [add(body), request(2, "allowlist.remove", r#"{"id":"1"}"#)] {
        serve_input(&mut c, &w, &fx, line.as_bytes());
        assert_eq!(error_code(&read_line(&mut r)), ErrorCode::PermissionDenied);
    }

    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    for bad in [
        r#"{"scope":"user","value":"0","reason":"root"}"#,
        r#"{"scope":"path","value":"/","reason":"everything"}"#,
        r#"{"scope":"rule","value":"agent:queue-loss","reason":"x"}"#,
        r#"{"scope":"rule","value":"LOCAL-X","reason":""}"#,
        r#"{"scope":"rule","value":"LOCAL-X","reason":"  "}"#,
        r#"{"scope":"path","value":"/opt/a","reason":"r","expires":"1"}"#,
        r#"{"scope":"nope","value":"x","reason":"r"}"#,
    ] {
        serve_until_answered(&mut c, &w, &fx, add(bad).as_bytes());
        assert_eq!(
            error_code(&read_line(&mut r)),
            ErrorCode::InvalidRequest,
            "{bad}"
        );
    }
    serve_until_answered(&mut c, &w, &fx, add(body).as_bytes());
    let Response::AllowlistChanged(added) = read_line(&mut r).response else {
        panic!("expected allowlist_changed");
    };
    assert!(!added.removed);
    assert_eq!(added.boot_id, fx.status.boot_id);
    assert_eq!(added.entry.scope.as_str(), "rule");
    assert_eq!(added.entry.value.as_str(), Some("LOCAL-X"));
    assert_eq!(added.entry.reason.as_str(), Some("ticket 1"));
    assert_eq!(added.entry.added_by, operator(&c.peer));
    let id = added.entry.id;
    // A duplicate is refused, naming the stored entry.
    serve_until_answered(&mut c, &w, &fx, add(body).as_bytes());
    let line = read_line(&mut r);
    assert_eq!(error_code(&line), ErrorCode::InvalidRequest);

    let remove = request(3, "allowlist.remove", &format!(r#"{{"id":"{id}"}}"#));
    serve_until_answered(&mut c, &w, &fx, remove.as_bytes());
    let Response::AllowlistChanged(removed) = read_line(&mut r).response else {
        panic!("expected allowlist_changed");
    };
    assert!(removed.removed);
    assert_eq!(removed.entry, added.entry);
    serve_until_answered(&mut c, &w, &fx, remove.as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::NotFound);

    let actions = request(4, "actions.list", "{}");
    serve_until_answered(&mut c, &w, &fx, actions.as_bytes());
    let Response::Actions(page) = read_line(&mut r).response else {
        panic!("expected actions");
    };
    let names: Vec<_> = page
        .actions
        .items()
        .iter()
        .map(|a| a.action.as_str().to_owned())
        .collect();
    assert_eq!(names, ["allowlist.remove", "allowlist.add"]);
}

#[test]
fn policy_changes_go_to_the_main_thread_one_at_a_time() {
    let mut fx = Fixture::new();
    for (ty, body) in [
        ("rules.set", r#"{"rule":"LOCAL-X","mode":"off"}"#),
        ("rules.reset", r#"{"rule":"LOCAL-X"}"#),
        ("config.reload", "{}"),
    ] {
        let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
        serve_input(&mut c, &w, &fx, request(1, ty, body).as_bytes());
        assert_eq!(
            error_code(&read_line(&mut r)),
            ErrorCode::PermissionDenied,
            "{ty}"
        );
        let (mut c, w, mut r) = pair_with_writer(Access::Full);
        serve_input(&mut c, &w, &fx, request(1, ty, body).as_bytes());
        assert_eq!(
            error_code(&read_line(&mut r)),
            ErrorCode::Unavailable,
            "{ty}"
        );
    }
    let woken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&woken);
    let desk = Arc::new(Desk::new(Arc::clone(&fx.hub), move || {
        count.fetch_add(1, Ordering::Relaxed);
    }));
    fx.status.policy = Some(Arc::clone(&desk));

    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    serve_input(
        &mut c,
        &w,
        &fx,
        request(1, "rules.set", r#"{"rule":"LOCAL-X"}"#).as_bytes(),
    );
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::InvalidRequest);
    let set = request(
        2,
        "rules.set",
        r#"{"rule":"LOCAL-X","mode":"off","severity":"low"}"#,
    );
    serve_input(&mut c, &w, &fx, set.as_bytes());
    assert!(matches!(c.mode, Mode::Policy { .. }));
    assert_eq!(woken.load(Ordering::Relaxed), 1);
    // A second client waits its turn.
    let (mut other, ow, mut or) = pair_with_writer(Access::Full);
    serve_input(
        &mut other,
        &ow,
        &fx,
        request(1, "config.reload", "{}").as_bytes(),
    );
    assert_eq!(error_code(&read_line(&mut or)), ErrorCode::Busy);

    let (ticket, job) = desk.take().unwrap();
    assert_eq!(
        job,
        PolicyRequest::RulesSet {
            rule: "LOCAL-X".to_owned(),
            mode: Some(syte_common::Mode::Off),
            severity: Some(Severity::Low),
            by: c.peer.uid,
        }
    );
    let changed = syte_common::PolicyChanged {
        boot_id: fx.status.boot_id,
        file: Some(NameText::from("ctl-LOCAL-X.rules.yaml")),
        file_change: Ident::new("written").ok(),
        reloaded: true,
        refused: None,
        generation: 1,
    };
    desk.finish(ticket, Ok(changed.clone()));
    serve_until_answered(&mut c, &w, &fx, b"");
    assert_eq!(read_line(&mut r).response, Response::Policy(changed));

    // No answer in time: busy, outcome unknown; a late answer is dropped.
    serve_input(
        &mut c,
        &w,
        &fx,
        request(3, "config.reload", "{}").as_bytes(),
    );
    let (ticket, _) = desk.take().unwrap();
    let Mode::Policy { asked, .. } = c.mode else {
        panic!("not waiting");
    };
    c.step_policy(&fx.ctx(), asked + POLICY_WAIT);
    c.flush(Instant::now());
    let line = read_line(&mut r);
    assert_eq!(error_code(&line), ErrorCode::Busy);
    desk.finish(ticket, Err((ErrorCode::Internal, "late".to_owned())));
    assert!(desk.answer(ticket).is_none());
}

fn own_key() -> syte_common::ProcessKey {
    let bytes = std::fs::read("/proc/self/stat").unwrap();
    let stat = syte_sensor_linux::procfs::parse::parse_stat(&bytes).unwrap();
    syte_common::ProcessKey::new(stat.pid, stat.start_ns().unwrap())
}

fn publish_own_process(hub: &Hub, boot_id: BootId) {
    let own = syte_common::ProcessInfo {
        key: own_key(),
        parent: None,
        name: None,
        exe: None,
        uid: None,
        tty: None,
        has_tty: None,
        observed_ns: MonoTime::from_nanos(1),
    };
    assert!(hub.publish_processes(syte_common::ProcessList {
        boot_id,
        seeding: false,
        incomplete: false,
        processes: List::from_items([own]),
    }));
}

#[test]
fn network_list_default_off_is_an_empty_policy_page_not_a_failed_worker() {
    use syte_common::{NetworkGaps, NetworkParams};
    let fx = Fixture::new();
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    for before in [None, Some(9)] {
        let params = NetworkParams {
            before,
            ..Default::default()
        };
        let body = if before.is_some() {
            r#"{"before":"9"}"#
        } else {
            "{}"
        };
        serve_input(&mut c, &w, &fx, request(3, "network.list", body).as_bytes());
        let line = read_line(&mut r);
        assert_eq!(line.id, Some(RequestId::new(3)));
        let Response::Network(page) = line.response else {
            panic!("expected disabled page")
        };
        assert!(page.valid_for(&params));
        assert_eq!(page.boot_id, fx.status.boot_id);
        assert!(!page.coverage.enabled && !page.coverage.paused);
        assert!(page.totals.is_none());
        assert!(page.records.items().is_empty() && page.next_before.is_none());
        assert_eq!(
            page.gaps,
            NetworkGaps {
                cursor_lost: before.is_some(),
                ..Default::default()
            }
        );
        let expected = [
            "network_monitor",
            "udp_monitor",
            "dns_queries",
            "network_accounting",
            "network_detection",
            "network_indicators",
            "network_history",
            "network_auth",
        ];
        let rows = page.coverage.checks.items();
        assert_eq!(rows.len(), expected.len());
        for name in expected {
            let row = check(rows, name);
            assert_eq!(
                (row.state.as_str(), row.reason.as_str()),
                ("off", "disabled")
            );
            assert_eq!(row.last_success_age_s, None);
        }
    }
    assert_eq!(fx.counters.served.load(Ordering::Relaxed), 2);
    assert_eq!(fx.counters.unavailable.load(Ordering::Relaxed), 0);
}

fn check<'a>(rows: &'a [syte_common::CoverageCheck], name: &str) -> &'a syte_common::CoverageCheck {
    let mut found = rows.iter().filter(|r| r.name.as_str() == name);
    let row = found.next().unwrap_or_else(|| panic!("missing {name}"));
    assert!(found.next().is_none(), "duplicate {name}");
    row
}

#[test]
fn network_list_off_at_startup_reports_only_accepted_opt_ins_until_restart() {
    use crate::reload::{Outcome, reload};
    use crate::rules::Rules;
    use syte_common::{Config, NetworkCoverage};
    use syte_trusted_files::config_file::Origin;

    let fx = Fixture::new();
    let state = &fx.status.config;
    let candidate = Config::from_toml_str(
        "[agent]\nnetwork_monitor = true\nnetwork_detection = true\nnetwork_auth = true\nnetwork_accounting = true\n[store]\nnetwork_history_ms = 60000",
    ).unwrap();
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    let mut read = || {
        serve_input(&mut c, &w, &fx, request(1, "network.list", "{}").as_bytes());
        let Response::Network(page) = read_line(&mut r).response else {
            panic!("missing policy")
        };
        assert!(page.valid() && fx.network.is_none());
        assert_eq!(page.gaps, Default::default());
        assert_eq!(
            NetworkCoverage::from(state.current().as_ref()),
            NetworkCoverage::default()
        );
        let mut coverage = page.coverage;
        let checks = std::mem::take(&mut coverage.checks);
        assert_eq!(coverage, NetworkCoverage::default());
        checks
    };
    let publish = |file: Config, origin| {
        let previous = state.network_without_worker();
        reload(
            state,
            std::path::Path::new("agent.toml"),
            Ok((file, origin)),
            |_, _| Ok(Rules::empty()),
            |_| assert_eq!(state.network_without_worker(), previous),
        )
    };
    let initial = read();
    let auth = check(initial.items(), "network_auth");
    assert_eq!(
        (auth.state.as_str(), auth.reason.as_str()),
        ("off", "disabled")
    );
    assert_eq!(auth.last_success_age_s, None);
    assert!(matches!(
        publish(candidate, Origin::File),
        Outcome::Reloaded { .. }
    ));
    let pending = read();
    for name in [
        "network_monitor",
        "network_detection",
        "network_indicators",
        "network_auth",
        "network_accounting",
        "network_history",
    ] {
        assert_eq!(
            check(pending.items(), name).state.as_str(),
            "restart_required"
        );
    }
    assert_eq!(check(pending.items(), "udp_monitor").state.as_str(), "off");
    assert!(matches!(
        publish(Config::default(), Origin::Defaults),
        Outcome::Refused(_)
    ));
    assert_eq!(read(), pending);
    assert!(matches!(
        publish(Config::default(), Origin::File),
        Outcome::Reloaded { .. }
    ));
    assert_eq!(read(), initial);
}

#[test]
fn network_list_missing_outputs_and_pending_opt_ins_are_not_active() {
    let config = syte_common::Config::from_toml_str(
        "agent.network_monitor = true\nagent.network_detection = true\nagent.network_auth = true\nstore.network_history_ms = 60000",
    ).unwrap();
    let mut fx = Fixture::new();
    let (net, worker) = Network::start(fx.status.boot_id, &config, Default::default()).unwrap();
    fx.network = Some(net.clone());
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    let mut page = || {
        serve_until_answered(&mut c, &w, &fx, request(1, "network.list", "{}").as_bytes());
        let Response::Network(page) = read_line(&mut r).response else {
            panic!("missing page")
        };
        assert!(page.valid_for(&Default::default()));
        assert!(page.activity.is_none());
        assert_eq!(page.gaps, Default::default());
        page
    };
    let missing = page();
    assert!(missing.coverage.enabled);
    for (name, reason) in [
        ("network_detection", "no_detector"),
        ("network_indicators", "no_detector"),
        ("network_auth", "no_detector"),
        ("network_history", "store_incomplete"),
    ] {
        let row = check(missing.coverage.checks.items(), name);
        assert_eq!(
            (row.state.as_str(), row.reason.as_str()),
            ("unavailable", reason)
        );
        assert_eq!(row.last_success_age_s, None);
    }
    assert!(net.restrict(&Default::default()));
    assert!(!page().coverage.enabled);
    assert!(!net.restrict(&config));
    let again = page();
    assert!(!again.coverage.enabled);
    for name in [
        "network_monitor",
        "network_detection",
        "network_indicators",
        "network_auth",
        "network_history",
    ] {
        let row = check(again.coverage.checks.items(), name);
        assert_eq!(row.state.as_str(), "restart_required");
    }
    assert!(worker.shutdown(Instant::now() + WAIT));
}

#[test]
fn network_list_reports_durable_reads_and_status_reports_disconnection() {
    let mut fx = Fixture::new();
    let config = syte_common::Config::from_toml_str(
        "agent.network_monitor = true\nstore.network_history_ms = 60000",
    )
    .unwrap();
    let tmp = TempDir::new("network-health");
    let (service, mut path) =
        AlertService::start(&tmp.path().join("state"), alerts::KEEP_ALL).unwrap();
    let (hooks, link) = path.connect_network(fx.status.boot_id, &config).unwrap();
    let (net, worker) = Network::start(fx.status.boot_id, &config, hooks).unwrap();
    let _control = link.connect(net.clone());
    fx.network = Some(net.clone());
    fx.status.alerts = Some(service.stats());
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    let mut ask = |ty| {
        serve_until_answered(&mut c, &w, &fx, request(1, ty, "{}").as_bytes());
        read_line(&mut r)
    };
    let Response::Status(before) = ask("status").response else {
        panic!("missing status")
    };
    let checks = before.coverage.unwrap().checks;
    assert!(!checks.is_truncated());
    assert_eq!(
        check(checks.items(), "network_history").state.as_str(),
        "unknown"
    );
    let Response::Network(page) = ask("network.list").response else {
        panic!("missing history")
    };
    let read = check(page.coverage.checks.items(), "network_history");
    assert_eq!(
        (read.state.as_str(), read.reason.as_str()),
        ("live", "history_read")
    );
    assert_eq!(read.last_success_age_s, Some(0));
    assert_eq!(page.gaps.store, None, "no feed instrumentation");
    net.gaps(syte_common::NetworkGaps {
        store: Some(3),
        ..Default::default()
    });
    let Response::Network(page) = ask("network.list").response else {
        panic!("missing history")
    };
    assert_eq!(page.gaps.store, Some(3));
    assert_eq!(
        check(page.coverage.checks.items(), "network_history")
            .state
            .as_str(),
        "degraded"
    );
    drop(path);
    assert!(service.shutdown(Instant::now() + WAIT));
    assert_eq!(error_code(&ask("network.list")), ErrorCode::Unavailable);
    let Response::Status(after) = ask("status").response else {
        panic!("missing status")
    };
    let checks = after.coverage.unwrap().checks;
    let row = check(checks.items(), "network_history");
    assert_eq!(
        (row.state.as_str(), row.reason.as_str()),
        ("unavailable", "store_stopped")
    );
    assert!(row.last_success_age_s.is_some());
    assert!(worker.shutdown(Instant::now() + WAIT));
}

#[test]
fn network_list_failed_reads_interrupt_health_until_a_valid_read() {
    use crate::network::{Hooks, Retained};

    let mut fx = Fixture::new();
    let config = syte_common::Config::from_toml_str(
        "agent.network_monitor = true\nstore.network_history_ms = 60000",
    )
    .unwrap();
    let (tx, rx) = mpsc::sync_channel(1);
    let (store, _writes) = mpsc::sync_channel(1);
    let hooks = Hooks {
        store: Some(store),
        history: Some(tx),
        detection: None,
    };
    let (net, worker) = Network::start(fx.status.boot_id, &config, hooks).unwrap();
    fx.network = Some(net.clone());
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    let input = request(1, "network.list", "{}");
    // Empty pages are valid, but they cannot promise a next record.
    for answer in [Some(None), Some(Some(7)), None, Some(None)] {
        serve_input(&mut c, &w, &fx, input.as_bytes());
        let read = rx.try_recv().unwrap();
        if let Some(next_before) = answer {
            read.finish(Retained {
                records: List::new(),
                next_before,
                cursor_lost: false,
            });
        } else {
            drop(read);
        }
        c.service(PollFlags::empty(), &fx.ctx(), Instant::now());
        let reply = read_line(&mut r);
        let checks = net.output_checks();
        let row = check(&checks, "network_history");
        let health = (row.state.as_str(), row.reason.as_str());
        assert!(row.last_success_age_s.is_some());
        if answer == Some(None) {
            let Response::Network(page) = reply.response else {
                panic!("expected a validated page")
            };
            assert_eq!(page.gaps.store, None);
            assert_eq!(health, ("live", "history_read"));
        } else {
            assert_eq!(error_code(&reply), ErrorCode::Unavailable);
            assert_eq!(health, ("unavailable", "history_read_failed"));
        }
    }
    assert!(worker.shutdown(Instant::now() + WAIT));
}

#[test]
fn network_list_checks_access_boot_and_revokes_buffered_answers() {
    use syte_common::{Config, Connection, Direction, NetActor, NetPhase, NetworkFact, Protocol};

    let mut fx = Fixture::new();
    let input = request(9, "network.list", r#"{"limit":1}"#);
    let (mut c, w, mut r) = pair_with_writer(Access::None);
    serve_input(&mut c, &w, &fx, input.as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::PermissionDenied);
    // This run requested collection but the worker failed to start.
    let config =
        Config::from_toml_str("agent.network_monitor = true\nagent.network_detection = true")
            .unwrap();
    fx.status.config = Arc::new(ConfigState::new(
        config.clone(),
        syte_trusted_files::config_file::Origin::File,
        crate::rules::Rules::empty(),
    ));
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_input(&mut c, &w, &fx, input.as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::Unavailable);
    let (tx, rx) = mpsc::sync_channel(1);
    let hooks = crate::network::Hooks {
        detection: Some(tx),
        ..Default::default()
    };
    let (network, worker) = Network::start(fx.status.boot_id, &config, hooks).unwrap();
    let (at, wall) = alerts::health_clock();
    let fact = NetworkFact {
        at,
        wall,
        phase: NetPhase::Attempt,
        socket: None,
        connection: Connection {
            protocol: Protocol::Tcp,
            direction: Some(Direction::Outbound),
            local: None,
            remote: Some("192.0.2.1:443".parse().unwrap()),
        },
        peer_source: None,
        process: None,
        actor: NetActor::Unknown,
        cgroup: None,
        ifindex: None,
        started: None,
        errno: None,
        traffic: None,
    };
    assert!(network.try_send(fact.clone()));
    rx.recv_timeout(WAIT).unwrap();
    fx.network = Some(network.clone());
    serve_input(&mut c, &w, &fx, input.as_bytes());
    let reply = read_line(&mut r);
    assert_eq!(reply.id, Some(RequestId::new(9)));
    let Response::Network(page) = reply.response else {
        panic!("expected network page")
    };
    assert_eq!(page.boot_id, fx.status.boot_id);
    assert_eq!(page.records.items()[0].fact, fact);
    let (page, permit) = network.snapshot(Default::default(), None).unwrap();
    let bytes = ResponseLine {
        id: Some(RequestId::new(10)),
        response: Response::Network(Box::new(page)),
    }
    .encode()
    .unwrap();
    c.push(Chunk::Network(bytes, permit), Instant::now());
    c.advance(1);
    network.pause(true);
    c.flush(Instant::now());
    assert!(c.done && c.out.is_empty());
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_input(&mut c, &w, &fx, input.as_bytes());
    let Response::Network(page) = read_line(&mut r).response else {
        panic!("expected paused page")
    };
    assert!(page.coverage.paused && page.records.items().is_empty());
    fx.status.boot_id = BootId::from_bytes([6; 16]);
    serve_input(&mut c, &w, &fx, input.as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::Unavailable);
    assert!(worker.shutdown(Instant::now() + WAIT));
}

#[test]
fn network_list_durable_cursor_never_replays_or_crosses_revocation() {
    use crate::network::{Hooks, Retained};
    use syte_common::{
        Config, Connection, NetActor, NetPhase, NetworkFact, NetworkRecord, Protocol,
    };

    let mut fx = Fixture::new();
    let config = Config::from_toml_str(
        "agent.network_monitor = true\nagent.network_detection = true\nstore.network_history_ms = 60000",
    ).unwrap();
    let (tx, rx) = mpsc::sync_channel(1);
    let (live, inputs) = mpsc::sync_channel(1);
    let hooks = Hooks {
        detection: Some(live),
        history: Some(tx),
        store: None,
    };
    let (network, worker) = Network::start(fx.status.boot_id, &config, hooks).unwrap();
    fx.network = Some(network.clone());
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    let input = request(9, "network.list", r#"{"before":"99","limit":1}"#);
    let (at, wall) = alerts::health_clock();
    let old = NetworkRecord {
        boot_id: BootId::from_bytes([8; 16]),
        seq: 4,
        fact: NetworkFact {
            at,
            wall,
            phase: NetPhase::Closed,
            socket: None,
            connection: Connection {
                protocol: Protocol::Tcp,
                direction: None,
                local: Some("[2001:db8::1]:1234".parse().unwrap()),
                remote: None,
            },
            peer_source: None,
            process: None,
            actor: NetActor::Unknown,
            cgroup: None,
            ifindex: None,
            started: None,
            errno: None,
            traffic: None,
        },
        event: None,
        executable: None,
    };
    let page = || Retained {
        records: List::from_items([old.clone()]),
        next_before: Some(87),
        cursor_lost: false,
    };
    serve_input(&mut c, &w, &fx, input.as_bytes());
    assert!(matches!(c.mode, Mode::Network { .. }));
    assert_eq!(c.interest(), PollFlags::empty());
    let pending = rx.try_recv().unwrap();
    assert!(pending.current());
    assert_eq!(pending.params.before, Some(99));
    assert_eq!(pending.coverage.history_ms, 60000);
    assert_eq!(pending.since, None);
    pending.finish(page());
    c.service(PollFlags::empty(), &fx.ctx(), Instant::now());
    let Response::Network(reply) = read_line(&mut r).response else {
        panic!("expected retained row")
    };
    assert_eq!(reply.records.items(), std::slice::from_ref(&old));
    assert_eq!(reply.next_before, Some(87));
    assert_eq!(reply.boot_id, fx.status.boot_id);
    assert!(inputs.try_recv().is_err());
    assert!(
        network
            .page(Default::default())
            .unwrap()
            .records
            .items()
            .is_empty()
    );

    serve_input(&mut c, &w, &fx, input.as_bytes());
    let pending = rx.try_recv().unwrap();
    pending.finish(page());
    network.pause(true);
    c.service(PollFlags::empty(), &fx.ctx(), Instant::now());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::Unavailable);
    network.pause(false);
    serve_input(&mut c, &w, &fx, input.as_bytes());
    let pending = rx.try_recv().unwrap();
    assert!(pending.since.is_some());
    pending.finish(page());
    c.service(PollFlags::empty(), &fx.ctx(), Instant::now());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::Unavailable);

    serve_input(&mut c, &w, &fx, input.as_bytes());
    let Mode::Network { until, .. } = c.mode else {
        panic!("not pending")
    };
    c.service(PollFlags::empty(), &fx.ctx(), until);
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::Busy);
    assert_eq!(fx.counters.store_timeouts.load(Ordering::Relaxed), 1);
    assert!(!rx.try_recv().unwrap().current());
    assert!(worker.shutdown(Instant::now() + WAIT));
}

#[test]
fn observations_need_read_access_and_a_sample() {
    let mut fx = Fixture::new();
    let input = request(1, "observations", "{}");
    let (mut c, w, mut r) = pair_with_writer(Access::None);
    serve_input(&mut c, &w, &fx, input.as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::PermissionDenied);
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_input(&mut c, &w, &fx, input.as_bytes());
    let line = read_line(&mut r);
    assert_eq!(error_code(&line), ErrorCode::Unavailable);
    assert_eq!(fx.counters.unavailable.load(Ordering::Relaxed), 1);
    // A sampler whose refresh never finishes: the request waits without
    // reading on, then gets `unavailable`, never an empty sample.
    fx.status.observer = Some(Arc::new(Observer::new(Arc::clone(&fx.hub), "/proc".into())));
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    let asked = Instant::now();
    serve_input(&mut c, &w, &fx, input.as_bytes());
    let Mode::Observe { until, .. } = c.mode else {
        panic!("not waiting");
    };
    assert!(until >= asked + observe::DEADLINE);
    assert!(until <= Instant::now() + observe::DEADLINE);
    assert_eq!(c.interest(), PollFlags::empty());
    assert!(!c.busy(Instant::now()));
    assert_eq!(c.deadline(&fx.hub, &fx.limits), Some(until));
    c.service(PollFlags::empty(), &fx.ctx(), until);
    let line = read_line(&mut r);
    assert_eq!(line.id, Some(RequestId::new(1)));
    assert_eq!(error_code(&line), ErrorCode::Unavailable);
    assert!(matches!(c.mode, Mode::Requests));
    // That refresh is overdue and still not finished: a later request is
    // answered at once, with no wait and no second refresh.
    (&w).write_all(request(3, "observations", "{}").as_bytes())
        .unwrap();
    c.service(PollFlags::IN, &fx.ctx(), until);
    let line = read_line(&mut r);
    assert_eq!(line.id, Some(RequestId::new(3)));
    assert_eq!(error_code(&line), ErrorCode::Unavailable);
    assert!(matches!(c.mode, Mode::Requests));
    // Shutdown drops a waiting single-line read without `end`.
    serve_input(&mut c, &w, &fx, request(2, "observations", "{}").as_bytes());
    c.shut_down(&fx.hub, Instant::now());
    assert!(matches!(c.mode, Mode::Closing) && c.out.is_empty());
}

#[test]
fn observations_share_one_sample_of_the_live_list() {
    let mut fx = Fixture::new();
    publish_own_process(&fx.hub, fx.status.boot_id);
    let (observer, thread) = Observer::start(Arc::clone(&fx.hub), "/proc".into()).unwrap();
    fx.status.observer = Some(observer);
    let input = request(1, "observations", "{}") + &request(2, "observations", "{}");
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_until_answered(&mut c, &w, &fx, input.as_bytes());
    let samples: Vec<_> = (1..=2)
        .map(|id| {
            let line = read_line(&mut r);
            assert_eq!(line.id, Some(RequestId::new(id)));
            let Response::Observations(sample) = line.response else {
                panic!("{line:?}");
            };
            sample
        })
        .collect();
    let first = &samples[0];
    assert_eq!(first.boot_id, fx.status.boot_id);
    assert_eq!((first.eligible, first.offered), (1, 1));
    assert_eq!(first.processes.items()[0].key, own_key());
    assert!(!first.stale);
    assert_eq!(
        samples[1].observed_ns, first.observed_ns,
        "cached within the interval"
    );
    assert!(thread.shutdown(Instant::now() + WAIT));
}

#[test]
fn alert_requests_without_a_store_are_unavailable() {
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
    // Without an alert store root's acknowledgement passes the role check
    // and is not served: no fallback.
    for id in 1..=4 {
        let line = read_line(&mut r);
        assert_eq!(line.id, Some(RequestId::new(id)));
        let Response::Error(body) = &line.response else {
            panic!("{line:?}");
        };
        assert_eq!(body.code, ErrorCode::Unavailable, "the type is known");
        assert_eq!(body.message.as_str(), Some(STORE_UNAVAILABLE));
    }
    assert_eq!(fx.hub.alert_subscribers(), 0);
    assert!(matches!(read_line(&mut r).response, Response::Status(_)));
    assert_eq!(fx.counters.unavailable.load(Ordering::Relaxed), 4);
    fx.assert_stream_ages(&[]);
}

#[test]
fn alert_cursors_are_change_positions() {
    for n in [0, 1, 42, u64::MAX] {
        let cursor = change_cursor(ChangeSeq::new(n)).unwrap();
        assert_eq!(cursor.as_str(), format!("c{n}"));
        assert_eq!(change_seq(&cursor), Some(ChangeSeq::new(n)));
    }
    for other in ["c", "c-1", "x1", "c1a", "c+1", "c99999999999999999999"] {
        let cursor = Cursor::new(other).unwrap();
        assert_eq!(change_seq(&cursor), None, "{other}");
    }
    const {
        assert!(LIST_CHUNK_ROWS >= 1);
        assert!(LIST_CHUNK_ROWS * LINE_MAX_BYTES <= LIST_CHUNK_BYTES);
    }
}

#[test]
fn an_unknown_cursor_is_an_invalid_request_before_the_store() {
    let fx = Fixture::new();
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    let input = [
        request(1, "alerts.list", r#"{"since":"c-1"}"#),
        request(2, "status", "{}"),
    ]
    .concat();
    serve_input(&mut c, &w, &fx, input.as_bytes());
    let line = read_line(&mut r);
    assert_eq!(error_code(&line), ErrorCode::InvalidRequest);
    assert!(matches!(read_line(&mut r).response, Response::Status(_)));
    assert_eq!(fx.counters.invalid.load(Ordering::Relaxed), 1);
}

#[test]
fn alert_lists_come_in_chunks_with_advancing_cursors() {
    let (fx, keys) = Fixture::with_store("server-list", 6);
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    // Five of six: two chunks, then `end`; the status after it is
    // answered after the list (one request at a time per connection).
    let input = [
        request(1, "alerts.list", r#"{"limit":5}"#),
        request(2, "status", "{}"),
    ]
    .concat();
    serve_until_answered(&mut c, &w, &fx, input.as_bytes());
    let mut seqs = Vec::new();
    for key in &keys[..5] {
        let line = read_line(&mut r);
        assert_eq!(line.id, Some(RequestId::new(1)));
        let item = alert_of(&line);
        assert_eq!(item.alert.key(), *key, "oldest change first");
        let state = item.state.as_ref().unwrap();
        assert!(state.acknowledged.is_none() && !state.reopened);
        assert!(state.history.records().is_empty());
        seqs.push(change_seq(&item.cursor).unwrap());
    }
    assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
    let end = read_line(&mut r);
    let cursor = end_of(&end).cursor.clone().unwrap();
    assert!(change_seq(&cursor).unwrap() >= seqs[4]);
    assert!(matches!(read_line(&mut r).response, Response::Status(_)));

    // From the end cursor: the sixth, then the store's end.
    let body = format!(r#"{{"since":"{}"}}"#, cursor.as_str());
    serve_until_answered(&mut c, &w, &fx, request(3, "alerts.list", &body).as_bytes());
    assert_eq!(alert_of(&read_line(&mut r)).alert.key(), keys[5]);
    let last = read_line(&mut r);
    let end = end_of(&last).cursor.clone().unwrap();
    let body = format!(r#"{{"since":"{}"}}"#, end.as_str());
    serve_until_answered(&mut c, &w, &fx, request(4, "alerts.list", &body).as_bytes());
    let empty = read_line(&mut r);
    assert_eq!(end_of(&empty).cursor, Some(end), "no progress past the end");
    assert_eq!(fx.counters.served.load(Ordering::Relaxed), 4);
}

#[test]
fn alerts_are_shown_and_acknowledged_as_the_peer() {
    let (fx, keys) = Fixture::with_store("server-ack", 2);
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    let input = [
        request(1, "alerts.get", &key_body(keys[0])),
        request(2, "alerts.ack", &key_body(keys[0])),
        request(3, "alerts.ack", &key_body(keys[0])),
        request(4, "alerts.get", &key_body(keys[0])),
        request(5, "alerts.list", r#"{"acknowledged":false}"#),
    ]
    .concat();
    serve_until_answered(&mut c, &w, &fx, input.as_bytes());

    let shown = read_line(&mut r);
    let item = alert_of(&shown);
    assert_eq!(item.alert.key(), keys[0]);
    assert!(item.state.as_ref().unwrap().acknowledged.is_none());
    assert_eq!(end_of(&read_line(&mut r)).reason, EndReason::Complete);

    let first = read_line(&mut r);
    let ack = alert_of(&first)
        .state
        .clone()
        .unwrap()
        .acknowledged
        .unwrap();
    assert_eq!(
        ack.by.id,
        Some(UserId::from_uid(1000)),
        "the peer, not the request"
    );
    assert!(
        alert_of(&first)
            .state
            .as_ref()
            .unwrap()
            .history
            .records()
            .is_empty()
    );
    end_of(&read_line(&mut r));
    let again = read_line(&mut r);
    assert_eq!(
        alert_of(&again).state.clone().unwrap().acknowledged,
        Some(ack),
        "the first acknowledgement stays"
    );
    end_of(&read_line(&mut r));

    let shown = read_line(&mut r);
    let history = &alert_of(&shown).state.as_ref().unwrap().history;
    assert_eq!(history.records().len(), 1, "acknowledged once");
    assert_eq!(history.records()[0].action, AuditAction::Acknowledge);
    assert_eq!(history.records()[0].actor, ActorKind::Operator);
    assert!(!history.earlier_omitted());
    end_of(&read_line(&mut r));

    let open = read_line(&mut r);
    assert_eq!(alert_of(&open).alert.key(), keys[1], "only the open one");
    end_of(&read_line(&mut r));
    fx.assert_stream_ages(&[]);
}

fn guarded_body(key: EventKey, cursor: &str, agent: BootId) -> String {
    format!(
        r#"{{"alert":{{"boot_id":"{}","event_id":"{}"}},"if_cursor":"{cursor}","if_agent_boot_id":"{agent}"}}"#,
        key.boot_id, key.event_id
    )
}

/// The reviewed cursor and the audit records of `key`, from `alerts.get`.
fn reviewed(fx: &Fixture, key: EventKey) -> (Cursor, usize) {
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_until_answered(
        &mut c,
        &w,
        fx,
        request(1, "alerts.get", &key_body(key)).as_bytes(),
    );
    let line = read_line(&mut r);
    let item = alert_of(&line);
    end_of(&read_line(&mut r));
    let records = item.state.as_ref().unwrap().history.records().len();
    (item.cursor.clone(), records)
}

#[test]
fn conditional_acknowledgements_need_the_running_agent_and_the_reviewed_revision() {
    let (fx, keys) = Fixture::with_store("server-ack-if", 2);
    let boot = fx.status.boot_id;
    let (cursor, _) = reviewed(&fx, keys[0]);
    let cursor = cursor.as_str();
    let other = BootId::from_bytes([9; 16]);
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    let partial =
        format!(r#"{{"alert":{{"boot_id":"{boot}","event_id":"1"}},"if_cursor":"{cursor}"}}"#);
    let input = [
        request(1, "alerts.ack", &guarded_body(keys[0], cursor, other)),
        request(2, "alerts.ack", &guarded_body(keys[0], "x1", boot)),
        request(3, "alerts.ack", &partial),
        request(4, "alerts.ack", &guarded_body(keys[0], cursor, boot)),
        request(5, "alerts.ack", &guarded_body(keys[0], cursor, boot)),
        request(6, "alerts.ack", &key_body(keys[0])),
    ]
    .concat();
    serve_until_answered(&mut c, &w, &fx, input.as_bytes());
    let line = read_line(&mut r);
    assert_eq!(line.id, Some(RequestId::new(1)));
    assert_eq!(error_code(&line), ErrorCode::Stale, "another running agent");
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::InvalidRequest);
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::InvalidRequest);
    let done = read_line(&mut r);
    assert_eq!(done.id, Some(RequestId::new(4)));
    let ack = alert_of(&done).state.clone().unwrap().acknowledged.unwrap();
    assert_eq!(ack.by.id, Some(UserId::from_uid(1000)));
    assert_eq!(end_of(&read_line(&mut r)).reason, EndReason::Complete);
    let line = read_line(&mut r);
    assert_eq!(line.id, Some(RequestId::new(5)));
    assert_eq!(error_code(&line), ErrorCode::Stale, "already acknowledged");
    let legacy = read_line(&mut r);
    assert_eq!(
        alert_of(&legacy).state.clone().unwrap().acknowledged,
        Some(ack),
        "the key-only form stays idempotent"
    );
    end_of(&read_line(&mut r));
    assert_eq!(reviewed(&fx, keys[0]).1, 1, "one audit record in all");

    // A change between review and confirmation: someone acknowledged it.
    let (cursor, _) = reviewed(&fx, keys[1]);
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    serve_until_answered(
        &mut c,
        &w,
        &fx,
        request(1, "alerts.ack", &key_body(keys[1])).as_bytes(),
    );
    alert_of(&read_line(&mut r));
    end_of(&read_line(&mut r));
    let (moved, records) = reviewed(&fx, keys[1]);
    let input = request(
        2,
        "alerts.ack",
        &guarded_body(keys[1], cursor.as_str(), boot),
    );
    serve_until_answered(&mut c, &w, &fx, input.as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::Stale);
    assert_eq!(reviewed(&fx, keys[1]), (moved, records), "nothing written");

    // An unknown alert stays `not_found`.
    let missing = EventKey {
        boot_id: keys[0].boot_id,
        event_id: syte_common::EventId::new(99),
    };
    let input = request(
        3,
        "alerts.ack",
        &guarded_body(missing, cursor.as_str(), boot),
    );
    serve_until_answered(&mut c, &w, &fx, input.as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::NotFound);
}

#[test]
fn the_admin_group_reads_alerts_but_cannot_acknowledge_them() {
    let (fx, keys) = Fixture::with_store("server-admin", 1);
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    let input = [
        request(1, "alerts.ack", &key_body(keys[0])),
        request(2, "alerts.get", &key_body(keys[0])),
    ]
    .concat();
    serve_until_answered(&mut c, &w, &fx, input.as_bytes());
    // Denied before the store is asked: no read was sent for it.
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::PermissionDenied);
    let shown = read_line(&mut r);
    assert!(
        alert_of(&shown)
            .state
            .as_ref()
            .unwrap()
            .acknowledged
            .is_none()
    );
    end_of(&read_line(&mut r));
    let reads = fx
        ._service
        .as_ref()
        .unwrap()
        .stats()
        .counters()
        .into_iter()
        .find(|c| c.name.as_str() == "alerts.reads")
        .unwrap()
        .value;
    assert_eq!(reads, 1, "only the get");
    assert_eq!(fx.counters.denied.load(Ordering::Relaxed), 1);
}

#[test]
fn a_store_answer_not_taken_in_time_ends_the_request_and_frees_its_read() {
    let (fx, keys) = Fixture::with_store("server-stalled", 1);
    let limit = fx.limits.store_timeout;
    let started = |c: &mut Client, line: &str| {
        let line = RequestLine::decode(line.trim_end().as_bytes());
        c.handle(line, &fx.ctx(), Instant::now());
        match &c.mode {
            Mode::Alerts(op) => op.asked,
            _ => panic!("not waiting for the store"),
        }
    };
    // Never stepped: to this connection the store does not answer.
    let (mut stalled, _w, mut stalled_r) = pair_with_writer(Access::Full);
    let asked = started(&mut stalled, &request(7, "alerts.ack", &key_body(keys[0])));
    assert_eq!(stalled.deadline(&fx.hub, &fx.limits), Some(asked + limit));

    // Another connection is served meanwhile.
    let (mut other, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_until_answered(
        &mut other,
        &w,
        &fx,
        request(1, "alerts.list", "{}").as_bytes(),
    );
    assert_eq!(alert_of(&read_line(&mut r)).alert.key(), keys[0]);
    end_of(&read_line(&mut r));

    // Waiting for its client to read, not for the store: no store deadline.
    let (mut writing, _w2, _r2) = pair_with_writer(Access::Full);
    started(&mut writing, &request(1, "alerts.list", "{}"));
    if let Mode::Alerts(op) = &mut writing.mode {
        op.pending = None;
    }
    assert_eq!(writing.deadline(&fx.hub, &fx.limits), None);
    writing.check(&fx.ctx(), asked + limit * 2);
    assert!(matches!(writing.mode, Mode::Alerts(_)));

    // Just before the deadline nothing happens; at it, `busy`, then close.
    stalled.check(&fx.ctx(), asked + limit - Duration::from_millis(1));
    assert!(matches!(stalled.mode, Mode::Alerts(_)));
    stalled.check(&fx.ctx(), asked + limit);
    assert!(
        matches!(stalled.mode, Mode::Closing),
        "the Pending is dropped"
    );
    stalled.flush(Instant::now());
    let line = read_line(&mut stalled_r);
    assert_eq!(line.id, Some(RequestId::new(7)));
    let Response::Error(body) = &line.response else {
        panic!("{line:?}");
    };
    assert_eq!(body.code, ErrorCode::Busy);
    let message = body.message.to_string();
    assert!(message.contains("acknowledged is unknown"), "{message}");
    assert_eq!(fx.counters.store_timeouts.load(Ordering::Relaxed), 1);
    stalled.check(&fx.ctx(), Instant::now());
    assert!(stalled.done, "closed once its lines are written");

    // Every read place is back.
    drain_reads(&fx);
    let mut waiting = Vec::new();
    for _ in 0..READS_MAX {
        let (mut c, w, reader) = pair_with_writer(Access::Full);
        started(&mut c, &request(1, "alerts.list", "{}"));
        waiting.push((c, w, reader));
    }
}

/// Starts `line` on `c` without a step: the request is queued and its
/// answer is not taken.
fn start_only(c: &mut Client, fx: &Fixture, line: &str) {
    c.handle(
        RequestLine::decode(line.trim_end().as_bytes()),
        &fx.ctx(),
        Instant::now(),
    );
}

/// Takes the answer `c` waits for (at most [`WAIT`]) and applies it
/// without writing; returns the request, out of `c`.
fn first_chunk(c: &mut Client, fx: &Fixture) -> Box<AlertOp> {
    let Mode::Alerts(mut op) = std::mem::replace(&mut c.mode, Mode::Requests) else {
        panic!("not waiting for the store");
    };
    let deadline = Instant::now() + WAIT;
    let answer = loop {
        if let Some(answer) = op.pending.as_ref().unwrap().try_take() {
            break answer.unwrap();
        }
        assert!(Instant::now() < deadline, "no store answer within {WAIT:?}");
        thread::yield_now();
    };
    op.pending = None;
    assert!(c.take_answer(&mut op, answer, &fx.ctx(), Instant::now()));
    op
}

/// Waits until the `alerts` thread has taken every request queued so far.
/// A dropped `Pending` gives back its answer place at once but its channel
/// place only then. Requests are taken in order, so one answered after
/// them means they are taken; it is retried while the channel is full.
fn drain_reads(fx: &Fixture) {
    let client = fx.alerts.as_ref().unwrap();
    let deadline = Instant::now() + WAIT;
    let pending = loop {
        match client.request(ClientRequest::List {
            after: None,
            acknowledged: None,
            limit: 1,
        }) {
            Ok(pending) => break pending,
            Err(Refused::Busy) => {}
            Err(refused) => panic!("{refused:?}"),
        }
        assert!(Instant::now() < deadline, "queue not taken within {WAIT:?}");
        thread::sleep(Duration::from_millis(1));
    };
    while pending.try_take().is_none() {
        assert!(Instant::now() < deadline, "not answered within {WAIT:?}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// [`READS_MAX`] connections waiting for the store: no read place left.
fn occupy_reads(fx: &Fixture) -> Vec<(Client, UnixStream, BufReader<UnixStream>)> {
    (0..READS_MAX)
        .map(|_| {
            let (mut c, w, r) = pair_with_writer(Access::Full);
            start_only(&mut c, fx, &request(1, "alerts.list", "{}"));
            assert!(matches!(c.mode, Mode::Alerts(_)));
            (c, w, r)
        })
        .collect()
}

#[test]
fn a_list_whose_next_chunk_is_busy_waits_and_resumes_without_repeats() {
    let (fx, keys) = Fixture::with_store("server-chunk-busy", 6);
    let (mut a, w, mut r) = pair_with_writer(Access::Full);
    start_only(&mut a, &fx, &request(1, "alerts.list", r#"{"limit":6}"#));
    let op = first_chunk(&mut a, &fx);
    let others = occupy_reads(&fx);
    let t = Instant::now();
    a.mode = Mode::Alerts(op);
    a.step_alerts(&fx.ctx(), t);
    a.flush(t);
    for key in &keys[..LIST_CHUNK_ROWS] {
        assert_eq!(alert_of(&read_line(&mut r)).alert.key(), *key);
    }
    let Mode::Alerts(op) = &a.mode else {
        panic!("a partial list is not complete");
    };
    assert_eq!(op.busy_since, Some(t));
    assert_eq!(op.retry_at, Some(t + CHUNK_RETRY));
    assert!(op.pending.is_none());
    assert!(!a.busy(t), "waits on a deadline, does not spin");
    assert_eq!(a.deadline(&fx.hub, &fx.limits), Some(t + CHUNK_RETRY));

    // Before the retry time nothing is asked; still no room at it.
    a.step_alerts(&fx.ctx(), t + CHUNK_RETRY / 2);
    a.step_alerts(&fx.ctx(), t + CHUNK_RETRY);
    let Mode::Alerts(op) = &a.mode else {
        panic!("still waiting");
    };
    assert_eq!(
        op.busy_since,
        Some(t),
        "the wait counts from the first refusal"
    );
    assert_eq!(op.retry_at, Some(t + CHUNK_RETRY * 2));
    assert!(a.out.is_empty(), "nothing written meanwhile");

    // Room again: the list goes on after the last line sent.
    for (mut c, _, _) in others {
        c.release(&fx.hub);
    }
    a.step_alerts(&fx.ctx(), t + CHUNK_RETRY * 2);
    serve_until_answered(&mut a, &w, &fx, b"");
    for key in &keys[LIST_CHUNK_ROWS..] {
        assert_eq!(alert_of(&read_line(&mut r)).alert.key(), *key);
    }
    assert_eq!(end_of(&read_line(&mut r)).reason, EndReason::Complete);
    assert_eq!(fx.counters.store_timeouts.load(Ordering::Relaxed), 0);
}

#[test]
fn a_list_that_stays_busy_ends_with_busy_after_its_lines() {
    let (fx, keys) = Fixture::with_store("server-chunk-stuck", 6);
    let (mut a, _w, mut r) = pair_with_writer(Access::Full);
    start_only(&mut a, &fx, &request(2, "alerts.list", r#"{"limit":6}"#));
    let op = first_chunk(&mut a, &fx);
    let _others = occupy_reads(&fx);
    let t = Instant::now();
    a.mode = Mode::Alerts(op);
    a.step_alerts(&fx.ctx(), t);
    let limit = fx.limits.store_timeout;
    a.check(&fx.ctx(), t + limit - Duration::from_millis(1));
    assert!(matches!(a.mode, Mode::Alerts(_)));
    a.check(&fx.ctx(), t + limit);
    assert!(matches!(a.mode, Mode::Closing));
    a.flush(Instant::now());
    for key in &keys[..LIST_CHUNK_ROWS] {
        assert_eq!(alert_of(&read_line(&mut r)).alert.key(), *key);
    }
    let line = read_line(&mut r);
    assert_eq!(line.id, Some(RequestId::new(2)));
    assert_eq!(error_code(&line), ErrorCode::Busy, "not a complete list");
    assert_eq!(fx.counters.store_timeouts.load(Ordering::Relaxed), 1);
}

#[test]
fn a_peer_gone_while_its_alert_request_waits_is_closed_but_half_close_is_answered() {
    let (fx, keys) = Fixture::with_store("server-hangup", 1);
    let (mut gone, w, r) = pair_with_writer(Access::Full);
    start_only(&mut gone, &fx, &request(1, "alerts.list", "{}"));
    drop((w, r));
    gone.service(PollFlags::HUP, &fx.ctx(), Instant::now());
    assert!(
        gone.done,
        "closed at once: POLLHUP would wake the loop again and again"
    );
    gone.release(&fx.hub);
    assert!(matches!(gone.mode, Mode::Closing), "its Pending is dropped");

    // A peer that only shut down its sending side still gets the answer.
    let (mut half, w, mut r) = pair_with_writer(Access::Full);
    (&w).write_all(request(2, "alerts.list", "{}").as_bytes())
        .unwrap();
    w.shutdown(Shutdown::Write).unwrap();
    serve_until_answered(&mut half, &w, &fx, b"");
    assert_eq!(alert_of(&read_line(&mut r)).alert.key(), keys[0]);
    end_of(&read_line(&mut r));
}

#[test]
fn shutdown_drops_pending_record_reads_without_an_end_line() {
    let (fx, _) = Fixture::with_store("records-shutdown", 0);
    for ty in ["allowlist.list", "actions.list", "incidents.list"] {
        let (mut c, _w, mut r) = pair_with_writer(Access::ReadOnly);
        start_only(&mut c, &fx, &request(1, "status", "{}"));
        start_only(&mut c, &fx, &request(2, ty, "{}"));
        assert!(matches!(&c.mode, Mode::Alerts(op) if op.pending.is_some()));

        c.shut_down(&fx.hub, Instant::now());
        assert!(matches!(c.mode, Mode::Closing));
        c.flush(Instant::now());
        drop(c);

        let line = read_line(&mut r);
        assert_eq!(line.id, Some(RequestId::new(1)));
        assert!(matches!(line.response, Response::Status(_)));
        assert!(r.fill_buf().unwrap().is_empty(), "unexpected reply to {ty}");
    }
}

#[test]
fn shutdown_cuts_an_alert_answer_short_with_end_after_its_lines() {
    let (fx, keys) = Fixture::with_store("server-shutdown", 6);
    let (mut c, _w, mut r) = pair_with_writer(Access::Full);
    start_only(&mut c, &fx, &request(3, "alerts.list", "{}"));
    let op = first_chunk(&mut c, &fx);
    c.mode = Mode::Alerts(op);
    // Writes the first chunk and asks for the next one.
    c.step_alerts(&fx.ctx(), Instant::now());
    assert!(matches!(&c.mode, Mode::Alerts(op) if op.pending.is_some()));
    c.shut_down(&fx.hub, Instant::now());
    assert!(matches!(c.mode, Mode::Closing), "its Pending is dropped");
    c.flush(Instant::now());
    for key in &keys[..LIST_CHUNK_ROWS] {
        assert_eq!(alert_of(&read_line(&mut r)).alert.key(), *key);
    }
    let end = read_line(&mut r);
    assert_eq!(end.id, Some(RequestId::new(3)));
    assert_eq!(end_of(&end).reason, EndReason::Shutdown);
    // Every read place is back.
    drain_reads(&fx);
    let _waiting = occupy_reads(&fx);
}

#[test]
fn unknown_alerts_are_not_found_and_reads_are_bounded() {
    let (fx, keys) = Fixture::with_store("server-missing", 1);
    let missing = EventKey {
        event_id: syte_common::EventId::new(999),
        ..keys[0]
    };
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    let input = [
        request(1, "alerts.get", &key_body(missing)),
        request(2, "alerts.ack", &key_body(missing)),
    ]
    .concat();
    serve_until_answered(&mut c, &w, &fx, input.as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::NotFound);
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::NotFound);

    // Connections waiting for answers hold the reads; one more is `busy`,
    // and closing them gives the reads back.
    // Started without a step, so none takes its answer.
    let list = request(1, "alerts.list", "{}");
    let start = |c: &mut Client| {
        let line = RequestLine::decode(list.trim_end().as_bytes());
        c.handle(line, &fx.ctx(), Instant::now());
    };
    let mut waiting = Vec::new();
    for _ in 0..READS_MAX {
        let (mut c, w, reader) = pair_with_writer(Access::Full);
        start(&mut c);
        assert!(matches!(c.mode, Mode::Alerts(_)));
        waiting.push((c, w, reader));
    }
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    start(&mut c);
    c.flush(Instant::now());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::Busy);
    assert!(
        matches!(c.mode, Mode::Requests),
        "the connection stays usable"
    );
    for (mut client, _, _) in waiting {
        client.release(&fx.hub);
    }
    drain_reads(&fx);
    serve_until_answered(&mut c, &w, &fx, request(2, "alerts.list", "{}").as_bytes());
    assert_eq!(alert_of(&read_line(&mut r)).alert.key(), keys[0]);
    end_of(&read_line(&mut r));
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
            next_event_id: Some(syte_common::EventId::new(0)),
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
    fx.assert_stream_ages(&[]);
    serve_input(&mut c, &w, &fx, b"ignored\n");
    for n in [2, 3] {
        let line = read_line(&mut r);
        assert_eq!(line.id, Some(RequestId::new(2)));
        let Response::Event(event) = line.response else {
            panic!("{line:?}");
        };
        assert_eq!(test_support::tag_of(&event), n, "only process.exit");
    }
    fx.assert_stream_ages(&["event_stream"]);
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
        store_timeout: Duration::from_secs(5),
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
fn a_partial_tail_write_needs_the_newline_even_during_shutdown() {
    let fx = Fixture::new();
    let mut ids = EventStamper::new(fx.status.boot_id, fx.status.host_id);
    for broken in [true, false] {
        let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
        c.mode = Mode::Subscribed(fx.hub.subscribe(RequestId::new(1), None));
        let event = ids.stamp(test_support::event(Priority::Low, 1)).unwrap();
        fx.hub.observe(&event);
        let now = Instant::now();
        c.shut_down(&fx.hub, now);

        // Stop a real socket write before the newline without relying on buffer sizes.
        let (line, _) = c.out.front().unwrap();
        let [head, body] = line.slices(0);
        let prefix = body.strip_suffix(b"\n").unwrap();
        (&c.stream).write_all(&head).unwrap();
        (&c.stream).write_all(prefix).unwrap();
        c.advance(head.len() + prefix.len());
        assert!(c.completed_stream.is_none());
        fx.assert_stream_ages(&[]);
        if broken {
            drop((w, r));
            c.flush_batch(&fx.counters, now);
            assert!(c.done);
            fx.assert_stream_ages(&[]);
            continue;
        }
        c.flush_batch(&fx.counters, now);
        assert!(matches!(read_line(&mut r).response, Response::Event(_)));
        assert_eq!(end_of(&read_line(&mut r)).reason, EndReason::Shutdown);
        fx.assert_stream_ages(&["event_stream"]);
    }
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
        alerts: None,
        manual: None,
        network: fx.network.clone(),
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
        None,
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

/// Every alert of `alerts.list` and its end cursor, over a new connection.
fn listed(fx: &Fixture) -> (Vec<AlertItem>, Cursor) {
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_until_answered(&mut c, &w, fx, request(1, "alerts.list", "{}").as_bytes());
    let mut items = Vec::new();
    loop {
        match read_line(&mut r).response {
            Response::Alert(item) => items.push(*item),
            Response::End(end) => return (items, end.cursor.unwrap()),
            other => panic!("{other:?}"),
        }
    }
}

/// Acknowledges `key` as root over a new connection.
fn acknowledge(fx: &Fixture, key: EventKey) {
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    serve_until_answered(
        &mut c,
        &w,
        fx,
        request(1, "alerts.ack", &key_body(key)).as_bytes(),
    );
    assert_eq!(alert_of(&read_line(&mut r)).alert.key(), key);
    end_of(&read_line(&mut r));
}

/// Serves `c` until its `alerts.tail` streams (the replay is buffered),
/// then a few turns more to write it, for at most [`WAIT`].
fn serve_until_live(c: &mut Client, fx: &Fixture) {
    let deadline = Instant::now() + WAIT;
    while !matches!(c.mode, Mode::Subscribed(_)) {
        assert!(
            !c.done && Instant::now() < deadline,
            "not live within {WAIT:?}"
        );
        c.service(PollFlags::empty(), &fx.ctx(), Instant::now());
        thread::sleep(Duration::from_millis(1));
    }
    for _ in 0..4 {
        c.service(PollFlags::empty(), &fx.ctx(), Instant::now());
    }
}

/// The live boundary of an `alerts.tail` acknowledgement.
fn boundary_of(line: &ResponseLine) -> Cursor {
    match &line.response {
        Response::Subscribed(ack) => {
            assert_eq!(ack.next_event_id, None);
            ack.cursor.clone().expect("alerts.tail sends its boundary")
        }
        other => panic!("not subscribed: {other:?}"),
    }
}

fn seq_of(item: &AlertItem) -> ChangeSeq {
    change_seq(&item.cursor).unwrap()
}

#[test]
fn alerts_tail_replays_after_since_then_streams_live_changes() {
    let (fx, keys) = Fixture::with_store("tail-replay", 3);
    let (before, end) = listed(&fx);
    fx.assert_stream_ages(&[]);
    let (mut a, wa, mut ra) = pair_with_writer(Access::ReadOnly);
    let body = format!(r#"{{"since":"{}"}}"#, before[0].cursor.as_str());
    serve_input(
        &mut a,
        &wa,
        &fx,
        request(5, "alerts.tail", &body).as_bytes(),
    );
    serve_until_live(&mut a, &fx);
    let ack = read_line(&mut ra);
    assert_eq!(ack.id, Some(RequestId::new(5)));
    assert_eq!(boundary_of(&ack), end, "the boundary is the store's end");
    // The replay: the changes after `since` up to the boundary.
    for (key, stored) in keys[1..].iter().zip(&before[1..]) {
        let line = read_line(&mut ra);
        assert_eq!(line.id, Some(RequestId::new(5)));
        assert_eq!(alert_of(&line).alert.key(), *key);
        assert_eq!(alert_of(&line).cursor, stored.cursor);
    }
    assert_eq!(fx.hub.alert_subscribers(), 1);
    fx.assert_stream_ages(&["alert_stream"]);

    // Live: one line per change; acknowledging again is no change.
    acknowledge(&fx, keys[0]);
    acknowledge(&fx, keys[0]);
    acknowledge(&fx, keys[2]);
    serve_input(&mut a, &wa, &fx, b"ignored\n");
    let first = read_line(&mut ra);
    let first = alert_of(&first);
    assert_eq!(first.alert.key(), keys[0]);
    assert!(first.state.as_ref().unwrap().acknowledged.is_some());
    assert!(seq_of(first) > change_seq(&end).unwrap());
    let second = read_line(&mut ra);
    let second = alert_of(&second);
    assert_eq!(
        second.alert.key(),
        keys[2],
        "nothing for the repeated acknowledgement"
    );
    assert!(seq_of(second) > seq_of(first));

    drop((wa, ra));
    for _ in 0..4 {
        a.service(PollFlags::IN, &fx.ctx(), Instant::now());
    }
    assert!(a.done, "the client went away");
    a.release(&fx.hub);
    drop(a);
    assert_eq!(fx.hub.alert_subscribers(), 0);
}

#[test]
fn a_change_past_the_boundary_is_sent_live_not_replayed() {
    let (fx, keys) = Fixture::with_store("tail-interleave", 3);
    let (_, end) = listed(&fx);
    let boundary = change_seq(&end).unwrap();
    let (mut a, _wa, mut ra) = pair_with_writer(Access::ReadOnly);
    // Attached before the acknowledgement is served, replayed after it:
    // the replay reads alert 0 at its new position, past the boundary.
    start_only(&mut a, &fx, &request(5, "alerts.tail", r#"{"since":"c0"}"#));
    acknowledge(&fx, keys[0]);
    serve_until_live(&mut a, &fx);
    assert_eq!(boundary_of(&read_line(&mut ra)), end);
    let seen: Vec<(EventKey, ChangeSeq, bool)> = (0..3)
        .map(|_| {
            let line = read_line(&mut ra);
            let item = alert_of(&line);
            let acked = item.state.as_ref().unwrap().acknowledged.is_some();
            (item.alert.key(), seq_of(item), acked)
        })
        .collect();
    assert_eq!(
        seen.iter().map(|s| s.0).collect::<Vec<_>>(),
        vec![keys[1], keys[2], keys[0]],
        "{seen:?}"
    );
    assert!(seen.windows(2).all(|w| w[0].1 < w[1].1), "{seen:?}");
    assert!(seen[1].1 <= boundary && seen[2].1 > boundary, "{seen:?}");
    assert!(seen[2].2, "sent once, live, acknowledged");
}

#[test]
fn a_slow_alert_subscriber_gets_lost_then_too_slow() {
    let (fx, keys) = Fixture::with_store("tail-slow", 2);
    fx.hub.set_limit(1);
    let (mut a, wa, mut ra) = pair_with_writer(Access::ReadOnly);
    serve_input(&mut a, &wa, &fx, request(5, "alerts.tail", "{}").as_bytes());
    serve_until_live(&mut a, &fx);
    boundary_of(&read_line(&mut ra));
    acknowledge(&fx, keys[0]);
    let tap = fx.hub.counters();
    assert_eq!(tap.alerts_lost.load(Ordering::Relaxed), 1);
    assert_eq!(tap.lost.load(Ordering::Relaxed), 0, "no event was lost");
    serve_input(&mut a, &wa, &fx, b"");
    let Response::Lost(lost) = read_line(&mut ra).response else {
        panic!("no lost line");
    };
    assert_eq!(lost.count, 1);
    // Full again, for longer than allowed.
    acknowledge(&fx, keys[1]);
    a.check(&fx.ctx(), Instant::now() + fx.limits.too_slow_after);
    a.flush(Instant::now());
    assert_eq!(end_of(&read_line(&mut ra)).reason, EndReason::TooSlow);
    assert_eq!(fx.counters.too_slow.load(Ordering::Relaxed), 1);
    assert_eq!(fx.hub.alert_subscribers(), 0);
    fx.assert_stream_ages(&[]);
}

#[test]
fn alerts_tail_setup_on_an_empty_store_and_its_refusals() {
    let (fx, _) = Fixture::with_store("tail-setup", 0);
    let (_, end) = listed(&fx);
    let (mut a, wa, mut ra) = pair_with_writer(Access::ReadOnly);
    serve_input(
        &mut a,
        &wa,
        &fx,
        request(1, "alerts.tail", r#"{"since":"c0"}"#).as_bytes(),
    );
    serve_until_live(&mut a, &fx);
    assert_eq!(boundary_of(&read_line(&mut ra)), end, "an empty store");
    assert_eq!(fx.hub.alert_subscribers(), 1);

    let (mut b, wb, mut rb) = pair_with_writer(Access::ReadOnly);
    serve_input(
        &mut b,
        &wb,
        &fx,
        request(2, "alerts.tail", r#"{"since":"x1"}"#).as_bytes(),
    );
    assert_eq!(error_code(&read_line(&mut rb)), ErrorCode::InvalidRequest);
    assert!(matches!(b.mode, Mode::Requests));

    // Every read place taken: `busy`, nothing attached.
    let waiting = occupy_reads(&fx);
    let (mut c, wc, mut rc) = pair_with_writer(Access::ReadOnly);
    serve_input(&mut c, &wc, &fx, request(3, "alerts.tail", "{}").as_bytes());
    assert_eq!(error_code(&read_line(&mut rc)), ErrorCode::Busy);
    drop(waiting);
    drain_reads(&fx);
    assert_eq!(fx.hub.alert_subscribers(), 1);

    // Gone before its subscriber was taken: the subscriber is detached
    // with the answer nobody reads. Requests are served in order, so it
    // was attached and dropped before the list below is answered.
    let (mut d, _wd, _rd) = pair_with_writer(Access::ReadOnly);
    start_only(&mut d, &fx, &request(4, "alerts.tail", "{}"));
    drop(d);
    listed(&fx);
    assert_eq!(fx.hub.alert_subscribers(), 1);
}

/// `alerts.tail` with `body`, refused: the error line, with the
/// connection back to requests.
fn tail_refused(fx: &Fixture, body: &str) -> ResponseLine {
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_until_answered(&mut c, &w, fx, request(6, "alerts.tail", body).as_bytes());
    let line = read_line(&mut r);
    assert_eq!(line.id, Some(RequestId::new(6)));
    line
}

/// `alerts.tail` with `body`, accepted: its boundary and the client.
fn tail_live(fx: &Fixture, body: &str) -> (Cursor, Client, BufReader<UnixStream>) {
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_input(&mut c, &w, fx, request(7, "alerts.tail", body).as_bytes());
    serve_until_live(&mut c, fx);
    (boundary_of(&read_line(&mut r)), c, r)
}

fn since_body(seq: u64) -> String {
    format!(r#"{{"since":"c{seq}"}}"#)
}

fn assert_future_cursor(line: &ResponseLine) {
    let Response::Error(body) = &line.response else {
        panic!("not refused: {line:?}");
    };
    assert_eq!(body.code, ErrorCode::InvalidRequest);
    assert_eq!(body.message.as_str(), Some(FUTURE_CURSOR));
}

#[test]
fn the_future_cursor_message_is_one_plain_sentence() {
    let message = concat!(
        "the cursor is past the last change of this alert store (from another store, ",
        "or one reset since): list the alerts from the start with alerts.list and tail ",
        "from a cursor it returns; do not retry this cursor",
    );
    assert_eq!(FUTURE_CURSOR, message);
}

#[test]
fn a_since_past_the_boundary_is_refused_on_an_empty_store() {
    let (fx, _) = Fixture::with_store("tail-future-empty", 0);
    let (_, end) = listed(&fx);
    let last = change_seq(&end).unwrap().get();
    assert_future_cursor(&tail_refused(&fx, &since_body(last + 1)));
    assert_future_cursor(&tail_refused(&fx, &since_body(u64::MAX)));
    assert_eq!(fx.hub.alert_subscribers(), 0, "detached");
    assert_eq!(fx.counters.invalid.load(Ordering::Relaxed), 2);
    // Every read place is free again.
    let waiting = occupy_reads(&fx);
    drop(waiting);
    drain_reads(&fx);
    // Equal to the boundary: valid, nothing to replay.
    let (boundary, _c, _r) = tail_live(&fx, &since_body(last));
    assert_eq!(boundary, end);
    assert_eq!(fx.hub.alert_subscribers(), 1);
}

#[test]
fn the_boundary_moves_with_activity_and_gaps_are_positions() {
    // The last change is an incident's: a gap among the alerts' positions.
    let (fx, keys) = Fixture::with_store_and("tail-future-gap", 2, |store, keys| {
        let incident = IncidentRecord {
            id: keys[0],
            severity: Severity::Medium,
            first_seen: WallTime::from_unix_nanos(1),
            last_seen: WallTime::from_unix_nanos(2),
            root: None,
            session: None,
            closed: None,
        };
        store.record_incident(&incident, Some(keys[0])).unwrap();
    });
    let (alerts, end) = listed(&fx);
    let last = change_seq(&end).unwrap();
    assert!(
        alerts.iter().all(|item| seq_of(item) < last),
        "a gap at the end"
    );
    let (boundary, gap_tail, _r) = tail_live(&fx, &since_body(last.get()));
    assert_eq!(boundary, end, "since at the gap equals the boundary");
    drop(gap_tail);
    let ahead = last.get() + 1;
    assert_future_cursor(&tail_refused(&fx, &since_body(ahead)));

    // Later activity reaches the cursor: then it is valid.
    acknowledge(&fx, keys[1]);
    let (boundary, mut c, mut r) = tail_live(&fx, &since_body(ahead));
    assert_eq!(change_seq(&boundary).unwrap().get(), ahead);
    // Nothing after it yet: the next line is live.
    acknowledge(&fx, keys[0]);
    fx.assert_stream_ages(&[]);
    for _ in 0..4 {
        c.service(PollFlags::empty(), &fx.ctx(), Instant::now());
    }
    let line = read_line(&mut r);
    assert_eq!(alert_of(&line).alert.key(), keys[0]);
    assert!(seq_of(alert_of(&line)).get() > ahead);
    fx.assert_stream_ages(&["alert_stream"]);
}

#[test]
fn a_replay_longer_than_the_slow_interval_does_not_end_a_live_tail() {
    let (mut fx, keys) = Fixture::with_store("tail-grace", 4);
    fx.limits.too_slow_after = Duration::from_secs(1);
    let slow = fx.limits.too_slow_after;
    assert!(
        slow * 2 < fx.limits.store_timeout,
        "the replay fits the store deadline"
    );
    let (before, end) = listed(&fx);
    // A buffer for two alert lines but not two acknowledged ones.
    let base = ResponseLine {
        id: Some(RequestId::new(5)),
        response: Response::Alert(Box::new(before[0].clone())),
    }
    .encode()
    .unwrap()
    .len();
    fx.hub.set_limit(2 * base);
    let (mut c, _w, mut r) = pair_with_writer(Access::ReadOnly);
    start_only(&mut c, &fx, &request(5, "alerts.tail", r#"{"since":"c0"}"#));
    // Changed after the boundary, before the replay is written: the first
    // change is buffered, the second overflows the buffer now.
    acknowledge(&fx, keys[0]);
    acknowledge(&fx, keys[1]);
    assert_eq!(fx.hub.counters().alerts_lost.load(Ordering::Relaxed), 1);

    // The replay is written two slow intervals after the overflow, which
    // is behind now (injected time), with only the alert steps running:
    // nothing is pulled from the buffer.
    let live = Instant::now() + slow * 2;
    let deadline = Instant::now() + WAIT;
    while !matches!(c.mode, Mode::Subscribed(_)) {
        assert!(
            matches!(c.mode, Mode::Alerts(_)) && Instant::now() < deadline,
            "not live within {WAIT:?}"
        );
        c.step_alerts(&fx.ctx(), live);
        c.flush(live);
        thread::yield_now();
    }
    c.check(&fx.ctx(), live);
    assert!(
        matches!(c.mode, Mode::Subscribed(_)),
        "no too_slow at the handoff"
    );
    assert_eq!(c.deadline(&fx.hub, &fx.limits), Some(live + slow));

    // A client that keeps up gets the replay, the buffered change, then
    // the loss marker.
    c.service(PollFlags::empty(), &fx.ctx(), live);
    assert_eq!(boundary_of(&read_line(&mut r)), end);
    for key in &keys[2..] {
        assert_eq!(alert_of(&read_line(&mut r)).alert.key(), *key);
    }
    let buffered = read_line(&mut r);
    assert_eq!(alert_of(&buffered).alert.key(), keys[0]);
    assert!(seq_of(alert_of(&buffered)) > change_seq(&end).unwrap());
    let Response::Lost(lost) = read_line(&mut r).response else {
        panic!("no loss marker after the buffered change");
    };
    assert_eq!(lost.count, 1);
    assert_eq!(c.deadline(&fx.hub, &fx.limits), None, "nothing overflows");

    // A stalled peer: a new overflow ends it after the live grace, not
    // before.
    acknowledge(&fx, keys[2]);
    acknowledge(&fx, keys[3]);
    assert_eq!(fx.hub.counters().alerts_lost.load(Ordering::Relaxed), 2);
    let Mode::Subscribed(sub) = &c.mode else {
        panic!("not live");
    };
    let due = fx.hub.overflowing_since(sub).unwrap().max(live) + slow;
    assert_eq!(c.deadline(&fx.hub, &fx.limits), Some(due));
    c.check(&fx.ctx(), due - Duration::from_millis(1));
    assert!(matches!(c.mode, Mode::Subscribed(_)));
    c.check(&fx.ctx(), due);
    c.flush(due);
    assert_eq!(end_of(&read_line(&mut r)).reason, EndReason::TooSlow);
    assert_eq!(fx.counters.too_slow.load(Ordering::Relaxed), 1);
    assert_eq!(fx.hub.alert_subscribers(), 0);
}

#[test]
fn an_alert_service_without_a_hub_makes_tails_unavailable() {
    let (mut fx, _) = Fixture::with_store("tail-no-hub", 1);
    let service = fx._service.as_ref().unwrap();
    fx.alerts = Some(service.client(None));
    let line = tail_refused(&fx, "{}");
    let Response::Error(body) = &line.response else {
        panic!("{line:?}");
    };
    assert_eq!(body.code, ErrorCode::Unavailable);
    assert_eq!(body.message.as_str(), Some(FEED_UNAVAILABLE));
    assert_eq!(fx.hub.alert_subscribers(), 0);
}

#[test]
fn lost_scan_clients_release_only_their_own_outstanding_ticket() {
    let mut fx = Fixture::new();
    let (scanner, thread) = Scanner::start(
        Arc::clone(&fx.status.config),
        Arc::clone(&fx.hub),
        fx.status.boot_id,
        Default::default(),
        None,
    )
    .unwrap();
    fx.status.scanner = Some(Arc::clone(&scanner));
    let temp = TempDir::new("scan-abandon");
    let missing = temp.path().join("missing");
    let path = PathText::from(missing.to_str().unwrap());
    let ready = |client: &mut Client| {
        client.start_scan(RequestId::new(1), &path, &fx.ctx(), Instant::now());
        let Mode::Scan(op) = &client.mode else {
            panic!("scan not admitted");
        };
        let mut fds = [PollFd::new(fx.hub.waker(), PollFlags::IN)];
        assert_eq!(poll(&mut fds, Some(&timespec(WAIT))).unwrap(), 1);
        fx.hub.waker().reset();
        op.pending.as_ref().unwrap().1
    };

    let (mut gone, w, r) = pair_with_writer(Access::Full);
    let first = ready(&mut gone);
    drop((w, r));
    gone.service(PollFlags::HUP, &fx.ctx(), Instant::now());
    assert!(gone.done);
    gone.release(&fx.hub);
    assert!(scanner.take(first).is_none());

    let (mut closing, _w, _r) = pair_with_writer(Access::Full);
    let second = ready(&mut closing);
    closing.shut_down(&fx.hub, Instant::now());
    assert!(scanner.take(second).is_none());

    let (mut waiting, _w, mut r) = pair_with_writer(Access::Full);
    let third = ready(&mut waiting);
    assert_ne!(second, third);
    assert!(scanner.request(missing).is_none(), "answer still owed");
    // A stale timeout must not discard a later client's waiting answer.
    let (mut late, _w, mut late_reader) = pair_with_writer(Access::Full);
    let now = Instant::now();
    late.mode = Mode::Scan(Box::new(ScanOp {
        id: RequestId::new(2),
        pending: Some((Arc::clone(&scanner), second)),
        until: now,
        report: None,
    }));
    late.step_scan(&fx.ctx(), now);
    late.flush(now);
    assert_eq!(error_code(&read_line(&mut late_reader)), ErrorCode::Busy);
    waiting.step_scan(&fx.ctx(), now);
    waiting.flush(now);
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::NotFound);
    assert!(thread.shutdown(Instant::now() + WAIT));
}

#[test]
fn scans_need_root_a_whole_absolute_path_and_stream_their_lines() {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    use sha2::Digest;
    use syte_common::{Config, Sha256};
    use syte_trusted_files::config_file::Origin;

    use crate::control::scan::{ScanBounds, Scanner};

    let mut fx = Fixture::new();
    let input = |path: &str| {
        let request = Request::Scan(syte_common::ScanParams {
            path: PathText::from(path),
        });
        RequestLine {
            id: RequestId::new(1),
            request,
        }
        .encode()
        .unwrap()
    };
    let (mut c, w, mut r) = pair_with_writer(Access::ReadOnly);
    serve_input(&mut c, &w, &fx, &input("/"));
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::PermissionDenied);
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    serve_input(&mut c, &w, &fx, &input("/"));
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::Unavailable);

    // A real SHA-256 list can rule out both files below and match the third.
    let content = TempDir::new("scan-content");
    let local = content.path().join("local");
    fs::create_dir(&local).unwrap();
    fs::set_permissions(&local, Permissions::from_mode(0o755)).unwrap();
    let list = local.join("scan.ioc.txt");
    let fixture = b"generated scan fixture";
    let digest = Sha256::from_bytes(sha2::Sha256::digest(fixture).into());
    fs::write(
        &list,
        format!(
            "#ioc-list 1\n#type: sha256\n#id: local-scan\n#source: in-house\n\
             #license: MIT OR Apache-2.0\n{digest} Fixture\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&list, Permissions::from_mode(0o644)).unwrap();
    let config = Config::from_toml_str(&format!(
        "[rules]\nlocal_dir = {local:?}\npackaged_dir = {:?}\n",
        content.path().join("pack")
    ))
    .unwrap();
    let rules = crate::rules::load(&config, None, &content.path().join("passwd")).unwrap();
    assert!(rules.ioc().lookup_sha256(&digest).is_some());
    fx.status.config = Arc::new(ConfigState::new(config, Origin::File, rules));
    let (scanner, thread) = Scanner::start(
        Arc::clone(&fx.status.config),
        Arc::clone(&fx.hub),
        fx.status.boot_id,
        ScanBounds::default(),
        None,
    )
    .unwrap();
    assert_eq!(scanner.status_snapshot(), (None, None));
    fx.status.scanner = Some(Arc::clone(&scanner));
    for bad in ["relative", "/a\0b"] {
        serve_input(&mut c, &w, &fx, &input(bad));
        assert_eq!(
            error_code(&read_line(&mut r)),
            ErrorCode::InvalidRequest,
            "{bad}"
        );
    }
    let body = format!(
        r#"{{"path":{{"str":"/{}","truncated":true}}}}"#,
        "x".repeat(10)
    );
    serve_input(&mut c, &w, &fx, request(2, "scan", &body).as_bytes());
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::InvalidRequest);
    let missing = TempDir::new("scan-server");
    let gone = missing.path().join("gone");
    serve_until_answered(&mut c, &w, &fx, &input(gone.to_str().unwrap()));
    assert_eq!(error_code(&read_line(&mut r)), ErrorCode::NotFound);

    for name in ["b", "a"] {
        std::fs::write(missing.path().join(name), name).unwrap();
    }
    let root = missing.path().to_str().unwrap().to_owned();
    serve_until_answered(&mut c, &w, &fx, &input(&root));
    for name in ["a", "b"] {
        let line = read_line(&mut r);
        let Response::ScanFile(file) = line.response else {
            panic!("{line:?}");
        };
        assert_eq!(file.path.to_string(), format!("{root}/{name}"));
        assert_eq!(file.outcome.as_str(), "clean");
        assert!(file.sha256.is_some());
        assert_eq!(file.ioc_check.as_ref().unwrap().as_str(), "checked");
        assert_eq!(file.yara_check.as_ref().unwrap().as_str(), "unavailable");
    }
    let line = read_line(&mut r);
    let Response::Scan(summary) = line.response else {
        panic!("{line:?}");
    };
    assert_eq!((summary.files, summary.clean, summary.bytes), (2, 2, 2));
    assert_eq!(summary.stopped, None);
    assert_eq!(summary.complete, Some(true));
    assert_eq!(summary.findings_queued, Some(0));
    assert_eq!(summary.findings_dropped, Some(0));
    let (latest, success) = scanner.status_snapshot();
    assert_eq!(latest.as_ref(), Some(summary.as_ref()));
    assert_eq!(success.unwrap().0, summary.generation);
    assert_eq!(end_of(&read_line(&mut r)).reason, EndReason::Complete);

    // No alert consumer here: the matching result still reaches the client.
    let hit = missing.path().join("hit");
    fs::write(&hit, fixture).unwrap();
    serve_until_answered(&mut c, &w, &fx, &input(hit.to_str().unwrap()));
    let Response::ScanFile(file) = read_line(&mut r).response else {
        panic!("missing scan file");
    };
    assert_eq!(file.outcome.as_str(), "matched");
    assert_eq!(file.sha256, Some(digest));
    let Response::Scan(summary) = read_line(&mut r).response else {
        panic!("missing summary");
    };
    assert_eq!(summary.complete, Some(false));
    assert_eq!(summary.findings_queued, Some(0));
    assert_eq!(summary.findings_dropped, Some(1));
    assert_eq!(end_of(&read_line(&mut r)).reason, EndReason::Complete);
    let status = fx.status.status(&fx.hub, &fx.counters, 1);
    let coverage = status.coverage.unwrap();
    assert_eq!(coverage.generation, summary.generation);
    assert_eq!(coverage.last_scan, Some(*summary));
    assert!(thread.shutdown(Instant::now() + WAIT));
}

fn mixed_scan_config(tmp: &TempDir, digest: syte_common::Sha256) -> Arc<ConfigState> {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    use sha2::Digest;
    use syte_common::{Config, Sha256};
    use syte_trusted_files::config_file::Origin;

    let pack = tmp.path().join("pack");
    for dir in [pack.clone(), pack.join("ioc"), pack.join("yara")] {
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
    }
    let list = format!(
        "#ioc-list 1\n#type: sha256\n#id: demo-hashes\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n{digest} Fixture\n"
    );
    let rule = r#"rule marker { strings: $a = "scan marker" condition: $a }"#;
    let mut manifest = String::from(
        "#pack-manifest 1\n#pack: default\n#version: 1\n#min_agent: 0.0.0\n\
         #created: 2026-12-13\n#format_ioc: 1\n#format_yara: 1\n\n",
    );
    for (name, text) in [
        ("ioc/demo-hashes.ioc.txt", list.as_str()),
        ("yara/demo.yar", rule),
    ] {
        let hash = Sha256::from_bytes(sha2::Sha256::digest(text.as_bytes()).into());
        manifest.push_str(&format!("{hash} {} {name}\n", text.len()));
        fs::write(pack.join(name), text).unwrap();
        fs::set_permissions(pack.join(name), Permissions::from_mode(0o600)).unwrap();
    }
    let path = pack.join("pack.manifest");
    fs::write(&path, manifest).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    let config = Config::from_toml_str(&format!(
        "[rules]\npackaged_dir = {pack:?}\nlocal_dir = {:?}\n",
        tmp.path().join("local")
    ))
    .unwrap();
    let rules = crate::rules::load(&config, None, &tmp.path().join("passwd")).unwrap();
    Arc::new(ConfigState::new(config, Origin::File, rules))
}

#[test]
fn scan_clients_keep_both_matches_with_one_free_inbox_slot_or_none() {
    use std::fs;

    use sha2::Digest;
    use syte_common::{ScanParams, Sha256};
    use syte_engine::ioc::open_regular;

    use crate::control::scan::{Finding, INBOX_MAX, Inbox, Matched, ScanAlerts};

    let tmp = TempDir::new("scan-pressure");
    let bytes = b"generated scan marker\n";
    let digest = Sha256::from_bytes(sha2::Sha256::digest(bytes).into());
    let mut fx = Fixture::new();
    fx.status.config = mixed_scan_config(&tmp, digest);
    let inbox = Arc::new(Inbox::default());
    let (service, path) = AlertService::start(&tmp.path().join("state"), alerts::KEEP_ALL).unwrap();
    fx.alerts = Some(service.client(Some(Arc::clone(&fx.hub))));
    fx.status.alerts = Some(service.stats());
    // Register the same inbox for delivery accounting, but do not run the consumer.
    let (consumer, _) = alerts::LiveRules::new(
        Arc::clone(&fx.status.config),
        Some(path),
        Arc::clone(&inbox),
    );
    let prior = tmp.path().join("prior.txt");
    fs::write(&prior, bytes).unwrap();
    let file_id = open_regular(&prior).unwrap().identity().file_id();
    let rules = fx.status.config.rules();
    let at = alerts::health_clock();
    for _ in 0..INBOX_MAX - 1 {
        assert!(inbox.push(Finding {
            path: PathText::from(prior.to_str().unwrap()),
            file_id,
            digest,
            matched: Matched::Ioc(Arc::clone(rules.ioc())),
            at,
        }));
    }
    let (scanner, thread) = Scanner::start(
        Arc::clone(&fx.status.config),
        Arc::clone(&fx.hub),
        fx.status.boot_id,
        Default::default(),
        Some(ScanAlerts {
            inbox: Arc::clone(&inbox),
            wake: Box::new(|| {}),
        }),
    )
    .unwrap();
    fx.status.scanner = Some(scanner);
    let (mut c, w, mut r) = pair_with_writer(Access::Full);
    let mut scan = |name: &str, queued: u32, dropped: u32, losses: u64| {
        let target = tmp.path().join(name);
        fs::write(&target, bytes).unwrap();
        let path = PathText::from(target.to_str().unwrap());
        let input = RequestLine {
            id: RequestId::new(1),
            request: Request::Scan(ScanParams { path: path.clone() }),
        }
        .encode()
        .unwrap();
        serve_until_answered(&mut c, &w, &fx, &input);
        let Response::ScanFile(file) = read_line(&mut r).response else {
            panic!("missing scan file");
        };
        assert_eq!(file.path, path);
        assert_eq!(file.outcome.as_str(), "matched");
        assert_eq!(file.sha256, Some(digest));
        assert_eq!(file.ioc_check.as_ref().unwrap().as_str(), "checked");
        assert_eq!(file.yara_check.as_ref().unwrap().as_str(), "checked");
        assert!(!file.matches.is_truncated());
        assert_eq!(
            file.matches.items(),
            [
                NameText::from("ioc:demo-hashes"),
                NameText::from("yara:demo:marker"),
            ]
        );
        let Response::Scan(summary) = read_line(&mut r).response else {
            panic!("missing scan summary");
        };
        assert_eq!(end_of(&read_line(&mut r)).reason, EndReason::Complete);
        assert_eq!((summary.ioc_hashes, summary.yara_rules), (1, 1));
        assert_eq!((summary.files, summary.matched, summary.clean), (1, 1, 0));
        assert_eq!((summary.skipped, summary.timed_out), (0, 0));
        assert_eq!(summary.stopped, None);
        assert_eq!(summary.findings_queued, Some(queued));
        assert_eq!(summary.findings_dropped, Some(dropped));
        assert_eq!(summary.complete, Some(dropped == 0));
        assert_eq!(inbox.dropped(), losses);

        serve_until_answered(&mut c, &w, &fx, request(2, "status", "{}").as_bytes());
        let Response::Status(status) = read_line(&mut r).response else {
            panic!("missing status");
        };
        let coverage = status.coverage.unwrap();
        assert_eq!(coverage.generation, summary.generation);
        assert_eq!(coverage.last_scan, Some(*summary));
        let last = coverage
            .checks
            .items()
            .iter()
            .find(|c| c.name.as_str() == "last_scan")
            .unwrap();
        let expected = if dropped == 0 {
            ("live", "checks_complete")
        } else {
            ("degraded", "finding_dropped")
        };
        assert_eq!((last.state.as_str(), last.reason.as_str()), expected);
        assert_eq!(last.last_success_age_s.is_some(), dropped == 0);
        let delivery = coverage.delivery.unwrap();
        assert_eq!((delivery.losses, delivery.episodes), (losses, 1));
        assert!(delivery.degraded);
        assert_eq!(delivery.last_write_age_s, None);
        assert!(listed(&fx).0.is_empty(), "queued is not stored");
        path
    };

    let first = scan("one.sh", 1, 1, 1);
    scan("full.sh", 0, 2, 3);
    let mut pending = inbox.drain();
    assert_eq!(pending.len(), INBOX_MAX);
    let accepted = pending.pop_back().unwrap();
    assert_eq!(accepted.path, first);
    assert!(matches!(accepted.matched, Matched::Ioc(_)));
    assert!(pending.iter().all(|older| older.file_id == file_id));

    let recovered = scan("recovered.sh", 2, 0, 3);
    let ready = inbox.drain();
    assert_eq!(ready.len(), 2);
    assert!(ready.iter().all(|finding| finding.path == recovered));
    assert!(matches!(&ready[0].matched, Matched::Ioc(_)));
    assert!(matches!(&ready[1].matched, Matched::Yara(hit) if hit.rule() == "marker"));

    let deadline = Instant::now() + WAIT;
    assert!(thread.shutdown(deadline));
    assert!(fx._pipeline.shutdown(deadline).is_clean());
    drop(consumer);
    drop(fx.alerts);
    assert!(service.shutdown(deadline));
}
