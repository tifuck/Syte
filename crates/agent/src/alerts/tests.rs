use std::fs::{self, Permissions};
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;

use syte_common::{
    Argv, BootId, Config, Decoded, EventId, EventPayload, EventStamper, Exec, HostId, NameText,
    Priority, ProcessKey, ProcessRef, ProcessSnapshot, Response, ResponseLine, Severity, UserId,
};
use syte_engine::alert::build_agent_alert;
use syte_store::AlertQuery;
use syte_trusted_files::config_file::Origin;

use super::*;
use crate::control::tap::Item;
use crate::daemon::live_consumer;
use crate::queue::Queue;
use crate::stage::ConsumerStage;
use crate::stage::lineage::Lineage;
use crate::test_support::{self, TempDir, WAIT};

mod delivery;
mod exec_ioc;
mod first_seen;
mod manual;
mod network;
#[cfg(feature = "preexec-lab")]
mod preexec;
mod sequences;

const BOOT: BootId = BootId::from_bytes([7; 16]);
const HOST: HostId = HostId::from_bytes([9; 16]);
const SEC: u64 = 1_000_000_000;

fn mono(secs: u64) -> MonoTime {
    MonoTime::from_nanos(secs * SEC)
}

fn wall(secs: u64) -> WallTime {
    WallTime::from_unix_nanos(1_765_584_000 * SEC + secs * SEC)
}

fn at(secs: u64) -> impl FnOnce() -> (MonoTime, WallTime) {
    move || (mono(secs), wall(secs))
}

fn stamper() -> EventStamper {
    EventStamper::new(BOOT, HOST)
}

fn key(id: u64) -> EventKey {
    EventKey {
        boot_id: BOOT,
        event_id: EventId::new(id),
    }
}

fn counter(stats: &AlertStats, name: &str) -> u64 {
    stats
        .counters()
        .into_iter()
        .find(|c| c.name.as_str() == name)
        .unwrap_or_else(|| panic!("no counter {name}"))
        .value
}

fn operator() -> User {
    User {
        id: Some(UserId::from_uid(0)),
        name: Some(NameText::from("admin")),
    }
}

fn count_of(alert: &StoredAlert) -> u32 {
    alert.alert().unwrap().count.get()
}

fn rule_of(alert: &StoredAlert) -> Vec<u8> {
    alert.alert().unwrap().rule_id.as_bytes().to_vec()
}

/// Store limits that keep the tests' alerts, whose times are fixed.
fn limits() -> Retention {
    KEEP_ALL
}

/// The first page of every alert.
fn list_all() -> ClientRequest {
    ClientRequest::List {
        after: None,
        acknowledged: None,
        limit: CLIENT_PAGE_MAX,
    }
}

fn answer(pending: &Pending) -> ClientAnswer {
    pending
        .wait(WAIT)
        .unwrap_or_else(|| panic!("no answer within {WAIT:?}"))
        .unwrap()
}

/// A started service over a fresh store in a temporary state directory.
struct Fixture {
    tmp: TempDir,
    state: PathBuf,
    service: AlertService,
    path: AlertPath,
    flags: HealthFlags,
    stamper: EventStamper,
}

impl Fixture {
    fn new(label: &str) -> Self {
        Self::start(TempDir::new(label))
    }

    fn start(tmp: TempDir) -> Self {
        let state = tmp.path().join("state");
        let (service, path) = AlertService::start(&state, limits()).unwrap();
        Self {
            tmp,
            state,
            service,
            path,
            flags: HealthFlags::default(),
            stamper: stamper(),
        }
    }

    /// Flags `kind` and polls at `secs`.
    fn health_at(&mut self, kind: AgentAlert, secs: u64) {
        self.flags.raise(kind);
        self.poll(secs);
    }

    fn poll(&mut self, secs: u64) {
        let stamper = &mut self.stamper;
        self.path
            .poll_health(&self.flags, at(secs), |e| stamper.stamp(e));
    }

    fn client(&self) -> AlertClient {
        self.service.client(None)
    }

    fn stats(&self) -> AlertStats {
        self.service.stats()
    }

    /// Every stored alert (one page holds all in these tests), newest
    /// first. Requests are served in order, so every write submitted
    /// before is done when this returns.
    fn alerts(&self) -> Vec<StoredAlert> {
        let pending = self.client().request(list_all()).unwrap();
        let ClientAnswer::List(Ok(page)) = answer(&pending) else {
            panic!("list answer");
        };
        assert!(page.exhausted);
        let mut alerts: Vec<StoredAlert> = page.alerts.into_iter().map(|l| l.alert).collect();
        alerts.sort_by_key(|a| std::cmp::Reverse(a.seq));
        alerts
    }

    fn shutdown(self) -> (TempDir, PathBuf) {
        assert!(self.service.shutdown(Instant::now() + WAIT));
        (self.tmp, self.state)
    }
}

fn reopened(state: &Path) -> Vec<StoredAlert> {
    Store::open(state)
        .unwrap()
        .list_alerts(&AlertQuery::default())
        .unwrap()
}

// The checkout itself can be group-writable. Load the unmodified pack
// through the daemon reader from a private tree, including a private passwd.
fn live_config(tmp: &TempDir, local: &str) -> Arc<ConfigState> {
    let root = tmp.path();
    let pack = root.join("pack");
    let overrides = root.join("rules.d");
    for dir in [
        pack.clone(),
        pack.join("behavior"),
        pack.join("behavior/command-and-control"),
        pack.join("behavior/execution"),
        pack.join("behavior/persistence"),
        pack.join("fim"),
        pack.join("ioc"),
        pack.join("yara"),
        overrides.clone(),
    ] {
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
    }
    let put = |path: &Path, bytes: &[u8]| {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    };
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    for name in [
        "pack.manifest",
        "behavior/command-and-control/LNX-C2-0001.yaml",
        "behavior/command-and-control/LNX-C2-0002.yaml",
        "behavior/command-and-control/LNX-C2-0003.yaml",
        "behavior/execution/LNX-EXEC-0001.yaml",
        "behavior/execution/LNX-EXEC-0004.yaml",
        "behavior/execution/LNX-EXEC-0008.yaml",
        "behavior/execution/LNX-EXEC-0009.yaml",
        "behavior/persistence/LNX-PERSIST-0001.yaml",
        "behavior/persistence/LNX-PERSIST-0002.yaml",
        "behavior/persistence/LNX-PERSIST-0003.yaml",
        "behavior/persistence/LNX-PERSIST-0005.yaml",
        "behavior/persistence/LNX-PERSIST-0006.yaml",
        "behavior/persistence/LNX-PERSIST-0007.yaml",
        "fim/sensitive.yaml",
        "fim/system.yaml",
        "ioc/eset-linux.ioc.txt",
        "yara/eset-linux.yar",
        "yara/reversinglabs-linux.yar",
        "yara/syte-test.yar",
    ] {
        put(&pack.join(name), &fs::read(repository.join(name)).unwrap());
    }
    if !local.is_empty() {
        put(&overrides.join("test.rules.yaml"), local.as_bytes());
    }
    let passwd = root.join("passwd");
    put(&passwd, b"root:x:0:0::/root:/bin/sh\n");
    let config = Config::from_toml_str(&format!(
        "[rules]\npackaged_dir = {pack:?}\nlocal_dir = {overrides:?}\n"
    ))
    .unwrap();
    let rules = crate::rules::load(&config, None, &passwd).unwrap();
    assert_eq!(rules.pack().unwrap().version(), 12);
    assert_eq!(
        rules
            .set()
            .rules()
            .iter()
            .filter(|rule| rule.source() == syte_engine::rules::Source::PackagedPack)
            .count(),
        13
    );
    assert_eq!(rules.local_skipped(), 0);
    Arc::new(ConfigState::new(config, Origin::File, rules))
}

const SCRIPT: &str = "/dev/shm/job.01234567/input.sh";

fn bash(pid: u32, parent: Option<ProcessKey>, arg: &str) -> SensorEvent {
    let snapshot = ProcessSnapshot {
        parent,
        exe: Some("/usr/bin/bash".into()),
        ..ProcessSnapshot::default()
    };
    SensorEvent {
        ts_mono_ns: mono(pid.into()),
        ts_wall: wall(pid.into()),
        proc: Some(ProcessRef::with_snapshot(
            ProcessKey::new(pid, 1),
            Arc::new(snapshot),
        )),
        payload: EventPayload::ProcessExec(Exec {
            argv: Argv::from_args(["/usr/bin/bash", arg]),
            requested_path: None,
            cwd: None,
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        }),
    }
}

fn run_live(
    fx: Fixture,
    hub: &Arc<Hub>,
    state: &Arc<ConfigState>,
    events: &[SensorEvent],
) -> (TempDir, AlertService) {
    let queue = Arc::new(Queue::new(events.len(), 1));
    for event in events {
        queue.try_send(0, event.clone()).unwrap();
    }
    queue.close();
    let (consumer, local) = live_consumer(
        Some(fx.path),
        hub,
        Lineage::new(None),
        state,
        Arc::default(),
    );
    assert!(local.is_none());
    let stage = ConsumerStage::start(
        &queue,
        fx.stamper,
        consumer,
        Box::new(|| panic!("consumer failed")),
    )
    .unwrap();
    let stats = stage.stats();
    assert!(stage.join(Instant::now() + WAIT));
    assert!(!stats.failed());
    assert_eq!(queue.snapshot().consumed, events.len() as u64);
    (fx.tmp, fx.service)
}

#[test]
fn live_packaged_match_cites_the_tapped_event_and_its_observed_parent() {
    let fx = Fixture::new("live-match");
    let config = live_config(&fx.tmp, "");
    let hub = feed_hub(1 << 20);
    let events = hub.subscribe(RequestId::new(1), None);
    let client = fx.service.client(Some(Arc::clone(&hub)));
    let feed = subscribe(&client, 2);
    let parent = ProcessKey::new(41, 1);
    let negative = bash(41, None, "/dev/shm/job.01234567/input.sh.txt");
    let trigger = bash(42, Some(parent), SCRIPT);
    let mut ids = stamper();
    let first = ids.stamp(negative.clone()).unwrap();
    let cited = ids.stamp(trigger.clone()).unwrap();
    let (_tmp, service) = run_live(fx, &hub, &config, &[negative, trigger]);
    assert_eq!(
        hub.take_all(&events),
        [first, cited.clone()].map(|event| Item::Event(SharedBody::event(&event).unwrap()))
    );
    let pending = client.request(ClientRequest::Get(key(2))).unwrap();
    let ClientAnswer::Get(Ok(Some(detail))) = answer(&pending) else {
        panic!("missing live alert")
    };
    let event = &detail.alert.event;
    assert_eq!(event.key(), key(2));
    assert_eq!(event.host_id, HOST);
    assert_eq!((event.ts_mono_ns, event.ts_wall), (mono(42), wall(42)));
    assert_eq!(detail.events, [cited]);
    let alert = event.alert().unwrap();
    assert_eq!(alert.rule_id.as_str(), Some("LNX-EXEC-0004"));
    assert_eq!(alert.severity, Severity::Low);
    assert_eq!(alert.evidence.events.items(), [key(1)]);
    let chain = alert.evidence.processes.items();
    assert_eq!(chain.len(), 2);
    assert_eq!(
        (chain[0].key, chain[1].key),
        (parent, ProcessKey::new(42, 1))
    );
    assert_eq!(fed(&hub, &feed).unwrap().alert, *event);
    assert!(fed(&hub, &feed).is_none());
    let stats = service.stats();
    assert_eq!(counter(&stats, "alerts.raised"), 1);
    assert_eq!(counter(&stats, "alerts.stored"), 1);
    assert_eq!(counter(&stats, "alerts.incidents_opened"), 1);
    assert_eq!(config.rule_health().evaluations_exhausted, 0);
    assert!(service.shutdown(Instant::now() + WAIT));
}

#[test]
fn live_matches_share_the_citation_even_when_the_event_tap_loses_it() {
    let fx = Fixture::new("live-shared");
    let config = live_config(&fx.tmp, &exhaustion_rules());
    let hub = feed_hub(1);
    let tap = hub.subscribe(RequestId::new(1), None);
    let trigger = bash(42, None, SCRIPT);
    let cited = stamper().stamp(trigger.clone()).unwrap();
    let (tmp, service) = run_live(fx, &hub, &config, &[trigger]);
    assert_eq!(hub.take_all(&tap), [Item::Lost(1)]);
    assert!(service.shutdown(Instant::now() + WAIT));

    let store = Store::open(&tmp.path().join("state")).unwrap();
    let mut rules = Vec::new();
    for id in [1, 2] {
        let detail = store.get_alert(key(id)).unwrap().unwrap();
        rules.push(rule_of(&detail.alert));
        assert_eq!(
            detail.alert.alert().unwrap().evidence.events.items(),
            [key(0)]
        );
        assert_eq!(detail.events.as_slice(), std::slice::from_ref(&cited));
    }
    rules.sort();
    assert_eq!(rules, [b"LNX-EXEC-0004".as_slice(), b"LOCAL-FIRST"]);
}

#[test]
fn live_refusal_forgets_the_key_and_the_next_match_stores_its_own_trigger() {
    let tmp = TempDir::new("live-refusal");
    let config = live_config(&tmp, "");
    let shared = Arc::new(Shared::default());
    let (mut worker, forgotten) = worker_with(&tmp, Arc::clone(&shared));
    // Leave the only slot occupied until after the second match.
    let (requests, receiver) = mpsc::sync_channel(1);
    let path = AlertPath::new(requests, forgotten, Arc::clone(&shared));
    let stats = AlertStats { shared };
    let (mut consumer, _) = live_consumer(
        Some(path),
        &feed_hub(1),
        Lineage::new(None),
        &config,
        Arc::default(),
    );
    let mut ids = stamper();
    let flags = HealthFlags::default();
    let mut send = |pid| {
        let event = ids.stamp(bash(pid, None, SCRIPT)).unwrap();
        consumer.consume_stamped(event, None, &flags, &mut ids);
    };
    send(41);
    send(42);
    assert_eq!(counter(&stats, "alerts.store_refused"), 1);
    worker.run(receiver.try_recv().unwrap());
    send(42);
    worker.run(receiver.try_recv().unwrap());
    assert_eq!(counter(&stats, "alerts.stored"), 2);
    assert_eq!(counter(&stats, "alerts.merged"), 0);
    assert!(worker.store.get_alert(key(3)).unwrap().is_none());
    let retry = worker.store.get_alert(key(5)).unwrap().unwrap();
    assert_eq!(retry.events[0].key(), key(4));
    assert_eq!(count_of(&retry.alert), 1);
}

#[test]
fn live_evidence_suppression_precedes_both_a_raise_and_a_repeat() {
    use syte_common::{Credentials, GroupId};

    let tmp = TempDir::new("live-suppression");
    let state = tmp.path().join("state");
    allow(&mut Store::open(&state).unwrap(), "user", b"1001", None);
    let fx = Fixture::start(tmp);
    let config = live_config(&fx.tmp, "");
    let hub = feed_hub(1 << 20);
    let feed = subscribe(&fx.service.client(Some(Arc::clone(&hub))), 1);
    // The real uid changes, but rule, process key and executable do not.
    let exec = |secs, id| {
        let mut event = bash(42, None, SCRIPT);
        (event.ts_mono_ns, event.ts_wall) = at(secs)();
        let snapshot = event.proc.as_mut().unwrap().snapshot.as_mut().unwrap();
        let uid = UserId::from_uid(id);
        let gid = GroupId::from_gid(id);
        Arc::make_mut(snapshot).creds = Some(Credentials {
            uid,
            euid: uid,
            suid: uid,
            fsuid: uid,
            gid,
            egid: gid,
            sgid: gid,
            fsgid: gid,
        });
        event
    };
    let events = [exec(1, 1001), exec(2, 1002), exec(3, 1001)];
    let (_tmp, service) = run_live(fx, &hub, &config, &events);
    let stats = service.stats();
    assert!(service.shutdown(Instant::now() + WAIT));
    assert_eq!(counter(&stats, "alerts.suppressed"), 2);
    assert_eq!(counter(&stats, "alerts.raised"), 1);
    assert_eq!(counter(&stats, "alerts.merged"), 0);
    assert_eq!(counter(&stats, "alerts.updated"), 0);
    let stored = reopened(&state);
    assert_eq!(stored.len(), 1);
    assert_eq!(count_of(&stored[0]), 1);
    assert_eq!(stored[0].last_seen, wall(2));
    let evidence = &stored[0].alert().unwrap().evidence;
    assert_eq!(evidence.events.items(), [key(1)]);
    assert_eq!(
        evidence.user.as_ref().unwrap().id,
        Some(UserId::from_uid(1002))
    );
    assert_eq!(fed(&hub, &feed).unwrap().alert, stored[0].event);
    assert!(fed(&hub, &feed).is_none());
}

#[test]
fn live_evidence_repeats_keep_the_first_trigger_and_separate_process_lifetimes() {
    let fx = Fixture::new("live-repeats");
    let config = live_config(&fx.tmp, "");
    let hub = feed_hub(1 << 20);
    let feed = subscribe(&fx.service.client(Some(Arc::clone(&hub))), 1);
    let first = bash(42, None, SCRIPT);
    let cited = stamper().stamp(first.clone()).unwrap();
    let mut repeat = bash(42, None, "/dev/shm/job.01234567/second.sh");
    (repeat.ts_mono_ns, repeat.ts_wall) = at(43)();
    let mut reused = bash(42, None, SCRIPT);
    reused.proc.as_mut().unwrap().key = ProcessKey::new(42, 44 * SEC);
    (reused.ts_mono_ns, reused.ts_wall) = at(44)();
    let events = [first, repeat, reused, bash(45, None, SCRIPT)];
    let (tmp, service) = run_live(fx, &hub, &config, &events);
    let stats = service.stats();
    assert!(service.shutdown(Instant::now() + WAIT));
    assert_eq!(counter(&stats, "alerts.raised"), 3);
    assert_eq!(counter(&stats, "alerts.merged"), 1);
    assert_eq!(counter(&stats, "alerts.updated"), 1);
    let store = Store::open(&tmp.path().join("state")).unwrap();
    assert_eq!(store.list_alerts(&AlertQuery::default()).unwrap().len(), 3);
    let original = fed(&hub, &feed).unwrap();
    assert_eq!(original.alert.key(), key(1));
    assert_eq!(original.alert.alert().unwrap().count.get(), 1);
    let detail = store.get_alert(key(1)).unwrap().unwrap();
    assert_eq!(detail.events, [cited]);
    assert_eq!(count_of(&detail.alert), 2);
    assert_eq!(detail.alert.first_seen, wall(42));
    assert_eq!(detail.alert.last_seen, wall(43));
    let evidence = &detail.alert.alert().unwrap().evidence;
    assert_eq!(evidence.events.items(), [key(0)]);
    assert_eq!(evidence.first_seen, Some(wall(42)));
    assert_eq!(evidence.last_seen, Some(wall(43)));
    assert_eq!(
        evidence.files.items()[0].path.as_str(),
        Some("/usr/bin/bash")
    );
    let actor = &evidence.processes.items()[0];
    assert_eq!(actor.argv, Some(Argv::from_args(["/usr/bin/bash", SCRIPT])));
    assert_eq!(
        actor.snapshot,
        detail.events[0].proc.as_ref().unwrap().snapshot
    );
    for (id, process) in [
        (1, ProcessKey::new(42, 1)),
        (4, ProcessKey::new(42, 44 * SEC)),
        (6, ProcessKey::new(45, 1)),
    ] {
        let item = fed(&hub, &feed).unwrap();
        let stored = store.get_alert(key(id)).unwrap().unwrap().alert;
        assert_eq!(item.alert, stored.event);
        assert_eq!(position(&item), stored.changed.get());
        assert!(position(&item) > position(&original));
        assert_eq!(item.alert.proc.as_ref().unwrap().key, process);
        let alert = item.alert.alert().unwrap();
        assert_eq!(
            alert.evidence.dedupe.as_ref().unwrap().process,
            Some(process)
        );
        assert_eq!(alert.count.get(), if id == 1 { 2 } else { 1 });
    }
    assert!(fed(&hub, &feed).is_none());
}

#[test]
fn live_evidence_reload_applies_overrides_and_keeps_the_last_good_generation() {
    use crate::reload::{Outcome, reload};
    use syte_common::Mode;

    let fx = Fixture::new("live-reload");
    let root = fx.tmp.path();
    let settings = |mode, severity| {
        format!("format: 1\noverride: LNX-EXEC-0004\nmode: {mode}\nseverity: {severity}\n")
    };
    let config = live_config(&fx.tmp, &settings("off", "low"));
    let publish = |mode, severity| {
        fs::write(
            root.join("rules.d/test.rules.yaml"),
            settings(mode, severity),
        )
        .unwrap();
        reload(
            &config,
            &root.join("agent.toml"),
            Ok(((*config.current()).clone(), Origin::File)),
            |next, running| crate::rules::load(next, Some(running), &root.join("passwd")),
            |_| {},
        )
    };
    let hub = feed_hub(1 << 20);
    let tap = hub.subscribe(RequestId::new(1), None);
    let (mut consumer, _) = live_consumer(
        Some(fx.path),
        &hub,
        Lineage::new(None),
        &config,
        Arc::default(),
    );
    let mut ids = fx.stamper;
    // Drive one consumer synchronously so reloads fall exactly between events.
    let mut send = |pid, mode| {
        let active = config.rules();
        let set = active.set();
        let rule = set
            .rules()
            .iter()
            .find(|r| r.id().as_str() == "LNX-EXEC-0004")
            .unwrap();
        assert_eq!(set.effective_mode(rule, active.mode()), mode);
        assert!(rule.response().is_empty());
        assert!(set.overrides()[0].response().is_none());
        let event = ids.stamp(bash(pid, None, SCRIPT)).unwrap();
        let body = SharedBody::event(&event).unwrap();
        consumer.consume_stamped(event, None, &fx.flags, &mut ids);
        assert_eq!(hub.pop(&tap), Some(Item::Event(body)));
        assert_eq!(hub.pop(&tap), None);
    };
    send(41, Mode::Off);
    assert!(matches!(
        publish("audit", "medium"),
        Outcome::Reloaded { .. }
    ));
    send(42, Mode::Audit);
    assert!(matches!(
        publish("protect", "high"),
        Outcome::Reloaded { .. }
    ));
    send(43, Mode::Protect);
    let before = config.rules();
    fs::write(root.join("pack/pack.manifest"), b"invalid").unwrap();
    assert!(matches!(publish("off", "low"), Outcome::Refused(_)));
    assert_eq!(config.pack_refusals(), 1);
    assert!(Arc::ptr_eq(&before, &config.rules()));
    send(44, Mode::Protect);
    consumer.finish(&fx.flags, &mut ids);
    // Only the four inputs and three alerts took ids, even in protect mode.
    assert_eq!(ids.stamp(bash(45, None, SCRIPT)).unwrap().key(), key(7));
    assert!(fx.service.shutdown(Instant::now() + WAIT));
    let store = Store::open(&fx.state).unwrap();
    assert_eq!(store.list_alerts(&AlertQuery::default()).unwrap().len(), 3);
    for (id, severity) in [
        (2, Severity::Medium),
        (4, Severity::High),
        (6, Severity::High),
    ] {
        let detail = store.get_alert(key(id)).unwrap().unwrap();
        assert_eq!(detail.alert.alert().unwrap().severity, severity);
        assert_eq!(detail.events[0].key(), key(id - 1));
    }
}

#[test]
fn live_without_store_reports_only_packaged_matches_and_keeps_the_tap() {
    let tmp = TempDir::new("live-local-matches");
    let config = live_config(&tmp, "");
    // A regular file cannot serve as the store directory, even as root.
    let started = AlertService::start(&tmp.path().join("passwd"), limits()).ok();
    assert!(started.is_none());
    let (service, path) = started.unzip();
    let status = status_counters(service.as_ref().map(AlertService::stats).as_ref());
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].name.as_str(), "alerts.store_available");
    assert_eq!(status[0].value, 0);

    let hub = feed_hub(1 << 20);
    let tap = hub.subscribe(RequestId::new(1), None);
    let (mut consumer, local) =
        live_consumer(path, &hub, Lineage::new(None), &config, Arc::default());
    let local = local.unwrap();
    let mut ids = stamper();
    let flags = HealthFlags::default();
    let mut send = |pid, arg| {
        let event = ids.stamp(bash(pid, None, arg)).unwrap();
        let body = SharedBody::event(&event).unwrap();
        consumer.consume_stamped(event, None, &flags, &mut ids);
        consumer.health(&flags, &mut ids);
        assert_eq!(hub.pop(&tap), Some(Item::Event(body)));
    };
    send(41, "/dev/shm/job.01234567/input.sh.txt");
    assert_eq!(local.take(), None);
    send(42, SCRIPT);
    send(43, SCRIPT);
    consumer.finish(&flags, &mut ids);
    assert_eq!(local.take(), Some((2, 0)));
    assert_eq!(local.take(), None);
    assert!(!local.stats.available());
    assert_eq!(status_counters(Some(&local.stats)), status);
    let delivery = local.stats.delivery();
    assert!(delivery.degraded);
    assert_eq!(delivery.episodes, 1);
    assert_eq!(delivery.losses, 2);
    assert_eq!(delivery.last_write_age_s, None);
    assert_eq!(ids.stamp(bash(44, None, SCRIPT)).unwrap().key(), key(3));
}

fn exhaustion_rules() -> String {
    let rule = |name| {
        format!(
            "format: 1\nid: LOCAL-{name}\ntitle: T\ndescription: D\nfalse_positives: [none known]\n\
         severity: low\nconfidence: low\nevent: process.exec\n"
        )
    };
    // FIRST always matches. A long command line times this glob's scan
    // reservation exceeds the event budget; a short one still fits.
    format!(
        "{}---\n{}match:\n  process.cmdline: {{glob: '*{}*'}}\n",
        rule("FIRST"),
        rule("WORK"),
        "x".repeat(200)
    )
}

#[test]
fn live_without_store_counts_exhausted_events_and_recovers() {
    let tmp = TempDir::new("live-without-store");
    let config = live_config(&tmp, &exhaustion_rules());
    let hub = feed_hub(1 << 20);
    let tap = hub.subscribe(RequestId::new(1), None);
    let (mut consumer, local) =
        live_consumer(None, &hub, Lineage::new(None), &config, Arc::default());
    let local = local.unwrap();
    let mut ids = stamper();
    let flags = HealthFlags::default();
    let long = "x".repeat(8100);
    for (pid, arg) in [(1, long.as_str()), (2, long.as_str()), (3, SCRIPT)] {
        let event = ids.stamp(bash(pid, None, arg)).unwrap();
        let body = SharedBody::event(&event).unwrap();
        consumer.consume_stamped(event, None, &flags, &mut ids);
        consumer.health(&flags, &mut ids);
        assert_eq!(hub.pop(&tap), Some(Item::Event(body)));
        if pid == 2 {
            assert_eq!(local.take(), Some((0, 2)), "no partial FIRST hits");
        }
    }
    consumer.finish(&flags, &mut ids);
    assert_eq!(config.rule_health().evaluations_exhausted, 2);
    assert_eq!(local.take(), Some((2, 0)), "FIRST and LNX-EXEC-0004");
    assert_eq!(ids.stamp(bash(4, None, SCRIPT)).unwrap().key(), key(3));
}

#[test]
fn live_exhaustion_discards_earlier_hits_counts_events_and_recovers() {
    let fx = Fixture::new("live-exhaustion");
    let config = live_config(&fx.tmp, &exhaustion_rules());
    let long = "x".repeat(8100);
    let events = [
        bash(1, None, &long),
        bash(2, None, &long),
        bash(3, None, "ok"),
    ];
    let (_tmp, service) = run_live(fx, &feed_hub(1 << 20), &config, &events);
    assert_eq!(config.rule_health().evaluations_exhausted, 2);
    let pending = service.client(None).request(list_all()).unwrap();
    let ClientAnswer::List(Ok(page)) = answer(&pending) else {
        panic!("list answer")
    };
    assert_eq!(page.alerts.len(), 2);
    for listed in &page.alerts {
        let alert = &listed.alert;
        match rule_of(alert).as_slice() {
            b"agent:rule-evaluation-exhausted" => assert_eq!(count_of(alert), 2),
            b"LOCAL-FIRST" => assert_eq!(alert.event.ts_wall, wall(3)),
            other => panic!("unexpected rule {other:?}"),
        }
    }
    assert_eq!(counter(&service.stats(), "alerts.updated"), 1);
    assert!(service.shutdown(Instant::now() + WAIT));
}

#[test]
fn the_health_interval_constants_agree() {
    assert_eq!(u128::from(HEALTH_INTERVAL_NS), HEALTH_INTERVAL.as_nanos());
    assert_eq!(HEALTH_KINDS, AgentAlert::ALL);
}

#[test]
fn a_health_alert_is_stored_once_and_repeats_update_it() {
    let mut fx = Fixture::new("health-repeat");
    fx.health_at(AgentAlert::QueueLoss, 1);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        rule_of(&alerts[0]),
        AgentAlert::QueueLoss.rule_id().as_bytes()
    );
    assert_eq!(count_of(&alerts[0]), 1);

    fx.health_at(AgentAlert::QueueLoss, 3);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 1, "a repeat in the window is no new alert");
    assert_eq!(count_of(&alerts[0]), 2);
    assert_eq!(alerts[0].last_seen, wall(3));

    let stats = fx.stats();
    for (name, value) in [
        ("alerts.raised", 1),
        ("alerts.merged", 1),
        ("alerts.stored", 1),
        ("alerts.updated", 1),
        ("alerts.store_failed", 0),
        ("alerts.update_failed", 0),
        ("alerts.failed", 0),
    ] {
        assert_eq!(counter(&stats, name), value, "{name}");
    }

    let (_tmp, state) = fx.shutdown();
    let alerts = reopened(&state);
    assert_eq!(alerts.len(), 1, "persisted across the service's end");
    assert_eq!(count_of(&alerts[0]), 2);
}

#[test]
fn health_kinds_are_gated_apart_and_a_gated_flag_waits() {
    let mut fx = Fixture::new("health-kinds");
    fx.health_at(AgentAlert::QueueLoss, 10);
    // Half a second later: queue loss is gated, the pack refusal is not.
    fx.flags.raise(AgentAlert::QueueLoss);
    fx.flags.raise(AgentAlert::PackRefused);
    let stamper = &mut fx.stamper;
    let retry = fx.path.poll_health(
        &fx.flags,
        || (MonoTime::from_nanos(10 * SEC + SEC / 2), wall(10)),
        |e| stamper.stamp(e),
    );
    assert_eq!(
        retry,
        Some(Duration::from_millis(500)),
        "poll again when the queue-loss gate opens"
    );
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 2);
    assert_eq!(
        rule_of(&alerts[0]),
        AgentAlert::PackRefused.rule_id().as_bytes()
    );
    assert_eq!(count_of(&alerts[1]), 1, "queue loss still gated");
    // The gated flag survived; a repeat of the rule kind is not gated.
    fx.health_at(AgentAlert::PackRefused, 11);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 2);
    assert!(alerts.iter().all(|a| count_of(a) == 2));
    // No flag: no clock read, no alert.
    fx.path
        .poll_health(&fx.flags, || panic!("no flag, no clock"), |_| None);
    assert_eq!(counter(&fx.stats(), "alerts.raised"), 2);
}

#[test]
fn rule_failures_are_gated_and_flushed_apart_from_queue_loss() {
    let mut fx = Fixture::new("rule-health");
    let kinds = [
        AgentAlert::RuleHomesDropped,
        AgentAlert::RuleHomesReadFailed,
        AgentAlert::RuleEvaluationExhausted,
    ];
    for kind in kinds {
        fx.health_at(kind, 10);
        assert!(fx.flags.raise(kind));
        assert!(!fx.flags.raise(kind), "already pending");
    }
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), kinds.len());
    for kind in kinds {
        let id = kind.rule_id().as_bytes();
        assert!(alerts.iter().any(|a| rule_of(a) == id));
    }

    // Queue loss has its own gate and can still raise while all three wait.
    fx.flags.raise(AgentAlert::QueueLoss);
    let half = || (MonoTime::from_nanos(10 * SEC + SEC / 2), wall(10));
    let retry = fx
        .path
        .poll_health(&fx.flags, half, |e| fx.stamper.stamp(e));
    assert_eq!(retry, Some(Duration::from_millis(500)));
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), kinds.len() + 1);
    assert!(alerts.iter().all(|a| count_of(a) == 1));

    fx.path
        .flush_health(&fx.flags, half, |e| fx.stamper.stamp(e));
    fx.path
        .flush_health(&fx.flags, || panic!("already flushed"), |_| None);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), kinds.len() + 1);
    for alert in &alerts {
        let loss = rule_of(alert) == AgentAlert::QueueLoss.rule_id().as_bytes();
        assert_eq!(count_of(alert), if loss { 1 } else { 2 });
    }
}

#[test]
fn an_unstamped_alert_is_abandoned_and_the_next_match_raises_again() {
    let mut fx = Fixture::new("unstamped");
    fx.flags.raise(AgentAlert::QueueLoss);
    fx.path.poll_health(&fx.flags, at(1), |_| None);
    assert!(fx.alerts().is_empty());
    assert_eq!(counter(&fx.stats(), "alerts.unstamped"), 1);

    fx.health_at(AgentAlert::QueueLoss, 3);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 1, "a full alert, not an update of nothing");
    assert_eq!(count_of(&alerts[0]), 1);
    assert_eq!(counter(&fx.stats(), "alerts.raised"), 2);
    assert_eq!(counter(&fx.stats(), "alerts.update_failed"), 0);
}

#[test]
fn a_failed_store_is_forgotten_so_the_next_match_raises_a_full_alert() {
    let mut fx = Fixture::new("store-failed");
    let mut reused = fx.stamper.clone();
    fx.health_at(AgentAlert::QueueLoss, 1);
    assert_eq!(fx.alerts().len(), 1);

    // A new window, stamped with the key of the stored alert: the store
    // refuses the duplicate.
    fx.flags.raise(AgentAlert::QueueLoss);
    fx.path.poll_health(&fx.flags, at(700), |e| reused.stamp(e));
    assert_eq!(fx.alerts().len(), 1);
    assert_eq!(counter(&fx.stats(), "alerts.store_failed"), 1);

    // Without the forget this would update the first alert.
    fx.health_at(AgentAlert::QueueLoss, 702);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 2);
    assert!(alerts.iter().all(|a| count_of(a) == 1));
    assert_eq!(counter(&fx.stats(), "alerts.updated"), 0);
    assert_eq!(counter(&fx.stats(), "alerts.raised"), 3);
}

/// A worker over a fresh store, run on the test thread.
fn worker(tmp: &TempDir) -> (Worker, Receiver<EventKey>) {
    worker_with(tmp, Arc::default())
}

/// [`worker`] sharing `shared` with a detached path and client.
fn worker_with(tmp: &TempDir, shared: Arc<Shared>) -> (Worker, Receiver<EventKey>) {
    let dir = tmp.path().join("state");
    let (forget, forgotten) = mpsc::sync_channel(FEEDBACK_MAX);
    let worker = Worker {
        store: Store::open(&dir).unwrap(),
        _claim: Claim::take(&dir).unwrap(),
        forget,
        shared,
        first_seen_failing: false,
        feed: None,
        manual_allowlist: None,
        manual: None,
        #[cfg(feature = "preexec-lab")]
        preexec: None,
        next_expiry: None,
        refresh_at: None,
        incidents: Incidents::new(),
        incidents_failing: false,
        incidents_retry: VecDeque::new(),
        incidents_at: None,
        incident_check: INCIDENT_CHECK,
        clock: health_clock,
        retention: limits(),
        prune_at: None,
        prune_failing: false,
        capping: false,
        network: None,
    };
    (worker, forgotten)
}

fn health_event(stamper: &mut EventStamper, secs: u64) -> Event {
    stamper
        .stamp(build_agent_alert(
            AgentAlert::QueueLoss,
            mono(secs),
            wall(secs),
        ))
        .unwrap()
}

fn update(alert: EventKey, count: u32) -> AlertUpdate {
    AlertUpdate {
        alert,
        count: NonZeroU32::new(count).unwrap(),
        last_seen: wall(2),
        last_mono: mono(2),
    }
}

#[test]
fn the_worker_forgets_failed_updates_and_ignores_stale_ones() {
    let tmp = TempDir::new("worker-update");
    let (mut worker, forgotten) = worker(&tmp);
    let alert = health_event(&mut stamper(), 1);
    let key = alert.key();

    worker.run(Request::Update(update(key, 2)));
    assert_eq!(forgotten.try_recv(), Ok(key), "not found: forget it");
    assert_eq!(worker.shared.update_failed.load(Ordering::Relaxed), 1);
    assert!(worker.shared.delivery.snapshot().degraded);

    worker.run(Request::Store {
        alert: Box::new(alert.clone()),
        cited: Vec::new(),
        then: Some(update(key, 3)),
        bytes: 0,
    });
    assert!(
        !worker.shared.delivery.snapshot().degraded,
        "a success ends the failing state"
    );
    assert_eq!(worker.shared.stored.load(Ordering::Relaxed), 1);
    assert_eq!(worker.shared.updated.load(Ordering::Relaxed), 1);

    worker.run(Request::Update(update(key, 2)));
    assert_eq!(worker.shared.update_stale.load(Ordering::Relaxed), 1);
    let stored = worker.store.get_alert(key).unwrap().unwrap().alert;
    assert_eq!(
        count_of(&stored),
        3,
        "a late update does not lower the count"
    );
}

#[test]
fn a_failed_write_with_a_queued_update_stores_nothing_and_later_writes_land() {
    let tmp = TempDir::new("worker-queued-update");
    let (mut worker, forgotten) = worker(&tmp);
    let mut stamper = stamper();
    // An event the alert does not cite: the store refuses the whole write.
    let stray = stamper
        .stamp(test_support::event(Priority::Normal, 1))
        .unwrap();
    let alert = health_event(&mut stamper, 1);
    let key = alert.key();
    worker.run(Request::Store {
        alert: Box::new(alert),
        cited: vec![stray],
        then: Some(update(key, 2)),
        bytes: 0,
    });
    worker.run(Request::Update(update(key, 3)));
    assert_eq!(worker.shared.store_failed.load(Ordering::Relaxed), 1);
    assert_eq!(worker.shared.update_failed.load(Ordering::Relaxed), 1);
    assert_eq!(worker.shared.updated.load(Ordering::Relaxed), 0);
    assert_eq!(forgotten.try_iter().collect::<Vec<_>>(), [key, key]);
    assert!(worker.store.get_alert(key).unwrap().is_none());

    let next = health_event(&mut stamper, 700);
    let next_key = next.key();
    worker.run(Request::Store {
        alert: Box::new(next),
        cited: Vec::new(),
        then: None,
        bytes: 0,
    });
    assert!(worker.store.get_alert(next_key).unwrap().is_some());
    assert!(!worker.shared.delivery.snapshot().degraded);
}

#[test]
fn a_full_feedback_channel_counts_the_lost_key() {
    let tmp = TempDir::new("worker-feedback");
    let (mut worker, forgotten) = worker(&tmp);
    for id in 0..=FEEDBACK_MAX as u64 {
        worker.run(Request::Update(update(key(id), 2)));
    }
    assert_eq!(worker.shared.forget_lost.load(Ordering::Relaxed), 1);
    assert_eq!(forgotten.try_iter().count(), FEEDBACK_MAX);
    let delivery = worker.shared.delivery.snapshot();
    assert_eq!(delivery.losses, FEEDBACK_MAX as u64 + 2);
    assert_eq!(delivery.episodes, 1);
    assert_eq!(delivery.retries, 0);
    assert!(delivery.degraded);
}

/// A path and a client on one channel with no worker.
fn detached() -> (AlertPath, AlertClient, Receiver<Request>, AlertStats) {
    let (requests, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
    let (_forget, forgotten) = mpsc::sync_channel(FEEDBACK_MAX);
    let shared = Arc::new(Shared::default());
    let client = AlertClient {
        requests: requests.clone(),
        shared: Arc::clone(&shared),
        wake: None,
        manual_guard: None,
    };
    let stats = AlertStats {
        shared: Arc::clone(&shared),
    };
    (
        AlertPath::new(requests, forgotten, shared),
        client,
        receiver,
        stats,
    )
}

#[test]
fn writes_and_reads_are_capped_apart_and_the_stop_request_always_fits() {
    let (mut path, client, receiver, stats) = detached();
    let flags = HealthFlags::default();
    let mut stamper = stamper();
    let mut loss = |path: &mut AlertPath, secs: u64| {
        flags.raise(AgentAlert::QueueLoss);
        path.poll_health(&flags, at(secs), |e| stamper.stamp(e));
    };
    // One new window per write.
    let windows = u64::try_from(WRITES_MAX).unwrap();
    for n in 0..=windows {
        loss(&mut path, n * 700);
    }
    assert_eq!(counter(&stats, "alerts.store_refused"), 1);
    // The refused alert was forgotten: this raises again, no update.
    loss(&mut path, windows * 700 + 2);
    assert_eq!(counter(&stats, "alerts.store_refused"), 2);
    assert_eq!(counter(&stats, "alerts.update_refused"), 0);

    let pending: Vec<Pending> = (0..READS_MAX)
        .map(|_| client.request(ClientRequest::Get(key(0))).unwrap())
        .collect();
    assert_eq!(
        client.request(ClientRequest::Get(key(0))).err(),
        Some(Refused::Busy)
    );
    let finish = ClientRequest::ManualFinish {
        seq: 1,
        outcome: syte_common::ActionOutcome::Done,
    };
    let completion = client.request(finish.clone()).unwrap();
    assert_eq!(client.request(finish).err(), Some(Refused::Busy));
    assert!(
        path.requests.try_send(Request::Stop).is_ok(),
        "the last entry is the stop request's"
    );
    assert_eq!(receiver.try_iter().count(), CHANNEL_CAPACITY);
    // The queued requests went with the channel's contents: every
    // pending answer is now `Stopped`.
    for p in &pending {
        assert!(matches!(p.try_take(), Some(Err(Refused::Stopped))));
    }
    assert!(matches!(completion.try_take(), Some(Err(Refused::Stopped))));
    drop(completion);
    assert_eq!(client.shared.finish.load(Ordering::Acquire), 0);
    assert_eq!(client.shared.reads_queued.load(Ordering::Acquire), 0);
    assert_eq!(client.shared.reads_held.load(Ordering::Acquire), READS_MAX);
    drop(pending);
    assert_eq!(client.shared.reads_held.load(Ordering::Acquire), 0);
}

#[test]
fn dropped_pending_reads_keep_their_channel_place_until_taken() {
    let tmp = TempDir::new("dropped-reads");
    let (mut path, client, receiver, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    // A client that disconnects at once, again and again, while the
    // `alerts` thread is paused (nothing takes from the channel).
    for _ in 0..READS_MAX {
        drop(client.request(ClientRequest::Get(key(0))).unwrap());
    }
    assert_eq!(client.shared.reads_held.load(Ordering::Acquire), 0);
    assert_eq!(
        client.shared.reads_queued.load(Ordering::Acquire),
        READS_MAX
    );
    for _ in 0..3 {
        assert_eq!(
            client.request(ClientRequest::Get(key(0))).err(),
            Some(Refused::Busy),
            "the queued reads still hold the read room"
        );
    }
    // Writes and the stop request still have all their room.
    let flags = HealthFlags::default();
    let mut stamper = stamper();
    let windows = u64::try_from(WRITES_MAX).unwrap();
    for n in 0..windows {
        flags.raise(AgentAlert::QueueLoss);
        path.poll_health(&flags, at(n * 700), |e| stamper.stamp(e));
    }
    assert_eq!(counter(&stats, "alerts.store_refused"), 0);
    assert!(path.requests.try_send(Request::Stop).is_ok());

    // The thread takes the first read: its room is free again.
    worker.run(receiver.try_recv().unwrap());
    assert_eq!(
        client.shared.reads_queued.load(Ordering::Acquire),
        READS_MAX - 1
    );
    // A key no write used: the answer is "no such alert".
    let late = client.request(ClientRequest::Get(key(1_000))).unwrap();
    for request in receiver.try_iter() {
        worker.run(request);
    }
    assert!(matches!(
        late.try_take(),
        Some(Ok(ClientAnswer::Get(Ok(None))))
    ));
    assert_eq!(client.shared.reads_queued.load(Ordering::Acquire), 0);
    assert_eq!(client.shared.writes_queued.load(Ordering::Acquire), 0);
    assert_eq!(client.shared.write_bytes.load(Ordering::Acquire), 0);
    assert_eq!(counter(&stats, "alerts.stored"), windows);
    drop(late);
    assert_eq!(client.shared.reads_held.load(Ordering::Acquire), 0);
}

#[test]
fn writes_are_bounded_by_their_bytes_and_give_them_back() {
    let tmp = TempDir::new("write-bytes");
    let (mut path, _client, receiver, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let cost = write_cost(
        &build_agent_alert(AgentAlert::QueueLoss, mono(0), wall(0)),
        &[],
    );
    assert!(cost > size_of::<Event>());
    path.write_bytes_max = cost + cost / 2;
    let flags = HealthFlags::default();
    let mut ids = stamper();
    let mut loss = |path: &mut AlertPath, secs: u64| {
        flags.raise(AgentAlert::QueueLoss);
        path.poll_health(&flags, at(secs), |e| ids.stamp(e));
    };
    loss(&mut path, 0);
    assert_eq!(path.shared.write_bytes.load(Ordering::Acquire), cost);
    loss(&mut path, 700); // a second alert does not fit
    assert_eq!(counter(&stats, "alerts.store_refused"), 1);
    assert_eq!(path.shared.write_bytes.load(Ordering::Acquire), cost);
    worker.run(receiver.try_recv().unwrap());
    assert_eq!(path.shared.write_bytes.load(Ordering::Acquire), 0);
    loss(&mut path, 1400); // fits again
    assert_eq!(counter(&stats, "alerts.store_refused"), 1);
    worker.run(receiver.try_recv().unwrap());
    assert_eq!(counter(&stats, "alerts.stored"), 2);
    assert_eq!(path.shared.write_bytes.load(Ordering::Acquire), 0);

    // An alert with cited events costs them too; saturating, never over.
    let cited = health_event(&mut stamper(), 1);
    let alert = build_agent_alert(AgentAlert::QueueLoss, mono(0), wall(0));
    assert!(write_cost(&alert, &[cited]) > cost);
    assert!(!acquire(
        &path.shared.write_bytes,
        usize::MAX,
        usize::MAX - 1
    ));
    assert!(acquire(&path.shared.write_bytes, 1, 1));
    assert!(!acquire(&path.shared.write_bytes, usize::MAX, usize::MAX));
    release(&path.shared.write_bytes, 5);
    assert_eq!(path.shared.write_bytes.load(Ordering::Acquire), 0);
}

#[test]
fn the_alerts_thread_keeps_its_reserve_of_the_shutdown_deadline() {
    let deadline = Instant::now() + WAIT;
    let others = others_deadline(deadline);
    assert_eq!(others + SHUTDOWN_RESERVE, deadline);
    assert!(SHUTDOWN_RESERVE < crate::pipeline::SHUTDOWN_DEADLINE);
}

/// Runs `request` on `worker` as the `alerts` thread would and returns the
/// answer.
fn ask(worker: &mut Worker, request: ClientRequest) -> ClientAnswer {
    ask_with_guard(worker, request, None)
}

fn ask_with_guard(
    worker: &mut Worker,
    request: ClientRequest,
    manual_guard: Option<Arc<File>>,
) -> ClientAnswer {
    let (answer, receiver) = mpsc::sync_channel(1);
    let finish = match &request {
        ClientRequest::ManualFinish { seq, .. } => {
            Some(FinishSlot::claim(&worker.shared, *seq).unwrap())
        }
        _ => None,
    };
    let reply = Reply {
        answer,
        wake: None,
        queued_read: None,
        _finish: finish,
        manual_guard,
    };
    worker.run(Request::Client(request, reply));
    receiver.try_recv().unwrap()
}

fn page(
    worker: &mut Worker,
    after: Option<ChangeSeq>,
    ack: Option<bool>,
    limit: usize,
) -> AlertPage {
    let ClientAnswer::List(Ok(page)) = ask(
        worker,
        ClientRequest::List {
            after,
            acknowledged: ack,
            limit,
        },
    ) else {
        panic!("list answer");
    };
    page
}

fn store(worker: &mut Worker, alert: &Event) {
    worker.run(Request::Store {
        alert: Box::new(alert.clone()),
        cited: Vec::new(),
        then: None,
        bytes: 0,
    });
}

fn acknowledge(
    worker: &mut Worker,
    key: EventKey,
    by: User,
    at: WallTime,
) -> Option<Box<Acknowledged>> {
    let ClientAnswer::Acknowledge(Ok(done)) = ask(
        worker,
        ClientRequest::Acknowledge {
            alert: key,
            expected: None,
            by,
            at,
        },
    ) else {
        panic!("acknowledge answer");
    };
    done
}

fn state(worker: &mut Worker, key: EventKey) -> Option<Box<AlertState>> {
    let ClientAnswer::Get(Ok(state)) = ask(worker, ClientRequest::Get(key)) else {
        panic!("get answer");
    };
    state
}

#[test]
fn pages_are_capped_filtered_and_say_when_they_are_exhausted() {
    let tmp = TempDir::new("pages");
    let (mut worker, _forgotten) = worker(&tmp);
    let empty = page(&mut worker, None, None, usize::MAX);
    assert!(empty.alerts.is_empty() && empty.exhausted);
    let mut ids = stamper();
    let keys: Vec<EventKey> = [1, 700, 1400]
        .map(|secs| {
            let alert = health_event(&mut ids, secs);
            store(&mut worker, &alert);
            alert.key()
        })
        .to_vec();

    let first = page(&mut worker, None, None, 2);
    assert_eq!(first.alerts.len(), 2);
    assert!(!first.exhausted, "a full page says nothing");
    assert_eq!(first.next, first.alerts[1].alert.changed);
    let rest = page(&mut worker, Some(first.next), None, usize::MAX);
    assert_eq!(rest.alerts.len(), 1, "a huge limit is capped, not refused");
    assert!(rest.exhausted);
    assert_eq!(rest.alerts[0].alert.event.key(), keys[2]);
    let after = page(&mut worker, Some(rest.next), None, CLIENT_PAGE_MAX);
    assert!(after.alerts.is_empty() && after.exhausted);
    assert_eq!(after.next, rest.next);

    // Filtered: the cursor moves past what the filter leaves out.
    acknowledge(&mut worker, keys[0], operator(), wall(2)).unwrap();
    let acked = page(&mut worker, None, Some(true), CLIENT_PAGE_MAX);
    assert_eq!(acked.alerts.len(), 1);
    assert_eq!(acked.alerts[0].alert.event.key(), keys[0]);
    let open = page(&mut worker, None, Some(false), CLIENT_PAGE_MAX);
    assert_eq!(open.alerts.len(), 2);
    assert!(open.exhausted);
    assert_eq!(open.next, acked.next, "both read up to the last change");
    // A limit of 0 is raised to 1.
    assert_eq!(page(&mut worker, None, None, 0).alerts.len(), 1);
    // Unknown keys are `None`, not errors.
    assert!(state(&mut worker, key(1_000)).is_none());
    assert!(acknowledge(&mut worker, key(1_000), operator(), wall(2)).is_none());
}

#[test]
fn an_acknowledgement_reads_back_its_own_state_whatever_is_queued_around_it() {
    let tmp = TempDir::new("ack-readback");
    let (mut worker, _forgotten) = worker(&tmp);
    let mut ids = stamper();
    let alert = health_event(&mut ids, 1);
    let key = alert.key();
    store(&mut worker, &alert);

    // A repeat queued before the acknowledgement: the read-back has it.
    worker.run(Request::Update(update(key, 2)));
    let done = acknowledge(&mut worker, key, operator(), wall(5)).unwrap();
    assert!(done.now);
    assert_eq!(done.state.alert.alert().unwrap().count.get(), 2);
    let ack = done.state.alert.acknowledged.clone().unwrap();
    assert_eq!((ack.by, ack.at), (operator(), wall(5)));
    assert!(!done.state.reopened);
    assert_eq!(done.state.history.len(), 1);
    assert_eq!(done.state.history[0].action, "alert.acknowledge");

    // Again, by someone else later: nothing changes, the original stays.
    let other = User {
        id: Some(UserId::from_uid(1000)),
        name: Some(NameText::from("other")),
    };
    let again = acknowledge(&mut worker, key, other, wall(9)).unwrap();
    assert!(!again.now);
    assert_eq!(again.state, done.state);

    // A repeat queued after it: the read-back came first and shows it
    // acknowledged; the repeat then reopens it.
    worker.run(Request::Update(update(key, 3)));
    let after = state(&mut worker, key).unwrap();
    assert!(after.reopened);
    assert!(after.alert.acknowledged.is_none());
    let actions: Vec<&str> = after.history.iter().map(|r| r.action.as_str()).collect();
    assert_eq!(actions, ["alert.acknowledge", "alert.reopen"]);
    assert!(after.history[0].seq < after.history[1].seq);
    assert!(!after.history_truncated);
}

fn acknowledge_if(worker: &mut Worker, key: EventKey, expected: ChangeSeq) -> ClientAnswer {
    ask(
        worker,
        ClientRequest::Acknowledge {
            alert: key,
            expected: Some(expected),
            by: operator(),
            at: wall(5),
        },
    )
}

#[test]
fn a_conditional_acknowledgement_writes_only_the_reviewed_revision() {
    let tmp = TempDir::new("ack-if");
    let (mut worker, _forgotten) = worker(&tmp);
    let mut ids = stamper();
    let alert = health_event(&mut ids, 1);
    let key = alert.key();
    store(&mut worker, &alert);
    let reviewed = state(&mut worker, key).unwrap().alert.changed;

    // A repeat after the review: nothing written, audited or moved.
    worker.run(Request::Update(update(key, 2)));
    let current = state(&mut worker, key).unwrap();
    assert!(matches!(
        acknowledge_if(&mut worker, key, reviewed),
        ClientAnswer::Stale
    ));
    assert_eq!(state(&mut worker, key).unwrap(), current);

    // The current revision: acknowledged and read back as the legacy form is.
    let ClientAnswer::Acknowledge(Ok(Some(done))) =
        acknowledge_if(&mut worker, key, current.alert.changed)
    else {
        panic!("acknowledge answer");
    };
    assert!(done.now);
    assert_eq!(
        done.state.alert.acknowledged.clone().unwrap().by,
        operator()
    );
    assert_eq!(done.state.history.len(), 1);

    // Already acknowledged, at the old or the new position: stale, and
    // the first acknowledgement stays.
    for expected in [current.alert.changed, done.state.alert.changed] {
        assert!(matches!(
            acknowledge_if(&mut worker, key, expected),
            ClientAnswer::Stale
        ));
    }
    assert_eq!(*state(&mut worker, key).unwrap(), done.state);

    // Reopened by a repeat: open again, yet every reviewed revision is stale.
    worker.run(Request::Update(update(key, 3)));
    let reopened = state(&mut worker, key).unwrap();
    assert!(reopened.reopened);
    for expected in [reviewed, current.alert.changed, done.state.alert.changed] {
        assert!(matches!(
            acknowledge_if(&mut worker, key, expected),
            ClientAnswer::Stale
        ));
    }
    assert_eq!(state(&mut worker, key).unwrap(), reopened);

    // An unknown alert is not found, as in the legacy form.
    assert!(matches!(
        acknowledge_if(&mut worker, self::key(99), reviewed),
        ClientAnswer::Acknowledge(Ok(None))
    ));
}

#[test]
fn an_alert_state_carries_the_latest_audit_window_in_order() {
    let tmp = TempDir::new("history");
    let (mut worker, _forgotten) = worker(&tmp);
    let alert = health_event(&mut stamper(), 1);
    let key = alert.key();
    store(&mut worker, &alert);
    // Nine acknowledge-and-reopen rounds: eighteen records.
    for round in 0..9 {
        assert!(
            acknowledge(&mut worker, key, operator(), wall(10 + round))
                .unwrap()
                .now
        );
        worker.run(Request::Update(update(
            key,
            u32::try_from(round).unwrap() + 2,
        )));
    }
    let state = state(&mut worker, key).unwrap();
    assert_eq!(state.history.len(), CLIENT_AUDIT_MAX);
    assert!(state.history_truncated);
    assert!(state.history.windows(2).all(|w| w[0].seq < w[1].seq));
    assert_eq!(state.history.last().unwrap().action, "alert.reopen");
    assert!(state.reopened);
    assert_eq!(state.alert.alert().unwrap().count.get(), 10);
}

#[test]
fn a_gone_or_unread_client_does_not_hold_up_later_writes() {
    let mut fx = Fixture::new("client-gone");
    let client = fx.client();
    let unread = client.request(list_all()).unwrap();
    drop(client.request(list_all()).unwrap());
    fx.health_at(AgentAlert::PackRefused, 1);
    assert_eq!(fx.alerts().len(), 1, "the write after both is stored");
    // Answered in order, before the write: an empty page, still held.
    let ClientAnswer::List(Ok(page)) = answer(&unread) else {
        panic!("list answer");
    };
    assert!(page.alerts.is_empty() && page.exhausted);
    let (_tmp, state) = fx.shutdown();
    assert_eq!(reopened(&state).len(), 1, "durable");
}

#[test]
fn a_saturated_shutdown_stores_every_queued_write_and_ends() {
    let tmp = TempDir::new("saturated");
    let (worker, _forgotten) = worker(&tmp);
    let shared = Arc::clone(&worker.shared);
    let (requests, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
    let mut stamper = stamper();
    for n in 0..WRITES_MAX {
        let secs = u64::try_from(n).unwrap() * 700;
        shared.writes_queued.fetch_add(1, Ordering::AcqRel);
        assert!(
            requests
                .try_send(Request::Store {
                    alert: Box::new(health_event(&mut stamper, secs)),
                    cited: Vec::new(),
                    then: None,
                    bytes: 0,
                })
                .is_ok()
        );
    }
    // The stop request could not be sent: only the flag says stop, and a
    // sender stays alive.
    shared.stopping.store(true, Ordering::Release);
    serve(worker, receiver);
    assert_eq!(
        shared.stored.load(Ordering::Relaxed),
        u64::try_from(WRITES_MAX).unwrap()
    );
    assert_eq!(shared.writes_queued.load(Ordering::Acquire), 0);
    drop(requests);
    assert_eq!(reopened(&tmp.path().join("state")).len(), WRITES_MAX);
}

#[test]
fn a_state_directory_has_one_owner_until_its_thread_ends() {
    let fx = Fixture::new("one-owner");
    assert!(matches!(
        AlertService::start(&fx.state, limits()),
        Err(StartError::Owned(_))
    ));
    let (_tmp, state) = fx.shutdown();
    let (service, _path) = AlertService::start(&state, limits()).unwrap();
    assert!(service.shutdown(Instant::now() + WAIT));
}

#[test]
fn acknowledgement_goes_through_the_service() {
    let mut fx = Fixture::new("acknowledge");
    fx.health_at(AgentAlert::QueueLoss, 1);
    let key = fx.alerts()[0].event.key();
    let client = fx.client();
    let ack = || {
        let pending = client
            .request(ClientRequest::Acknowledge {
                alert: key,
                expected: None,
                by: operator(),
                at: wall(2),
            })
            .unwrap();
        let ClientAnswer::Acknowledge(Ok(Some(done))) = answer(&pending) else {
            panic!("acknowledge answer");
        };
        done
    };
    let first = ack();
    assert!(first.now);
    assert!(!ack().now, "idempotent");
    let pending = client.request(ClientRequest::Get(key)).unwrap();
    let ClientAnswer::Get(Ok(Some(state))) = answer(&pending) else {
        panic!("the alert is stored");
    };
    assert_eq!(*state, first.state);
    // A repeat reopens it (Q21).
    fx.health_at(AgentAlert::QueueLoss, 3);
    assert!(fx.alerts()[0].acknowledged.is_none());
    let pending = client
        .request(ClientRequest::List {
            after: Some(state.alert.changed),
            acknowledged: None,
            limit: 10,
        })
        .unwrap();
    let ClientAnswer::List(Ok(page)) = answer(&pending) else {
        panic!("list answer");
    };
    assert_eq!(page.alerts.len(), 1);
    assert!(page.alerts[0].reopened);
    assert_eq!(count_of(&page.alerts[0].alert), 2);
}

#[test]
fn shutdown_stores_queued_writes_and_refuses_later_requests() {
    let mut fx = Fixture::new("shutdown");
    let client = fx.client();
    fx.health_at(AgentAlert::QueueLoss, 1);
    let (_tmp, state) = fx.shutdown();
    assert_eq!(client.request(list_all()).err(), Some(Refused::Stopped));
    assert_eq!(
        reopened(&state).len(),
        1,
        "the write queued before shutdown is stored"
    );
}

#[test]
fn a_flag_raised_on_an_idle_queue_reaches_the_store_through_the_stage() {
    let tmp = TempDir::new("stage");
    let state = tmp.path().join("state");
    let (service, path) = AlertService::start(&state, limits()).unwrap();
    let queue = Arc::new(crate::queue::Queue::new(4, 1));
    let stage = crate::stage::ConsumerStage::start(
        &queue,
        stamper(),
        Box::new(path),
        Box::new(|| panic!("the consumer must not fail")),
    )
    .unwrap();
    queue.raise_health(AgentAlert::PackRefused);
    // Closing ends the stage after the wake: no event ever arrives.
    queue.close();
    assert!(stage.join(Instant::now() + WAIT));
    let stats = service.stats();
    assert!(service.shutdown(Instant::now() + WAIT));
    let alerts = reopened(&state);
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        rule_of(&alerts[0]),
        AgentAlert::PackRefused.rule_id().as_bytes()
    );
    let status = status_counters(Some(&stats));
    assert_eq!(status[0].name.as_str(), "alerts.store_available");
    assert_eq!(status[0].value, 1);
    assert_eq!(counter(&stats, "alerts.stored"), 1);
    assert_eq!(status_counters(None).len(), 1);
    assert_eq!(status_counters(None)[0].value, 0);
}

#[test]
fn a_gated_flag_is_flushed_once_at_the_end_into_its_alert() {
    let mut fx = Fixture::new("flush");
    fx.health_at(AgentAlert::QueueLoss, 10);
    // A loss inside the gate, then the queue closes.
    fx.flags.raise(AgentAlert::QueueLoss);
    let half = || (MonoTime::from_nanos(10 * SEC + SEC / 2), wall(10));
    let stamper = &mut fx.stamper;
    assert!(
        fx.path
            .poll_health(&fx.flags, half, |e| stamper.stamp(e))
            .is_some()
    );
    fx.path.flush_health(&fx.flags, half, |e| stamper.stamp(e));
    // Nothing left: a second flush reads no clock and raises nothing.
    fx.path
        .flush_health(&fx.flags, || panic!("no flag, no clock"), |_| None);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 1, "merged, not a second alert");
    assert_eq!(count_of(&alerts[0]), 2, "counted exactly once");
    let stats = fx.stats();
    assert_eq!(counter(&stats, "alerts.raised"), 1);
    assert_eq!(counter(&stats, "alerts.merged"), 1);
    assert_eq!(counter(&stats, "alerts.updated"), 1);
    let (_tmp, state) = fx.shutdown();
    assert_eq!(count_of(&reopened(&state)[0]), 2);
}

#[test]
fn health_alerts_read_the_boot_clock_of_event_timestamps() {
    let boot = || timespec_nanos(rustix::time::clock_gettime(rustix::time::ClockId::Boottime));
    let before = boot();
    let (mono, _) = health_clock();
    let after = boot();
    assert!((before..=after).contains(&mono.as_nanos()));
    // The exec sensor stamps its events on the same clock id.
    assert_eq!(
        syte_sensor_linux::exec::sensor::EVENT_CLOCK,
        rustix::time::ClockId::Boottime
    );
    assert_eq!(
        timespec_nanos(rustix::time::Timespec {
            tv_sec: -1,
            tv_nsec: 5,
        }),
        5,
        "a negative part reads as 0"
    );
}

#[test]
fn a_suspend_on_the_health_clock_opens_the_gate_and_the_dedupe_window() {
    let mut fx = Fixture::new("suspend");
    fx.health_at(AgentAlert::QueueLoss, 10);
    // Half a second of running time later the gate is still closed.
    fx.flags.raise(AgentAlert::QueueLoss);
    let stamper = &mut fx.stamper;
    let half = || (MonoTime::from_nanos(10 * SEC + SEC / 2), wall(10));
    assert_eq!(
        fx.path.poll_health(&fx.flags, half, |e| stamper.stamp(e)),
        Some(Duration::from_millis(500))
    );
    // Resumed after 5 s suspended: the boot clock moved, the gate is open
    // at once whatever `Instant` says, and the repeat merges.
    assert_eq!(
        fx.path.poll_health(&fx.flags, at(15), |e| stamper.stamp(e)),
        None
    );
    assert_eq!(count_of(&fx.alerts()[0]), 2);
    // Resumed after a suspend longer than the dedupe window: a new alert.
    fx.health_at(AgentAlert::QueueLoss, 15 + 700);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 2);
    assert!(alerts.iter().all(|a| a.event.ts_mono_ns <= mono(715)));
    assert_eq!(alerts[0].event.ts_mono_ns, mono(715));
}

/// P1.3.1: live exec events and health alerts stamp `ts_mono_ns` on one
/// clock (`CLOCK_BOOTTIME`), so across a suspend they still order as they
/// happened and the dedupe window counts the time suspended. The exec
/// records go through the production conversion and wall-time derivation;
/// the suspend is a gap in the injected readings, no real clock is touched.
/// The process key's start tick is a separate value that neither moves.
#[test]
fn exec_events_and_health_alerts_share_the_boot_clock_across_a_suspend() {
    use syte_common::{EventPayload, ProcessKey};
    use syte_sensor_linux::exec::{convert, wall_ns};
    use syte_sensor_linux_ebpf::exec::{EXEC_ABI, ExecHeader, flags};

    const MS: u64 = 1_000_000;
    // One process, started 9.876543210 s after boot, exec'd at `boot_ns`
    // and read by the sensor at `read_ns` (both clocks read together, the
    // injected wall clock `wall(t)` for boot time `t`).
    let exec_at = |boot_ns: u64, read_ns: u64| {
        let bytes = ExecHeader {
            abi: EXEC_ABI,
            flags: flags::START,
            ktime_boot_ns: boot_ns,
            start_boottime_ns: 9_876_543_210,
            tgid: 4242,
            ..ExecHeader::default()
        }
        .to_bytes();
        let facts = convert(&bytes).unwrap();
        let reading = wall(0).as_unix_nanos() + read_ns;
        let event = facts.into_event(WallTime::from_unix_nanos(wall_ns(
            boot_ns, read_ns, reading,
        )));
        assert!(matches!(event.payload, EventPayload::ProcessExec(_)));
        event
    };
    let mut fx = Fixture::new("exec-clock");
    fx.health_at(AgentAlert::QueueLoss, 10);
    let before = exec_at(10 * SEC + 200 * MS, 10 * SEC + 250 * MS);
    // Suspended for 700 s, longer than the dedupe window: CLOCK_MONOTONIC
    // would resume near 10.3 s, the boot clock resumes past 710 s.
    let after = exec_at(710 * SEC + 300 * MS, 710 * SEC + 400 * MS);
    fx.health_at(AgentAlert::QueueLoss, 715);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 2, "the suspend closed the dedupe window");
    let (h_before, h_after) = (&alerts[1].event, &alerts[0].event);
    assert_eq!(count_of(&alerts[1]), 1);

    // Event times keep full resolution on the boot clock, gap included,
    // and the derived wall times are apart by the same 700.1 s.
    assert_eq!(before.ts_mono_ns, MonoTime::from_nanos(10 * SEC + 200 * MS));
    assert_eq!(after.ts_mono_ns, MonoTime::from_nanos(710 * SEC + 300 * MS));
    assert_eq!(
        before.ts_wall,
        WallTime::from_unix_nanos(wall(10).as_unix_nanos() + 200 * MS)
    );
    assert_eq!(
        after.ts_wall.as_unix_nanos() - before.ts_wall.as_unix_nanos(),
        after.ts_mono_ns.as_nanos() - before.ts_mono_ns.as_nanos()
    );
    // The key is the start tick, the same before and after the suspend and
    // not any event time.
    let key = |e: &SensorEvent| e.proc.as_ref().unwrap().key;
    assert_eq!(key(&before), ProcessKey::new(4242, 9_870_000_000));
    assert_eq!(key(&after), key(&before));

    // One timeline: by the boot clock and by the wall clock the order is
    // health, exec, (suspend), exec, health.
    let mut timeline = [
        ("exec after", after.ts_mono_ns, after.ts_wall),
        ("health after", h_after.ts_mono_ns, h_after.ts_wall),
        ("exec before", before.ts_mono_ns, before.ts_wall),
        ("health before", h_before.ts_mono_ns, h_before.ts_wall),
    ];
    let order = ["health before", "exec before", "exec after", "health after"];
    timeline.sort_by_key(|t| t.1);
    assert_eq!(timeline.map(|t| t.0), order);
    timeline.sort_by_key(|t| t.2);
    assert_eq!(timeline.map(|t| t.0), order);
}

/// Adds an allowlist entry at `wall(0)`.
fn allow(store: &mut Store, scope: &str, value: &[u8], expires: Option<WallTime>) {
    let entry = syte_store::NewAllowlistEntry {
        scope,
        value,
        rule: None,
        expires,
        reason: "test",
    };
    store
        .add_allowlist_entry(&entry, &operator(), wall(0))
        .unwrap();
}

/// A local rule `LOCAL-WRITE` of severity medium.
fn write_rule() -> syte_engine::rules::Rule {
    use syte_engine::rules::{Document, Source, parse_file};
    let text = "format: 1\nid: LOCAL-WRITE\ntitle: Write\ndescription: D\n\
                false_positives: [none known]\nseverity: medium\nconfidence: high\n\
                event: file.write_close\n";
    let parsed = parse_file(Source::Local, "w.rules.yaml", text.as_bytes());
    match parsed.documents() {
        [Document::Rule(rule)] => rule.clone(),
        other => panic!("{other:?}"),
    }
}

/// `LOCAL-WRITE` matching a write of event `id` (its wall time is in
/// 1970, before every expiry these tests set).
fn write_match(alerter: &mut Alerter, id: u64) -> AlertOutcome {
    write_match_at(alerter, id, WallTime::from_unix_nanos(10_000 + id))
}

/// [`write_match`] of an event at wall time `ts_wall`.
fn write_match_at(alerter: &mut Alerter, id: u64, ts_wall: WallTime) -> AlertOutcome {
    use syte_common::{EventPayload, FileEvent, PathText, ProcessKey, ProcessRef, ProcessSnapshot};
    use syte_engine::alert::{Context, Matched, RuleMatch};
    let event = Event {
        event_id: EventId::new(id),
        boot_id: BOOT,
        host_id: HOST,
        ts_mono_ns: MonoTime::from_nanos(id),
        ts_wall,
        proc: Some(ProcessRef::with_snapshot(
            ProcessKey::new(4242, 1),
            Arc::new(ProcessSnapshot::default()),
        )),
        payload: EventPayload::FileWriteClose(FileEvent {
            path: PathText::from("/srv/app/log"),
            id: None,
            meta: None,
        }),
    };
    alerter.rule_match(&RuleMatch {
        rule: &write_rule(),
        severity_override: None,
        matched: Matched::Single(&event),
        context: Context::default(),
    })
}

#[test]
fn stored_allowlist_entries_apply_from_the_start_and_invalid_rows_are_left_out() {
    let tmp = TempDir::new("allowlist-start");
    let state = tmp.path().join("state");
    {
        let mut store = Store::open(&state).unwrap();
        allow(&mut store, "rule", b"LOCAL-WRITE", None);
        // Within the store's bounds, refused by the engine (Q23: no
        // superuser): it never matches.
        allow(&mut store, "user", b"0", None);
    }
    let (service, mut path) = AlertService::start(&state, limits()).unwrap();
    let stats = service.stats();
    assert_eq!(counter(&stats, "alerts.allowlist_entries"), 1);
    assert_eq!(counter(&stats, "alerts.allowlist_invalid"), 1);
    assert_eq!(counter(&stats, "alerts.allowlist_load_failed"), 0);

    // The first match already meets the stored set.
    let outcome = write_match(path.alerter(), 1);
    assert_eq!(outcome, AlertOutcome::Suppressed(EntryId::new(1)));
    let mut ids = stamper();
    path.handle(outcome, Vec::new(), |e| ids.stamp(e));
    assert_eq!(counter(&stats, "alerts.suppressed"), 1);
    assert_eq!(counter(&stats, "alerts.raised"), 0);
    assert!(service.shutdown(Instant::now() + WAIT));
    let rows = Store::open(&state)
        .unwrap()
        .list_allowlist_entries()
        .unwrap();
    assert_eq!(rows.len(), 2, "an invalid row is ignored, not removed");
    assert!(reopened(&state).is_empty(), "nothing stored");
}

#[test]
fn an_expired_entry_leaves_the_store_and_the_set_and_the_newest_set_wins() {
    let tmp = TempDir::new("allowlist-expire");
    let (mut path, _client, _receiver, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    allow(&mut worker.store, "rule", b"LOCAL-WRITE", Some(wall(10)));
    allow(&mut worker.store, "path", b"/opt/tool/", Some(wall(20)));
    worker.refresh_allowlist(wall(1));
    assert_eq!(counter(&stats, "alerts.allowlist_entries"), 2);
    assert_eq!(worker.next_expiry, Some(wall(10)));
    let due = worker.refresh_at.expect("an expiry is planned");
    assert!(due <= Instant::now() + Duration::from_secs(9));
    assert_eq!(
        write_match(path.alerter(), 1),
        AlertOutcome::Suppressed(EntryId::new(1))
    );

    // Two builds before the consumer looks again: it takes the last.
    worker.refresh_allowlist(wall(5));
    worker.refresh_allowlist(wall(10));
    assert_eq!(counter(&stats, "alerts.allowlist_expired"), 1);
    assert_eq!(counter(&stats, "alerts.allowlist_entries"), 1);
    assert_eq!(worker.next_expiry, Some(wall(20)));
    let rows = worker.store.list_allowlist_entries().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id.get(), 2);
    assert!(matches!(
        write_match(path.alerter(), 2),
        AlertOutcome::Raise(_)
    ));

    worker.refresh_allowlist(wall(20));
    assert_eq!(counter(&stats, "alerts.allowlist_expired"), 2);
    assert_eq!(counter(&stats, "alerts.allowlist_entries"), 0);
    assert!(worker.refresh_at.is_none(), "nothing left to expire");
    assert_eq!(counter(&stats, "alerts.allowlist_expire_failed"), 0);
    assert_eq!(counter(&stats, "alerts.allowlist_load_failed"), 0);
}

#[test]
fn a_far_expiry_is_checked_again_within_the_cap() {
    let tmp = TempDir::new("allowlist-cap");
    let (mut worker, _forgotten) = worker(&tmp);
    allow(
        &mut worker.store,
        "rule",
        b"LOCAL-WRITE",
        Some(wall(1_000_000)),
    );
    let before = Instant::now();
    worker.refresh_allowlist(wall(1));
    let due = worker.refresh_at.unwrap();
    assert!(due >= before + EXPIRY_CHECK_MAX);
    assert!(due <= Instant::now() + EXPIRY_CHECK_MAX);
}

#[test]
fn the_alerts_thread_expires_an_entry_when_it_is_due() {
    let tmp = TempDir::new("allowlist-due");
    let state = tmp.path().join("state");
    let now = health_clock().1;
    {
        let mut store = Store::open(&state).unwrap();
        let soon = WallTime::from_unix_nanos(now.as_unix_nanos() + 2_000_000_000);
        let entry = syte_store::NewAllowlistEntry {
            scope: "rule",
            value: b"LOCAL-WRITE",
            rule: None,
            expires: Some(soon),
            reason: "test",
        };
        store.add_allowlist_entry(&entry, &operator(), now).unwrap();
    }
    let (service, mut path) = AlertService::start(&state, limits()).unwrap();
    let stats = service.stats();
    // Loaded at start, not removed by the expiry run at start: only the
    // thread's timer can remove it below.
    assert_eq!(counter(&stats, "alerts.allowlist_expired"), 0);
    assert_eq!(counter(&stats, "alerts.allowlist_entries"), 1);
    assert_eq!(
        write_match(path.alerter(), 1),
        AlertOutcome::Suppressed(EntryId::new(1))
    );
    // Removal is counted before the thread offers the new set and updates the gauge.
    test_support::wait_until("the rebuilt allowlist is ready", || {
        counter(&stats, "alerts.allowlist_expired") == 1
            && counter(&stats, "alerts.allowlist_entries") == 0
            && path.shared.allowlist_ready.load(Ordering::Acquire)
    });
    assert_eq!(counter(&stats, "alerts.allowlist_entries"), 0);
    // The consumer takes the set the thread rebuilt.
    assert!(matches!(
        write_match(path.alerter(), 2),
        AlertOutcome::Raise(_)
    ));
    assert!(service.shutdown(Instant::now() + WAIT));
    let rows = Store::open(&state)
        .unwrap()
        .list_allowlist_entries()
        .unwrap();
    assert!(rows.is_empty(), "removed from the store");
}

fn feed_hub(limit: usize) -> Arc<Hub> {
    Arc::new(Hub::new(limit, usize::MAX).unwrap())
}

fn subscribe(client: &AlertClient, id: u64) -> AlertFeed {
    let pending = client
        .request(ClientRequest::Subscribe(RequestId::new(id)))
        .unwrap();
    let ClientAnswer::Subscribe(Ok(Some(feed))) = answer(&pending) else {
        panic!("subscribe answer");
    };
    feed
}

/// The store's last change: the end of an exhausted list.
fn end_of(fx: &Fixture) -> ChangeSeq {
    let pending = fx.client().request(list_all()).unwrap();
    let ClientAnswer::List(Ok(page)) = answer(&pending) else {
        panic!("list answer");
    };
    assert!(page.exhausted);
    page.next
}

/// The next change in the feed, decoded from its line; `None` when the
/// buffer is empty.
fn fed(hub: &Hub, feed: &AlertFeed) -> Option<syte_common::AlertItem> {
    match hub.pop(&feed.sub)? {
        Item::Event(body) => {
            let line = body.line(feed.sub.head()).unwrap();
            match ResponseLine::decode(&line[..line.len() - 1]) {
                Ok(Decoded::Message(ResponseLine {
                    id: Some(id),
                    response: Response::Alert(item),
                })) if id == feed.sub.id() => Some(*item),
                other => panic!("not an alert line of the feed: {other:?}"),
            }
        }
        Item::Lost(count) => panic!("{count} changes lost"),
    }
}

fn position(item: &syte_common::AlertItem) -> u64 {
    item.cursor.as_str()[1..].parse().unwrap()
}

#[test]
fn committed_changes_reach_alert_subscribers_once_each() {
    let mut fx = Fixture::new("feed-changes");
    let hub = feed_hub(1 << 20);
    let client = fx.service.client(Some(Arc::clone(&hub)));
    fx.health_at(AgentAlert::QueueLoss, 1);
    let before = end_of(&fx);
    let feed = subscribe(&client, 9);
    assert_eq!(feed.live_after, before, "the boundary is the last change");
    assert_eq!(hub.alert_subscribers(), 1);
    assert!(
        fed(&hub, &feed).is_none(),
        "nothing from before the boundary"
    );

    // A repeat.
    fx.health_at(AgentAlert::QueueLoss, 3);
    let stored = fx.alerts();
    let key = stored[0].event.key();
    let repeat = fed(&hub, &feed).expect("the repeat");
    assert_eq!(repeat.alert.key(), key);
    assert_eq!(repeat.alert.alert().unwrap().count.get(), 2);
    assert_eq!(position(&repeat), stored[0].changed.get());
    assert!(stored[0].changed > feed.live_after);
    let state = repeat.state.clone().unwrap();
    assert!(state.acknowledged.is_none() && !state.reopened);

    // An acknowledgement, then one that changes nothing.
    let ack = || {
        let pending = client
            .request(ClientRequest::Acknowledge {
                alert: key,
                expected: None,
                by: operator(),
                at: wall(4),
            })
            .unwrap();
        let ClientAnswer::Acknowledge(Ok(Some(done))) = answer(&pending) else {
            panic!("acknowledge answer");
        };
        done.now
    };
    assert!(ack());
    let acked = fed(&hub, &feed).expect("the acknowledgement");
    assert!(acked.state.clone().unwrap().acknowledged.is_some());
    assert!(!ack());
    assert!(
        fed(&hub, &feed).is_none(),
        "a repeated acknowledgement is no change"
    );

    // A repeat reopens it.
    fx.health_at(AgentAlert::QueueLoss, 5);
    fx.alerts();
    let reopened = fed(&hub, &feed).expect("the reopen");
    let state = reopened.state.clone().unwrap();
    assert!(state.reopened && state.acknowledged.is_none());
    assert!(fed(&hub, &feed).is_none(), "one item per change");
    assert!(position(&repeat) < position(&acked));
    assert!(position(&acked) < position(&reopened));
    assert_eq!(counter(&fx.stats(), "alerts.published"), 3);
    assert_eq!(counter(&fx.stats(), "alerts.publish_failed"), 0);

    // Dropping the feed detaches it; nothing is read back without one.
    drop(feed);
    assert_eq!(hub.alert_subscribers(), 0);
    assert_eq!(hub.buffered_bytes(), 0);
    fx.health_at(AgentAlert::QueueLoss, 7);
    fx.alerts();
    assert_eq!(counter(&fx.stats(), "alerts.published"), 3);
    fx.shutdown();
}

#[test]
fn only_a_matching_conditional_acknowledgement_is_published() {
    let mut fx = Fixture::new("feed-ack-if");
    let hub = feed_hub(1 << 20);
    let client = fx.service.client(Some(Arc::clone(&hub)));
    fx.health_at(AgentAlert::QueueLoss, 1);
    let stored = fx.alerts();
    let key = stored[0].event.key();
    let reviewed = stored[0].changed;
    let feed = subscribe(&client, 9);
    let ack_if = |expected| {
        let pending = client
            .request(ClientRequest::Acknowledge {
                alert: key,
                expected: Some(expected),
                by: operator(),
                at: wall(4),
            })
            .unwrap();
        answer(&pending)
    };
    assert!(matches!(
        ack_if(ChangeSeq::new(reviewed.get() + 1)),
        ClientAnswer::Stale
    ));
    assert!(fed(&hub, &feed).is_none(), "nothing published when stale");
    assert_eq!(fx.alerts()[0].changed, reviewed);
    assert!(matches!(
        ack_if(reviewed),
        ClientAnswer::Acknowledge(Ok(Some(_)))
    ));
    let acked = fed(&hub, &feed).expect("the acknowledgement");
    assert!(acked.state.clone().unwrap().acknowledged.is_some());
    assert_eq!(counter(&fx.stats(), "alerts.published"), 1);
    fx.shutdown();
}

#[test]
fn the_live_boundary_is_the_stores_last_change() {
    let mut fx = Fixture::new("feed-boundary");
    let hub = feed_hub(1 << 20);
    let client = fx.service.client(Some(Arc::clone(&hub)));
    let empty = subscribe(&client, 1);
    assert_eq!(empty.live_after, end_of(&fx), "an empty store");
    drop(empty);
    for n in 1..=5 {
        fx.health_at(AgentAlert::QueueLoss, n * 2);
    }
    fx.health_at(AgentAlert::PackRefused, 100);
    let latest = fx.alerts().iter().map(|a| a.changed).max().unwrap();
    let feed = subscribe(&client, 2);
    assert_eq!(feed.live_after, latest, "the latest stored change");
    assert_eq!(feed.live_after, end_of(&fx));
    drop(feed);
    // A client without a hub gets no subscriber.
    let pending = fx
        .client()
        .request(ClientRequest::Subscribe(RequestId::new(4)))
        .unwrap();
    assert!(matches!(
        answer(&pending),
        ClientAnswer::Subscribe(Ok(None))
    ));
    assert_eq!(hub.alert_subscribers(), 0);
    fx.shutdown();
}

#[test]
fn a_full_subscriber_loses_changes_but_never_a_stored_alert() {
    let mut fx = Fixture::new("feed-full");
    let hub = feed_hub(1);
    let client = fx.service.client(Some(Arc::clone(&hub)));
    let feed = subscribe(&client, 5);
    fx.health_at(AgentAlert::QueueLoss, 1);
    fx.health_at(AgentAlert::QueueLoss, 3);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(count_of(&alerts[0]), 2);
    assert_eq!(hub.pop(&feed.sub), Some(Item::Lost(2)));
    assert_eq!(hub.pop(&feed.sub), None);
    let delivery = fx.stats().delivery();
    assert!(delivery.degraded);
    assert_eq!(delivery.episodes, 1);
    assert_eq!(delivery.losses, 2);
    assert!(delivery.last_write_age_s.is_some());
    drop(feed);
    fx.shutdown();
}

/// A stored \`LOCAL-WRITE\` alert of event \`id\`, each from a fresh
/// alerter, so none merges: all on process 4242, so later ones join the
/// incident of the first while it is open.
fn write_alert(stamper: &mut EventStamper, id: u64) -> Event {
    let mut alerter = Alerter::new();
    let AlertOutcome::Raise(raise) = write_match(&mut alerter, id) else {
        panic!("a raise");
    };
    let Raise { event, ticket } = *raise;
    if let Some(ticket) = ticket {
        alerter.abandon(ticket);
    }
    stamper.stamp(event).unwrap()
}

/// The incident clock an hour into the tests' times: past
/// \`INCIDENT_IDLE\` for every alert of \`write_alert\`.
fn an_hour_later() -> (MonoTime, WallTime) {
    (mono(3600), wall(3600))
}

fn incident(worker: &Worker, id: EventKey) -> syte_store::StoredIncident {
    worker
        .store
        .get_incident(id)
        .unwrap()
        .expect("incident stored")
}

#[test]
fn committed_alerts_and_repeats_open_and_grow_an_incident_and_nothing_else_does() {
    let tmp = TempDir::new("incidents-grow");
    let (mut worker, _forgotten) = worker(&tmp);
    let mut stamper = stamper();
    let first = write_alert(&mut stamper, 1);
    let id = first.key();
    // The repeat \`bind\` returned runs right after its alert.
    worker.run(Request::Store {
        alert: Box::new(first),
        cited: Vec::new(),
        then: Some(update(id, 2)),
        bytes: 0,
    });
    let opened = incident(&worker, id);
    assert_eq!(opened.alerts, [id]);
    assert_eq!(opened.incident.last_seen, wall(2), "the repeat moved it");
    assert!(opened.incident.closed.is_none());
    assert!(worker.incidents_at.is_some(), "expiry planned while open");

    let second = write_alert(&mut stamper, 2);
    let joined = second.key();
    store(&mut worker, &second);
    assert_eq!(incident(&worker, id).alerts, [id, joined]);

    // A health alert, a stale update and a failed write reach no
    // incident.
    store(&mut worker, &health_event(&mut stamper, 3));
    worker.run(Request::Update(update(id, 1)));
    let stray = stamper
        .stamp(test_support::event(Priority::Normal, 4))
        .unwrap();
    let failed = write_alert(&mut stamper, 5);
    worker.run(Request::Store {
        alert: Box::new(failed.clone()),
        cited: vec![stray],
        then: None,
        bytes: 0,
    });
    assert!(worker.store.get_alert(failed.key()).unwrap().is_none());
    assert_eq!(
        worker.store.list_incident_changes(None, 10).unwrap().len(),
        1
    );
    let s = &worker.shared;
    let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
    assert_eq!(load(&s.update_stale), 1);
    assert_eq!(load(&s.store_failed), 1);
    assert_eq!(load(&s.incidents_opened), 1);
    assert_eq!(load(&s.incidents_joined), 1);
    assert_eq!(load(&s.incidents_open), 1);
    assert_eq!(load(&s.incidents_recorded), 3);
    assert_eq!(load(&s.incidents_record_failed), 0);
}

#[test]
fn a_quiet_incident_closes_on_expiry_and_an_open_one_closes_on_restart() {
    let tmp = TempDir::new("incidents-restart");
    let state = tmp.path().join("state");
    let (mut worker, _forgotten) = worker(&tmp);
    worker.clock = an_hour_later;
    let mut stamper = stamper();
    let quiet = write_alert(&mut stamper, 1);
    store(&mut worker, &quiet);
    worker.expire_incidents();
    let closed = incident(&worker, quiet.key()).incident.closed.unwrap();
    assert_eq!((closed.at, closed.reason.as_str()), (wall(3600), "idle"));
    assert!(worker.incidents_at.is_none(), "nothing open, no wake-up");
    assert_eq!(worker.shared.incidents_closed.load(Ordering::Relaxed), 1);
    assert_eq!(worker.shared.incidents_open.load(Ordering::Relaxed), 0);

    // The same process again after the close: a new incident, left open.
    let open = write_alert(&mut stamper, 2);
    store(&mut worker, &open);
    assert!(incident(&worker, open.key()).incident.closed.is_none());
    drop(worker);

    let (service, _path) = AlertService::start(&state, limits()).unwrap();
    assert_eq!(
        counter(&service.stats(), "alerts.incidents_restart_closed"),
        1
    );
    assert_eq!(
        counter(&service.stats(), "alerts.incidents_restart_failed"),
        0
    );
    assert!(service.shutdown(Instant::now() + WAIT));
    let store = Store::open(&state).unwrap();
    let reason = |key: EventKey| {
        let stored = store.get_incident(key).unwrap().unwrap();
        stored.incident.closed.unwrap().reason
    };
    assert_eq!(reason(open.key()), syte_store::RESTART_REASON);
    assert_eq!(reason(quiet.key()), "idle", "a close is final");
}

#[test]
fn the_alerts_thread_closes_a_quiet_incident_while_idle() {
    let tmp = TempDir::new("incidents-timer");
    let (mut worker, _forgotten) = worker(&tmp);
    worker.clock = an_hour_later;
    worker.incident_check = Duration::from_millis(10);
    let shared = Arc::clone(&worker.shared);
    let (requests, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
    let thread = thread::spawn(move || serve(worker, receiver));
    let alert = write_alert(&mut stamper(), 1);
    requests
        .send(Request::Store {
            alert: Box::new(alert),
            cited: Vec::new(),
            then: None,
            bytes: 0,
        })
        .unwrap();
    // No request follows: only the thread's timer can close it.
    test_support::wait_until("the incident closes", || {
        shared.incidents_closed.load(Ordering::Relaxed) == 1
    });
    assert_eq!(shared.incidents_open.load(Ordering::Relaxed), 0);
    requests.send(Request::Stop).unwrap();
    thread.join().unwrap();
}

/// Runs `open` while the database in the state directory `dir` has mode
/// `0400`, then sets `0600` again. SQLite opens a connection made then
/// read-only and keeps it so: its reads work and every write fails with
/// a real `SQLITE_READONLY`. A writable connection to the same file must
/// be open meanwhile, so the WAL files exist. `None` as root, whom the
/// mode does not stop.
fn read_only<T>(dir: &Path, open: impl FnOnce() -> T) -> Option<T> {
    if rustix::process::geteuid().is_root() {
        return None;
    }
    let db = dir.join("store.db");
    fs::set_permissions(&db, Permissions::from_mode(0o400)).unwrap();
    let opened = open();
    fs::set_permissions(&db, Permissions::from_mode(0o600)).unwrap();
    Some(opened)
}

#[test]
fn a_failed_expiry_keeps_the_set_by_wall_time_and_the_retry_removes_the_row() {
    let tmp = TempDir::new("allowlist-expire-failed");
    let dir = tmp.path().join("state");
    let (mut path, _client, _receiver, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    allow(&mut worker.store, "rule", b"LOCAL-WRITE", Some(wall(10)));
    allow(&mut worker.store, "path", b"/opt/tool/", None);
    let mut ids = stamper();
    let original = health_event(&mut ids, 1);
    worker.store.store_alert(&original, &[]).unwrap();
    let Some(refusing) = read_only(&dir, || Store::open(&dir).unwrap()) else {
        return;
    };
    let writable = std::mem::replace(&mut worker.store, refusing);
    let refused = health_event(&mut ids, 700);
    store(&mut worker, &refused);
    worker.run(Request::Update(update(original.key(), 2)));
    assert_eq!(counter(&stats, "alerts.store_failed"), 1);
    assert_eq!(counter(&stats, "alerts.update_failed"), 1);
    let health = stats.delivery();
    assert!(health.degraded);
    assert_eq!(health.episodes, 1);
    assert_eq!(health.losses, 2);
    assert_eq!(health.retries, 0, "the handle remains read-only");
    assert_eq!(health.last_write_age_s, None);
    assert!(state(&mut worker, refused.key()).is_none());
    let stored = state(&mut worker, original.key()).unwrap();
    assert_eq!(count_of(&stored.alert), 1);

    let before = Instant::now();
    worker.refresh_allowlist(wall(20));
    assert_eq!(counter(&stats, "alerts.allowlist_expire_failed"), 1);
    assert!(worker.manual_allowlist.is_none());
    assert_eq!(counter(&stats, "alerts.allowlist_expired"), 0);
    assert_eq!(counter(&stats, "alerts.allowlist_load_failed"), 0);
    // The rows are still read: the expired one is in the new set.
    assert_eq!(counter(&stats, "alerts.allowlist_entries"), 2);
    assert_eq!(worker.store.list_allowlist_entries().unwrap().len(), 2);
    // A retry is planned one interval ahead, not at the expiry.
    let retry = worker.refresh_at.expect("a retry is planned");
    assert!(retry >= before + ALLOWLIST_RETRY);
    assert!(retry <= Instant::now() + ALLOWLIST_RETRY);
    // While the row lags, the engine checks expiry by the alert's wall
    // time: it suppresses before the expiry and never after.
    assert_eq!(
        write_match_at(path.alerter(), 1, wall(9)),
        AlertOutcome::Suppressed(EntryId::new(1))
    );
    assert!(matches!(
        write_match_at(path.alerter(), 2, wall(11)),
        AlertOutcome::Raise(_)
    ));

    // Writes succeed again: the retry removes the row once and rebuilds.
    worker.store = writable;
    worker.refresh_allowlist(wall(20));
    assert_eq!(counter(&stats, "alerts.allowlist_expired"), 1);
    assert_eq!(counter(&stats, "alerts.allowlist_expire_failed"), 1);
    assert_eq!(counter(&stats, "alerts.allowlist_entries"), 1);
    assert!(stats.delivery().degraded, "not an alert write");
    store(&mut worker, &health_event(&mut ids, 1400));
    assert!(!stats.delivery().degraded);
    assert_eq!(stats.delivery().losses, 2);
    assert!(worker.refresh_at.is_none(), "nothing left to expire");
    assert!(worker.manual_allowlist.is_some());
    let rows = worker.store.list_allowlist_entries().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id.get(), 2);
    assert!(!matches!(
        write_match_at(path.alerter(), 3, wall(9)),
        AlertOutcome::Suppressed(_)
    ));
}

#[test]
fn a_refused_restart_close_is_counted_and_the_next_start_closes_the_incident() {
    let tmp = TempDir::new("incidents-restart-failed");
    let state = tmp.path().join("state");
    let mut keeper = Store::open(&state).unwrap();
    let alert = write_alert(&mut stamper(), 1);
    let key = alert.key();
    keeper.store_alert(&alert, &[]).unwrap();
    let open = IncidentRecord {
        id: key,
        severity: syte_common::Severity::Medium,
        first_seen: alert.ts_wall,
        last_seen: alert.ts_wall,
        root: None,
        session: None,
        closed: None,
    };
    keeper.record_incident(&open, Some(key)).unwrap();
    allow(&mut keeper, "rule", b"LOCAL-WRITE", Some(wall(10)));
    let Some(started) = read_only(&state, || AlertService::start(&state, limits()).unwrap()) else {
        return;
    };
    let (service, mut path) = started;
    let stats = service.stats();
    assert_eq!(counter(&stats, "alerts.incidents_restart_failed"), 1);
    assert!(stats.delivery().degraded);
    assert_eq!(stats.delivery().episodes, 1);
    assert_eq!(stats.delivery().last_write_age_s, None);
    assert_eq!(counter(&stats, "alerts.incidents_restart_closed"), 0);
    assert_eq!(counter(&stats, "alerts.allowlist_expire_failed"), 1);
    assert_eq!(counter(&stats, "alerts.allowlist_entries"), 1);
    assert_eq!(counter(&stats, "alerts.failed"), 0, "the thread runs");
    assert_eq!(
        write_match(path.alerter(), 2),
        AlertOutcome::Suppressed(EntryId::new(1))
    );
    assert!(matches!(
        write_match_at(path.alerter(), 3, wall(11)),
        AlertOutcome::Raise(_)
    ));
    assert!(service.shutdown(Instant::now() + WAIT));
    // Nothing changed: the incident is open, the alert and the row stay.
    let kept = keeper.get_incident(key).unwrap().unwrap();
    assert!(kept.incident.closed.is_none());
    assert!(keeper.get_alert(key).unwrap().is_some());
    assert_eq!(keeper.list_allowlist_entries().unwrap().len(), 1);
    drop(keeper);

    let (service, _path) = AlertService::start(&state, limits()).unwrap();
    let stats = service.stats();
    assert_eq!(counter(&stats, "alerts.incidents_restart_closed"), 1);
    assert_eq!(counter(&stats, "alerts.incidents_restart_failed"), 0);
    assert_eq!(counter(&stats, "alerts.allowlist_expired"), 1);
    assert_eq!(counter(&stats, "alerts.allowlist_entries"), 0);
    assert!(service.shutdown(Instant::now() + WAIT));
    let closed = Store::open(&state)
        .unwrap()
        .get_incident(key)
        .unwrap()
        .unwrap();
    assert_eq!(
        closed.incident.closed.unwrap().reason,
        syte_store::RESTART_REASON
    );
    assert_eq!(closed.alerts, [key], "the link stays");
}

/// The incident clock right after the tests' alerts: no incident of
/// `write_alert` is due.
fn just_after() -> (MonoTime, WallTime) {
    (MonoTime::from_nanos(100), wall(0))
}

#[test]
fn failed_incident_writes_keep_the_alert_and_are_retried_in_order() {
    let tmp = TempDir::new("incidents-record-failed");
    let dir = tmp.path().join("state");
    let (mut worker, _forgotten) = worker(&tmp);
    let Some(refusing) = read_only(&dir, || Store::open(&dir).unwrap()) else {
        return;
    };
    let mut writable = std::mem::replace(&mut worker.store, refusing);
    let mut stamper = stamper();
    let s = Arc::clone(&worker.shared);
    let load = |c: &AtomicU64| c.load(Ordering::Relaxed);

    // Two alerts committed as `Worker::store` commits them, then their
    // incident changes meet a store that refuses writes.
    let first = write_alert(&mut stamper, 1);
    let id = first.key();
    let second = write_alert(&mut stamper, 2);
    for alert in [&first, &second] {
        writable.store_alert(alert, &[]).unwrap();
        let changes = worker.incidents.raised(alert);
        worker.group(changes);
    }
    assert!(worker.incidents_failing, "logged once, then counted");
    assert!(s.delivery.snapshot().degraded);
    assert_eq!(s.delivery.snapshot().retries, 1);
    assert_eq!(s.delivery.snapshot().losses, 0);
    assert_eq!(load(&s.incidents_record_failed), 2, "one try per change");
    assert_eq!(load(&s.incidents_recorded), 0);
    assert_eq!(worker.incidents_retry.len(), 2);
    assert_eq!(load(&s.incidents_record_lost), 0);
    assert_eq!(load(&s.incidents_opened), 1);
    assert_eq!(load(&s.incidents_joined), 1);
    assert_eq!(load(&s.incidents_open), 1);
    assert!(worker.incidents_at.is_some(), "a retry is planned");
    assert!(worker.store.get_incident(id).unwrap().is_none());
    for alert in [&first, &second] {
        assert!(worker.store.get_alert(alert.key()).unwrap().is_some());
    }

    // Writes succeed again: the next check writes what waited, in order,
    // with every link, without a new alert.
    worker.store = writable;
    worker.clock = just_after;
    worker.expire_incidents();
    assert!(!worker.incidents_failing);
    assert!(s.delivery.snapshot().degraded, "not an alert write");
    assert_eq!(s.delivery.snapshot().retries, 2);
    assert_eq!(load(&s.incidents_recorded), 2);
    assert!(worker.incidents_retry.is_empty());
    let stored = incident(&worker, id);
    assert_eq!(stored.alerts, [id, second.key()]);
    assert_eq!(stored.incident.first_seen, first.ts_wall);
    assert!(stored.incident.closed.is_none());

    let third = write_alert(&mut stamper, 3);
    store(&mut worker, &third);
    assert!(!s.delivery.snapshot().degraded);
    assert_eq!(
        incident(&worker, id).alerts,
        [id, second.key(), third.key()]
    );
    worker.clock = an_hour_later;
    worker.expire_incidents();
    let closed = incident(&worker, id).incident.closed.unwrap();
    assert_eq!(closed.reason, "idle");
    assert_eq!(load(&s.incidents_recorded), 4);
    assert_eq!(load(&s.incidents_record_failed), 2);
    assert_eq!(load(&s.incidents_open), 0);
    assert!(worker.incidents_at.is_none(), "nothing open or waiting");
}

#[test]
fn waiting_incident_writes_are_bounded_and_the_oldest_is_dropped() {
    let tmp = TempDir::new("incidents-retry-bound");
    let dir = tmp.path().join("state");
    let (mut worker, _forgotten) = worker(&tmp);
    let Some(refusing) = read_only(&dir, || Store::open(&dir).unwrap()) else {
        return;
    };
    let mut writable = std::mem::replace(&mut worker.store, refusing);
    let mut stamper = stamper();
    let mut changes = 0;
    let mut id = 0;
    while changes <= INCIDENT_RETRY_MAX {
        id += 1;
        let alert = write_alert(&mut stamper, id);
        writable.store_alert(&alert, &[]).unwrap();
        let raised = worker.incidents.raised(&alert);
        changes += raised.len();
        worker.group(raised);
    }
    let s = Arc::clone(&worker.shared);
    let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
    let max = u64::try_from(INCIDENT_RETRY_MAX).unwrap();
    let lost = u64::try_from(changes).unwrap() - max;
    assert_eq!(worker.incidents_retry.len(), INCIDENT_RETRY_MAX);
    assert_eq!(load(&s.incidents_record_lost), lost);

    worker.store = writable;
    worker.write_incidents();
    assert_eq!(load(&s.incidents_recorded), max);
    assert!(worker.incidents_retry.is_empty());
    // A link to an alert that is not stored can never be written: it is
    // dropped and counted, not retried for ever.
    let gone = write_alert(&mut stamper, id + 1);
    let raised = worker.incidents.raised(&gone);
    worker.group(raised);
    assert_eq!(load(&s.incidents_record_lost), lost + 1);
    assert_eq!(s.delivery.snapshot().losses, lost + 1);
    assert_eq!(s.delivery.snapshot().episodes, 1);
    assert!(worker.incidents_retry.is_empty());
}

#[test]
fn a_restart_gives_alerts_whose_incident_writes_were_lost_an_incident() {
    let tmp = TempDir::new("incidents-restart-recovery");
    let state = tmp.path().join("state");
    let (mut worker, _forgotten) = worker(&tmp);
    let mut stamper = stamper();
    let first = write_alert(&mut stamper, 1);
    store(&mut worker, &first);
    assert_eq!(incident(&worker, first.key()).alerts, [first.key()]);

    // The second alert's join meets a store that refuses writes, still at
    // the stop: the change is lost and counted.
    let Some(refusing) = read_only(&state, || Store::open(&state).unwrap()) else {
        return;
    };
    let mut writable = std::mem::replace(&mut worker.store, refusing);
    let second = write_alert(&mut stamper, 2);
    writable.store_alert(&second, &[]).unwrap();
    let changes = worker.incidents.raised(&second);
    worker.group(changes);
    worker.finish_incidents();
    let s = Arc::clone(&worker.shared);
    assert_eq!(s.incidents_record_lost.load(Ordering::Relaxed), 1);
    assert_eq!(s.delivery.snapshot().losses, 1);
    assert!(s.delivery.snapshot().degraded);
    assert!(worker.incidents_retry.is_empty());
    drop(worker);
    // A crash between the alert write and its incident write.
    let third = write_alert(&mut stamper, 3);
    writable.store_alert(&third, &[]).unwrap();
    drop(writable);

    let (service, _path) = AlertService::start(&state, limits()).unwrap();
    let stats = service.stats();
    assert_eq!(counter(&stats, "alerts.incidents_restart_split"), 2);
    assert_eq!(counter(&stats, "alerts.incidents_restart_unlinked"), 0);
    assert_eq!(counter(&stats, "alerts.incidents_restart_closed"), 1);
    assert_eq!(counter(&stats, "alerts.incidents_restart_failed"), 0);
    assert!(service.shutdown(Instant::now() + WAIT));
    let store = Store::open(&state).unwrap();
    let opened = store.get_incident(first.key()).unwrap().unwrap();
    assert_eq!(opened.alerts, [first.key()], "no join by guess");
    assert_eq!(
        opened.incident.closed.unwrap().reason,
        syte_store::RESTART_REASON
    );
    for alert in [&second, &third] {
        let own = store.get_incident(alert.key()).unwrap().unwrap();
        assert_eq!(own.alerts, [alert.key()]);
        assert_eq!(
            own.incident.closed.unwrap().reason,
            syte_store::RECOVERED_REASON
        );
    }
    drop(store);

    // Recovered for good: the next start finds nothing to do.
    let (service, _path) = AlertService::start(&state, limits()).unwrap();
    let stats = service.stats();
    assert_eq!(counter(&stats, "alerts.incidents_restart_split"), 0);
    assert_eq!(counter(&stats, "alerts.incidents_restart_closed"), 0);
    assert!(service.shutdown(Instant::now() + WAIT));
}

#[test]
fn due_timers_run_between_queued_requests() {
    let tmp = TempDir::new("timers-queued");
    let dir = tmp.path().join("state");
    let (mut worker, _forgotten) = worker(&tmp);
    allow(&mut worker.store, "rule", b"LOCAL-WRITE", Some(wall(10)));
    // Both timers due as soon as they are checked.
    worker.refresh_at = Some(Instant::now());
    worker.incident_check = Duration::ZERO;
    worker.clock = an_hour_later;
    let shared = Arc::clone(&worker.shared);
    let mut stamper = stamper();
    let first = write_alert(&mut stamper, 1);
    let second = write_alert(&mut stamper, 2);
    // Everything is queued before the thread runs, so the channel is
    // never empty until the stop request is taken.
    let (requests, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
    for alert in [&first, &second] {
        requests
            .send(Request::Store {
                alert: Box::new(alert.clone()),
                cited: Vec::new(),
                then: None,
                bytes: 0,
            })
            .unwrap();
    }
    requests.send(Request::Stop).unwrap();
    test_support::within("serve", move || serve(worker, receiver));

    assert_eq!(shared.allowlist_expired.load(Ordering::Relaxed), 1);
    // The first incident closed before the second alert was taken, so
    // the second opened its own instead of joining it.
    assert_eq!(shared.incidents_opened.load(Ordering::Relaxed), 2);
    assert_eq!(shared.incidents_joined.load(Ordering::Relaxed), 0);
    let store = Store::open(&dir).unwrap();
    let closed = store.get_incident(first.key()).unwrap().unwrap();
    assert_eq!(closed.alerts, [first.key()]);
    assert_eq!(closed.incident.closed.unwrap().reason, "idle");
    let own = store.get_incident(second.key()).unwrap().unwrap();
    assert_eq!(own.alerts, [second.key()]);
}

/// The clock ten years into the tests' times: every incident of
/// `write_alert` is idle, every acknowledgement old.
fn ten_years_later() -> (MonoTime, WallTime) {
    (mono(3600), wall(3650 * 86_400))
}

#[test]
fn pruning_counts_what_it_removes_and_raises_the_cap_alert_once_connected() {
    let tmp = TempDir::new("prune");
    let (mut worker, _forgotten) = worker(&tmp);
    worker.clock = ten_years_later;
    worker.retention = retention(&syte_common::StoreConfig::default());
    let mut stamper = stamper();
    let (old, open) = (write_alert(&mut stamper, 1), write_alert(&mut stamper, 2));
    store(&mut worker, &old);
    store(&mut worker, &open);
    worker.expire_incidents();
    worker
        .store
        .acknowledge_alert(old.key(), &operator(), wall(5))
        .unwrap();
    let load = |worker: &Worker, name: &str| {
        counter(
            &AlertStats {
                shared: Arc::clone(&worker.shared),
            },
            name,
        )
    };

    // By age: the acknowledged alert and its audit record; the incident
    // keeps its other alert.
    let before = Instant::now();
    worker.prune();
    assert!(worker.store.get_alert(old.key()).unwrap().is_none());
    assert_eq!(incident(&worker, old.key()).alerts, [open.key()]);
    assert_eq!(load(&worker, "alerts.pruned"), 1);
    assert_eq!(load(&worker, "alerts.pruned_audit"), 1);
    assert_eq!(load(&worker, "alerts.pruned_capped"), 0);
    assert!(load(&worker, "alerts.store_bytes") > 0);
    let next = worker.prune_at.unwrap();
    assert!(
        next >= before + PRUNE_INTERVAL,
        "nothing more: the next run waits"
    );

    // By the cap: the newly acknowledged alert goes with its incident;
    // the health alert waits for its hook. Too young to expire by age.
    assert!(
        worker
            .store
            .acknowledge_alert(open.key(), &operator(), ten_years_later().1)
            .unwrap()
    );
    worker.retention.max_bytes = 0;
    worker.prune();
    assert!(worker.store.get_alert(open.key()).unwrap().is_none());
    assert!(worker.store.get_incident(old.key()).unwrap().is_none());
    assert_eq!(load(&worker, "alerts.pruned_capped"), 1);
    assert_eq!(load(&worker, "alerts.pruned_incidents"), 1);
    assert!(worker.capping);
    let flags = Arc::new(HealthFlags::default());
    let hook = Arc::clone(&flags);
    worker.shared.cap_health.connect(Box::new(move |kind| {
        hook.raise(kind);
    }));
    assert!(!flags.raise(AgentAlert::StoreCapped), "raised on connect");

    // Nothing left to remove: no new raise. The database itself is
    // still over budget, and pruning cannot verify an alert write.
    let flags = Arc::new(HealthFlags::default());
    let hook = Arc::clone(&flags);
    worker.shared.cap_health.connect(Box::new(move |kind| {
        hook.raise(kind);
    }));
    worker.prune();
    assert!(!worker.capping);
    assert!(worker.shared.delivery.snapshot().over_budget);
    assert!(worker.shared.delivery.snapshot().degraded);
    assert!(flags.raise(AgentAlert::StoreCapped), "not raised again");
    assert_eq!(load(&worker, "alerts.prune_failed"), 0);
}

#[test]
fn the_alerts_thread_prunes_at_start_without_a_request() {
    let tmp = TempDir::new("prune-start");
    let state = tmp.path().join("state");
    let mut store = Store::open(&state).unwrap();
    let alert = write_alert(&mut stamper(), 1);
    store.store_alert(&alert, &[]).unwrap();
    // Acknowledged long before the default retention.
    store
        .acknowledge_alert(alert.key(), &operator(), wall(5))
        .unwrap();
    drop(store);
    let (service, _path) =
        AlertService::start(&state, retention(&syte_common::StoreConfig::default())).unwrap();
    let stats = service.stats();
    test_support::wait_until("the old alert is pruned", || {
        counter(&stats, "alerts.pruned") == 1
    });
    assert!(counter(&stats, "alerts.store_bytes") > 0);
    assert!(service.shutdown(Instant::now() + WAIT));
}
