//! Network history and detection on the alert path: synthetic facts through
//! the real network worker, no socket and no sensor.

use sha2::Digest;
use syte_common::{
    ByteSource, Connection, Direction, DnsEvidence, NetActor, NetPhase, NetworkCoverage,
    NetworkFact, NetworkPage, NetworkParams, NetworkRecord, PeerSource, Protocol, SocketKey,
    Traffic,
};
use syte_engine::ioc::network::{Approval, NetworkIndicators};
use syte_store::{NetworkAppend, NetworkObservation};

use super::*;
use crate::alerts::network::{Indicators, Source};
use crate::network::{Hooks, Network, Worker as NetworkWorker};
use crate::network_sources::{Scope, SourceError};

const ALL: &str = "[agent]\nnetwork_monitor = true\nnetwork_accounting = true\nnetwork_detection = true\nudp_monitor = true\ndns_queries = true\n[store]\nnetwork_history_ms = 60000";
const HISTORY: &str = "[agent]\nnetwork_monitor = true\n[store]\nnetwork_history_ms = 60000";
const DETECT: &str = "[agent]\nnetwork_monitor = true\nnetwork_detection = true";
const NO_DETECTION: &str = "[agent]\nnetwork_monitor = true";
const LISTED: &str = "192.0.2.55:443";
const OFF: &str = "format: 1\noverride: LNX-C2-0001\nmode: off\n";

fn config(text: &str) -> Config {
    Config::from_toml_str(text).unwrap()
}

fn approved(kind: &str, entry: &str, lifetime: u64) -> NetworkIndicators {
    let now = health_clock().1;
    let published = now.to_string();
    let day = published.split_once('T').unwrap().0;
    let list = format!(
        "#ioc-list 1\n#type: {kind}\n#id: local-{kind}\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n#date: {day}\n{entry}\n"
    );
    let approval = Approval {
        sha256: Sha256::from_bytes(sha2::Sha256::digest(&list).into()),
        published: now,
        expires: WallTime::from_unix_nanos(now.as_unix_nanos() + lifetime),
    };
    NetworkIndicators::load(&[(list.as_bytes(), approval)], Some(now)).unwrap()
}

struct Fixed(NetworkIndicators);

impl Indicators for Fixed {
    fn current(
        &mut self,
        now: Option<WallTime>,
    ) -> Result<Option<&NetworkIndicators>, SourceError> {
        now.ok_or(SourceError::Clock)?;
        Ok(Some(&self.0))
    }
}

fn no_lists(_: Scope, _: Option<WallTime>) -> (Result<usize, SourceError>, Source) {
    (Ok(0), None)
}

fn peers(scope: Scope, now: Option<WallTime>) -> (Result<usize, SourceError>, Source) {
    assert!(scope.indicators && !scope.context && now.is_some());
    (
        Ok(1),
        Some(Box::new(Fixed(approved(
            "ip",
            "192.0.2.55\n2001:db8:5::/48",
            3600 * SEC,
        )))),
    )
}

fn names(scope: Scope, _: Option<WallTime>) -> (Result<usize, SourceError>, Source) {
    assert!(scope.dns);
    (
        Ok(1),
        Some(Box::new(Fixed(approved(
            "domain",
            "*.example.com",
            3600 * SEC,
        )))),
    )
}

/// Approved when loaded, expired at the first lookup.
fn expired(_: Scope, _: Option<WallTime>) -> (Result<usize, SourceError>, Source) {
    (
        Ok(1),
        Some(Box::new(Fixed(approved("ip", "192.0.2.55", 1)))),
    )
}

type Load = fn(Scope, Option<WallTime>) -> (Result<usize, SourceError>, Source);

fn connect(
    path: &mut AlertPath,
    text: &str,
    load: Load,
) -> (Network, NetworkWorker, NetworkControl) {
    let config = config(text);
    let (hooks, mut link) = path.connect_network(BOOT, &config).unwrap();
    link.load = load;
    let (net, worker) = Network::start(BOOT, &config, hooks).unwrap();
    let control = link.connect(net.clone());
    let lists = control.reload(&config);
    assert!(lists.is_ok());
    (net, worker, control)
}

/// The packaged rules and `local`; with `ordinary`, also an old operator's
/// list in `rules.d` that has [`LISTED`].
fn listed_rules(tmp: &TempDir, local: &str, ordinary: bool) -> Arc<ConfigState> {
    use crate::reload::{Outcome, reload};

    let rules = live_config(tmp, local);
    if ordinary {
        let root = tmp.path();
        let list = root.join("rules.d/blocked.ioc.txt");
        fs::write(
            &list,
            "#ioc-list 1\n#type: ip\n#id: local-blocked\n#source: in-house\n\
             #license: MIT OR Apache-2.0\n#date: 2020-01-01\n192.0.2.55\n",
        )
        .unwrap();
        fs::set_permissions(&list, Permissions::from_mode(0o600)).unwrap();
        let outcome = reload(
            &rules,
            &root.join("agent.toml"),
            Ok(((*rules.current()).clone(), Origin::File)),
            |next, running| crate::rules::load(next, Some(running), &root.join("passwd")),
            |_| {},
        );
        assert!(matches!(outcome, Outcome::Reloaded { .. }));
        assert_eq!(rules.rules().ioc().ip_len(), 1);
    }
    rules
}

/// The live consumer over a started service, without its `/proc` worker.
struct Rig {
    service: AlertService,
    live: LiveRules,
    net: Network,
    worker: NetworkWorker,
    control: NetworkControl,
    flags: HealthFlags,
    ids: EventStamper,
    tree: ProcessTree,
    tmp: TempDir,
}

impl Rig {
    fn new(label: &str, text: &str, local: &str, load: Load) -> Self {
        Self::with_ordinary(label, text, local, load, false)
    }

    /// See [`listed_rules`] for `ordinary`.
    fn with_ordinary(label: &str, text: &str, local: &str, load: Load, ordinary: bool) -> Self {
        Self::start(TempDir::new(label), text, local, load, ordinary)
    }

    fn start(tmp: TempDir, text: &str, local: &str, load: Load, ordinary: bool) -> Self {
        let fx = Fixture::start(tmp);
        let rules = listed_rules(&fx.tmp, local, ordinary);
        let mut path = fx.path;
        let (net, worker, control) = connect(&mut path, text, load);
        let (mut live, _) = LiveRules::new(rules, Some(path), Arc::default());
        live.exec = ExecIoc::channels(Arc::default()).0;
        Self {
            service: fx.service,
            live,
            net,
            worker,
            control,
            flags: HealthFlags::default(),
            ids: stamper(),
            tree: ProcessTree::new(8, 1 << 20),
            tmp: fx.tmp,
        }
    }

    fn counter(&self, name: &str) -> u64 {
        counter(&self.service.stats(), name)
    }

    fn event(&mut self, sensor: SensorEvent) -> Event {
        let event = self.ids.stamp(sensor).unwrap();
        self.tree.observe(&event);
        self.live
            .consume_stamped(event.clone(), Some(&self.tree), &self.flags, &mut self.ids);
        event
    }

    /// Polls as the stage does until `done` observations are in.
    fn observe(&mut self, done: u64) {
        let deadline = Instant::now() + WAIT;
        while self.counter("alerts.network_observed") < done {
            assert!(Instant::now() < deadline, "live evidence not observed");
            self.live.idle();
            let wait = self.live.health(&self.flags, &mut self.ids);
            assert!(wait.is_some_and(|w| w <= Duration::from_millis(100)));
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// The documented order: consumer, alerts, network worker.
    fn finish(self) -> Vec<StoredAlert> {
        self.finish_with(|_| ()).0
    }

    /// Also reads the state directory before it is removed.
    fn finish_with<T>(mut self, read: impl FnOnce(&Path) -> T) -> (Vec<StoredAlert>, T) {
        self.live.finish(&self.flags, &mut self.ids);
        let deadline = Instant::now() + WAIT;
        assert!(self.service.shutdown(deadline));
        assert!(self.worker.shutdown(deadline));
        let state = self.tmp.path().join("state");
        (reopened(&state), read(&state))
    }
}

fn fact(lifetime: u64, peer: &str) -> NetworkFact {
    let (at, wall) = health_clock();
    NetworkFact {
        at,
        wall,
        phase: NetPhase::Attempt,
        socket: Some(SocketKey { netns: 5, lifetime }),
        connection: Connection {
            protocol: Protocol::Tcp,
            direction: Some(Direction::Outbound),
            local: Some("192.0.2.1:40000".parse().unwrap()),
            remote: Some(peer.parse().unwrap()),
        },
        peer_source: None,
        process: Some(ProcessKey::new(42, 1)),
        actor: NetActor::Caller,
        cgroup: None,
        ifindex: None,
        started: None,
        errno: None,
        traffic: None,
    }
}

/// The stamped side of the same connection.
fn connected(fact: &NetworkFact) -> SensorEvent {
    SensorEvent {
        ts_mono_ns: fact.at,
        ts_wall: fact.wall,
        proc: fact.process.map(ProcessRef::new),
        payload: EventPayload::NetConnect(Connection {
            local: None,
            ..fact.connection.clone()
        }),
    }
}

fn executed(path: &str) -> SensorEvent {
    let mut event = bash(42, None, "unit");
    (event.ts_mono_ns, event.ts_wall) = health_clock();
    event.proc = Some(ProcessRef::with_snapshot(
        ProcessKey::new(42, 1),
        Arc::new(ProcessSnapshot {
            exe: Some(path.into()),
            exe_id: Some(FileId::new(1, 7)),
            ..ProcessSnapshot::default()
        }),
    ));
    event
}

fn ids(alerts: &[StoredAlert]) -> Vec<String> {
    let mut ids: Vec<_> = alerts
        .iter()
        .map(|a| String::from_utf8(rule_of(a)).unwrap())
        .collect();
    ids.sort();
    ids
}

fn title(alert: &StoredAlert) -> String {
    alert.alert().unwrap().title.to_string()
}

fn rows(state: &Path) -> Vec<NetworkRecord> {
    let scope = NetworkCoverage::from(&config(ALL));
    let store = Store::open(state).unwrap();
    let mut rows = Vec::new();
    let mut params = NetworkParams::default();
    loop {
        let page = store
            .list_network(&params, &scope, health_clock().1)
            .unwrap();
        rows.extend_from_slice(page.records.items());
        params.before = page.next_before;
        if params.before.is_none() {
            return rows;
        }
    }
}

fn kept(state: &Path) {
    let fact = fact(1, LISTED);
    let record = NetworkRecord {
        boot_id: BootId::from_bytes([3; 16]),
        seq: 1,
        fact,
        event: None,
        executable: None,
    };
    let stored = Store::open(state)
        .unwrap()
        .append_network(
            &[record],
            &NetworkCoverage::from(&config(ALL)),
            health_clock().1,
            u64::MAX,
        )
        .unwrap();
    assert_eq!(stored, NetworkAppend::Stored { removed: 0 });
}

fn history(net: &Network, params: NetworkParams) -> Option<NetworkPage> {
    let hub = feed_hub(1 << 10);
    let pending = net.history(params, &hub).unwrap().unwrap();
    let page = pending.answer.recv_timeout(WAIT).ok()?;
    net.snapshot(params, Some((pending.generation, page)))
        .map(|(page, _)| page)
}

#[test]
fn network_disabled_has_no_hooks_work_counters_or_rows() {
    for text in ["", "[agent]\nnetwork_monitor = true"] {
        let tmp = TempDir::new("network-off");
        let state = tmp.path().join("state");
        kept(&state);
        let mut fx = Fixture::start(tmp);
        let (hooks, _link) = fx.path.connect_network(BOOT, &config(text)).unwrap();
        let Hooks {
            detection,
            store,
            history,
        } = &hooks;
        assert!(detection.is_none() && store.is_none() && history.is_none());
        assert!(fx.path.network.is_none());
        assert_eq!(
            fx.path.connect_network(BOOT, &config(ALL)).err(),
            Some(Refused::Busy)
        );
        let names = fx.stats().counters();
        assert!(names.iter().all(|c| !c.name.as_str().contains("network")));
        fx.health_at(AgentAlert::QueueLoss, 1);
        assert_eq!(fx.alerts().len(), 1);
        let rules = Arc::new(ConfigState::new(
            Config::default(),
            Origin::File,
            Rules::empty(),
        ));
        let (mut live, _) = LiveRules::new(rules, Some(fx.path), Arc::default());
        assert_eq!(live.health(&fx.flags, &mut fx.stamper), None);
        assert!(fx.service.shutdown(Instant::now() + WAIT));
        assert!(rows(&state).is_empty(), "an earlier run's rows are cleared");
    }
}

#[test]
fn disabled_startup_reports_a_failed_purge_until_old_rows_are_erased() {
    let tmp = TempDir::new("network-off-purge");
    let state = tmp.path().join("state");
    kept(&state);
    let (mut path, _client, requests, stats) = detached();
    let (mut writer, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let Some(refusing) = read_only(&state, || Store::open(&state).unwrap()) else {
        return;
    };
    let writable = std::mem::replace(&mut writer.store, refusing);
    let (_hooks, _link) = path.connect_network(BOOT, &Config::default()).unwrap();
    writer.run(requests.try_recv().unwrap());
    writer.maintain_network();
    let current = || {
        let mut page =
            Network::disabled_page(BOOT, NetworkParams::default(), &Default::default()).unwrap();
        stats.include_network_purge(&mut page.coverage.checks);
        assert!(page.valid() && !page.coverage.enabled && page.records.items().is_empty());
        assert_eq!(page.gaps, Default::default());
        page.coverage.checks
    };
    let checks = current();
    assert!(
        checks
            .items()
            .iter()
            .any(|c| c.name.as_str() == "network_purge"
                && c.state.as_str() == "degraded"
                && c.reason.as_str() == "history_purge_failed")
    );
    assert!(
        stats
            .counters()
            .iter()
            .all(|c| !c.name.as_str().contains("network"))
    );
    writer.store = writable;
    let deadline = Instant::now() + WAIT;
    while let Some(history) = &writer.network {
        assert!(Instant::now() < deadline);
        thread::sleep(history.wake().saturating_duration_since(Instant::now()));
        writer.maintain_network();
        writer.turn_network();
    }
    assert!(rows(&state).is_empty());
    assert!(current().items().iter().all(|c| c.state.as_str() == "off"));
}

#[test]
fn history_stores_batches_serves_only_the_current_scope_and_clears_on_opt_out() {
    let mut fx = Fixture::new("network-history");
    let stats = fx.stats();
    let (net, worker, control) = connect(&mut fx.path, HISTORY, no_lists);
    for id in 1..=70 {
        assert!(net.try_send(fact(id, LISTED)));
    }
    test_support::wait_until("every record is stored", || {
        counter(&stats, "alerts.network_stored") == 70
    });
    let params = NetworkParams::default();
    let first = history(&net, params).unwrap();
    assert_eq!(first.records.items().len(), 64);
    assert_eq!(first.records.items()[0].seq, 70);
    assert_eq!(first.gaps.store, None);
    let next = NetworkParams {
        before: first.next_before,
        ..params
    };
    let last = history(&net, next).unwrap();
    assert!(last.continues(&first, &next) && last.next_before.is_none());
    assert_eq!(last.records.items().len(), 6);

    // Hidden for the rest of the run, without hiding newer records.
    assert_eq!(control.pause(true), Ok(0));
    assert_eq!(control.pause(false), Ok(0));
    let resumed = history(&net, params).unwrap();
    assert!(resumed.records.items().is_empty() && !resumed.gaps.cursor_lost);
    assert!(history(&net, next).unwrap().gaps.cursor_lost);
    assert!(net.try_send(fact(71, LISTED)));
    test_support::wait_until("the new record is stored", || {
        counter(&stats, "alerts.network_stored") == 71
    });
    for limit in [1, 64] {
        let page = history(&net, NetworkParams { limit, ..params }).unwrap();
        assert_eq!(page.records.items().len(), 1);
        assert_eq!(page.records.items()[0].seq, 71);
        assert_eq!(page.next_before, None);
    }

    assert_eq!(
        control.reload(&config("[agent]\nnetwork_monitor = true")),
        Ok(0)
    );
    assert!(net.try_send(fact(72, LISTED)));
    assert_eq!(counter(&stats, "alerts.network_store_lost"), 0);
    let (_tmp, state) = fx.shutdown();
    assert!(worker.shutdown(Instant::now() + WAIT));
    assert!(rows(&state).is_empty());
}

const LEARN: &str = "[agent]\nnetwork_monitor = true\nnetwork_accounting = true\nnetwork_detection = true\nnetwork_baselines = true\n[store]\nnetwork_history_ms = 600000";
const IMAGE: FileId = FileId::new(7, 9);

fn transfer(id: u64, peer: &str, bytes: u64) -> NetworkFact {
    let mut f = fact(id, peer);
    f.phase = NetPhase::Transfer;
    f.traffic = Some(Traffic {
        source: ByteSource::Syscall,
        sent: Some(bytes),
        received: None,
        sent_packets: None,
        received_packets: None,
    });
    f
}

fn projection(id: u64, age: u64) -> NetworkObservation {
    let mut f = transfer(id, LISTED, 1 << 20);
    f.wall = WallTime::from_unix_nanos(f.wall.as_unix_nanos() - age * SEC);
    NetworkObservation::from_live(&NetworkRecord {
        boot_id: BootId::from_bytes([1; 16]),
        seq: id,
        executable: Some(IMAGE),
        event: None,
        fact: f,
    })
    .unwrap()
}

fn trained() -> TempDir {
    let tmp = TempDir::new("network-baselines");
    let mut store = Store::open(&tmp.path().join("state")).unwrap();
    let scope = NetworkCoverage::from(&config(LEARN));
    let batch: Vec<_> = (1..=4).map(|id| projection(id, 60 * id)).collect();
    store
        .network_baselines(&batch, Some(&scope), health_clock().1, u64::MAX)
        .unwrap();
    tmp
}

fn samples(state: &Path) -> u32 {
    samples_for(state, IMAGE)
}

fn samples_for(state: &Path, image: FileId) -> u32 {
    let mut store = Store::open(state).unwrap();
    let scope = NetworkCoverage::from(&config(LEARN));
    let snapshot = store
        .network_baselines(&[], Some(&scope), health_clock().1, u64::MAX)
        .unwrap();
    let mut next = transfer(10, LISTED, 1);
    next.wall = WallTime::from_unix_nanos(next.wall.as_unix_nanos() + 60 * SEC);
    let now = next.wall;
    let probe = NetworkObservation::from_live(&NetworkRecord {
        boot_id: BOOT,
        seq: 10,
        executable: Some(image),
        event: None,
        fact: next,
    })
    .unwrap();
    snapshot.prior(&probe, now).map_or(0, |p| p.samples)
}

fn baseline_status(stats: &AlertStats) -> Option<String> {
    let mut checks = syte_common::List::<_, 16>::new();
    stats.include_network_purge(&mut checks);
    checks
        .items()
        .iter()
        .find(|c| c.name.as_str() == "network_baselines")
        .map(|c| c.reason.to_string())
}

#[test]
fn network_baselines_restart_compares_only_verified_images_and_not_the_trigger() {
    for (peer, image, expected, learned) in [
        ("198.51.100.2:443", Some(IMAGE), true, 5),
        (LISTED, Some(IMAGE), false, 5),
        ("198.51.100.2:443", None, false, 4),
        ("198.51.100.2:443", Some(FileId::new(7, 10)), false, 4),
    ] {
        let mut rig = Rig::start(trained(), LEARN, "", no_lists, false);
        test_support::wait_until("prior loaded", || {
            baseline_status(&rig.service.stats()).as_deref() == Some("learning")
        });
        assert_eq!(rig.counter("alerts.network_observed"), 0);
        let movement = transfer(1, peer, 64 << 20);
        assert!(rig.net.try_linked(movement.clone(), None, image));
        assert!(rig.net.try_linked(movement, None, image));
        rig.observe(1);
        let (alerts, count) = rig.finish_with(samples);
        assert_eq!(count, learned, "duplicate must not train");
        assert_eq!(alerts.len(), usize::from(expected));
        if expected {
            assert_eq!(ids(&alerts), ["network:exfiltration"]);
        }
    }
}

#[test]
fn network_baselines_chunked_upload_stays_new_after_flush() {
    let tmp = trained();
    let state = tmp.path().join("state");
    let (mut path, _client, requests, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let (_net, thread, _control) = connect(&mut path, LEARN, no_lists);
    worker.run(requests.try_recv().unwrap());
    worker.maintain_network();
    let mut detector = path.network.take().unwrap();
    detector.sync();
    let mut stamper = stamper();
    let peer = "198.51.100.2:443";
    let attempt = fact(1, peer);
    let mut send = |seq, mut f: NetworkFact| {
        f.wall = attempt.wall;
        f.at = MonoTime::from_nanos(attempt.at.as_nanos() + seq);
        let record = NetworkRecord {
            boot_id: BOOT,
            seq,
            executable: Some(IMAGE),
            event: None,
            fact: f,
        };
        detector.fact(&record, &mut path, &mut stamper);
    };
    send(1, attempt.clone());
    // More calls than queue slots, but only one active lane-minute.
    for seq in 2..=513 {
        send(seq, transfer(1, peer, 64 << 10));
    }
    worker.turn_network();
    worker.turn_network();
    assert_eq!(samples(&state), 5);
    assert_eq!(baseline_status(&stats).as_deref(), Some("learning"));
    send(514, transfer(1, peer, 16 << 20));
    send(515, transfer(1, peer, 16 << 20));
    for request in requests.try_iter() {
        worker.run(request);
    }
    assert_eq!(ids(&reopened(&state)), ["network:exfiltration"]);
    // The last two chunks cannot be flushed within the deadline.
    worker.network.as_mut().unwrap().finish(
        &mut worker.store,
        health_clock,
        u64::MAX,
        Some(Instant::now()),
    );
    assert_eq!(samples(&state), 4);
    assert!(
        worker
            .store
            .network_baselines(
                &[],
                Some(&NetworkCoverage::from(&config(LEARN))),
                health_clock().1,
                u64::MAX
            )
            .unwrap()
            .incomplete()
    );
    assert!(thread.shutdown(Instant::now() + WAIT));
}

#[test]
fn network_baselines_failed_batch_preserves_prior_minutes() {
    let tmp = trained();
    let state = tmp.path().join("state");
    let (mut path, _client, requests, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let (_net, thread, _control) = connect(&mut path, LEARN, no_lists);
    worker.run(requests.try_recv().unwrap());
    worker.maintain_network();
    let mut detector = path.network.take().unwrap();
    detector.sync();
    let f = transfer(1, LISTED, 1);
    let record = NetworkRecord {
        boot_id: BOOT,
        seq: 1,
        executable: Some(IMAGE),
        event: None,
        fact: f,
    };
    let scope = NetworkCoverage::from(&config(LEARN));
    let earlier = NetworkObservation::from_live(&record).unwrap();
    worker
        .store
        .network_baselines(&[earlier], Some(&scope), health_clock().1, u64::MAX)
        .unwrap();
    detector.fact(&record, &mut path, &mut stamper());
    worker.retention.max_bytes = 1;
    worker.turn_network();
    worker.turn_network();
    assert_eq!(
        baseline_status(&stats).as_deref(),
        Some("baseline_store_failed")
    );
    worker.network.as_mut().unwrap().finish(
        &mut worker.store,
        health_clock,
        u64::MAX,
        Some(Instant::now()),
    );
    assert!(
        worker
            .store
            .network_baselines(&[], Some(&scope), health_clock().1, u64::MAX)
            .unwrap()
            .incomplete()
    );
    assert_eq!(samples(&state), 4);
    assert!(thread.shutdown(Instant::now() + WAIT));
}

#[test]
fn network_baselines_kernel_loss_spans_the_minute_boundary() {
    let mut rig = Rig::new("network-ring-loss", LEARN, "", no_lists);
    let detector = rig.live.network.as_mut().unwrap();
    detector.sync();
    let minute = 60 * SEC;
    let boundary = health_clock().1.as_unix_nanos() / minute * minute;
    detector.poll_losses(WallTime::from_unix_nanos(boundary - 1));
    for (seq, wall) in [(1, boundary - 2 * minute), (2, boundary - 1), (3, boundary)] {
        let mut f = transfer(seq, LISTED, 1);
        f.wall = WallTime::from_unix_nanos(wall);
        detector.fact(
            &NetworkRecord {
                boot_id: BOOT,
                seq,
                executable: Some(IMAGE),
                event: None,
                fact: f,
            },
            rig.live.output.as_mut().ok().unwrap(),
            &mut rig.ids,
        );
    }
    rig.net.gaps(syte_common::NetworkGaps {
        ring: Some(1),
        ..Default::default()
    });
    assert_eq!(rig.net.upstream_loss_count(), 1);
    detector.poll_losses(WallTime::from_unix_nanos(boundary + 1));
    // Only the observation two minutes earlier remains complete.
    assert_eq!(rig.finish_with(samples).1, 1);
}

#[test]
fn network_baselines_ignore_unlearnable_loopback_accounting_gaps() {
    let mut rig = Rig::start(trained(), LEARN, "", no_lists, false);
    test_support::wait_until("prior loaded", || {
        baseline_status(&rig.service.stats()).as_deref() == Some("learning")
    });
    let external = transfer(1, LISTED, 1);
    assert!(rig.net.try_linked(external, None, Some(IMAGE)));
    let mut close = transfer(2, "127.0.0.1:443", 4096);
    close.connection.local = Some("127.0.0.1:40000".parse().unwrap());
    close.actor = NetActor::Originator;
    close.phase = NetPhase::Closed;
    close.started = Some(close.at);
    close.traffic.as_mut().unwrap().source = ByteSource::SocketCounter;
    assert!(rig.net.try_linked(close, None, Some(FileId::new(7, 10))));
    rig.observe(2);
    assert_eq!(rig.counter("alerts.network_lost"), 1);
    assert_eq!(
        baseline_status(&rig.service.stats()).as_deref(),
        Some("learning")
    );
    assert_eq!(rig.finish_with(samples).1, 5);
}

#[test]
fn network_baselines_mark_expired_rejected_and_upstream_loss_partial() {
    for cause in ["expired", "rejected", "upstream"] {
        let mut rig = Rig::start(trained(), LEARN, "", no_lists, false);
        test_support::wait_until("prior loaded", || {
            baseline_status(&rig.service.stats()).as_deref() == Some("learning")
        });
        if cause == "expired" {
            let mut old = transfer(2, LISTED, 1);
            old.wall = WallTime::from_unix_nanos(old.wall.as_unix_nanos() - 599 * SEC);
            assert!(rig.net.try_send(old));
            test_support::wait_until("ticket queued", || {
                rig.net
                    .page(NetworkParams::default())
                    .is_some_and(|p| !p.records.items().is_empty())
            });
            thread::sleep(Duration::from_millis(1010));
        }
        let f = transfer(1, LISTED, 1);
        assert!(rig.net.try_linked(f.clone(), None, Some(IMAGE)));
        if cause == "upstream" {
            rig.net.gaps(syte_common::NetworkGaps {
                queue: Some(1),
                ..Default::default()
            });
        }
        rig.observe(1);
        let other = FileId::new(7, 10);
        if cause == "rejected" {
            let mut unrelated = transfer(3, LISTED, 1);
            unrelated.wall = f.wall;
            assert!(rig.net.try_linked(unrelated, None, Some(other)));
            rig.observe(2);
            let record = NetworkRecord {
                boot_id: BOOT,
                seq: 2,
                executable: Some(IMAGE),
                event: None,
                fact: f,
            };
            rig.live.network.as_mut().unwrap().fact(
                &record,
                rig.live.output.as_mut().ok().unwrap(),
                &mut rig.ids,
            );
        }
        if cause == "expired" {
            assert!(rig.counter("alerts.network_lost") > 0);
        }
        let (_, partial) = rig.finish_with(|state| {
            if cause == "rejected" {
                assert_eq!(samples_for(state, other), 1);
                assert_eq!(samples(state), 4);
            }
            let mut store = Store::open(state).unwrap();
            store
                .network_baselines(
                    &[],
                    Some(&NetworkCoverage::from(&config(LEARN))),
                    health_clock().1,
                    u64::MAX,
                )
                .unwrap()
                .incomplete()
        });
        assert!(partial, "{cause}");
    }
}

#[test]
fn network_baselines_only_opt_out_applies_before_rules_are_accepted() {
    use crate::network::{Feed, Inputs, Sources};

    let mut fx = Fixture::start(trained());
    let (net, worker, control) = connect(&mut fx.path, LEARN, no_lists);
    let (inputs, _facts, _tap) = Inputs::new();
    let sources = Sources {
        exec: None,
        datagrams: None,
        control: Some(control),
        host: true,
        proc_root: fx.tmp.path().into(),
    };
    let mut feed = Feed::start(net, worker, inputs, sources).unwrap();
    let disabled = config(&LEARN.replace("network_baselines = true", ""));
    assert!(feed.narrow(&disabled));
    assert!(!feed.narrow(&disabled));
    assert_eq!(
        baseline_status(&fx.service.stats()).as_deref(),
        Some("disabled")
    );
    // No Feed::reload: the replacement rules were refused.
    assert!(feed.flush(Instant::now() + WAIT));
    let (_tmp, state) = fx.shutdown();
    assert!(feed.finish(Instant::now() + WAIT));
    assert_eq!(samples(&state), 0);
}

#[test]
fn network_baselines_withdraw_on_reload_pause_and_disabled_restart() {
    let disabled = LEARN.replace("network_baselines = true", "network_baselines = false");
    for mode in ["reload", "pause", "startup"] {
        let text = if mode == "startup" { &disabled } else { LEARN };
        let mut rig = Rig::start(trained(), text, "", peers, false);
        if mode == "reload" {
            assert!(rig.control.narrows_baselines(&config(&disabled)));
            assert_eq!(rig.control.reload(&config(&disabled)), Ok(1));
            assert!(!rig.control.narrows_baselines(&config(&disabled)));
            // Re-enabling requires a restart, even with history still on.
            assert_eq!(rig.control.reload(&config(LEARN)), Ok(1));
            assert_eq!(
                baseline_status(&rig.service.stats()).as_deref(),
                Some("disabled")
            );
        } else if mode == "pause" {
            assert_eq!(rig.control.pause(true), Ok(0));
            assert_eq!(rig.control.pause(false), Ok(1));
            assert_eq!(rig.finish_with(samples).1, 0);
            continue;
        } else {
            assert_eq!(baseline_status(&rig.service.stats()), None);
        }
        assert!(
            rig.net
                .try_linked(transfer(1, "198.51.100.2:443", 64 << 20), None, Some(IMAGE))
        );
        assert!(rig.net.try_linked(fact(2, LISTED), None, Some(IMAGE)));
        rig.observe(2);
        let (alerts, count) = rig.finish_with(samples);
        assert_eq!(count, 0);
        assert_eq!(ids(&alerts), ["network:listed-peer"]);
    }
}

#[test]
fn network_baselines_disabled_worker_stays_attached_until_last_batch() {
    let tmp = trained();
    let (mut path, _client, requests, _stats) = detached();
    let (mut writer, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let scope = NetworkCoverage::from(&config(LEARN));
    let batch: Vec<_> = (1..=syte_store::BASELINE_BATCH_MAX)
        .map(|id| {
            NetworkObservation::from_live(&NetworkRecord {
                boot_id: BootId::from_bytes([1; 16]),
                seq: 1,
                executable: Some(FileId::new(8, id as u128)),
                event: None,
                fact: transfer(1, LISTED, 1),
            })
            .unwrap()
        })
        .collect();
    let now = health_clock().1;
    writer
        .store
        .network_baselines(&batch, Some(&scope), now, u64::MAX)
        .unwrap();
    let (_hooks, _link) = path.connect_network(BOOT, &Config::default()).unwrap();
    writer.run(requests.try_recv().unwrap());
    writer.maintain_network();
    assert!(writer.network.is_some());
    let deadline = Instant::now() + WAIT;
    while let Some(history) = &writer.network {
        assert!(Instant::now() < deadline);
        thread::sleep(history.wake().saturating_duration_since(Instant::now()));
        writer.maintain_network();
        writer.turn_network();
    }
    let left = writer
        .store
        .network_baselines(&[], None, now, u64::MAX)
        .unwrap();
    assert_eq!(left.removed, 0);
}

#[test]
fn network_baselines_failed_disabled_purge_stays_visible_until_retry() {
    let tmp = trained();
    let state = tmp.path().join("state");
    let (mut path, _client, requests, stats) = detached();
    let (mut writer, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let Some(refusing) = read_only(&state, || Store::open(&state).unwrap()) else {
        return;
    };
    let writable = std::mem::replace(&mut writer.store, refusing);
    let (_hooks, _link) = path.connect_network(BOOT, &Config::default()).unwrap();
    writer.run(requests.try_recv().unwrap());
    writer.maintain_network();
    assert_eq!(
        baseline_status(&stats).as_deref(),
        Some("baseline_purge_failed")
    );
    writer.store = writable;
    let deadline = Instant::now() + WAIT;
    while let Some(history) = &writer.network {
        assert!(Instant::now() < deadline);
        thread::sleep(history.wake().saturating_duration_since(Instant::now()));
        writer.maintain_network();
        writer.turn_network();
    }
    assert_eq!(baseline_status(&stats), None);
    drop(writer);
    assert_eq!(samples(&state), 0);
}

fn udp(bytes: u64) -> NetworkFact {
    let mut f = fact(1, LISTED);
    f.phase = NetPhase::UdpSend;
    f.peer_source = Some(PeerSource::Message);
    f.connection.protocol = Protocol::Udp;
    f.traffic = Some(Traffic {
        source: ByteSource::Syscall,
        sent: Some(bytes),
        received: None,
        sent_packets: None,
        received_packets: None,
    });
    f
}

#[test]
fn sensor_channel_burst_samples_only_durable_operations_and_keeps_live_bytes() {
    use crate::network::{Feed, Inputs, Sources};

    let tmp = TempDir::new("network-burst");
    let (mut path, _client, requests, stats) = detached();
    let (mut writer, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let (net, worker, control) = connect(&mut path, ALL, no_lists);
    writer.run(requests.try_recv().unwrap());
    let (inputs, facts, _tap) = Inputs::new();
    let sources = Sources {
        exec: Some(Arc::default()),
        datagrams: None,
        control: Some(control),
        host: true,
        proc_root: tmp.path().join("proc"),
    };
    let mut feed = Feed::start(net.clone(), worker, inputs, sources).unwrap();
    facts.try_send(fact(2, LISTED)).unwrap();
    let first = udp(1);
    for n in 1..=160 {
        let mut send = udp(n);
        send.at = MonoTime::from_nanos(first.at.as_nanos() + n);
        facts.try_send(send).unwrap();
    }
    let mut close = udp(1);
    close.phase = NetPhase::UdpClose;
    close.connection.direction = None;
    close.connection.remote = None;
    close.peer_source = None;
    close.traffic = None;
    facts.try_send(close).unwrap();
    assert!(feed.flush(Instant::now() + WAIT));
    writer.maintain_network();
    writer.turn_network();
    assert_eq!(counter(&stats, "alerts.network_stored"), 6);
    assert_eq!(counter(&stats, "alerts.network_store_lost"), 0);
    let page = || net.page(NetworkParams::default()).unwrap();
    test_support::wait_until("the measured second completed", || {
        health_clock().0.as_nanos() / SEC > (first.at.as_nanos() + 160) / SEC
    });
    let live = page();
    assert_eq!(live.gaps.store, None);
    assert_eq!(live.gaps.traffic, None);
    assert_eq!(live.records.items()[0].seq, 162);
    let total: u64 = live
        .traffic
        .items()
        .iter()
        .map(|b| b.traffic.sent.unwrap())
        .sum();
    assert_eq!(total, (1..=160).sum::<u64>());
    let rows = rows(&tmp.path().join("state"));
    assert_eq!(
        rows.iter().map(|r| r.seq).collect::<Vec<_>>(),
        [162, 5, 4, 3, 2, 1]
    );
    assert_eq!(rows[0].fact.phase, NetPhase::UdpClose);
    assert_eq!(rows[1].fact.traffic.unwrap().sent, Some(4));
    assert_eq!(rows[5].fact.phase, NetPhase::Attempt);
    assert!(feed.finish(Instant::now() + WAIT));
}

#[test]
fn udp_sample_keys_keep_distinct_evidence_and_reset_when_scope_changes() {
    let tmp = TempDir::new("network-samples");
    let (mut path, _client, requests, stats) = detached();
    let (mut writer, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let (net, worker, control) = connect(&mut path, ALL, no_lists);
    assert!(net.set_udp_verified(true));
    writer.run(requests.try_recv().unwrap());
    for n in 1..=8 {
        assert!(net.try_send(udp(n)));
    }
    let mut peer = udp(9);
    peer.connection.remote = Some("192.0.2.56:443".parse().unwrap());
    let mut connected = udp(10);
    connected.peer_source = Some(PeerSource::ConnectedSocket);
    let mut unknown = udp(11);
    unknown.connection.remote = None;
    unknown.peer_source = None;
    let mut caller = udp(12);
    caller.process = Some(ProcessKey::new(42, 2));
    let mut socket = udp(13);
    socket.socket.as_mut().unwrap().lifetime += 1;
    let mut ns = udp(14);
    ns.socket.as_mut().unwrap().netns += 1;
    let mut inbound = udp(15);
    inbound.phase = NetPhase::UdpReceive;
    inbound.connection.direction = Some(Direction::Inbound);
    let traffic = inbound.traffic.as_mut().unwrap();
    traffic.received = traffic.sent.take();
    for f in [peer, connected, unknown, caller, socket, ns, inbound] {
        assert!(net.try_send(f));
    }
    assert!(net.try_linked(udp(16), None, Some(FileId::new(2, 3))));
    assert!(net.try_linked(udp(17), Some(key(17)), None));
    let wait_for = |seq| {
        test_support::wait_until("sent to the history queue", || {
            net.page(NetworkParams::default())
                .unwrap()
                .records
                .items()
                .first()
                .is_some_and(|r| r.seq == seq)
        });
    };
    wait_for(17);
    writer.maintain_network();
    writer.turn_network();
    assert_eq!(counter(&stats, "alerts.network_stored"), 13);
    assert_eq!(control.pause(true), Ok(0));
    assert_eq!(control.pause(false), Ok(0));
    assert!(net.set_udp_verified(true));
    assert!(net.try_send(udp(18)));
    wait_for(18);
    let deadline = Instant::now() + WAIT;
    writer.network.take().unwrap().finish(
        &mut writer.store,
        health_clock,
        u64::MAX,
        Some(deadline),
    );
    assert_eq!(counter(&stats, "alerts.network_stored"), 14);
    assert_eq!(counter(&stats, "alerts.network_store_lost"), 0);
    let rows = rows(&tmp.path().join("state"));
    assert_eq!(rows[0].seq, 18);
    assert_eq!(
        rows.iter()
            .find(|r| r.seq == 11)
            .unwrap()
            .fact
            .connection
            .remote,
        None
    );
    assert!(worker.shutdown(deadline));
}

#[test]
fn sparse_udp_after_a_burst_and_the_first_operation_after_restart_survive() {
    let tmp = TempDir::new("network-sparse");
    let state = tmp.path().join("state");
    let config = config(
        "[agent]\nnetwork_monitor = true\nudp_monitor = true\n[store]\nnetwork_history_ms = 60000",
    );
    let next = BootId::from_bytes([2; 16]);
    for boot in [BOOT, next] {
        let (service, mut path) = AlertService::start(&state, limits()).unwrap();
        let (hooks, link) = path.connect_network(boot, &config).unwrap();
        let (net, worker) = Network::start(boot, &config, hooks).unwrap();
        let _control = link.connect(net.clone());
        assert!(net.set_udp_verified(true));
        if boot == BOOT {
            let first = udp(1);
            let start = first.at.as_nanos();
            for n in 0..10 {
                let mut send = first.clone();
                send.at = MonoTime::from_nanos(start + n);
                assert!(net.try_send(send));
            }
            test_support::wait_until("the burst window expired", || {
                health_clock().0.as_nanos() >= start + SEC
            });
        }
        assert!(net.try_send(udp(11)));
        let expected = if boot == BOOT { 11 } else { 1 };
        test_support::wait_until("all operations reached the queue", || {
            net.page(NetworkParams::default())
                .unwrap()
                .records
                .items()
                .first()
                .is_some_and(|r| r.seq == expected)
        });
        let deadline = Instant::now() + WAIT;
        assert!(service.shutdown(deadline));
        assert!(worker.shutdown(deadline));
    }
    let rows = rows(&state);
    assert_eq!(
        rows.iter().map(|r| (r.boot_id, r.seq)).collect::<Vec<_>>(),
        [
            (next, 1),
            (BOOT, 11),
            (BOOT, 4),
            (BOOT, 3),
            (BOOT, 2),
            (BOOT, 1)
        ]
    );
    assert!(rows.iter().all(|r| r.fact.traffic.is_none()));
}

#[test]
fn expired_rows_cannot_poison_the_fresh_part_of_a_batch() {
    let tmp = TempDir::new("network-expired");
    let (mut path, _client, requests, stats) = detached();
    let (mut writer, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let (net, worker, _control) = connect(&mut path, ALL, no_lists);
    assert!(net.set_udp_verified(true));
    writer.run(requests.try_recv().unwrap());
    for n in 1..=5 {
        let mut older = udp(n);
        older.wall = WallTime::from_unix_nanos(older.wall.as_unix_nanos() - 40 * SEC);
        assert!(net.try_send(older));
    }
    assert!(net.try_send(udp(6)));
    test_support::wait_until("all tickets arrived", || {
        net.page(NetworkParams::default())
            .unwrap()
            .records
            .items()
            .len()
            == 6
    });
    writer.clock = || {
        let (at, wall) = health_clock();
        (
            at,
            WallTime::from_unix_nanos(wall.as_unix_nanos() + 30 * SEC),
        )
    };
    writer.maintain_network();
    writer.turn_network();
    assert_eq!(counter(&stats, "alerts.network_store_lost"), 5);
    assert_eq!(
        net.page(NetworkParams::default()).unwrap().gaps.store,
        Some(5)
    );
    assert_eq!(counter(&stats, "alerts.network_stored"), 1);
    assert_eq!(rows(&tmp.path().join("state"))[0].seq, 6);
    assert!(worker.shutdown(Instant::now() + WAIT));
}

#[test]
fn a_read_does_not_clear_a_failed_prune_or_charge_it_as_lost_records() {
    let tmp = TempDir::new("network-prune");
    let state = tmp.path().join("state");
    let (mut path, _client, requests, stats) = detached();
    let (mut writer, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let Some(refusing) = read_only(&state, || Store::open(&state).unwrap()) else {
        return;
    };
    let writable = std::mem::replace(&mut writer.store, refusing);
    let (net, worker, control) = connect(&mut path, HISTORY, no_lists);
    writer.run(requests.try_recv().unwrap());
    writer.maintain_network();
    let check = |state: &str, reason: &str| {
        let checks = net.output_checks();
        let row = checks
            .iter()
            .find(|c| c.name.as_str() == "network_history")
            .unwrap();
        assert_eq!((row.state.as_str(), row.reason.as_str()), (state, reason));
    };
    check("degraded", "history_prune_failed");
    let params = NetworkParams::default();
    let read = net.history(params, &feed_hub(1 << 10)).unwrap().unwrap();
    writer.turn_network();
    writer.turn_network();
    let rows = read.answer.try_recv().unwrap();
    let (page, _) = net.snapshot(params, Some((read.generation, rows))).unwrap();
    assert_eq!(page.gaps.store, None);
    assert_eq!(counter(&stats, "alerts.network_store_lost"), 0);
    check("degraded", "history_prune_failed");
    // A failed write, unlike maintenance alone, loses one real candidate.
    assert!(net.try_send(fact(1, LISTED)));
    let deadline = Instant::now() + WAIT;
    let tick = |writer: &mut Worker| {
        assert!(Instant::now() < deadline);
        let wake = writer.network.as_ref().unwrap().wake();
        thread::sleep(wake.saturating_duration_since(Instant::now()));
        writer.maintain_network();
        writer.turn_network();
    };
    while counter(&stats, "alerts.network_store_lost") == 0 {
        tick(&mut writer);
    }
    assert_eq!(net.page(params).unwrap().gaps.store, Some(1));
    writer.store = writable;
    while net
        .output_checks()
        .iter()
        .any(|c| c.reason.as_str() == "history_prune_failed")
    {
        tick(&mut writer);
    }
    check("degraded", "loss_since_start");
    assert_eq!(control.reload(&config(NO_DETECTION)), Ok(0));
    writer.maintain_network();
    check("off", "disabled");
    assert_eq!(net.page(params).unwrap().gaps.store, None);
    assert!(net.history(params, &feed_hub(1 << 10)).unwrap().is_none());
    assert!(worker.shutdown(Instant::now() + WAIT));
}

#[test]
fn records_without_room_are_reported_and_alerts_take_their_space() {
    let tmp = TempDir::new("network-full");
    let (mut path, _client, requests, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let (net, thread, _control) = connect(&mut path, HISTORY, no_lists);
    worker.run(requests.try_recv().unwrap());
    let send = |id| {
        assert!(net.try_send(fact(id, LISTED)));
        test_support::wait_until("the worker recorded it", || {
            net.page(NetworkParams::default())
                .is_some_and(|p| p.records.items().first().is_some_and(|r| r.seq == id))
        });
    };
    send(1);
    worker.maintain_network();
    worker.turn_network();
    assert_eq!(counter(&stats, "alerts.network_stored"), 1);

    // Space for the alert only once the retained record is gone.
    let mut tries = 0;
    let done = write_first(
        &mut worker.store,
        worker.network.as_deref_mut(),
        health_clock,
        |_| {
            tries += 1;
            if tries == 1 {
                Err(syte_store::Error::Capacity)
            } else {
                Ok(())
            }
        },
    );
    assert!(done.is_ok());
    let losses = || {
        (
            counter(&stats, "alerts.network_store_lost"),
            path.shared.network.get().unwrap().cleared(),
        )
    };
    assert_eq!(losses(), (1, 1));
    let again = write_first(
        &mut worker.store,
        worker.network.as_deref_mut(),
        health_clock,
        |_| Err::<(), _>(syte_store::Error::Capacity),
    );
    assert!(matches!(again, Err(syte_store::Error::Capacity)));

    // Still the same episode: counted, not announced again.
    let turn = |worker: &mut Worker| {
        worker.maintain_network();
        thread::sleep(Duration::from_millis(250));
        worker.turn_network();
        worker.maintain_network();
    };
    let full = syte_store::NETWORK_HEADROOM_BYTES;
    worker.retention.max_bytes = full;
    send(2);
    turn(&mut worker);
    assert_eq!(losses(), (2, 1));
    // A stored record ends it. Then the next refusal clears that one too.
    worker.retention.max_bytes = u64::MAX;
    send(3);
    turn(&mut worker);
    assert_eq!(counter(&stats, "alerts.network_stored"), 2);
    assert_eq!(losses(), (2, 1));
    worker.retention.max_bytes = full;
    send(4);
    turn(&mut worker);
    assert_eq!(losses(), (4, 2));
    assert_eq!(counter(&stats, "alerts.network_stored"), 2);
    let gaps = net.page(NetworkParams::default()).unwrap().gaps;
    assert_eq!(gaps.store, Some(4), "reported to the client too");
    // `status` holds 256 counters and other sources leave room for these.
    let network = |c: &Counter| c.name.as_str().starts_with("alerts.network_");
    assert_eq!(stats.counters().iter().filter(|c| network(c)).count(), 4);
    assert_eq!(stats.delivery(), DeliveryHealth::default());
    assert!(thread.shutdown(Instant::now() + WAIT));
}

#[test]
fn a_changed_scope_withdraws_queued_records_without_calling_them_lost() {
    let tmp = TempDir::new("network-stale");
    let (mut path, _client, requests, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let (net, thread, control) = connect(&mut path, HISTORY, no_lists);
    worker.run(requests.try_recv().unwrap());
    for id in 1..=3 {
        assert!(net.try_send(fact(id, LISTED)));
    }
    test_support::wait_until("the worker queued them", || {
        net.page(NetworkParams::default())
            .is_some_and(|p| p.records.items().len() == 3)
    });
    assert_eq!(control.pause(true), Ok(0));
    worker.maintain_network();
    worker.turn_network();
    assert!(worker.network.is_some(), "paused, not off");
    assert_eq!(counter(&stats, "alerts.network_stored"), 0);
    assert_eq!(counter(&stats, "alerts.network_store_lost"), 0);
    assert_eq!(control.reload(&Config::default()), Ok(0));
    worker.maintain_network();
    assert!(worker.network.is_none(), "off for the rest of the run");
    drop(worker);
    assert!(rows(&tmp.path().join("state")).is_empty());
    assert!(thread.shutdown(Instant::now() + WAIT));
}

/// Fills the record queue beyond its end while the `alerts` thread is held.
fn saturate(net: &Network) -> u64 {
    let sent = 300;
    for id in 1..=sent {
        while !net.try_send(fact(id, LISTED)) {
            thread::sleep(Duration::from_millis(1));
        }
    }
    test_support::wait_until("the queue is full", || {
        net.page(NetworkParams::default())
            .is_some_and(|p| p.records.items().first().is_some_and(|r| r.seq == sent))
    });
    // The inbox may have been full on the way, which says nothing here.
    let gaps = net.page(NetworkParams::default()).unwrap().gaps;
    assert_eq!(gaps.store, Some(sent - 256));
    256
}

#[test]
fn paced_batches_yield_to_an_alert_at_the_real_store_cap_before_its_update() {
    let tmp = TempDir::new("network-cap");
    let (mut path, _client, requests, stats) = detached();
    let (mut writer, forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let (net, thread, _control) = connect(&mut path, HISTORY, no_lists);
    writer.run(requests.try_recv().unwrap());
    let queued = saturate(&net);
    writer.maintain_network();
    writer.turn_network();
    writer.turn_network();
    assert_eq!(
        counter(&stats, "alerts.network_stored"),
        64,
        "one paced batch"
    );
    let until = Instant::now() + WAIT;
    while counter(&stats, "alerts.network_stored") < queued {
        assert!(Instant::now() < until);
        let wake = writer.network.as_ref().unwrap().wake();
        thread::sleep(wake.saturating_duration_since(Instant::now()));
        writer.turn_network();
    }

    // The same production-sized live-page budget as the delivery cap test.
    // History was admitted before these unacknowledged alerts took its room.
    let mut ids = stamper();
    let arg = "a".repeat(8000);
    let mut large = |count: usize| {
        let cited: Vec<_> = (0..count)
            .map(|_| ids.stamp(bash(42, None, &arg)).unwrap())
            .collect();
        let mut alert = health_event(&mut ids, 1);
        let EventPayload::AlertRaise(body) = &mut alert.payload else {
            panic!("expected alert");
        };
        body.evidence.events = syte_common::List::from_items(cited.iter().map(Event::key));
        (alert, cited)
    };
    for _ in 0..68 {
        let (alert, cited) = large(syte_common::limits::ALERT_EVENTS_MAX);
        writer.store.store_alert(&alert, &cited).unwrap();
    }
    writer.prune();
    let live = writer.shared.store_bytes.load(Ordering::Relaxed);
    let cap = live + syte_store::ACK_HEADROOM_BYTES;
    assert!(cap >= 16 << 20);
    writer.retention.max_bytes = cap;
    let before = writer.store.last_change().unwrap();
    let (alert, cited) = large(4);
    let key = alert.key();
    assert!(matches!(
        writer.store.store_alert_bounded(&alert, &cited, cap),
        Err(syte_store::Error::Capacity)
    ));
    assert_eq!(writer.store.last_change().unwrap(), before);
    let bytes = alert.size_estimate() + cited.iter().map(Event::size_estimate).sum::<usize>();
    assert!(path.submit(
        Request::Store {
            alert: Box::new(alert),
            cited,
            then: None,
            bytes
        },
        bytes
    ));
    assert!(path.submit(Request::Update(update(key, 2)), 0));
    writer.run(requests.try_recv().unwrap());
    assert_eq!(writer.store.last_change().unwrap().get(), before.get() + 1);
    assert_eq!(counter(&stats, "alerts.network_store_lost"), queued);
    assert_eq!(path.shared.network.get().unwrap().cleared(), 1);
    assert!(rows(&tmp.path().join("state")).is_empty());
    writer.run(requests.try_recv().unwrap());
    assert_eq!(writer.store.last_change().unwrap().get(), before.get() + 2);
    assert_eq!(
        count_of(&writer.store.get_alert(key).unwrap().unwrap().alert),
        2
    );
    assert_eq!(forgotten.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(counter(&stats, "alerts.store_failed"), 0);
    assert_eq!(counter(&stats, "alerts.update_failed"), 0);
    assert!(!stats.delivery().degraded);
    assert!(thread.shutdown(Instant::now() + WAIT));
}

#[test]
fn a_saturated_record_queue_costs_alerts_nothing_and_drains_after_them() {
    let tmp = TempDir::new("network-saturated");
    let (mut path, client, requests, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let (net, thread, _control) = connect(&mut path, HISTORY, no_lists);
    worker.run(requests.try_recv().unwrap());
    let queued = saturate(&net);
    let flags = HealthFlags::default();
    let mut ids = stamper();
    for n in 0..WRITES_MAX as u64 {
        flags.raise(AgentAlert::QueueLoss);
        path.poll_health(&flags, at(n * 700), |e| ids.stamp(e));
    }
    let reads: Vec<_> = (0..READS_MAX)
        .map(|_| client.request(ClientRequest::Get(key(0))).unwrap())
        .collect();
    assert_eq!(counter(&stats, "alerts.store_refused"), 0);
    assert_eq!(counter(&stats, "alerts.read_refused"), 0);
    // A request always goes first, even with a full record queue.
    let mut taken = 0;
    for request in requests.try_iter() {
        worker.maintain_network();
        worker.run(request);
        taken += 1;
        assert_eq!(counter(&stats, "alerts.network_stored"), 0);
    }
    assert_eq!(taken, WRITES_MAX + READS_MAX);
    assert_eq!(counter(&stats, "alerts.stored"), WRITES_MAX as u64);
    drop(reads);

    path.requests.try_send(Request::Stop).ok().unwrap();
    path.shared
        .shutdown_deadline
        .set(Instant::now() + SHUTDOWN_RESERVE)
        .unwrap();
    path.shared.stopping.store(true, Ordering::Release);
    test_support::within("serve", move || serve(worker, requests));
    assert_eq!(counter(&stats, "alerts.network_stored"), queued);
    assert_eq!(counter(&stats, "alerts.network_store_lost"), 0);
    assert_eq!(rows(&tmp.path().join("state")).len(), 256);
    assert!(!stats.delivery().degraded);
    assert!(thread.shutdown(Instant::now() + WAIT));
}

#[test]
fn shutdown_without_time_left_stores_the_alerts_and_counts_the_records() {
    let tmp = TempDir::new("network-late");
    let (mut path, _client, requests, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let (net, thread, _control) = connect(&mut path, HISTORY, no_lists);
    worker.run(requests.try_recv().unwrap());
    let queued = saturate(&net);
    let flags = HealthFlags::default();
    flags.raise(AgentAlert::QueueLoss);
    let mut ids = stamper();
    path.poll_health(&flags, at(1), |e| ids.stamp(e));
    path.shared.shutdown_deadline.set(Instant::now()).unwrap();
    path.shared.stopping.store(true, Ordering::Release);
    test_support::within("serve", move || serve(worker, requests));
    assert_eq!(counter(&stats, "alerts.stored"), 1);
    assert_eq!(counter(&stats, "alerts.network_stored"), 0);
    assert_eq!(counter(&stats, "alerts.network_store_lost"), queued);
    assert!(thread.shutdown(Instant::now() + WAIT));
}

#[test]
fn one_live_fact_raises_one_alert_that_admits_it_has_no_event_and_history_none() {
    let mut rig = Rig::new("network-live", ALL, "", peers);
    let live = fact(1, LISTED);
    assert!(rig.net.try_send(live.clone()));
    rig.observe(1);
    test_support::wait_until("the record is stored", || {
        rig.counter("alerts.network_stored") == 1
    });
    // Neither a page, a durable page nor a repeated delivery is live input.
    assert_eq!(
        history(&rig.net, NetworkParams::default())
            .unwrap()
            .records
            .items()
            .len(),
        1
    );
    assert!(rig.net.page(NetworkParams::default()).is_some());
    assert!(rig.net.try_send(live.clone()));
    rig.live.health(&rig.flags, &mut rig.ids);
    let alerts = rig.finish();
    assert_eq!(ids(&alerts), ["network:listed-peer"]);
    assert_eq!(count_of(&alerts[0]), 1);
    assert!(
        title(&alerts[0]).ends_with("; no original event, cites the live socket record"),
        "{}",
        title(&alerts[0])
    );
    let alert = alerts[0].alert().unwrap();
    assert_eq!(alert.severity, Severity::Medium);
    assert!(alert.evidence.events.items().is_empty());
    assert_eq!(alert.evidence.connections.items(), [live.connection]);
}

#[test]
fn a_linked_start_is_reported_once_and_other_rules_do_not_need_the_direct_one() {
    for (local, expected) in [
        ("", vec!["LNX-C2-0001", "LNX-C2-0002"]),
        (OFF, vec!["LNX-C2-0002", "network:listed-peer"]),
    ] {
        for fact_first in [true, false] {
            let mut rig = Rig::new("network-linked", DETECT, local, peers);
            let exec = rig.event(executed("/dev/shm/example"));
            let live = fact(1, LISTED);
            if fact_first {
                assert!(rig.net.try_send(live.clone()));
                test_support::wait_until("the fact is live", || {
                    rig.net
                        .page(NetworkParams::default())
                        .is_some_and(|p| !p.records.items().is_empty())
                });
                rig.live.health(&rig.flags, &mut rig.ids);
            }
            let start = rig.event(connected(&live));
            if !fact_first {
                assert!(rig.net.try_send(live));
            }
            rig.observe(1);
            let (alerts, cited) = rig.finish_with(|state| {
                let store = Store::open(state).unwrap();
                let cited = |alert: &StoredAlert| {
                    let detail = store.get_alert(alert.event.key()).unwrap().unwrap();
                    detail.events.iter().map(Event::key).collect::<Vec<_>>()
                };
                reopened(state).iter().map(cited).collect::<Vec<_>>()
            });
            let network: Vec<_> = ids(&alerts)
                .into_iter()
                .filter(|id| id.starts_with("LNX-C2") || id.starts_with("network:"))
                .collect();
            assert_eq!(network, expected);
            for (alert, cited) in alerts.iter().zip(cited) {
                match rule_of(alert).as_slice() {
                    b"LNX-C2-0001" => assert_eq!(cited, [start.key()]),
                    b"LNX-C2-0002" | b"network:listed-peer" => {
                        assert_eq!(cited, [exec.key(), start.key()]);
                        assert!(!title(alert).contains("no original event"));
                    }
                    _ => {}
                }
            }
        }
    }
}

#[test]
fn direct_list_match_still_corroborates_the_tcp_beacon() {
    let mut rig = Rig::new("network-linked-beacon", DETECT, "", peers);
    let now = health_clock().0.as_nanos();
    // Supply a synthetic cadence directly: a live ticket lasts only five seconds.
    for seq in 1..=6 {
        let mut f = fact(seq, LISTED);
        f.at = MonoTime::from_nanos(now - (6 - seq) * 10 * SEC);
        let event = rig.event(connected(&f));
        let record = NetworkRecord {
            boot_id: BOOT,
            seq,
            executable: None,
            event: Some(event.key()),
            fact: f,
        };
        rig.live.network.as_mut().unwrap().fact(
            &record,
            rig.live.output.as_mut().ok().unwrap(),
            &mut rig.ids,
        );
    }
    let alerts = rig.finish();
    let rules = ids(&alerts);
    assert!(rules.iter().any(|id| id == "LNX-C2-0001"));
    assert!(!rules.iter().any(|id| id == "network:listed-peer"));
    let beacon = alerts
        .iter()
        .find(|a| rule_of(a) == b"network:beacon")
        .unwrap();
    assert!(title(beacon).contains("listed"));
}

#[test]
fn a_burst_of_starts_does_not_report_the_same_listed_peer_twice() {
    for (local, linked, inbound, expected) in [
        ("", true, false, "LNX-C2-0001"),
        ("", false, true, "LNX-C2-0001"),
        (OFF, true, false, "network:listed-peer"),
    ] {
        let mut rig = Rig::new("network-starts", DETECT, local, peers);
        let mut live = fact(1, LISTED);
        if inbound {
            live.phase = NetPhase::Accept;
            live.connection.direction = Some(Direction::Inbound);
        }
        let start = rig.event(SensorEvent {
            payload: if inbound {
                EventPayload::NetAccept(live.connection.clone())
            } else {
                EventPayload::NetConnect(live.connection.clone())
            },
            ..connected(&live)
        });
        // More than the citation cache holds while the feed waits for an image.
        for id in 2..=257 {
            rig.event(connected(&fact(id, "198.51.100.1:443")));
        }
        assert!(
            rig.net
                .try_linked(live, linked.then_some(start.key()), None)
        );
        rig.observe(1);
        let alerts = rig.finish();
        assert_eq!(ids(&alerts), [expected]);
        assert_eq!(count_of(&alerts[0]), 1);
        let cited = alerts[0].alert().unwrap().evidence.events.items();
        assert_eq!(cited, [start.key()]);
    }
}

#[test]
fn a_direct_match_does_not_hide_nearby_unlinked_operations() {
    let mut rig = Rig::new("network-distinct", DETECT, "", peers);
    let first = fact(1, LISTED);
    rig.event(SensorEvent {
        payload: EventPayload::NetConnect(first.connection.clone()),
        ..connected(&first)
    });
    for id in 2..=6 {
        let mut other = first.clone();
        other.socket.as_mut().unwrap().lifetime = id;
        match id {
            2 => other.at = MonoTime::from_nanos(first.at.as_nanos() + 1),
            3 => other.process = Some(ProcessKey::new(42, 2)),
            4 => other.connection.local.as_mut().unwrap().set_port(40001),
            5 => other.connection.remote.as_mut().unwrap().set_port(8443),
            _ => {
                other.phase = NetPhase::Accept;
                other.connection.direction = Some(Direction::Inbound);
            }
        }
        assert!(rig.net.try_send(other));
    }
    rig.observe(5);
    let alerts = rig.finish();
    let matches = |rule: &[u8]| {
        alerts
            .iter()
            .filter(|a| rule_of(a) == rule)
            .map(count_of)
            .sum::<u32>()
    };
    assert_eq!(matches(b"LNX-C2-0001"), 1);
    assert_eq!(matches(b"network:listed-peer"), 5);
}

#[test]
fn an_approval_adds_to_the_ordinary_list_and_never_takes_from_it() {
    const DIRECT: &str = "LNX-C2-0001";
    const SEQUENCE: &str = "LNX-C2-0002";
    const FACT: &str = "network:listed-peer";
    // The rule's own title, as without detection, or the lists it names.
    const PLAIN: &str = "Network connection with an IP address on an indicator list";
    const APPROVED: &str = "; approved list local-ip (192.0.2.55/32, published ";
    const ALSO: &str = "; also on ordinary local list local-blocked";
    type Case = (
        &'static str,
        &'static str,
        bool,
        Load,
        &'static [&'static str],
        &'static [&'static str],
        &'static [&'static str],
    );
    // (case, override, on the ordinary list, approval, rules without
    //  detection, rules with it, what the direct alert's title adds)
    let cases: [Case; 9] = [
        (
            "ordinary only",
            "",
            true,
            no_lists,
            &[DIRECT],
            &[DIRECT],
            &[],
        ),
        (
            "approved only",
            "",
            false,
            peers,
            &[SEQUENCE],
            &[DIRECT, SEQUENCE],
            &[APPROVED],
        ),
        (
            "both",
            "",
            true,
            peers,
            &[DIRECT],
            &[DIRECT],
            &[APPROVED, ALSO],
        ),
        (
            "neither",
            "",
            false,
            no_lists,
            &[SEQUENCE],
            &[SEQUENCE],
            &[],
        ),
        (
            "expired, ordinary",
            "",
            true,
            expired,
            &[DIRECT],
            &[DIRECT],
            &[],
        ),
        (
            "expired only",
            "",
            false,
            expired,
            &[SEQUENCE],
            &[SEQUENCE],
            &[],
        ),
        (
            "disabled, ordinary",
            OFF,
            true,
            no_lists,
            &[SEQUENCE],
            &[SEQUENCE],
            &[],
        ),
        (
            "disabled, approved",
            OFF,
            false,
            peers,
            &[SEQUENCE],
            &[SEQUENCE, FACT],
            &[],
        ),
        (
            "disabled, both",
            OFF,
            true,
            peers,
            &[SEQUENCE],
            &[SEQUENCE, FACT],
            &[],
        ),
    ];
    let check = |(case, local, ordinary, load, without, with, adds): Case| {
        let mut seen = Vec::new();
        for (text, expected) in [(NO_DETECTION, without), (DETECT, with)] {
            let mut rig = Rig::with_ordinary("network-table", text, local, load, ordinary);
            rig.event(executed("/dev/shm/example"));
            let live = fact(1, LISTED);
            rig.event(connected(&live));
            if text == DETECT {
                assert!(rig.net.try_send(live));
                rig.observe(1);
            }
            let mut alerts = rig.finish();
            alerts.retain(|a| !rule_of(a).starts_with(b"LNX-EXEC-"));
            alerts.sort_by_key(rule_of);
            assert_eq!(ids(&alerts), expected, "{case}");
            if let Some(direct) = alerts.iter().find(|a| rule_of(a) == DIRECT.as_bytes()) {
                let title = title(direct);
                let rest = title.strip_prefix(PLAIN).unwrap();
                let adds = if text == DETECT { adds } else { &[] };
                assert!(
                    adds.iter().all(|part| rest.contains(part)),
                    "{case}: {title}"
                );
                assert_eq!(rest.is_empty(), adds.is_empty(), "{case}: {title}");
                assert_eq!(rest.contains(ALSO), adds.contains(&ALSO), "{case}: {title}");
            }
            seen.push(alerts);
        }
        // Whatever an alert says without detection, it says with it.
        for before in &seen[0] {
            let after = seen[1].iter().find(|a| rule_of(a) == rule_of(before));
            let (before, after) = (before.alert().unwrap(), after.unwrap().alert().unwrap());
            assert_eq!(before.severity, after.severity, "{case}");
            assert_eq!(before.confidence, after.confidence, "{case}");
            assert_eq!(before.category, after.category, "{case}");
            assert_eq!(before.count, after.count, "{case}");
            assert_eq!(before.evidence.events, after.evidence.events, "{case}");
        }
    };
    // Each case loads the whole pack twice.
    thread::scope(|scope| {
        for case in cases {
            scope.spawn(move || check(case));
        }
    });
}

#[test]
fn a_receive_matches_a_list_only_if_the_message_named_its_sender() {
    for (phase, source, expected) in [
        (NetPhase::UdpReceive, Some(PeerSource::ConnectedSocket), 0),
        (NetPhase::UdpReceive, None, 0),
        (NetPhase::UdpReceive, Some(PeerSource::Message), 1),
        (NetPhase::UdpSend, Some(PeerSource::ConnectedSocket), 1),
    ] {
        let mut rig = Rig::new("network-receive", ALL, "", peers);
        assert!(rig.net.set_udp_verified(true));
        let mut live = fact(1, LISTED);
        live.phase = phase;
        live.peer_source = source;
        live.connection.protocol = Protocol::Udp;
        if phase == NetPhase::UdpReceive {
            live.connection.direction = Some(Direction::Inbound);
        }
        assert!(rig.net.try_send(live));
        rig.observe(1);
        let alerts = rig.finish();
        let listed = ids(&alerts)
            .into_iter()
            .filter(|id| id == "network:listed-peer")
            .count();
        assert_eq!(listed, expected, "{phase:?} {source:?}");
    }
}

#[derive(Clone)]
enum Input {
    /// A new attempt to [`LISTED`], delivered as event and as fact.
    Attempt,
    /// A fact of an earlier run, delivered again.
    Replay(Box<NetworkFact>),
}

/// Gives the pipeline and the feed the same starts, like the real sensor:
/// `now` at once, `last` only while it is being stopped.
struct Starts {
    name: syte_common::Ident,
    now: Vec<Input>,
    last: Vec<Input>,
    facts: Option<SyncSender<NetworkFact>>,
}

impl syte_common::Sensor for Starts {
    fn name(&self) -> &syte_common::Ident {
        &self.name
    }

    fn kinds(&self) -> &[syte_common::EventKind] {
        &[syte_common::EventKind::NetConnect]
    }

    fn run(&mut self, ctx: syte_common::SensorContext<'_>) -> Result<(), syte_common::SensorError> {
        let send = |input: &Input| {
            let fact = match input {
                Input::Attempt => {
                    let fact = fact(1, LISTED);
                    ctx.emit(SensorEvent {
                        payload: EventPayload::NetConnect(fact.connection.clone()),
                        ..connected(&fact)
                    });
                    fact
                }
                Input::Replay(fact) => (**fact).clone(),
            };
            if let Some(facts) = &self.facts {
                facts.send(fact).unwrap();
            }
        };
        self.now.iter().for_each(send);
        while !ctx.stop_requested() {
            thread::sleep(Duration::from_millis(1));
        }
        self.last.iter().for_each(send);
        Ok(())
    }
}

/// What a run left behind.
struct Left {
    /// Rule, title, count and cited events, in rule order.
    alerts: Vec<(String, String, u32, Vec<EventKey>)>,
    rows: Vec<NetworkRecord>,
    /// The durable `network.list` page before the stop.
    listed: Vec<NetworkRecord>,
    counters: Vec<String>,
}

/// One whole run over `state`: sensor, queue, consumer, feed, worker, alerts
/// and history, started and stopped by the daemon's own functions. `None`
/// leaves the network parts out entirely, as before they existed.
fn whole_run(
    state: &Path,
    rules: &Arc<ConfigState>,
    boot: u8,
    text: Option<&str>,
    now: &[Input],
    last: &[Input],
) -> Left {
    use crate::daemon::{drain, finish, start_network, tapped_consumer};
    use crate::pipeline::{Pipeline, SHUTDOWN_DEADLINE};

    let boot = BootId::from_bytes([boot; 16]);
    let (service, mut path) = AlertService::start(state, limits()).unwrap();
    let stats = service.stats();
    let started = text.and_then(|text| {
        start_network(&config(text), boot, Some(&mut path), |link| {
            link.load = peers;
        })
    });
    let (started, sockets, tap) = match started {
        Some((started, (_, facts), tap)) => (Some(started), Some(facts), Some(tap)),
        None => (None, None, None),
    };
    let mut feed = started.map(|s| s.feed(None, None, true, "/proc".into()).unwrap());
    let net = feed.as_ref().map(crate::network::Feed::network);
    let hub = feed_hub(1 << 20);
    let lineage = Lineage::new(None);
    let (consumer, _) = tapped_consumer(Some(path), &hub, lineage, rules, Arc::default(), tap);
    let sensor = Starts {
        name: syte_common::Ident::new("process").unwrap(),
        now: now.to_vec(),
        last: last.to_vec(),
        facts: sockets,
    };
    let pipeline = Pipeline::start(
        64,
        vec![Box::new(sensor)],
        EventStamper::new(boot, HOST),
        consumer,
        Box::new(|| panic!("consumer failed")),
    )
    .unwrap();
    let fresh = now.iter().filter(|i| matches!(i, Input::Attempt)).count() as u64;
    test_support::wait_until("the starts are consumed", || {
        pipeline.stats().snapshot().queue.consumed == fresh
    });
    let mut listed = Vec::new();
    if let Some(net) = &net {
        let replayed = now.len() as u64 - fresh;
        test_support::wait_until("the facts are recorded or refused", || {
            net.page(NetworkParams::default())
                .unwrap()
                .gaps
                .invalid
                .unwrap_or(0)
                == replayed
                && counter(&stats, "alerts.network_stored") == fresh
                && counter(&stats, "alerts.network_observed") == fresh
        });
        // Twice: reading is not live input either.
        for _ in 0..2 {
            let page = history(net, NetworkParams::default()).unwrap();
            listed = page.records.items().to_vec();
        }
    }
    let deadline = Instant::now() + SHUTDOWN_DEADLINE;
    let (report, flushed) = drain(pipeline, feed.as_mut(), others_deadline(deadline));
    assert!(report.is_clean() && flushed);
    assert!(
        Instant::now() < others_deadline(deadline),
        "within the reserve"
    );
    assert_eq!(finish(Some(service), feed, deadline), (true, true));
    if net.is_some() {
        assert_eq!(counter(&stats, "alerts.network_store_lost"), 0);
        assert_eq!(counter(&stats, "alerts.network_lost"), 0);
    }
    let store = Store::open(state).unwrap();
    let mut alerts: Vec<_> = store
        .list_alerts(&AlertQuery::default())
        .unwrap()
        .iter()
        .map(|a| {
            let detail = store.get_alert(a.event.key()).unwrap().unwrap();
            let cited = detail.events.iter().map(|e| {
                assert!(matches!(e.payload, EventPayload::NetConnect(_)));
                e.key()
            });
            let rule = String::from_utf8(rule_of(a)).unwrap();
            (rule, title(a), count_of(a), cited.collect())
        })
        .collect();
    alerts.sort_by(|a, b| a.0.cmp(&b.0));
    drop(store);
    let counters = stats.counters();
    Left {
        alerts,
        rows: rows(state),
        listed,
        counters: counters.iter().map(|c| c.name.to_string()).collect(),
    }
}

#[test]
fn one_listed_attempt_is_one_alert_one_row_and_one_record_across_a_restart() {
    for ordinary in [true, false] {
        let tmp = TempDir::new("network-whole");
        let rules = listed_rules(&tmp, "", ordinary);
        let state = tmp.path().join("state");
        let first = whole_run(&state, &rules, 1, Some(ALL), &[Input::Attempt], &[]);
        let [(rule, title, 1, cited)] = first.alerts.as_slice() else {
            panic!("one alert once: {:?}", first.alerts);
        };
        assert_eq!(rule, "LNX-C2-0001");
        assert!(title.contains("approved list local-ip"), "{title}");
        let [connect] = cited.as_slice() else {
            panic!("one citation");
        };
        let [row] = first.rows.as_slice() else {
            panic!("one row");
        };
        assert_eq!(row.event, Some(*connect), "the row cites the same event");
        assert_eq!(first.listed, first.rows);

        let replay = [Input::Replay(Box::new(row.fact.clone()))];
        let second = whole_run(&state, &rules, 2, Some(ALL), &replay, &[]);
        assert_eq!(second.alerts, first.alerts);
        assert_eq!(second.rows, first.rows);
        assert_eq!(second.listed, first.rows, "still readable, still one");
    }
}

#[test]
fn evidence_of_the_last_moment_is_stored_and_raised_before_the_stop() {
    // Without the direct rule, only the socket fact can raise this.
    for (local, expected) in [("", "LNX-C2-0001"), (OFF, "network:listed-peer")] {
        let tmp = TempDir::new("network-tail");
        let rules = listed_rules(&tmp, local, false);
        let state = tmp.path().join("state");
        let run = whole_run(&state, &rules, 1, Some(ALL), &[], &[Input::Attempt]);
        let [(rule, title, 1, cited)] = run.alerts.as_slice() else {
            panic!("one alert once: {:?}", run.alerts);
        };
        assert_eq!(rule, expected);
        assert!(!title.contains("no original event"), "{title}");
        assert_eq!(run.rows.len(), 1);
        assert_eq!(run.rows[0].event.as_slice(), cited.as_slice());
    }
}

#[test]
fn without_opt_ins_the_same_attempt_does_exactly_what_it_did_before() {
    let run = |text: Option<&str>, ordinary| {
        let tmp = TempDir::new("network-unchanged");
        let rules = listed_rules(&tmp, "", ordinary);
        let state = tmp.path().join("state");
        whole_run(&state, &rules, 1, text, &[Input::Attempt], &[])
    };
    for ordinary in [true, false] {
        let before = run(None, ordinary);
        let off = run(Some(""), ordinary);
        assert_eq!(off.alerts.len(), usize::from(ordinary));
        assert_eq!(off.alerts, before.alerts);
        assert_eq!(off.counters, before.counters);
        assert!(off.rows.is_empty() && off.listed.is_empty());
    }
}

#[test]
fn new_peers_are_counted_and_never_alert() {
    let mut rig = Rig::new("network-novel", DETECT, "", no_lists);
    for id in 1..=20 {
        assert!(rig.net.try_send(fact(id, &format!("198.51.100.{id}:443"))));
    }
    rig.observe(20);
    let page = rig.net.page(NetworkParams::default()).unwrap();
    let activity = page.activity.unwrap();
    assert_eq!(activity.items().len(), 8);
    assert!(activity.items().iter().all(|row| row.omitted == 12));
    assert_eq!(page.gaps.activity, Some(0));
    assert_eq!(rig.counter("alerts.network_lost"), 0);
    assert_eq!(rig.counter("alerts.raised"), 0);
    assert!(rig.finish().is_empty());
}

#[test]
fn shared_tcp_close_after_connector_exit_keeps_detection_live() {
    let mut rig = Rig::new("network-shared-close", DETECT, "", no_lists);
    let mut start = fact(1, "127.0.0.1:443");
    start.connection.local = Some("127.0.0.1:40000".parse().unwrap());
    start.started = Some(start.at);
    rig.event(connected(&start));
    let (ts_mono_ns, ts_wall) = health_clock();
    rig.event(SensorEvent {
        ts_mono_ns,
        ts_wall,
        proc: start.process.map(ProcessRef::new),
        payload: EventPayload::ProcessExit(syte_common::Exit::default()),
    });
    let (at, wall) = health_clock();
    let close = NetworkFact {
        at,
        wall,
        phase: NetPhase::Closed,
        actor: NetActor::Originator,
        ..start.clone()
    };
    assert!(rig.net.try_send(start));
    assert!(rig.net.try_send(close));
    rig.observe(2);
    let page = rig.net.page(NetworkParams::default()).unwrap();
    let detector = page
        .coverage
        .checks
        .items()
        .iter()
        .find(|c| c.name.as_str() == "network_detection")
        .unwrap();
    assert_eq!(detector.reason.as_str(), "detector_poll");
    assert_eq!(rig.counter("alerts.network_lost"), 0);
    assert!(rig.finish().is_empty());
}

#[test]
fn losing_the_detector_withdraws_activity_even_with_the_sender_alive() {
    let mut rig = Rig::new("network-disconnected", DETECT, "", no_lists);
    assert!(rig.net.try_send(fact(1, LISTED)));
    rig.observe(1);
    let page = rig.net.page(NetworkParams::default()).unwrap();
    assert_eq!(page.activity.unwrap().items().len(), 1);
    drop(rig.live.network.take());
    let page = rig.net.page(NetworkParams::default()).unwrap();
    assert!(page.activity.is_none() && page.gaps.activity.is_none());
    assert!(rig.finish().is_empty());
}

#[test]
fn a_pause_withdraws_live_evidence_and_indicators() {
    let mut rig = Rig::new("network-paused", DETECT, "", peers);
    assert!(rig.net.try_send(fact(1, LISTED)));
    test_support::wait_until("the fact is live", || {
        rig.net
            .page(NetworkParams::default())
            .is_some_and(|p| !p.records.items().is_empty())
    });
    // Held for its event when the pause comes.
    rig.live.health(&rig.flags, &mut rig.ids);
    assert_eq!(rig.control.pause(true), Ok(0));
    assert!(!rig.net.try_send(fact(2, LISTED)));
    let wait = rig.live.health(&rig.flags, &mut rig.ids);
    assert_eq!(wait, Some(HEALTH_INTERVAL));
    rig.event(connected(&fact(3, LISTED)));
    assert_eq!(rig.counter("alerts.network_observed"), 0);
    assert_eq!(rig.control.pause(false), Ok(1));
    assert!(rig.net.try_send(fact(4, LISTED)));
    rig.observe(1);
    assert_eq!(rig.counter("alerts.network_lost"), 0);
    assert_eq!(rig.control.reload(&Config::default()), Ok(0));
    assert_eq!(rig.live.health(&rig.flags, &mut rig.ids), None);
    let alerts = rig.finish();
    assert_eq!(ids(&alerts), ["network:listed-peer"]);
}

#[test]
fn a_busy_writer_defers_network_evidence_and_keeps_room_for_live_alerts() {
    let mut rig = Rig::new("network-pacing", DETECT, "", peers);
    let shared = Arc::clone(&rig.live.output.as_ref().ok().unwrap().shared);
    for id in 1..=3 {
        assert!(rig.net.try_send(fact(id, LISTED)));
    }
    thread::sleep(Duration::from_millis(600));
    shared
        .writes_queued
        .fetch_add(WRITES_MAX / 4, Ordering::AcqRel);
    assert_eq!(
        rig.live.health(&rig.flags, &mut rig.ids),
        Some(SCAN_POLL),
        "asks for another look instead of taking a slot"
    );
    assert_eq!(rig.counter("alerts.network_observed"), 0);
    assert_eq!(rig.counter("alerts.raised"), 0);
    release(&shared.writes_queued, WRITES_MAX / 4);
    rig.observe(3);
    assert_eq!(rig.counter("alerts.store_refused"), 0);
    assert_eq!(count_of(&rig.finish()[0]), 3);
}

#[test]
fn a_listed_question_cites_no_event_and_stores_no_name() {
    let mut rig = Rig::new("network-dns", ALL, "", names);
    assert!(rig.net.set_udp_verified(true));
    // The new generation reaches the consumer before the question does.
    rig.live.health(&rig.flags, &mut rig.ids);
    assert!(rig.net.try_dns(DnsEvidence {
        at: health_clock().0,
        local: "192.0.2.1:40000".parse().unwrap(),
        remote: "192.0.2.2:53".parse().unwrap(),
        netns: Some(5),
        question: NameText::from("host.example.com"),
        qtype: 1,
        answer: None,
        ttl_s: None,
        expires: None,
        requester: Some(ProcessKey::new(42, 1)),
    }));
    rig.observe(1);
    let (alerts, retained) = rig.finish_with(rows);
    assert_eq!(ids(&alerts), ["network:listed-domain"]);
    assert!(title(&alerts[0]).ends_with("; no original event, cites the live DNS question"));
    let text = format!("{:?}", alerts[0]);
    assert!(!text.contains("example"));
    assert!(retained.is_empty(), "questions are never retained");
}
