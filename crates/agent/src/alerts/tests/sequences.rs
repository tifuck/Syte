//! Synthetic two-step events; no executable, connection or watched file.

use syte_common::{Confidence, Connection, Direction, FileEvent, Protocol};

use super::*;
use crate::reload::{Outcome, reload};

const IMAGE: &str = "/dev/shm/example";

fn image(path: &str, secs: u64) -> SensorEvent {
    let mut event = bash(42, None, "unit");
    (event.ts_mono_ns, event.ts_wall) = at(secs)();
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

fn connect(secs: u64) -> SensorEvent {
    SensorEvent {
        ts_mono_ns: mono(secs),
        ts_wall: wall(secs),
        proc: Some(ProcessRef::new(ProcessKey::new(42, 1))),
        payload: EventPayload::NetConnect(Connection {
            protocol: Protocol::Tcp,
            direction: Some(Direction::Outbound),
            local: None,
            remote: Some("192.0.2.55:443".parse().unwrap()),
        }),
    }
}

struct Stream {
    live: LiveRules,
    flags: HealthFlags,
    ids: EventStamper,
    tree: ProcessTree,
}

impl Stream {
    fn new(state: &Arc<ConfigState>, path: Option<AlertPath>) -> Self {
        let (mut live, _) = LiveRules::new(Arc::clone(state), path, Arc::default());
        // Disconnect the real /proc worker. Supply verified results explicitly.
        live.exec = ExecIoc::channels(Arc::default()).0;
        Self {
            live,
            flags: HealthFlags::default(),
            ids: stamper(),
            tree: ProcessTree::new(8, 1 << 20),
        }
    }

    fn send(&mut self, sensor: SensorEvent) -> Event {
        let event = self.ids.stamp(sensor).unwrap();
        self.tree.observe(&event);
        self.live
            .consume_stamped(event.clone(), Some(&self.tree), &self.flags, &mut self.ids);
        event
    }

    fn verified(&mut self, event: &Event, digest: Sha256) {
        let snapshot = event.proc.as_ref().unwrap().snapshot.as_ref().unwrap();
        let checked = Checked {
            event: event.clone(),
            path: snapshot.exe.clone().unwrap(),
            file_id: snapshot.exe_id.unwrap(),
            digest,
            pinned: None,
        };
        self.live.raise_execs(vec![checked], &mut self.ids);
    }

    fn finish(mut self) {
        self.live.finish(&self.flags, &mut self.ids);
    }
}

#[test]
fn sequence_preserves_verified_events_and_the_live_and_replay_notification_agree() {
    let fx = Fixture::new("sequence-feed");
    let config = live_config(&fx.tmp, "");
    let hub = feed_hub(1 << 20);
    let client = fx.service.client(Some(Arc::clone(&hub)));
    let feed = subscribe(&client, 1);
    let stats = fx.stats();
    let mut stream = Stream::new(&config, Some(fx.path));
    let first = stream.send(image(IMAGE, 1));
    assert_eq!(counter(&stats, "alerts.sequence_active"), 2);
    let digest = Sha256::from_bytes([7; 32]);
    stream.verified(&first, digest);
    let last = stream.send(connect(2));
    assert_eq!(counter(&stats, "alerts.sequence_evicted"), 0);
    stream.finish();

    let ClientAnswer::List(Ok(page)) = answer(&client.request(list_all()).unwrap()) else {
        panic!("missing replay")
    };
    let high = page
        .alerts
        .into_iter()
        .filter(|row| row.alert.alert().unwrap().severity == Severity::High)
        .collect::<Vec<_>>();
    assert_eq!(high.len(), 1);
    let row = &high[0];
    let replay = alert_item(row.alert.clone(), row.reopened, AlertHistory::default()).unwrap();
    let live = std::iter::from_fn(|| fed(&hub, &feed))
        .filter(|item| item.alert.alert().unwrap().severity == Severity::High)
        .collect::<Vec<_>>();
    assert_eq!(live, [replay]);
    let alert = row.alert.alert().unwrap();
    assert_eq!(alert.rule_id.as_str(), Some("LNX-C2-0002"));
    assert_eq!(alert.confidence, Confidence::Medium);
    assert_eq!(alert.count.get(), 1);
    let evidence = &alert.evidence;
    assert_eq!(evidence.events.items(), [first.key(), last.key()]);
    assert_eq!(evidence.connections.items().len(), 1);
    assert_eq!(evidence.files.items()[0].id, Some(FileId::new(1, 7)));
    assert_eq!(evidence.files.items()[0].sha256, Some(digest));
    assert_eq!(
        evidence.processes.items().last().unwrap().snapshot,
        first.proc.as_ref().unwrap().snapshot
    );
    let pending = client
        .request(ClientRequest::Get(row.alert.event.key()))
        .unwrap();
    let ClientAnswer::Get(Ok(Some(detail))) = answer(&pending) else {
        panic!("missing sequence detail")
    };
    assert_eq!(detail.events, [first, last]);
    assert!(fx.service.shutdown(Instant::now() + WAIT));
}

#[test]
fn reexec_never_inherits_an_old_digest_or_labels_a_write_to_a_reused_inode() {
    let fx = Fixture::new("sequence-reexec");
    let config = live_config(&fx.tmp, "");
    let mut stream = Stream::new(&config, Some(fx.path));
    let old = stream.send(image(IMAGE, 1));
    stream.verified(&old, Sha256::from_bytes([3; 32]));
    let new = stream.send(image(IMAGE, 2));
    let connection = stream.send(connect(3));
    stream.verified(&new, Sha256::from_bytes([4; 32]));
    let write = stream.send(SensorEvent {
        payload: EventPayload::FileWriteClose(FileEvent {
            path: "/etc/cron.d/example".into(),
            id: Some(FileId::new(1, 7)),
            meta: None,
        }),
        ..connect(4)
    });
    stream.finish();
    assert!(fx.service.shutdown(Instant::now() + WAIT));
    let store = Store::open(&fx.state).unwrap();
    let alerts = store.list_alerts(&AlertQuery::default()).unwrap();
    for (rule, last) in [("LNX-C2-0002", connection), ("LNX-PERSIST-0005", write)] {
        let stored = alerts
            .iter()
            .find(|a| rule_of(a) == rule.as_bytes())
            .unwrap();
        let detail = store.get_alert(stored.event.key()).unwrap().unwrap();
        assert_eq!(detail.events, [new.clone(), last]);
        let alert = stored.alert().unwrap();
        assert_eq!(alert.severity, Severity::High);
        let files = alert.evidence.files.items();
        assert_eq!(files.len(), if rule == "LNX-C2-0002" { 1 } else { 2 });
        assert!(files.iter().all(|f| f.sha256.is_none()));
    }
}

#[test]
fn no_store_correlates_once_and_only_within_one_publication() {
    let tmp = TempDir::new("sequence-local");
    let config = live_config(&tmp, "");
    let mut stream = Stream::new(&config, None);
    let local = stream.live.output.as_ref().unwrap_err().clone();
    stream.send(image(IMAGE, 1));
    assert_eq!(local.take(), Some((1, 0))); // The standalone medium exec.
    stream.send(image("/usr/bin/example", 2));
    stream.send(connect(3));
    assert_eq!(local.take(), None);
    stream.send(image(IMAGE, 4));
    let previous = Arc::downgrade(&config.rules());
    let root = tmp.path();
    let result = reload(
        &config,
        &root.join("agent.toml"),
        Ok(((*config.current()).clone(), Origin::File)),
        |next, running| crate::rules::load(next, Some(running), &root.join("passwd")),
        |_| {},
    );
    assert!(matches!(result, Outcome::Reloaded { .. }));
    assert!(previous.upgrade().is_none());
    stream.send(connect(5));
    assert_eq!(local.take(), Some((1, 0)));
    stream.send(image(IMAGE, 6));
    let last = stream.send(connect(7));
    stream
        .live
        .consume_stamped(last, Some(&stream.tree), &stream.flags, &mut stream.ids);
    stream.finish();
    assert_eq!(local.take(), Some((2, 0)));
}

#[test]
fn health_between_backlogged_events_keeps_the_window_on_event_time() {
    let tmp = TempDir::new("sequence-backlog");
    let config = live_config(&tmp, "");
    let mut stream = Stream::new(&config, None);
    let local = stream.live.output.as_ref().unwrap_err().clone();
    stream.send(image(IMAGE, 1));
    assert_eq!(local.take(), Some((1, 0)));
    for secs in 2..=60 {
        let wait = stream.live.health(&stream.flags, &mut stream.ids);
        assert_eq!(wait, Some(HEALTH_INTERVAL));
        let mut other = connect(secs);
        other.proc = Some(ProcessRef::new(ProcessKey::new(43, 1)));
        stream.send(other);
    }
    assert_eq!(local.take(), None);
    stream.send(connect(61));
    assert_eq!(local.take(), Some((1, 0)));
    // Only the persistence partial remains when the queue goes idle.
    assert_eq!(stream.live.sequences.len(), 1);
    stream.live.idle_sequences(mono(62));
    assert_eq!(stream.live.health(&stream.flags, &mut stream.ids), None);
    stream.finish();
}

#[test]
fn benign_process_turnover_counts_barrier_pressure_without_health_alerts() {
    use syte_engine::rules::limits::SEQUENCE_PARTIALS_MAX;

    let fx = Fixture::new("sequence-barriers");
    let config = live_config(&fx.tmp, "");
    let stats = fx.stats();
    let mut stream = Stream::new(&config, Some(fx.path));
    let mut exec = bash(42, None, "unit");
    for start in 1..=SEQUENCE_PARTIALS_MAX as u64 + 3 {
        exec.proc.as_mut().unwrap().key = ProcessKey::new(42, start);
        stream.send(exec.clone());
    }
    assert_eq!(counter(&stats, "alerts.sequence_barrier_evicted"), 3);
    assert_eq!(counter(&stats, "alerts.sequence_evicted"), 0);
    assert_eq!(counter(&stats, "alerts.sequence_active"), 0);
    assert_eq!(config.rule_health().evaluations_exhausted, 0);
    stream.finish();
    assert!(fx.service.shutdown(Instant::now() + WAIT));
    assert_eq!(counter(&stats, "alerts.raised"), 0);
    assert!(reopened(&fx.state).is_empty());
}

#[test]
fn partial_pressure_coalesces_health_and_idle_expiry_keeps_the_loss_count() {
    use syte_engine::rules::limits::SEQUENCE_PARTIALS_PER_RULE_MAX;

    let fx = Fixture::new("sequence-pressure");
    let config = live_config(&fx.tmp, "");
    let stats = fx.stats();
    let mut stream = Stream::new(&config, Some(fx.path));
    let limit = SEQUENCE_PARTIALS_PER_RULE_MAX as u64;
    for start in 1..=limit + 3 {
        let mut exec = image("/tmp/example", 1);
        exec.proc.as_mut().unwrap().key = ProcessKey::new(42, start);
        stream.send(exec);
    }
    let active = counter(&stats, "alerts.sequence_active");
    let lost = counter(&stats, "alerts.sequence_evicted");
    assert!(active > 0 && active <= limit);
    assert_eq!(active + lost, limit + 3);
    assert_eq!(stream.live.sequence_wait(), Some(HEALTH_INTERVAL));
    stream.live.idle_sequences(mono(62));
    assert_eq!(stream.live.sequence_wait(), None);
    assert_eq!(counter(&stats, "alerts.sequence_active"), 0);
    assert_eq!(counter(&stats, "alerts.sequence_evicted"), lost);
    assert_eq!(config.rule_health().evaluations_exhausted, 0);
    stream.finish();
    assert!(fx.service.shutdown(Instant::now() + WAIT));
    let alerts = reopened(&fx.state);
    assert_eq!(alerts.len(), 1);
    assert_eq!(rule_of(&alerts[0]), b"agent:rule-evaluation-exhausted");
    assert_eq!(count_of(&alerts[0]), 1);
}
