use std::num::NonZeroU32;

use antimalware_common::{BootId, EventId, EventStamper, HostId, NameText, Priority, UserId};
use antimalware_engine::alert::build_agent_alert;

use super::*;
use crate::test_support::{self, TempDir, WAIT};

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
        let tmp = TempDir::new(label);
        let state = tmp.path().join("state");
        let (service, path) = AlertService::start(&state).unwrap();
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

    /// Every stored alert, newest first. Requests are served in order, so
    /// every write submitted before is done when this returns.
    fn alerts(&self) -> Vec<StoredAlert> {
        let pending = self
            .client()
            .request(ClientRequest::List(AlertQuery::default()))
            .unwrap();
        match answer(&pending) {
            ClientAnswer::List(alerts) => alerts.unwrap(),
            other => panic!("unexpected answer {other:?}"),
        }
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
        failing: false,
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
    assert!(worker.failing);

    worker.run(Request::Store {
        alert: Box::new(alert.clone()),
        cited: Vec::new(),
        then: Some(update(key, 3)),
        bytes: 0,
    });
    assert!(!worker.failing, "a success ends the failing state");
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
    assert!(!worker.failing);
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

#[test]
fn client_pages_are_capped() {
    let (_path, client, receiver, _stats) = detached();
    let _list = client
        .request(ClientRequest::List(AlertQuery::default()))
        .unwrap();
    let _changes = client
        .request(ClientRequest::Changes {
            after: None,
            limit: usize::MAX,
        })
        .unwrap();
    let limits: Vec<usize> = receiver
        .try_iter()
        .map(|r| match r {
            Request::Client(ClientRequest::List(q), _) => q.limit,
            Request::Client(ClientRequest::Changes { limit, .. }, _) => limit,
            _ => panic!("only client requests were sent"),
        })
        .collect();
    assert_eq!(limits, [CLIENT_PAGE_MAX, CLIENT_PAGE_MAX]);
}

#[test]
fn a_gone_or_unread_client_does_not_hold_up_later_writes() {
    let mut fx = Fixture::new("client-gone");
    let client = fx.client();
    let unread = client
        .request(ClientRequest::List(AlertQuery::default()))
        .unwrap();
    drop(
        client
            .request(ClientRequest::List(AlertQuery::default()))
            .unwrap(),
    );
    fx.health_at(AgentAlert::PackRefused, 1);
    assert_eq!(fx.alerts().len(), 1, "the write after both is stored");
    // Answered in order, before the write: an empty page, still held.
    let ClientAnswer::List(Ok(page)) = answer(&unread) else {
        panic!("list answer");
    };
    assert!(page.is_empty());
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
        AlertService::start(&fx.state),
        Err(StartError::Owned(_))
    ));
    let (_tmp, state) = fx.shutdown();
    let (service, _path) = AlertService::start(&state).unwrap();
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
                by: operator(),
                at: wall(2),
            })
            .unwrap();
        match answer(&pending) {
            ClientAnswer::Acknowledge(done) => done.unwrap(),
            other => panic!("unexpected answer {other:?}"),
        }
    };
    assert!(ack());
    assert!(!ack(), "idempotent");
    let pending = client.request(ClientRequest::Get(key)).unwrap();
    let ClientAnswer::Get(Ok(Some(detail))) = answer(&pending) else {
        panic!("the alert is stored");
    };
    assert_eq!(detail.alert.acknowledged.map(|a| a.by), Some(operator()));
    // A repeat reopens it (Q21).
    fx.health_at(AgentAlert::QueueLoss, 3);
    assert!(fx.alerts()[0].acknowledged.is_none());
    let pending = client
        .request(ClientRequest::Changes {
            after: Some(detail.alert.changed),
            limit: 10,
        })
        .unwrap();
    let ClientAnswer::Changes(Ok(changes)) = answer(&pending) else {
        panic!("changes");
    };
    assert_eq!(changes.len(), 1);
    assert_eq!(count_of(&changes[0]), 2);
}

#[test]
fn shutdown_stores_queued_writes_and_refuses_later_requests() {
    let mut fx = Fixture::new("shutdown");
    let client = fx.client();
    fx.health_at(AgentAlert::QueueLoss, 1);
    let (_tmp, state) = fx.shutdown();
    assert_eq!(
        client
            .request(ClientRequest::List(AlertQuery::default()))
            .err(),
        Some(Refused::Stopped)
    );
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
    let (service, path) = AlertService::start(&state).unwrap();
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
