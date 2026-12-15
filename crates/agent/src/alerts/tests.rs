use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::mpsc::Sender;

use antimalware_common::{BootId, EventStamper, HostId, NameText, UserId};
use antimalware_engine::alert::build_agent_alert;

use super::*;
use crate::test_support::{TempDir, WAIT, recv_within};

const BOOT: BootId = BootId::from_bytes([7; 16]);
const HOST: HostId = HostId::from_bytes([9; 16]);
const SEC: u64 = 1_000_000_000;

fn mono(secs: u64) -> MonoTime {
    MonoTime::from_nanos(secs * SEC)
}

fn wall(secs: u64) -> WallTime {
    WallTime::from_unix_nanos(1_765_584_000 * SEC + secs * SEC)
}

fn stamper() -> EventStamper {
    EventStamper::new(BOOT, HOST)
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

/// A started service over a fresh store in a temporary state directory.
struct Fixture {
    _tmp: TempDir,
    state: PathBuf,
    service: AlertService,
    path: AlertPath,
    stamper: EventStamper,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let tmp = TempDir::new(label);
        let state = tmp.path().join("state");
        let (service, path) = AlertService::start(Store::open(&state).unwrap()).unwrap();
        Self {
            _tmp: tmp,
            state,
            service,
            path,
            stamper: stamper(),
        }
    }

    /// Flags a queue loss and polls at `secs`.
    fn loss_at(&mut self, secs: u64) {
        self.path.health_flags().raise(AgentAlert::QueueLoss);
        self.poll(secs);
    }

    fn poll(&mut self, secs: u64) {
        let stamper = &mut self.stamper;
        self.path
            .poll_health(mono(secs), wall(secs), |e| stamper.stamp(e));
    }

    fn client(&self) -> AlertClient {
        self.service.client()
    }

    fn stats(&self) -> AlertStats {
        self.service.stats()
    }

    /// Every stored alert, newest first. Requests are served in order, so
    /// every write submitted before is done when this returns.
    fn alerts(&self) -> Vec<StoredAlert> {
        match ask(&self.client(), ClientRequest::List(AlertQuery::default())) {
            ClientAnswer::List(alerts) => alerts.unwrap(),
            other => panic!("unexpected answer {other:?}"),
        }
    }

    fn shutdown(self) -> (TempDir, PathBuf) {
        assert!(self.service.shutdown(Instant::now() + WAIT));
        (self._tmp, self.state)
    }
}

fn ask(client: &AlertClient, request: ClientRequest) -> ClientAnswer {
    let (tx, rx) = mpsc::channel();
    client
        .request(request, move |answer| {
            let _ = tx.send(answer);
        })
        .unwrap();
    recv_within(&rx, "client answer").unwrap()
}

fn count_of(alert: &StoredAlert) -> u32 {
    alert.alert().unwrap().count.get()
}

#[test]
fn the_health_interval_constants_agree() {
    assert_eq!(
        u128::from(HEALTH_INTERVAL_NS),
        HEALTH_INTERVAL.as_nanos(),
        "HEALTH_INTERVAL_NS is HEALTH_INTERVAL"
    );
}

#[test]
fn a_health_alert_is_stored_once_and_repeats_update_it() {
    let mut fx = Fixture::new("health-repeat");
    fx.loss_at(1);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 1);
    let alert = alerts[0].alert().unwrap();
    assert_eq!(
        alert.rule_id.as_bytes(),
        AgentAlert::QueueLoss.rule_id().as_bytes()
    );
    assert_eq!(count_of(&alerts[0]), 1);

    fx.loss_at(3);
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
    let reopened = Store::open(&state).unwrap();
    let alerts = reopened.list_alerts(&AlertQuery::default()).unwrap();
    assert_eq!(alerts.len(), 1, "persisted across the service's end");
    assert_eq!(count_of(&alerts[0]), 2);
}

#[test]
fn health_polls_within_the_interval_keep_the_flag_for_later() {
    let mut fx = Fixture::new("health-interval");
    fx.loss_at(10);
    fx.path.health_flags().raise(AgentAlert::QueueLoss);
    fx.path
        .poll_health(MonoTime::from_nanos(10 * SEC + SEC / 2), wall(10), |_| {
            panic!("nothing may be raised within the interval")
        });
    assert_eq!(count_of(&fx.alerts()[0]), 1);
    // The flag survived the early poll.
    fx.poll(11);
    assert_eq!(count_of(&fx.alerts()[0]), 2);
    // No flag, no alert.
    fx.poll(20);
    assert_eq!(count_of(&fx.alerts()[0]), 2);
    assert_eq!(counter(&fx.stats(), "alerts.raised"), 1);
}

#[test]
fn an_unstamped_alert_is_abandoned_and_the_next_match_raises_again() {
    let mut fx = Fixture::new("unstamped");
    fx.path.health_flags().raise(AgentAlert::QueueLoss);
    fx.path.poll_health(mono(1), wall(1), |_| None);
    assert!(fx.alerts().is_empty());
    assert_eq!(counter(&fx.stats(), "alerts.unstamped"), 1);

    fx.loss_at(3);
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
    fx.loss_at(1);
    assert_eq!(fx.alerts().len(), 1);

    // A new window, stamped with the key of the stored alert: the store
    // refuses the duplicate.
    fx.path.health_flags().raise(AgentAlert::QueueLoss);
    fx.path
        .poll_health(mono(700), wall(700), |e| reused.stamp(e));
    assert_eq!(fx.alerts().len(), 1);
    assert_eq!(counter(&fx.stats(), "alerts.store_failed"), 1);

    // Without the forget this would update the first alert.
    fx.loss_at(702);
    let alerts = fx.alerts();
    assert_eq!(alerts.len(), 2);
    assert!(alerts.iter().all(|a| count_of(a) == 1));
    assert_eq!(counter(&fx.stats(), "alerts.updated"), 0);
    assert_eq!(counter(&fx.stats(), "alerts.raised"), 3);
}

/// A worker over a fresh store, run on the test thread.
fn worker(tmp: &TempDir) -> (Worker, Receiver<EventKey>) {
    let (forget, forgotten) = mpsc::sync_channel(FEEDBACK_MAX);
    let worker = Worker {
        store: Store::open(&tmp.path().join("state")).unwrap(),
        forget,
        shared: Arc::default(),
        failing: false,
    };
    (worker, forgotten)
}

#[test]
fn the_worker_forgets_failed_updates_and_ignores_stale_ones() {
    let tmp = TempDir::new("worker-update");
    let (mut worker, forgotten) = worker(&tmp);
    let alert = stamper()
        .stamp(build_agent_alert(AgentAlert::QueueLoss, mono(1), wall(1)))
        .unwrap();
    let key = alert.key();
    let update = |count: u32| AlertUpdate {
        alert: key,
        count: NonZeroU32::new(count).unwrap(),
        last_seen: wall(2),
        last_mono: mono(2),
    };

    worker.run(Request::Update(update(2)));
    assert_eq!(forgotten.try_recv(), Ok(key), "not found: forget it");
    assert_eq!(worker.shared.update_failed.load(Ordering::Relaxed), 1);
    assert!(worker.failing);

    worker.run(Request::Store {
        alert: alert.clone(),
        cited: Vec::new(),
        then: Some(update(3)),
    });
    assert!(!worker.failing, "a success ends the failing state");
    assert_eq!(worker.shared.stored.load(Ordering::Relaxed), 1);
    assert_eq!(worker.shared.updated.load(Ordering::Relaxed), 1);

    worker.run(Request::Update(update(2)));
    assert_eq!(worker.shared.update_stale.load(Ordering::Relaxed), 1);
    let stored = worker.store.get_alert(key).unwrap().unwrap().alert;
    assert_eq!(
        count_of(&stored),
        3,
        "a late update does not lower the count"
    );

    worker.run(Request::Store {
        alert,
        cited: Vec::new(),
        then: Some(update(9)),
    });
    assert_eq!(forgotten.try_recv(), Ok(key), "duplicate: forget it");
    assert_eq!(worker.shared.store_failed.load(Ordering::Relaxed), 1);
    assert_eq!(
        worker.shared.updated.load(Ordering::Relaxed),
        1,
        "no update after a failed store"
    );
    assert!(forgotten.try_recv().is_err());
}

#[test]
fn a_full_feedback_channel_counts_the_lost_key() {
    let tmp = TempDir::new("worker-feedback");
    let (mut worker, forgotten) = worker(&tmp);
    let update = |id: u64| AlertUpdate {
        alert: EventKey {
            boot_id: BOOT,
            event_id: antimalware_common::EventId::new(id),
        },
        count: NonZeroU32::new(2).unwrap(),
        last_seen: wall(1),
        last_mono: mono(1),
    };
    for id in 0..=FEEDBACK_MAX as u64 {
        worker.run(Request::Update(update(id)));
    }
    assert_eq!(worker.shared.forget_lost.load(Ordering::Relaxed), 1);
    assert_eq!(forgotten.try_iter().count(), FEEDBACK_MAX);
}

/// A path whose channel holds one request and has no worker.
fn detached() -> (AlertPath, Receiver<Request>, AlertStats) {
    let (requests, receiver) = mpsc::sync_channel(1);
    let (_forget, forgotten) = mpsc::sync_channel(FEEDBACK_MAX);
    let shared = Arc::new(Shared::default());
    let stats = AlertStats {
        shared: Arc::clone(&shared),
    };
    (AlertPath::new(requests, forgotten, shared), receiver, stats)
}

#[test]
fn a_full_channel_refuses_without_waiting_and_forgets_the_alert() {
    let (mut path, receiver, stats) = detached();
    let mut stamper = stamper();
    let mut loss = |path: &mut AlertPath, secs: u64| {
        path.health_flags().raise(AgentAlert::QueueLoss);
        path.poll_health(mono(secs), wall(secs), |e| stamper.stamp(e));
    };
    loss(&mut path, 1); // fills the channel
    loss(&mut path, 3); // update refused
    loss(&mut path, 700); // new window: store refused, key forgotten
    loss(&mut path, 702); // raises again instead of updating
    assert_eq!(counter(&stats, "alerts.update_refused"), 1);
    assert_eq!(counter(&stats, "alerts.store_refused"), 2);
    assert_eq!(counter(&stats, "alerts.raised"), 3);
    assert_eq!(counter(&stats, "alerts.merged"), 1);
    assert!(matches!(receiver.try_recv(), Ok(Request::Store { .. })));
    assert!(receiver.try_recv().is_err());
}

#[test]
fn client_requests_beyond_the_limit_are_busy_and_queued_ones_end_stopped() {
    let (requests, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
    let shared = Arc::new(Shared::default());
    let client = AlertClient {
        requests,
        shared: Arc::clone(&shared),
    };
    let (tx, rx) = mpsc::channel();
    let submit = |tx: &Sender<Result<ClientAnswer, Refused>>| {
        let tx = tx.clone();
        client.request(
            ClientRequest::Get(EventKey {
                boot_id: BOOT,
                event_id: antimalware_common::EventId::new(0),
            }),
            move |answer| {
                let _ = tx.send(answer);
            },
        )
    };
    for _ in 0..READS_MAX {
        assert_eq!(submit(&tx), Ok(()));
    }
    assert_eq!(submit(&tx), Err(Refused::Busy));
    assert!(rx.try_recv().is_err(), "a refused request is not answered");

    drop(receiver);
    for _ in 0..READS_MAX {
        assert!(matches!(
            recv_within(&rx, "stopped answer"),
            Err(Refused::Stopped)
        ));
    }
    assert!(rx.try_recv().is_err(), "each request is answered once");
    assert_eq!(shared.reads_in_flight.load(Ordering::Acquire), 0);
    assert_eq!(submit(&tx), Err(Refused::Stopped));
    let stats = AlertStats { shared };
    assert_eq!(counter(&stats, "alerts.reads"), READS_MAX as u64);
    assert_eq!(counter(&stats, "alerts.read_refused"), 2);
}

#[test]
fn acknowledgement_goes_through_the_service() {
    let mut fx = Fixture::new("acknowledge");
    fx.loss_at(1);
    let key = fx.alerts()[0].event.key();
    let ack = || ClientRequest::Acknowledge {
        alert: key,
        by: operator(),
        at: wall(2),
    };
    assert!(matches!(
        ask(&fx.client(), ack()),
        ClientAnswer::Acknowledge(Ok(true))
    ));
    assert!(matches!(
        ask(&fx.client(), ack()),
        ClientAnswer::Acknowledge(Ok(false))
    ));
    let ClientAnswer::Get(Ok(Some(detail))) = ask(&fx.client(), ClientRequest::Get(key)) else {
        panic!("the alert is stored");
    };
    assert_eq!(detail.alert.acknowledged.map(|a| a.by), Some(operator()));
    // A repeat reopens it (Q21).
    fx.loss_at(3);
    assert!(fx.alerts()[0].acknowledged.is_none());
    let ClientAnswer::Changes(Ok(changes)) = ask(
        &fx.client(),
        ClientRequest::Changes {
            after: Some(detail.alert.changed),
            limit: 10,
        },
    ) else {
        panic!("changes");
    };
    assert_eq!(changes.len(), 1);
    assert_eq!(count_of(&changes[0]), 2);
}

#[test]
fn shutdown_stores_queued_writes_and_refuses_later_requests() {
    let mut fx = Fixture::new("shutdown");
    let client = fx.client();
    fx.loss_at(1);
    let (tmp, state) = fx.shutdown();
    assert_eq!(
        client.request(ClientRequest::List(AlertQuery::default()), |_| {
            panic!("a refused request is not answered")
        }),
        Err(Refused::Stopped)
    );
    let alerts = Store::open(&state)
        .unwrap()
        .list_alerts(&AlertQuery::default())
        .unwrap();
    assert_eq!(
        alerts.len(),
        1,
        "the write queued before shutdown is stored"
    );
    drop(tmp);
}
