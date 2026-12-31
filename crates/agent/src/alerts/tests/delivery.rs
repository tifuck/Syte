use super::*;
use crate::control::scan::INBOX_MAX;

#[test]
fn refused_updates_and_raises_share_an_episode_but_not_a_loss() {
    let tmp = TempDir::new("delivery-refused");
    let (mut path, _client, requests, stats) = detached();
    let (mut worker, _forgotten) = worker_with(&tmp, Arc::clone(&path.shared));
    let flags = HealthFlags::default();
    let mut ids = stamper();
    let mut raise = |secs| {
        flags.raise(AgentAlert::QueueLoss);
        path.poll_health(&flags, at(secs), |e| ids.stamp(e));
    };
    for n in 0..WRITES_MAX {
        raise(2 * n as u64);
    }
    assert_eq!(stats.delivery(), DeliveryHealth::default());
    raise(2 * WRITES_MAX as u64);
    raise(700);
    assert_eq!(counter(&stats, "alerts.update_refused"), 1);
    assert_eq!(counter(&stats, "alerts.store_refused"), 1);
    let failed = stats.delivery();
    assert!(failed.degraded);
    assert_eq!(failed.episodes, 1);
    assert_eq!(failed.losses, 2);
    assert_eq!(failed.last_write_age_s, None);
    stats.report_delivery();
    stats.report_delivery();
    assert_eq!(stats.shared.delivery.reported.load(Ordering::Acquire), 1);

    for request in requests.try_iter() {
        worker.run(request);
    }
    let stored = page(&mut worker, None, None, CLIENT_PAGE_MAX);
    assert_eq!(stored.alerts.len(), 1);
    assert_eq!(
        count_of(&stored.alerts[0].alert),
        u32::try_from(WRITES_MAX).unwrap()
    );
    let recovered = stats.delivery();
    assert!(!recovered.degraded);
    assert!(recovered.last_write_age_s.is_some());
    assert_eq!(recovered.losses, 2);
    assert_eq!(recovered.episodes, 1);
    assert_eq!(recovered.retries, 0);
}

#[test]
fn a_new_episode_cannot_borrow_an_earlier_verified_write() {
    let tmp = TempDir::new("delivery-snapshot");
    let (mut worker, _forgotten) = worker(&tmp);
    let stats = AlertStats {
        shared: Arc::clone(&worker.shared),
    };
    let delivery = &stats.shared.delivery;
    let first = health_event(&mut stamper(), 1);
    store(&mut worker, &first);
    let initial = stats.status_delivery().unwrap();
    assert!(!initial.degraded && initial.last_write_age_s.is_some());

    // Two readers start before the failure. One has already read the
    // episode; the other sees the new one. Neither sample may be sent.
    let generation = delivery.begin_sample().unwrap();
    let earlier = stats.delivery();
    delivery.failure(1);
    assert!(delivery.finish_sample(generation, earlier).is_none());
    let later = stats.delivery();
    assert!(delivery.finish_sample(generation, later).is_none());
    let failed = stats.status_delivery().unwrap();
    assert!(failed.degraded && failed.last_write_age_s.is_some());
    assert_eq!((failed.episodes, failed.losses), (1, 1));
    worker.run(Request::Update(update(first.key(), 1)));
    assert!(stats.status_delivery().unwrap().degraded);

    let failing = delivery.begin_sample().unwrap();
    worker.run(Request::Update(update(first.key(), 2)));
    assert!(delivery.finish_sample(failing, failed).is_none());
    assert!(delivery.finish_sample(generation, earlier).is_none());
    assert_eq!(count_of(&state(&mut worker, first.key()).unwrap().alert), 2);
    let recovered = stats.status_delivery().unwrap();
    assert!(!recovered.degraded && recovered.last_write_age_s.is_some());
    assert_eq!((recovered.episodes, recovered.losses), (1, 1));
}

#[test]
fn partial_delivery_is_omitted_and_saturation_stays_degraded() {
    let tmp = TempDir::new("delivery-publishing");
    let (mut worker, _forgotten) = worker(&tmp);
    let stats = AlertStats {
        shared: Arc::clone(&worker.shared),
    };
    let delivery = &stats.shared.delivery;
    let first = health_event(&mut stamper(), 1);
    store(&mut worker, &first);

    // Pause before the generation and then before the episode. Neither a
    // second publisher nor a later write can finish the first publication.
    let generation = delivery.begin_sample().unwrap();
    delivery.publish(|| {
        delivery.losses.store(u64::MAX, Ordering::Release);
        let partial = stats.delivery();
        assert!(delivery.finish_sample(generation, partial).is_none());
        assert!(stats.status_delivery().is_none());
        delivery.generation.store(1, Ordering::Release);
        assert!(stats.status_delivery().is_none());
        delivery.failure(0);
        worker.run(Request::Update(update(first.key(), 2)));
        assert!(stats.status_delivery().is_none());
        delivery.episodes.fetch_add(1, Ordering::Release);
    });
    let complete = stats.status_delivery().unwrap();
    assert!(!complete.degraded && complete.last_write_age_s.is_some());
    assert_eq!((complete.episodes, complete.losses), (1, u64::MAX));

    delivery.generation.store(u64::MAX - 1, Ordering::Release);
    delivery.failure(1);
    delivery.failure(1);
    worker.run(Request::Update(update(first.key(), 3)));
    assert_eq!(count_of(&state(&mut worker, first.key()).unwrap().alert), 3);
    let saturated = stats.status_delivery().unwrap();
    assert!(saturated.degraded);
    assert_eq!((saturated.episodes, saturated.losses), (2, u64::MAX));
}

#[test]
fn budget_pressure_cannot_be_sent_ahead_of_its_episode() {
    let tmp = TempDir::new("delivery-budget-publication");
    let (mut worker, _forgotten) = worker(&tmp);
    let stats = AlertStats {
        shared: Arc::clone(&worker.shared),
    };
    let delivery = &stats.shared.delivery;
    let first = health_event(&mut stamper(), 1);
    store(&mut worker, &first);
    let generation = delivery.begin_sample().unwrap();
    delivery.publish(|| {
        delivery.over_budget.store(true, Ordering::Release);
        let partial = stats.delivery();
        assert!(delivery.finish_sample(generation, partial).is_none());
        assert!(stats.status_delivery().is_none());
        delivery.record_failure(0);
    });
    worker.retention.max_bytes = 1;
    worker.prune();
    let failed = stats.status_delivery().unwrap();
    assert!(failed.over_budget && failed.degraded);
    assert_eq!((failed.episodes, failed.losses), (1, 0));
    worker.retention = limits();
    worker.prune();
    let measured = stats.status_delivery().unwrap();
    assert!(!measured.over_budget && measured.degraded);
    worker.run(Request::Update(update(first.key(), 2)));
    let recovered = stats.status_delivery().unwrap();
    assert!(!recovered.over_budget && !recovered.degraded);
    assert_eq!(recovered.episodes, 1);
}

#[test]
fn a_newer_loss_survives_a_commit_and_only_a_changed_alert_can_recover() {
    let tmp = TempDir::new("delivery-recovery");
    let (mut worker, _forgotten) = worker(&tmp);
    let shared = Arc::clone(&worker.shared);
    let delivery = &shared.delivery;
    let alert = health_event(&mut stamper(), 1);
    let key = alert.key();
    delivery.failure(1);
    let generation = delivery.before_write();
    worker.store.store_alert(&alert, &[]).unwrap();
    // A consumer refusal between the write and publication of its result.
    delivery.failure(1);
    delivery.committed(generation);
    assert!(delivery.snapshot().degraded);
    assert_eq!(delivery.snapshot().episodes, 1);
    assert_eq!(delivery.snapshot().losses, 2);
    assert!(state(&mut worker, key).is_some());
    assert!(
        acknowledge(&mut worker, key, operator(), wall(3))
            .unwrap()
            .now
    );
    worker.prune();
    worker.run(Request::Update(update(key, 1)));
    assert!(delivery.snapshot().degraded, "a stale update wrote nothing");
    assert_eq!(shared.update_stale.load(Ordering::Relaxed), 1);
    worker.run(Request::Update(update(key, 2)));
    assert!(!delivery.snapshot().degraded);
    assert!(state(&mut worker, key).unwrap().reopened);
    store(&mut worker, &alert);
    let failed = delivery.snapshot();
    assert!(failed.degraded);
    assert_eq!(failed.retries, 0, "a duplicate is final");
    assert_eq!(failed.episodes, 2);
    assert_eq!(failed.losses, 3);
    assert_eq!(delivery.reported.load(Ordering::Acquire), 2);
    assert_eq!(count_of(&state(&mut worker, key).unwrap().alert), 2);
}

fn interrupted() -> syte_store::Error {
    syte_store::Error::Io {
        path: PathBuf::new(),
        source: io::ErrorKind::Interrupted.into(),
    }
}

#[test]
fn transient_retries_preserve_the_key_position_and_single_reopen() {
    let tmp = TempDir::new("delivery-retries");
    let (mut worker, _forgotten) = worker(&tmp);
    let s = Arc::clone(&worker.shared);
    let mut ids = stamper();
    let first = health_event(&mut ids, 1);
    let mut fail = true;
    let (_, generation) = retry_write(&s, &s.store_failed, first.size_estimate(), || {
        if std::mem::take(&mut fail) {
            return Err(interrupted());
        }
        worker.store.store_alert_bounded(&first, &[], u64::MAX)
    })
    .unwrap();
    assert!(s.delivery.snapshot().degraded);
    s.delivery.committed(generation);
    assert!(!s.delivery.snapshot().degraded);
    assert_eq!(worker.store.last_change().unwrap().get(), 1);
    acknowledge(&mut worker, first.key(), operator(), wall(2)).unwrap();
    let change = update(first.key(), 2);
    let mut fail = true;
    let (done, generation) = retry_write(&s, &s.update_failed, size_of::<AlertUpdate>(), || {
        if std::mem::take(&mut fail) {
            return Err(interrupted());
        }
        worker
            .store
            .update_alert_bounded(change.alert, change.count, change.last_seen, u64::MAX)
    })
    .unwrap();
    assert!(done.unwrap().reopened);
    s.delivery.committed(generation);
    worker.run(Request::Update(change));
    let second = health_event(&mut ids, 700);
    store(&mut worker, &second);
    let records = page(&mut worker, None, None, CLIENT_PAGE_MAX);
    assert_eq!(records.alerts.len(), 2);
    assert_eq!(records.alerts[0].alert.event.key(), first.key());
    assert_eq!(records.alerts[0].alert.changed.get(), 3);
    assert_eq!(records.alerts[1].alert.event.key(), second.key());
    assert_eq!(records.alerts[1].alert.changed.get(), 4);
    let first = state(&mut worker, first.key()).unwrap();
    let actions: Vec<_> = first.history.iter().map(|r| r.action.as_str()).collect();
    assert_eq!(actions, ["alert.acknowledge", "alert.reopen"]);
    let health = s.delivery.snapshot();
    assert!(!health.degraded);
    assert_eq!(health.episodes, 2);
    assert_eq!(health.retries, 2);
    assert_eq!(health.losses, 0);
    assert_eq!(s.store_failed.load(Ordering::Relaxed), 1);
    assert_eq!(s.update_failed.load(Ordering::Relaxed), 1);
}

#[test]
fn exhausted_repeat_keeps_the_consumer_key_but_a_missing_original_forgets_it() {
    let tmp = TempDir::new("delivery-repeat-recovery");
    let (mut path, _client, requests, stats) = detached();
    let (mut worker, feedback) = worker_with(&tmp, Arc::clone(&path.shared));
    path.forget = feedback;
    let flags = HealthFlags::default();
    let mut ids = stamper();
    let mut next = |secs| {
        flags.raise(AgentAlert::QueueLoss);
        path.poll_health(&flags, at(secs), |event| ids.stamp(event));
        requests.try_recv().unwrap()
    };
    worker.run(next(1));
    let Request::Update(repeat) = next(3) else {
        panic!("expected repeat");
    };
    release(&worker.shared.writes_queued, 1);
    worker.update_with(repeat, |_| {
        Err(syte_store::Error::Io {
            path: PathBuf::new(),
            source: io::ErrorKind::StorageFull.into(),
        })
    });
    assert_eq!(stats.delivery().retries, RETRY_MAX as u64);
    assert_eq!(stats.delivery().losses, 1);
    assert!(stats.delivery().degraded);
    assert_eq!(
        count_of(&state(&mut worker, repeat.alert).unwrap().alert),
        1
    );

    worker.run(next(5));
    let stored = page(&mut worker, None, None, CLIENT_PAGE_MAX);
    assert_eq!(stored.alerts.len(), 1);
    assert_eq!(stored.alerts[0].alert.event.key(), repeat.alert);
    assert_eq!(count_of(&stored.alerts[0].alert), 3);
    assert_eq!(counter(&stats, "alerts.stored"), 1);
    assert_eq!(counter(&stats, "alerts.updated"), 1);
    assert!(!stats.delivery().degraded);

    acknowledge(&mut worker, repeat.alert, operator(), wall(6)).unwrap();
    worker.retention.max_age = Duration::ZERO;
    worker.clock = ten_years_later;
    worker.prune();
    assert!(state(&mut worker, repeat.alert).is_none());
    worker.run(next(7));
    assert!(stats.delivery().degraded);
    worker.run(next(9));
    let stored = page(&mut worker, None, None, CLIENT_PAGE_MAX);
    assert_eq!(stored.alerts.len(), 1);
    assert_ne!(stored.alerts[0].alert.event.key(), repeat.alert);
    assert_eq!(count_of(&stored.alerts[0].alert), 1);
    assert_eq!(counter(&stats, "alerts.stored"), 2);
}

#[test]
fn retry_limits_bound_count_bytes_age_and_shutdown() {
    let s = Shared::default();
    let write = |bytes| retry_write::<()>(&s, &s.store_failed, bytes, || Err(interrupted()));
    assert!(within_retry_budget(RETRY_BYTES_MAX, Duration::ZERO));
    assert!(!within_retry_budget(0, RETRY_AGE));
    assert!(!within_retry_budget(0, Duration::MAX));
    assert!(write(RETRY_BYTES_MAX + 1).is_err());
    assert_eq!(s.delivery.snapshot().retries, 0);
    assert!(write(RETRY_BYTES_MAX).is_err());
    assert_eq!(s.delivery.snapshot().retries, RETRY_MAX as u64);
    s.stopping.store(true, Ordering::Release);
    assert!(write(1).is_err());
    let health = s.delivery.snapshot();
    assert_eq!(health.retries, RETRY_MAX as u64);
    assert_eq!(health.losses, 3);
    assert_eq!(health.episodes, 1);
    assert_eq!(health.last_write_age_s, None);
    assert_eq!(s.store_failed.load(Ordering::Relaxed), RETRY_MAX as u64 + 3);
}

#[test]
fn all_idle_incidents_close_in_order_before_the_next_link() {
    use syte_common::FileEvent;
    use syte_engine::incident::{INCIDENT_IDLE, INCIDENTS_OPEN_MAX};

    let tmp = TempDir::new("delivery-incident-batch");
    let (mut path, _client, requests, stats) = detached();
    let (mut worker, feedback) = worker_with(&tmp, Arc::clone(&path.shared));
    worker.retention = retention(&StoreConfig::default());
    path.forget = feedback;
    let rule = write_rule();
    let mut ids = stamper();
    let mut raise = |worker: &mut Worker, pid, secs| {
        let write = ids
            .stamp(SensorEvent {
                ts_mono_ns: mono(secs),
                ts_wall: wall(secs),
                proc: Some(ProcessRef::new(ProcessKey::new(pid, 1))),
                payload: EventPayload::FileWriteClose(FileEvent {
                    path: "/fixture".into(),
                    id: None,
                    meta: None,
                }),
            })
            .unwrap();
        let outcome = path.alerter().rule_match(&RuleMatch {
            rule: &rule,
            severity_override: None,
            matched: RuleMatched::Single(&write),
            context: Context::default(),
        });
        path.handle(outcome, vec![write], |event| ids.stamp(event));
        let request = requests.try_recv().unwrap();
        let Request::Store { alert, .. } = &request else {
            panic!("expected a new alert");
        };
        let id = alert.key();
        worker.run(request);
        id
    };

    let limit = u32::try_from(INCIDENTS_OPEN_MAX).unwrap();
    let n = u64::from(limit);
    let opened: Vec<_> = (1..=limit).map(|pid| raise(&mut worker, pid, 1)).collect();
    assert_eq!(worker.incidents.len(), INCIDENTS_OPEN_MAX);
    assert_eq!(counter(&stats, "alerts.incidents_recorded"), n);
    assert!(worker.incidents_retry.is_empty());

    // The next raise reaches the idle boundary before the periodic check.
    let due = 1 + INCIDENT_IDLE.as_secs();
    let next = raise(&mut worker, limit + 1, due);
    assert_eq!(counter(&stats, "alerts.stored"), n + 1);
    assert_eq!(counter(&stats, "alerts.incidents_closed"), n);
    assert_eq!(counter(&stats, "alerts.incidents_open"), 1);
    assert_eq!(counter(&stats, "alerts.incidents_overflow"), 0);
    assert_eq!(counter(&stats, "alerts.incidents_record_failed"), 0);
    assert!(worker.incidents_retry.is_empty());

    let health = stats.delivery();
    let recorded = counter(&stats, "alerts.incidents_recorded");
    let lost = counter(&stats, "alerts.incidents_record_lost");
    let current = incident(&worker, next);
    assert_eq!(current.alerts, [next]);
    assert!(current.incident.closed.is_none());
    let stored = worker.store.get_alert(next).unwrap().unwrap();
    let mut position = stored.alert.changed.get();
    for id in opened {
        let row = incident(&worker, id);
        assert_eq!(row.alerts, [id]);
        let close = row.incident.closed.unwrap_or_else(|| {
            panic!("missing idle close: recorded={recorded}, lost={lost}, {health:?}")
        });
        assert_eq!((close.at, close.reason.as_str()), (wall(due), "idle"));
        position += 1;
        assert_eq!(row.changed.get(), position);
    }
    assert_eq!(current.changed.get(), position + 1);
    assert_eq!(recorded, 2 * n + 1);
    assert_eq!(lost, 0);
    assert_eq!((health.losses, health.retries, health.episodes), (0, 0, 0));
    assert!(!health.degraded && !health.over_budget);
}

#[test]
fn only_a_blocked_full_incident_queue_loses_its_oldest_link() {
    let tmp = TempDir::new("delivery-incident-backlog");
    let dir = tmp.path().join("state");
    let (mut worker, _forgotten) = worker(&tmp);
    let Some(refusing) = read_only(&dir, || Store::open(&dir).unwrap()) else {
        return;
    };
    let mut writable = std::mem::replace(&mut worker.store, refusing);
    let s = Arc::clone(&worker.shared);
    worker.clock = || (MonoTime::from_nanos(1), wall(0));
    let mut ids = stamper();
    let mut event = test_support::event(Priority::Alert, 1);
    event.proc = None; // Independent alerts, one link per raise.
    let limit = u64::try_from(INCIDENT_RETRY_MAX).unwrap();

    // Only the incident connection refuses writes. The alert commit must
    // not clear the failure that followed it, even on the very first raise.
    for n in 0..=limit {
        let alert = ids.stamp(event.clone()).unwrap();
        let generation = s.delivery.before_write();
        writable.store_alert(&alert, &[]).unwrap();
        let changes = worker.incidents.raised(&alert);
        assert_eq!(changes.len(), 1);
        worker.group(changes);
        s.delivery.committed(generation);
        let health = s.delivery.snapshot();
        assert!(health.degraded);
        assert_eq!(health.episodes, 1);
        assert_eq!(health.retries, n);
        assert_eq!(health.losses, u64::from(n == limit));
    }
    assert_eq!(worker.incidents_retry.len(), INCIDENT_RETRY_MAX);
    assert_eq!(s.incidents_record_failed.load(Ordering::Relaxed), limit + 1);
    assert_eq!(s.incidents_record_lost.load(Ordering::Relaxed), 1);
    assert_eq!(s.incidents_recorded.load(Ordering::Relaxed), 0);

    // One nanosecond before expiry, the next raise must drain all the
    // survivors in FIFO order before linking itself, without another loss.
    worker.store = writable;
    worker.clock = || (mono(INCIDENT_RETRY_AGE.as_secs()), wall(300));
    let next = ids.stamp(event).unwrap();
    store(&mut worker, &next);
    assert!(worker.incidents_retry.is_empty());
    assert!(worker.store.get_alert(key(0)).unwrap().is_some());
    assert!(worker.store.get_incident(key(0)).unwrap().is_none());
    let stored = worker.store.get_alert(next.key()).unwrap().unwrap();
    for n in 1..=limit + 1 {
        let row = incident(&worker, key(n));
        assert_eq!(row.alerts, [key(n)]);
        assert_eq!(row.changed.get(), stored.alert.changed.get() + n);
    }
    assert_eq!(s.incidents_recorded.load(Ordering::Relaxed), limit + 1);
    let health = s.delivery.snapshot();
    assert!(!health.degraded);
    assert_eq!((health.losses, health.retries), (1, limit));
}

#[test]
fn an_incident_expiring_during_an_alert_write_prevents_recovery() {
    let tmp = TempDir::new("delivery-incident-expiry");
    let (mut worker, _forgotten) = worker(&tmp);
    let mut ids = stamper();
    let first = write_alert(&mut ids, 1);
    worker.store.store_alert(&first, &[]).unwrap();
    let change = worker.incidents.raised(&first)[0];
    worker.incidents_retry.push_back(PendingIncident {
        record: incident_record(&change.incident),
        alert: change.alert,
        queued_ns: 0,
        attempts: 1,
    });
    worker.shared.delivery.failure(0);
    worker.clock = || (mono(INCIDENT_RETRY_AGE.as_secs()), wall(300));
    let second = write_alert(&mut ids, 2);
    store(&mut worker, &second);
    assert!(worker.incidents_retry.is_empty());
    assert_eq!(incident(&worker, first.key()).alerts, [second.key()]);
    let health = worker.shared.delivery.snapshot();
    assert!(health.degraded && health.last_write_age_s.is_some());
    assert_eq!((health.losses, health.retries, health.episodes), (1, 0, 1));
    worker.run(Request::Update(update(second.key(), 2)));
    assert!(!worker.shared.delivery.snapshot().degraded);
}

#[test]
fn an_expired_or_exhausted_incident_retry_cannot_block_the_next_link() {
    let tmp = TempDir::new("delivery-incident-limit");
    let (mut worker, _forgotten) = worker(&tmp);
    worker.clock = || (mono(INCIDENT_RETRY_AGE.as_secs()), wall(1));
    let alert = write_alert(&mut stamper(), 1);
    worker.store.store_alert(&alert, &[]).unwrap();
    let change = worker.incidents.raised(&alert)[0];
    for (queued_ns, attempts) in [(0, 1), (1, INCIDENT_RETRY_MAX + 1), (1, 1)] {
        worker.incidents_retry.push_back(PendingIncident {
            record: incident_record(&change.incident),
            alert: change.alert,
            queued_ns,
            attempts,
        });
    }
    worker.write_incidents();
    assert!(worker.incidents_retry.is_empty());
    assert_eq!(incident(&worker, alert.key()).alerts, [alert.key()]);
    let health = worker.shared.delivery.snapshot();
    assert_eq!(health.losses, 2);
    assert_eq!(health.retries, 1);
    assert!(health.degraded);
    assert_eq!(health.last_write_age_s, None);
}

#[test]
fn inbox_overflow_counts_each_refusal_once_even_before_drain() {
    let (path, _client, _requests, stats) = detached();
    let config = Arc::new(ConfigState::new(
        Config::default(),
        Origin::File,
        Rules::empty(),
    ));
    let inbox = Arc::new(Inbox::default());
    let (mut rules, _local) = LiveRules::new(config, Some(path), Arc::clone(&inbox));
    let finding = || Finding {
        path: syte_common::PathText::from("/fixture"),
        file_id: FileId::new(1, 2),
        digest: Sha256::from_bytes([0; 32]),
        matched: Matched::Ioc(Arc::default()),
        at: (mono(1), wall(1)),
    };
    for _ in 0..INBOX_MAX {
        assert!(inbox.push(finding()));
    }
    assert_eq!(stats.delivery(), DeliveryHealth::default());
    assert!(!inbox.push(finding()));
    assert_eq!(stats.delivery().losses, 1);
    assert!(!inbox.push(finding()));
    let mut ids = stamper();
    assert_eq!(rules.raise_scans(&mut ids, false), Some(SCAN_POLL));
    rules.finish(&HealthFlags::default(), &mut ids);
    let health = stats.delivery();
    assert!(health.degraded);
    assert_eq!(health.losses, 2);
    assert_eq!(health.episodes, 1);
    assert_eq!(health.last_write_age_s, None);
    assert_eq!(counter(&stats, "alerts.raised"), 0, "empty IOC set");
}

#[test]
fn failed_consumer_counts_only_findings_left_in_the_sealed_inbox() {
    for with_store in [true, false] {
        let (path, _client, _requests, stats) = detached();
        let config = Arc::new(ConfigState::new(
            Config::default(),
            Origin::File,
            Rules::empty(),
        ));
        let inbox = Arc::new(Inbox::default());
        let (mut rules, local) =
            LiveRules::new(config, with_store.then_some(path), Arc::clone(&inbox));
        let stats = local.as_ref().map_or(&stats, |activity| &activity.stats);
        let finding = || Finding {
            path: syte_common::PathText::from("/fixture"),
            file_id: FileId::new(1, 2),
            digest: Sha256::from_bytes([0; 32]),
            matched: Matched::Ioc(Arc::default()),
            at: (mono(1), wall(1)),
        };
        assert!(inbox.push(finding()));
        assert!(inbox.push(finding()));
        stats.abandon_scans();
        assert_eq!(inbox.dropped(), 0, "these were accepted, not refused");
        assert_eq!(stats.delivery().losses, 2);
        assert!(stats.delivery().degraded);
        assert!(!inbox.push(finding()));
        assert_eq!(inbox.dropped(), 1);
        assert!(inbox.drain().is_empty());
        // A delayed consumer and a repeated fallback cannot reclaim them.
        rules.finish(&HealthFlags::default(), &mut stamper());
        stats.abandon_scans();
        assert_eq!(stats.delivery().losses, 3);
        assert_eq!(stats.delivery().episodes, 1);
        assert_eq!(stats.delivery().last_write_age_s, None);
    }
}

fn scan_findings() -> impl Fn(u64) -> Finding {
    use syte_engine::ioc::{IocSetBuilder, parse_list};
    use syte_engine::rules::Source;

    let digest = Sha256::from_bytes([7; 32]);
    let text = format!(
        "#ioc-list 1\n#type: sha256\n#id: local-scan\n#source: in-house\n\
         #license: MIT OR Apache-2.0\n{digest} Fixture\n"
    );
    let mut builder = IocSetBuilder::new();
    builder.add(parse_list(Source::Local, "scan.ioc.txt", text.as_bytes()));
    let set = Arc::new(builder.finish().into_set());
    move |id| Finding {
        path: syte_common::PathText::from(format!("/fixture/{id}").as_str()),
        file_id: FileId::from_dev_inode(1, id),
        digest,
        matched: Matched::Ioc(Arc::clone(&set)),
        at: (mono(1), wall(1)),
    }
}

fn scan_rules(path: AlertPath) -> (LiveRules, Arc<Inbox>) {
    let config = Arc::new(ConfigState::new(
        Config::default(),
        Origin::File,
        Rules::empty(),
    ));
    let inbox = Arc::new(Inbox::default());
    let (rules, _) = LiveRules::new(config, Some(path), Arc::clone(&inbox));
    (rules, inbox)
}

#[test]
fn deferred_scans_leave_room_for_live_inserts_updates_and_incident_links() {
    let tmp = TempDir::new("delivery-scan-live");
    let (path, _client, requests, stats) = detached();
    let (mut worker, _feedback) = worker_with(&tmp, Arc::clone(&path.shared));
    let (mut rules, inbox) = scan_rules(path);
    let finding = scan_findings();
    for id in 1..=WRITES_MAX as u64 {
        assert!(inbox.push(finding(id)));
    }
    assert!(inbox.push(finding(1)), "a repeat across batches");
    let flags = HealthFlags::default();
    let mut ids = stamper();
    let half = WRITES_MAX / 2;
    let shared = &stats.shared;
    shared
        .write_bytes
        .store(WRITE_BYTES_MAX / 2, Ordering::Release);
    assert_eq!(rules.health(&flags, &mut ids), Some(SCAN_POLL));
    assert_eq!(counter(&stats, "alerts.raised"), 0);
    release(&shared.write_bytes, WRITE_BYTES_MAX / 2);
    for _ in 0..2 {
        assert_eq!(rules.health(&flags, &mut ids), Some(SCAN_POLL));
        assert_eq!(shared.writes_queued.load(Ordering::Acquire), half);
    }
    // While the writer is stalled the live path can still use every
    // remaining slot. The first live match opens an incident; the others
    // update the same alert without adding links.
    let path = rules.output.as_mut().ok().unwrap();
    for id in 0..half {
        let outcome = write_match(path.alerter(), 1000 + id as u64);
        path.handle(outcome, Vec::new(), |event| ids.stamp(event));
    }
    assert_eq!(shared.writes_queued.load(Ordering::Acquire), WRITES_MAX);
    let drain = |worker: &mut Worker| {
        for request in requests.try_iter() {
            worker.run(request);
        }
    };
    drain(&mut worker);
    assert_eq!(rules.health(&flags, &mut ids), Some(SCAN_POLL));
    drain(&mut worker);
    assert_eq!(rules.health(&flags, &mut ids), None);
    drain(&mut worker);
    rules.finish(&flags, &mut ids);

    let mut rows = worker.store.list_alerts(&AlertQuery::default()).unwrap();
    rows.reverse();
    assert_eq!(rows.len(), WRITES_MAX + 1);
    let live = rows.remove(half);
    assert_eq!(rule_of(&live), b"LOCAL-WRITE");
    assert_eq!(count_of(&live), u32::try_from(half).unwrap());
    // Each of the first 32 writes also changes its incident on the same cursor.
    assert_eq!(live.changed.get(), (2 * WRITES_MAX - 1) as u64);
    assert_eq!(
        incident(&worker, live.event.key()).alerts,
        [live.event.key()]
    );
    for (i, row) in rows.iter().enumerate() {
        let file = &row.alert().unwrap().evidence.files.items()[0];
        assert_eq!(file.id, Some(FileId::from_dev_inode(1, i as u64 + 1)));
        assert_eq!(count_of(row), if i == 0 { 2 } else { 1 });
        assert_eq!(incident(&worker, row.event.key()).alerts, [row.event.key()]);
    }
    assert_eq!(rows[0].changed.get(), (2 * (WRITES_MAX + half) + 1) as u64);
    assert_eq!(counter(&stats, "alerts.store_refused"), 0);
    assert_eq!(counter(&stats, "alerts.update_refused"), 0);
    assert_eq!(stats.delivery().losses, 0);
}

#[test]
fn a_failed_writer_cannot_leave_the_consumer_polling_for_leaked_slots() {
    let (path, _client, requests, stats) = detached();
    let (mut rules, inbox) = scan_rules(path);
    let finding = scan_findings();
    assert!(inbox.push(finding(1)));
    drop(requests);
    stats
        .shared
        .writes_queued
        .store(WRITES_MAX, Ordering::Release);
    stats.shared.failed.store(true, Ordering::Release);
    let mut ids = stamper();
    let flags = HealthFlags::default();
    assert_eq!(rules.health(&flags, &mut ids), None);
    assert_eq!(counter(&stats, "alerts.store_refused"), 1);
    rules.finish(&flags, &mut ids);
    assert_eq!(stats.delivery().losses, 1);
}

#[test]
fn shutdown_counts_only_the_scans_still_deferred_after_the_grace() {
    let (path, _client, requests, stats) = detached();
    let (mut rules, inbox) = scan_rules(path);
    let finding = scan_findings();
    for id in 1..=INBOX_MAX as u64 {
        assert!(inbox.push(finding(id)));
    }
    rules.finish(&HealthFlags::default(), &mut stamper());
    stats.abandon_scans();
    assert_eq!(requests.try_iter().count(), WRITES_MAX);
    assert_eq!(stats.delivery().losses, (INBOX_MAX - WRITES_MAX) as u64);
    assert_eq!(inbox.dropped(), 0, "abandonment is not inbox overflow");
    assert!(inbox.drain().is_empty());
}

#[test]
fn final_drain_stores_accepted_findings_and_refuses_late_ones() {
    let tmp = TempDir::new("delivery-scan-stop");
    let (path, _client, requests, stats) = detached();
    let (mut worker, _feedback) = worker_with(&tmp, Arc::clone(&path.shared));
    let (mut rules, inbox) = scan_rules(path);
    let finding = scan_findings();
    assert!(inbox.push(finding(2)));
    rules.finish(&HealthFlags::default(), &mut stamper());
    stats.abandon_scans();
    assert_eq!(stats.delivery(), DeliveryHealth::default(), "consumer won");
    worker.run(requests.try_recv().unwrap());
    assert_eq!(counter(&stats, "alerts.stored"), 1);
    assert_eq!(stats.delivery().losses, 0);
    assert!(
        !inbox.push(finding(2)),
        "a late producer cannot claim queued"
    );
    assert!(inbox.drain().is_empty());
    assert_eq!(inbox.dropped(), 1);
    stats.report_delivery();
    assert!(stats.delivery().degraded);
    assert_eq!(stats.delivery().losses, 1);
    assert_eq!(
        worker
            .store
            .list_alerts(&AlertQuery::default())
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_failed_publication_does_not_require_a_failed_store_write() {
    let tmp = TempDir::new("delivery-publication");
    let (mut worker, _forgotten) = worker(&tmp);
    let hub = feed_hub(1 << 20);
    worker.publish(key(1));
    assert_eq!(worker.shared.delivery.snapshot(), DeliveryHealth::default());
    let feed = worker
        .subscribe(RequestId::new(1), Some(&hub))
        .unwrap()
        .unwrap();
    worker.publish(key(1));
    assert_eq!(hub.pop(&feed.sub), Some(Item::Lost(1)));
    assert_eq!(worker.shared.publish_failed.load(Ordering::Relaxed), 1);
    assert_eq!(worker.shared.delivery.snapshot().losses, 1);
    assert!(worker.shared.delivery.snapshot().degraded);
    let alert = health_event(&mut stamper(), 1);
    store(&mut worker, &alert);
    assert_eq!(fed(&hub, &feed).unwrap().alert.key(), alert.key());
    assert!(fed(&hub, &feed).is_none());
    assert!(!worker.shared.delivery.snapshot().degraded);
    assert_eq!(worker.shared.delivery.snapshot().losses, 1);
}

#[test]
fn cap_refusal_and_prune_leave_the_unseen_alert_replayable_across_restart() {
    let tmp = TempDir::new("delivery-cap");
    let dir = tmp.path().join("state");
    let (mut worker, forgotten) = worker(&tmp);
    let mut ids = stamper();
    let hub = feed_hub(1 << 20);
    let attach = |worker: &mut Worker| {
        worker
            .subscribe(RequestId::new(1), Some(&hub))
            .unwrap()
            .unwrap()
    };
    let before = attach(&mut worker).live_after;
    assert_eq!(hub.alert_subscribers(), 0, "disconnected before the raise");
    let unseen = health_event(&mut ids, 1);
    store(&mut worker, &unseen);
    let after = worker.store.last_change().unwrap();
    worker.retention.max_bytes = 1;
    let refused = health_event(&mut ids, 700);
    store(&mut worker, &refused);
    assert_eq!(forgotten.try_recv(), Ok(refused.key()));
    assert!(worker.store.get_alert(refused.key()).unwrap().is_none());
    let start = Instant::now();
    worker.prune();
    let next = worker.prune_at.unwrap();
    assert!(next >= start + PRUNE_INTERVAL, "no eligible rows: wait");
    store(&mut worker, &health_event(&mut ids, 1400));
    assert_eq!(worker.prune_at, Some(next), "no per-refusal prune loop");
    assert_eq!(worker.shared.pruned_capped.load(Ordering::Relaxed), 0);
    assert_eq!(worker.shared.store_failed.load(Ordering::Relaxed), 2);
    let health = worker.shared.delivery.snapshot();
    assert!(health.degraded && health.over_budget);
    assert_eq!(health.losses, 2);
    assert_eq!(health.retries, 0);
    assert_eq!(health.episodes, 1);
    assert_eq!(worker.store.last_change().unwrap(), after);
    let feed = attach(&mut worker);
    assert_eq!(feed.live_after, after);
    let replay = page(&mut worker, Some(before), Some(false), CLIENT_PAGE_MAX);
    assert_eq!(replay.alerts.len(), 1);
    assert_eq!(replay.alerts[0].alert.event.key(), unseen.key());
    assert_eq!(replay.next, after);
    assert!(page(&mut worker, Some(after), None, 1).alerts.is_empty());
    assert!(fed(&hub, &feed).is_none());
    drop(feed);
    let retention = worker.retention;
    drop(worker);

    let (service, _path) = AlertService::start(&dir, retention).unwrap();
    let client = service.client(Some(Arc::clone(&hub)));
    let feed = subscribe(&client, 2);
    let read = |after| {
        let pending = client
            .request(ClientRequest::List {
                after: Some(after),
                acknowledged: Some(false),
                limit: CLIENT_PAGE_MAX,
            })
            .unwrap();
        let ClientAnswer::List(Ok(page)) = answer(&pending) else {
            panic!("list answer");
        };
        page
    };
    let replay = read(before);
    assert_eq!(replay.alerts.len(), 1);
    assert_eq!(replay.alerts[0].alert.event.key(), unseen.key());
    assert!(read(replay.next).alerts.is_empty());
    assert!(fed(&hub, &feed).is_none());
    let health = service.stats().delivery();
    assert!(health.over_budget && health.degraded);
    assert_eq!(
        health.last_write_age_s, None,
        "history is not a fresh write"
    );
    assert_eq!(health.losses, 0, "only this run's known losses");
    assert!(service.shutdown(Instant::now() + WAIT));
}

#[test]
fn a_refused_repeat_keeps_the_acknowledgement_and_dedupe_key_until_a_real_update() {
    let tmp = TempDir::new("delivery-update-cap");
    let (mut worker, feedback) = worker(&tmp);
    let alert = health_event(&mut stamper(), 1);
    let key = alert.key();
    store(&mut worker, &alert);
    worker.retention.max_bytes = 1;
    worker.prune();
    assert!(worker.shared.delivery.snapshot().over_budget);
    let acked = acknowledge(&mut worker, key, operator(), wall(2)).unwrap();
    let position = worker.store.last_change().unwrap();
    worker.run(Request::Update(update(key, 2)));
    worker.run(Request::Update(update(key, 3)));
    assert_eq!(feedback.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(worker.store.last_change().unwrap(), position);
    assert_eq!(*state(&mut worker, key).unwrap(), acked.state);
    assert_eq!(worker.shared.updated.load(Ordering::Relaxed), 0);
    assert_eq!(worker.shared.update_failed.load(Ordering::Relaxed), 2);
    let failed = worker.shared.delivery.snapshot();
    assert!(failed.degraded && failed.over_budget);
    assert_eq!(failed.episodes, 1);
    assert_eq!(failed.retries, 0);
    assert_eq!(failed.losses, 2);
    assert_eq!(worker.shared.delivery.reported.load(Ordering::Acquire), 1);

    worker.retention = limits();
    worker.run(Request::Update(update(key, 1)));
    assert!(worker.shared.delivery.snapshot().degraded);
    worker.run(Request::Update(update(key, 4)));
    assert!(
        worker.shared.delivery.snapshot().over_budget,
        "last measured usage"
    );
    worker.prune();
    let recovered = worker.shared.delivery.snapshot();
    assert!(!recovered.degraded && !recovered.over_budget);
    assert_eq!(recovered.losses, 2);
    let reopened = state(&mut worker, key).unwrap();
    assert_eq!(count_of(&reopened.alert), 4);
    assert!(reopened.reopened);
    assert_eq!(reopened.history.len(), 2);
    assert_eq!(reopened.history[1].action, "alert.reopen");
    assert_eq!(
        worker.store.last_change().unwrap().get(),
        position.get() + 1
    );
}

#[test]
fn rolled_back_growth_is_not_measured_usage_and_recovers_at_the_same_cap() {
    let tmp = TempDir::new("delivery-headroom");
    let (mut worker, feedback) = worker(&tmp);
    let mut ids = stamper();
    let arg = "a".repeat(8000);
    let full = syte_common::limits::ALERT_EVENTS_MAX;
    let mut large = |count: usize, secs| {
        let cited: Vec<_> = (0..count)
            .map(|_| ids.stamp(bash(42, None, &arg)).unwrap())
            .collect();
        let mut alert = health_event(&mut ids, secs);
        let EventPayload::AlertRaise(body) = &mut alert.payload else {
            panic!("expected alert");
        };
        body.evidence.events = syte_common::List::from_items(cited.iter().map(Event::key));
        (alert, cited)
    };
    // Simulate a retained store at the admission limit with a valid
    // production-size budget, not a cap smaller than the schema.
    let mut keys = Vec::new();
    for _ in 0..68 {
        let (alert, cited) = large(full, 1);
        worker.store.store_alert(&alert, &cited).unwrap();
        keys.push(alert.key());
    }
    worker.prune();
    let s = Arc::clone(&worker.shared);
    let live = s.store_bytes.load(Ordering::Relaxed);
    let cap = live + syte_store::ACK_HEADROOM_BYTES;
    assert!(cap >= 16 << 20);
    worker.retention.max_bytes = cap;
    let submit = |worker: &mut Worker, alert: Event, cited: Vec<Event>| {
        let bytes = alert.size_estimate() + cited.iter().map(Event::size_estimate).sum::<usize>();
        worker.run(Request::Store {
            alert: Box::new(alert),
            cited,
            then: None,
            bytes,
        });
    };
    let before = worker.store.last_change().unwrap();
    let (refused, cited) = large(full, 1);
    let key = refused.key();
    submit(&mut worker, refused, cited);
    assert_eq!(feedback.try_recv(), Ok(key));
    assert!(worker.store.get_alert(key).unwrap().is_none());
    assert_eq!(worker.store.last_change().unwrap(), before);
    assert!(s.delivery.snapshot().degraded);
    assert!(!s.delivery.snapshot().over_budget);
    worker.prune();
    assert_eq!(s.store_bytes.load(Ordering::Relaxed), live);
    assert_eq!(s.pruned_capped.load(Ordering::Relaxed), 0);
    assert!(!s.delivery.snapshot().over_budget);
    acknowledge(&mut worker, keys[0], operator(), wall(2)).unwrap();
    let cursor = worker.store.last_change().unwrap();
    worker.prune();
    assert_eq!(s.pruned_capped.load(Ordering::Relaxed), 0);
    assert!(worker.store.get_alert(keys[0]).unwrap().is_some());
    assert_eq!(worker.store.last_change().unwrap(), cursor);
    assert!(s.delivery.snapshot().degraded, "pruning is not a write");
    assert!(!s.delivery.snapshot().over_budget);

    // Force page growth, but less than the acknowledged evidence frees.
    // Only a successful admission reclaims that row, in the same transaction.
    let (next, cited) = large(8, 3);
    let next_key = next.key();
    submit(&mut worker, next, cited);
    assert_eq!(worker.retention.max_bytes, cap);
    assert_eq!(s.stored.load(Ordering::Relaxed), 1);
    assert_eq!(worker.store.last_change().unwrap().get(), cursor.get() + 1);
    assert!(worker.store.get_alert(keys[0]).unwrap().is_none());
    assert!(worker.store.get_alert(keys[1]).unwrap().is_some());
    let admitted = worker.store.get_alert(next_key).unwrap().unwrap();
    assert_eq!(admitted.events.len(), 8);
    assert!(!s.delivery.snapshot().degraded);
    assert_eq!(s.pruned_capped.load(Ordering::Relaxed), 0);
    assert_eq!(s.pruned_events.load(Ordering::Relaxed), 0);

    // Admission removals are reported once, at the next successful prune.
    worker.prune();
    assert_eq!(s.pruned_capped.load(Ordering::Relaxed), 1);
    assert_eq!(s.pruned_events.load(Ordering::Relaxed), full as u64);
    assert!(s.store_bytes.load(Ordering::Relaxed) + syte_store::ACK_HEADROOM_BYTES <= cap);
    worker.prune();
    assert_eq!(s.prune_failed.load(Ordering::Relaxed), 0);
    assert_eq!(s.pruned_capped.load(Ordering::Relaxed), 1);
    assert_eq!(s.pruned_events.load(Ordering::Relaxed), full as u64);
    let health = s.delivery.snapshot();
    assert!(!health.degraded && !health.over_budget);
    assert_eq!(health.episodes, 1);
    assert_eq!(health.losses, 1);
}

#[test]
fn further_cap_batches_yield_and_recovery_needs_a_bounded_insert() {
    let tmp = TempDir::new("delivery-cap-batches");
    let (mut worker, _forgotten) = worker(&tmp);
    let mut ids = stamper();
    let open = health_event(&mut ids, 1);
    store(&mut worker, &open);
    for _ in 0..=PRUNE_BATCH {
        let acked = health_event(&mut ids, 1);
        worker.store.store_alert(&acked, &[]).unwrap();
        worker
            .store
            .acknowledge_alert(acked.key(), &operator(), wall(2))
            .unwrap();
    }
    worker.retention.max_bytes = 1;
    let before = Instant::now();
    worker.prune();
    let next = worker.prune_at.unwrap();
    assert!(next >= before + Duration::from_millis(100));
    assert!(next < Instant::now() + PRUNE_INTERVAL);
    assert_eq!(
        worker.shared.pruned_capped.load(Ordering::Relaxed),
        PRUNE_BATCH as u64
    );
    worker.prune();
    assert_eq!(
        worker.shared.pruned_capped.load(Ordering::Relaxed),
        PRUNE_BATCH as u64 + 1
    );
    assert!(worker.shared.delivery.snapshot().degraded);
    worker.retention = limits();
    worker.prune();
    assert!(!worker.shared.delivery.snapshot().over_budget);
    assert!(worker.shared.delivery.snapshot().degraded);
    store(&mut worker, &health_event(&mut ids, 700));
    worker.run(Request::Update(update(open.key(), 2)));
    assert_eq!(count_of(&state(&mut worker, open.key()).unwrap().alert), 2);
    let health = worker.shared.delivery.snapshot();
    assert!(!health.degraded && !health.over_budget);
    assert_eq!(health.episodes, 1);
    assert_eq!(health.losses, 0, "normal retention is not delivery loss");
}
