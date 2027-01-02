use super::*;
use crate::{
    BootId, Capability, DeliveryHealth, HostId, MonitorSettings, NameText, RuleHealth,
    SCHEMA_VERSION, SensorStatus,
};

fn ident(name: &str) -> Ident {
    Ident::new(name).unwrap()
}

fn counter(name: &str, value: u64) -> Counter {
    Counter {
        name: ident(name),
        value,
    }
}

fn refresh(status: &mut Status) {
    let mut coverage = status.coverage.take().unwrap();
    coverage.observe(status, |_| true);
    status.coverage = Some(coverage);
}

fn healthy() -> Status {
    let mut status = Status {
        agent_version: NameText::from("1"),
        schema_version: SCHEMA_VERSION,
        host_id: HostId::from_bytes([1; 16]),
        boot_id: BootId::from_bytes([2; 16]),
        uptime_ns: 10_000_000_000,
        sensors: List::from_items(["process", "file"].map(|name| SensorStatus {
            name: ident(name),
            seen: 0,
            filtered: 0,
            sent: 0,
            dropped: 0,
        })),
        capabilities: List::from_items(
            [
                "namespace.pid.initial",
                "namespace.time.initial",
                "kernel.btf",
                "bpf.ring_buffer",
                "fanotify",
            ]
            .map(|name| Capability {
                name: ident(name),
                required: true,
                available: true,
                detail: None,
            }),
        ),
        pipeline: List::from_items(
            [
                "sensor.process.built_in",
                "sensor.process.attached",
                "sensor.process.fork.attached",
                "sensor.process.exit.attached",
                "sensor.process.connect.attached",
                "sensor.process.tcp.available",
                "sensor.file.ld_so_preload.watched",
                "sensor.file.shell_startup.watched",
                "sensor.file.cron_d.watched",
                "sensor.file.profile_d.watched",
                "sensor.file.systemd_system.watched",
                "rules.loaded",
                "rules.active",
                "rules.pack.default.version",
                "alerts.store_available",
            ]
            .map(|name| counter(name, 1))
            .into_iter()
            .chain(
                [
                    "sensor.process.lost.ring",
                    "sensor.process.lost.assembly",
                    "sensor.process.fork.lost.ring",
                    "sensor.process.exit.lost.ring",
                    "sensor.process.count_read_failed",
                    "sensor.process.records.malformed",
                    "sensor.process.fork.records.malformed",
                    "sensor.process.exit.records.malformed",
                    "sensor.process.records.no_key",
                    "sensor.process.fork.records.no_key",
                    "sensor.process.exit.records.no_key",
                    "sensor.process.records.unknown_kind",
                    "sensor.process.exit.last_thread_unknown",
                    "sensor.process.connect.lost.ring",
                    "sensor.process.connect.lost.unreadable",
                    "sensor.process.connect.records.malformed",
                    "sensor.process.tcp.missed",
                    "sensor.process.tcp.lost",
                    "sensor.process.tcp.invalid",
                    "sensor.file.lost.overflow",
                    "sensor.file.records.malformed",
                    "sensor.file.marks.failed",
                    "sensor.file.marks.unsupported_filesystem",
                    "sensor.file.roots.late",
                    "queue.refused",
                    "queue.evicted",
                    "queue.losing",
                    "consumer.unstamped",
                    "alerts.unstamped",
                    "consumer.failed",
                    "tree.seed_pending",
                    "tree.seed_incomplete",
                    "tree.refused",
                    "tree.guard_overflow",
                    "tree.evicted",
                    "tree.seeds_rejected",
                    "config.reloads",
                    "config.last_reload_failed",
                    "rules.last_pack_refused",
                    "rules.local_skipped",
                    "alerts.failed",
                    "alerts.store_refused",
                    "alerts.update_refused",
                    "alerts.store_failed",
                    "alerts.update_failed",
                    "alerts.forget_lost",
                    "alerts.incidents_record_failed",
                    "alerts.incidents_record_lost",
                ]
                .map(|name| counter(name, 0)),
            ),
        ),
        rule_health: Some(Box::default()),
        coverage: Some(Box::new(Coverage {
            delivery: Some(DeliveryHealth {
                last_write_age_s: Some(0),
                ..DeliveryHealth::default()
            }),
            ..Coverage::default()
        })),
    };
    refresh(&mut status);
    status
}

fn row<'a>(status: &'a Status, name: &str) -> &'a CoverageCheck {
    status
        .coverage
        .as_ref()
        .unwrap()
        .checks
        .items()
        .iter()
        .find(|row| row.name.as_str() == name)
        .unwrap()
}

fn set(status: &mut Status, key: &str, n: u64) {
    let mut counters = status.pipeline.items().to_vec();
    counters.retain(|c| c.name.as_str() != key);
    counters.push(counter(key, n));
    status.pipeline = List::from_items(counters);
}

#[test]
fn healthy_requires_evidence_not_just_live_labels() {
    let good = healthy();
    assert_eq!(good.health_problems(), Vec::<String>::new());
    let checks = &good.coverage.as_ref().unwrap().checks;
    assert!(!checks.is_truncated());
    for omitted in good.pipeline.items() {
        let mut status = good.clone();
        status.pipeline = good
            .pipeline
            .items()
            .iter()
            .filter(|c| *c != omitted)
            .cloned()
            .collect();
        assert!(!status.health_problems().is_empty(), "{}", omitted.name);
    }
    for omitted in checks.items().iter().filter(|c| c.required) {
        let mut status = good.clone();
        status.coverage.as_mut().unwrap().checks = checks
            .items()
            .iter()
            .filter(|c| *c != omitted)
            .cloned()
            .collect();
        assert!(!status.health_problems().is_empty(), "{}", omitted.name);
    }
    let mut status = good.clone();
    status.coverage = None;
    assert_eq!(
        status.health_problems(),
        ["coverage unknown (not reported)"]
    );
    let mut status = good.clone();
    status.capabilities = List::new();
    assert!(!status.health_problems().is_empty());
    let mut status = good.clone();
    status.pipeline = List::from_items(
        good.pipeline
            .items()
            .iter()
            .cloned()
            .chain([counter("alerts.failed", 1)]),
    );
    assert!(!status.health_problems().is_empty());
    let mut status = good.clone();
    status
        .coverage
        .as_mut()
        .unwrap()
        .observe(&good, |key| key != "scanner");
    assert_eq!(row(&status, "scan_worker").state.as_str(), "unavailable");
    assert!(!status.health_problems().is_empty());
    status
        .coverage
        .as_mut()
        .unwrap()
        .observe(&good, |key| key != "file");
    assert_eq!(row(&status, "shell_startup").state.as_str(), "unavailable");
    assert!(!status.health_problems().is_empty());
}

#[test]
fn refused_connections_are_not_gaps_but_missing_transitions_and_ring_loss_are() {
    let mut status = healthy();
    set(&mut status, "sensor.process.tcp.failed", u64::MAX);
    refresh(&mut status);
    assert!(status.health_problems().is_empty());
    for name in [
        "sensor.process.tcp.missed",
        "sensor.process.tcp.lost",
        "sensor.process.connect.lost.ring",
    ] {
        let mut gap = status.clone();
        set(&mut gap, name, 1);
        refresh(&mut gap);
        assert_eq!(row(&gap, "tcp_loss").state.as_str(), "degraded");
        assert!(!gap.health_problems().is_empty());
    }
}

#[test]
fn missing_process_inputs_late_watches_and_tree_pressure_are_not_routine_filtering() {
    let mut good = healthy();
    for name in [
        "sensor.process.fork.records.threads",
        "sensor.process.exit.records.threads",
        "sensor.process.exit.duplicate",
        "sensor.process.exit.status_unknown",
        "sensor.process.fork.parent_differs",
        "sensor.process.connect.records.kernel_threads",
        "sensor.file.records.unmatched",
        "tree.expired",
    ] {
        set(&mut good, name, u64::MAX);
    }
    refresh(&mut good);
    assert!(good.health_problems().is_empty());
    for (name, check) in [
        ("sensor.process.records.no_key", "process_loss"),
        ("sensor.process.fork.records.no_key", "process_loss"),
        ("sensor.process.exit.records.no_key", "process_loss"),
        ("sensor.process.records.unknown_kind", "process_loss"),
        ("sensor.process.exit.last_thread_unknown", "process_loss"),
        ("sensor.file.roots.late", "file_loss"),
        ("tree.evicted", "process_tree"),
        ("tree.refused", "process_tree"),
        ("tree.seed_incomplete", "process_tree"),
        ("tree.guard_overflow", "process_tree"),
    ] {
        let mut status = good.clone();
        set(&mut status, name, 1);
        assert!(!status.health_problems().is_empty(), "stale label: {name}");
        refresh(&mut status);
        assert_eq!(row(&status, check).state.as_str(), "degraded", "{name}");
        assert!(!status.health_problems().is_empty(), "{name}");
    }
}

#[test]
fn rejected_seeds_can_be_zombies_or_live_precedence_but_never_hide_tree_loss() {
    let mut status = healthy();
    set(&mut status, "tree.seeds_rejected", u64::MAX);
    refresh(&mut status);
    assert_eq!(row(&status, "process_tree").state.as_str(), "live");
    let history = row(&status, "tree_seed_history");
    assert!(!history.required);
    assert_eq!(history.state.as_str(), "unknown");
    assert_eq!(history.reason.as_str(), "partial_seed_possible");
    assert!(status.health_problems().is_empty());
    set(&mut status, "tree.evicted", 1);
    refresh(&mut status);
    assert_eq!(row(&status, "process_tree").state.as_str(), "degraded");
    assert!(!status.health_problems().is_empty());
}

#[test]
fn digest_totals_are_history_not_current_generation_check_evidence() {
    let mut status = healthy();
    for key in [
        "alerts.exec_ioc_failed",
        "alerts.exec_ioc_saturated",
        "alerts.exec_ioc_timed_out",
        "alerts.exec_ioc_abandoned",
        "alerts.live_missed",
        "alerts.live_saturated",
        "alerts.live_abandoned",
    ] {
        set(&mut status, key, 0);
    }
    set(&mut status, "alerts.exec_ioc_checked", u64::MAX);
    set(&mut status, "alerts.live_checked", 1);
    for generation in [0, 1] {
        set(&mut status, "config.reloads", generation);
        status.coverage.as_mut().unwrap().generation = generation;
        refresh(&mut status);
        for key in ["exec_ioc_checks", "live_file_checks"] {
            let check = row(&status, key);
            assert_eq!(check.state.as_str(), "unknown");
            assert_eq!(check.reason.as_str(), "historical_digest_only");
            assert!(!check.required);
        }
        assert!(status.health_problems().is_empty());
    }
    set(&mut status, "alerts.live_missed", 1);
    refresh(&mut status);
    assert_eq!(row(&status, "live_file_checks").state.as_str(), "degraded");
}

#[test]
fn off_is_not_a_detector_and_ip_lists_are_not_standalone_matchers() {
    let mut status = healthy();
    set(&mut status, "rules.active", 0);
    let content = |sha| RuleHealth {
        content: Some(List::from_items([
            counter("ioc.lists", 1),
            counter("ioc.ip", 2),
            counter("ioc.sha256", sha),
            counter("ioc.local_skipped", 0),
            counter("yara.rules", 0),
        ])),
        ..RuleHealth::default()
    };
    status.rule_health = Some(Box::new(content(0)));
    refresh(&mut status);
    assert_eq!(row(&status, "behavior_rules").state.as_str(), "off");
    assert_eq!(
        row(&status, "detectors").reason.as_str(),
        "no_effective_detector"
    );
    assert!(!status.health_problems().is_empty());
    status.rule_health = Some(Box::new(content(1)));
    refresh(&mut status);
    assert!(status.health_problems().is_empty());
    set(&mut status, "config.last_reload_failed", 1);
    set(&mut status, "rules.last_pack_refused", 1);
    refresh(&mut status);
    assert_eq!(
        row(&status, "configuration").reason.as_str(),
        "reload_refused"
    );
    assert_eq!(
        row(&status, "rule_pack").reason.as_str(),
        "previous_pack_kept"
    );
    assert!(!status.health_problems().is_empty());
}

#[test]
fn only_public_yara_rules_can_supply_the_last_effective_detector() {
    let mut status = healthy();
    set(&mut status, "rules.active", 0);
    status.rule_health.as_mut().unwrap().content = Some(List::from_items([
        counter("ioc.lists", 0),
        counter("ioc.ip", 0),
        counter("ioc.sha256", 0),
        counter("ioc.local_skipped", 0),
        counter("yara.rules", 2),
    ]));
    refresh(&mut status);
    assert_eq!(row(&status, "detectors").state.as_str(), "unknown");
    for (public, expected) in [(0, "unavailable"), (1, "live"), (2, "live"), (3, "unknown")] {
        set(&mut status, "yara.public_rules", public);
        refresh(&mut status);
        assert_eq!(row(&status, "yara").state.as_str(), expected);
        assert_eq!(row(&status, "detectors").state.as_str(), expected);
        assert_eq!(status.health_problems().is_empty(), expected == "live");
    }
}

#[test]
fn optional_policy_is_separate_from_actual_capture() {
    let mut status = healthy();
    let settings = MonitorSettings {
        udp_monitor: true,
        dns_queries: true,
        ..MonitorSettings::default()
    };
    assert_eq!(row(&status, "udp_monitor").state.as_str(), "off");
    status.coverage.as_mut().unwrap().requested = settings;
    refresh(&mut status);
    assert_eq!(
        row(&status, "udp_monitor").state.as_str(),
        "restart_required"
    );
    status.coverage.as_mut().unwrap().running = settings;
    refresh(&mut status);
    assert_eq!(row(&status, "udp_monitor").state.as_str(), "unknown");
    set(&mut status, "network.udp.active", 0);
    set(&mut status, "network.udp.pauses", 2);
    set(&mut status, "network.dns.enabled", 1);
    refresh(&mut status);
    assert_eq!(row(&status, "udp_monitor").state.as_str(), "paused");
    assert_eq!(row(&status, "dns_queries").state.as_str(), "paused");
    status.coverage.as_mut().unwrap().requested = MonitorSettings::default();
    refresh(&mut status);
    assert_eq!(
        row(&status, "udp_monitor").state.as_str(),
        "restart_required"
    );
    assert_eq!(
        row(&status, "udp_monitor").reason.as_str(),
        "capture_suspended"
    );
    status.coverage.as_mut().unwrap().requested = settings;
    set(&mut status, "network.udp.active", 1);
    set(&mut status, "network.udp.dropped", 0);
    refresh(&mut status);
    assert_eq!(row(&status, "dns_queries").state.as_str(), "live");
    assert!(status.health_problems().is_empty());
}

#[test]
fn active_udp_needs_consistent_drop_evidence_when_details_are_reported() {
    let mut status = healthy();
    let settings = MonitorSettings {
        udp_monitor: true,
        dns_queries: true,
        ..MonitorSettings::default()
    };
    let coverage = status.coverage.as_mut().unwrap();
    coverage.requested = settings;
    coverage.running = settings;
    let check = |status: &mut Status, expected: &str| {
        refresh(status);
        for name in ["udp_monitor", "dns_queries"] {
            assert_eq!(row(status, name).state.as_str(), expected, "{name}");
        }
    };
    set(&mut status, "network.udp.active", 1);
    set(&mut status, "network.dns.enabled", 1);
    set(&mut status, "network.udp.pauses", 1);
    set(&mut status, "network.udp.dropped", 0);
    check(&mut status, "live"); // Older producer, aggregate only.
    let components = [
        "network.udp.kernel_dropped",
        "network.udp.recheck_discarded",
        "network.udp.other_discarded",
    ];
    for name in components {
        set(&mut status, name, 0);
    }
    check(&mut status, "unknown");
    set(&mut status, "network.udp.stats_failed", 0);
    set(&mut status, "network.udp.partial", 1);
    check(&mut status, "degraded");
    for name in ["udp_monitor", "dns_queries"] {
        assert_eq!(row(&status, name).reason.as_str(), "partial_topology");
    }
    set(&mut status, "network.udp.partial", 0);
    check(&mut status, "live");
    for name in components {
        set(&mut status, name, 1);
        check(&mut status, "unknown"); // Contradicts the aggregate.
        set(&mut status, name, 0);
    }
    set(&mut status, "network.udp.dropped", 1);
    check(&mut status, "degraded");
    set(&mut status, "network.udp.dropped", 0);
    status.pipeline = List::from_items(
        status
            .pipeline
            .items()
            .iter()
            .cloned()
            .chain([counter("network.udp.stats_failed", 1)]),
    );
    check(&mut status, "unknown");
    set(&mut status, "network.udp.stats_failed", 1);
    check(&mut status, "degraded");
    assert_eq!(
        row(&status, "udp_monitor").reason.as_str(),
        "drop_stats_failed"
    );
    set(&mut status, "network.udp.active", 0);
    check(&mut status, "paused");
    let coverage = status.coverage.as_mut().unwrap();
    coverage.requested = MonitorSettings::default();
    coverage.running = MonitorSettings::default();
    check(&mut status, "off");
}

#[test]
fn watched_home_count_is_not_proof_of_complete_or_content_coverage() {
    let mut status = healthy();
    let settings = MonitorSettings {
        scan_downloads: true,
        watch_user_persistence: true,
        ..MonitorSettings::default()
    };
    let coverage = status.coverage.as_mut().unwrap();
    coverage.requested = settings;
    coverage.running = settings;
    let mut sensors = status.sensors.items().to_vec();
    sensors.push(SensorStatus {
        name: ident("home"),
        seen: 0,
        filtered: 0,
        sent: 0,
        dropped: 0,
    });
    status.sensors = List::from_items(sensors);
    for name in [
        "sensor.home.roots.missing",
        "sensor.home.roots.unsupported",
        "sensor.home.homes.limited",
        "sensor.home.passwd.failed",
        "sensor.home.roots.expired",
        "sensor.home.failed",
        "sensor.home.lost.overflow",
        "sensor.home.roots.late",
    ] {
        set(&mut status, name, 0);
    }
    set(&mut status, "sensor.home.downloads.watched", 1);
    set(&mut status, "sensor.home.persistence.watched", 4);
    refresh(&mut status);
    assert_eq!(
        row(&status, "scan_downloads").reason.as_str(),
        "no_content_detector"
    );
    assert_eq!(
        row(&status, "watch_user_persistence").state.as_str(),
        "live"
    );
    set(&mut status, "sensor.home.roots.unsupported", 1);
    refresh(&mut status);
    assert_eq!(
        row(&status, "watch_user_persistence").state.as_str(),
        "degraded"
    );
    assert!(status.health_problems().is_empty());
}

#[test]
fn system_watch_recheck_history_is_not_evidence_of_current_coverage() {
    let mut status = healthy();
    assert_eq!(row(&status, "cron_d").last_success_age_s, None);
    set(&mut status, "sensor.file.cron_d.watched", 0);
    let mut coverage = status.coverage.take().unwrap();
    let ages = WatchAges {
        etc: Some(0),
        cron_d: Some(7),
        systemd_system: Some(2),
        profile_d: Some(5),
    };
    coverage.observe_with_rechecks(&status, |_| true, None, None, ages);
    status.coverage = Some(coverage);
    for (name, age) in [
        ("ld_so_preload", 0),
        ("shell_startup", 0),
        ("cron_d", 7),
        ("systemd_system", 2),
        ("profile_d", 5),
    ] {
        assert_eq!(row(&status, name).last_success_age_s, Some(age), "{name}");
    }
    assert_eq!(row(&status, "file_loss").last_success_age_s, None);
    assert_eq!(row(&status, "cron_d").state.as_str(), "unavailable");
    assert_eq!(
        status.health_problems(),
        ["cron_d unavailable (not_watched)"]
    );
}

#[test]
fn current_ip_dates_do_not_hide_skipped_detector_content() {
    let mut status = healthy();
    let health = status.rule_health.as_mut().unwrap();
    health.content = Some(List::from_items([
        counter("ioc.lists", 1),
        counter("ioc.ip", 0),
        counter("ioc.sha256", 0),
        counter("ioc.local_skipped", 1),
        counter("yara.rules", 0),
    ]));
    health.ip_quality = Some(List::from_items([
        counter("ioc.ip.local.lists", 1),
        counter("ioc.ip.local.stale", 0),
        counter("ioc.ip.local.future", 0),
        counter("ioc.ip.local.undated", 0),
    ]));
    refresh(&mut status);
    assert_eq!(row(&status, "ip_list_dates").state.as_str(), "live");
    assert_eq!(row(&status, "ip_list_dates").last_success_age_s, None);
    let detectors = row(&status, "detectors");
    assert_eq!(detectors.state.as_str(), "degraded");
    assert_eq!(detectors.reason.as_str(), "local_input_skipped");
    assert!(!status.health_problems().is_empty());
}

#[test]
fn check_times_merge_latest_completions_and_reject_missing_or_future_stamps() {
    let a = CheckHistory::default();
    let b = CheckHistory::default();
    let scope = CheckScope::ProcessExec;
    for stamp in [1, 3, 2, 0] {
        a.record(scope, stamp);
    }
    b.record(scope, 2);
    b.record(CheckScope::ProcessFork, 1);
    b.record(CheckScope::ProcessExit, 0);
    for sources in [[&a, &b], [&b, &a]] {
        let mut times = CheckTimes::default();
        for source in sources {
            times.include(source);
        }
        assert_eq!(times.age_s(scope, 2), None);
        assert_eq!(times.age_s(scope, 3), Some(0));
        assert_eq!(times.age_s(scope, 1_000_000_002), Some(0));
        assert_eq!(times.age_s(scope, 1_000_000_003), Some(1));
        assert_eq!(times.age_s(scope, u64::MAX), Some(u32::MAX));
        assert_eq!(times.age_s(CheckScope::ProcessFork, 1_000_000_001), Some(1));
        assert_eq!(times.age_s(CheckScope::ProcessExit, u64::MAX), None);
    }
}

#[test]
fn each_completion_dates_only_its_row_without_repairing_health() {
    let history = CheckHistory::default();
    let now = 100_000_000_000;
    for (i, name) in CHECK_NAMES.iter().enumerate() {
        let scope = CheckScope::from_name(name).unwrap();
        history.record(scope, now - i as u64 * 1_000_000_000);
    }
    let mut times = CheckTimes::default();
    times.include(&history);
    let mut status = healthy();
    set(&mut status, "consumer.failed", 1);
    let mut coverage = status.coverage.take().unwrap();
    coverage.observe_with_successes(
        &status,
        |_| true,
        None,
        None,
        WatchAges::default(),
        (&times, now),
    );
    status.coverage = Some(coverage);
    for (i, name) in CHECK_NAMES.iter().enumerate() {
        let expected = Some(u32::try_from(i).unwrap());
        assert_eq!(row(&status, name).last_success_age_s, expected, "{name}");
    }
    for name in ["process_loss", "queue", "delivery_history", "observations"] {
        assert_eq!(row(&status, name).last_success_age_s, None, "{name}");
    }
    assert_eq!(row(&status, "consumer").state.as_str(), "unavailable");
    assert!(!status.health_problems().is_empty());
}

#[test]
fn successful_check_ages_do_not_date_sensor_events_or_rewrite_current_failures() {
    let mut status = healthy();
    assert_eq!(row(&status, "probes").last_success_age_s, Some(10));
    assert_eq!(row(&status, "delivery").last_success_age_s, Some(0));
    for name in [
        "process_exec",
        "tcp_connect",
        "scan_worker",
        "exec_ioc_checks",
        "live_file_checks",
        "observations",
        "last_scan",
    ] {
        assert_eq!(row(&status, name).last_success_age_s, None, "{name}");
    }
    status.uptime_ns = u64::MAX;
    let mut coverage = status.coverage.take().unwrap();
    coverage.delivery = Some(DeliveryHealth {
        degraded: true,
        episodes: 1,
        last_write_age_s: Some(13),
        ..DeliveryHealth::default()
    });
    coverage.observe_with_ages(&status, |name| name != "observer", None, Some(9));
    status.coverage = Some(coverage);
    assert_eq!(row(&status, "probes").last_success_age_s, Some(u32::MAX));
    assert_eq!(row(&status, "delivery").last_success_age_s, Some(13));
    assert_eq!(row(&status, "store").last_success_age_s, Some(13));
    assert_eq!(row(&status, "delivery").state.as_str(), "degraded");
    assert_eq!(row(&status, "observations").last_success_age_s, Some(9));
    assert_eq!(row(&status, "observations").state.as_str(), "unavailable");
    assert!(!status.health_problems().is_empty());
    status.capabilities = List::new();
    refresh(&mut status);
    assert_eq!(row(&status, "probes").last_success_age_s, None);
}

#[test]
fn manual_scan_evidence_has_its_own_generation_and_delivery_limits() {
    let mut status = healthy();
    let mut job = crate::ScanSummary {
        boot_id: status.boot_id,
        generation: 0,
        ioc_hashes: 1,
        yara_rules: 0,
        files: 1,
        matched: 1,
        clean: 0,
        skipped: 0,
        timed_out: 0,
        bytes: 1,
        elapsed_ns: 1,
        stopped: None,
        complete: Some(true),
        findings_queued: Some(1),
        findings_dropped: Some(0),
    };
    status.coverage.as_mut().unwrap().last_scan = Some(job.clone());
    refresh(&mut status);
    assert_eq!(row(&status, "last_scan").state.as_str(), "live");
    assert_eq!(row(&status, "last_scan").last_success_age_s, None);
    job.complete = Some(false);
    job.findings_dropped = Some(1);
    job.findings_queued = Some(0);
    let mut coverage = status.coverage.take().unwrap();
    coverage.last_scan = Some(job);
    coverage.observe_with_ages(&status, |_| true, Some(7), None);
    status.coverage = Some(coverage);
    assert_eq!(row(&status, "last_scan").state.as_str(), "degraded");
    assert_eq!(row(&status, "last_scan").last_success_age_s, Some(7));
    assert_eq!(row(&status, "scan_worker").last_success_age_s, Some(7));
    set(&mut status, "config.reloads", 1);
    let mut coverage = status.coverage.take().unwrap();
    coverage.generation = 1;
    coverage.observe_with_ages(&status, |_| true, Some(7), None);
    status.coverage = Some(coverage);
    assert_eq!(row(&status, "last_scan").state.as_str(), "stale");
    assert_eq!(row(&status, "last_scan").last_success_age_s, None);
    assert_eq!(row(&status, "scan_worker").last_success_age_s, None);
}

#[test]
fn an_open_store_and_write_counters_cannot_date_a_commit() {
    let mut status = healthy();
    status.coverage.as_mut().unwrap().delivery = None;
    set(&mut status, "alerts.stored", 1);
    set(&mut status, "alerts.updated", 1);
    refresh(&mut status);
    assert_eq!(row(&status, "store").last_success_age_s, None);
    assert_eq!(row(&status, "delivery").last_success_age_s, None);
}

#[test]
fn delivery_requires_a_verified_write_and_current_recovery_not_empty_error_counters() {
    let mut status = healthy();
    for delivery in [
        None,
        Some(DeliveryHealth::default()),
        Some(DeliveryHealth {
            degraded: true,
            last_write_age_s: Some(0),
            ..DeliveryHealth::default()
        }),
        Some(DeliveryHealth {
            over_budget: true,
            last_write_age_s: Some(0),
            ..DeliveryHealth::default()
        }),
    ] {
        status.coverage.as_mut().unwrap().delivery = delivery;
        assert!(!status.health_problems().is_empty());
    }
    let mut recovered = healthy();
    set(&mut recovered, "alerts.update_refused", 2);
    assert!(!recovered.health_problems().is_empty());
    recovered.coverage.as_mut().unwrap().delivery = Some(DeliveryHealth {
        episodes: 1,
        losses: 1,
        retries: 2,
        last_write_age_s: Some(1),
        ..DeliveryHealth::default()
    });
    refresh(&mut recovered);
    assert_eq!(
        row(&recovered, "delivery_history").state.as_str(),
        "degraded"
    );
    assert!(recovered.health_problems().is_empty());
}

#[test]
fn truncated_evidence_never_passes_even_when_only_unrelated_entries_were_cut() {
    let mut status = healthy();
    let mut pipeline = status.pipeline.items().to_vec();
    pipeline.extend((0..256).map(|n| counter(&format!("unused_{n}"), 0)));
    status.pipeline = List::from_items(pipeline);
    assert!(status.pipeline.is_truncated());
    assert!(!status.health_problems().is_empty());
    let mut status = healthy();
    let checks = &mut status.coverage.as_mut().unwrap().checks;
    let mut rows = checks.items().to_vec();
    rows.extend((0..65).map(|n| CoverageCheck {
        name: ident(&format!("extra_{n}")),
        state: ident("live"),
        reason: ident("ok"),
        required: false,
        last_success_age_s: None,
    }));
    *checks = List::from_items(rows);
    assert!(checks.is_truncated());
    assert!(!status.health_problems().is_empty());
    status.capabilities = List::from_items((0..128).map(|n| Capability {
        name: ident(&format!("test_{n}")),
        available: false,
        required: true,
        detail: None,
    }));
    status.pipeline = List::new();
    assert_eq!(status.health_problems().len(), 133);
}
