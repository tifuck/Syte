//! A source observation shared by the CLI and indicator tests. Keep the
//! counters and probes real: a list of `live` labels alone proves nothing.

use syte_common::{
    BootId, Capability, Counter, Coverage, DeliveryHealth, HostId, Ident, List, NameText,
    RuleHealth, SensorStatus, Status,
};

pub fn healthy() -> Status {
    let flags = [
        ("alerts.store_available", 1),
        ("sensor.process.built_in", 1),
        ("sensor.process.attached", 1),
        ("sensor.process.fork.attached", 1),
        ("sensor.process.exit.attached", 1),
        ("sensor.process.connect.attached", 1),
        ("sensor.process.tcp.available", 1),
        ("sensor.file.ld_so_preload.watched", 1),
        ("sensor.file.shell_startup.watched", 1),
        ("sensor.file.cron_d.watched", 1),
        ("sensor.file.profile_d.watched", 1),
        ("sensor.file.systemd_system.watched", 1),
        ("rules.pack.default.version", 11),
        ("rules.loaded", 13),
        ("rules.active", 13),
        ("yara.public_rules", 1),
    ];
    let zeros = [
        "consumer.failed",
        "alerts.failed",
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
        "sensor.file.roots.late",
        "sensor.file.marks.failed",
        "sensor.file.marks.unsupported_filesystem",
        "queue.refused",
        "queue.evicted",
        "queue.losing",
        "consumer.unstamped",
        "alerts.unstamped",
        "tree.seed_pending",
        "tree.seed_incomplete",
        "tree.evicted",
        "tree.seeds_rejected",
        "tree.refused",
        "tree.guard_overflow",
        "config.reloads",
        "config.last_reload_failed",
        "rules.last_pack_refused",
        "rules.local_skipped",
        "rules.overrides",
        "alerts.store_refused",
        "alerts.update_refused",
        "alerts.store_failed",
        "alerts.update_failed",
        "alerts.forget_lost",
        "alerts.incidents_record_failed",
        "alerts.incidents_record_lost",
    ];
    let ident = |name| Ident::new(name).unwrap();
    let counter = |(name, value)| Counter {
        name: ident(name),
        value,
    };
    let probes = [
        "namespace.pid.initial",
        "namespace.time.initial",
        "kernel.btf",
        "bpf.ring_buffer",
        "fanotify",
    ];
    let mut status = Status {
        agent_version: NameText::from("0.1.0"),
        schema_version: 1,
        host_id: HostId::from_bytes([2; 16]),
        boot_id: BootId::from_bytes([3; 16]),
        uptime_ns: 0,
        sensors: List::from_items(["process", "file"].map(|name| SensorStatus {
            name: ident(name),
            seen: 1,
            filtered: 0,
            sent: 1,
            dropped: 0,
        })),
        pipeline: List::from_items(
            flags
                .into_iter()
                .chain(zeros.map(|name| (name, 0)))
                .map(counter),
        ),
        capabilities: List::from_items(probes.map(|name| Capability {
            name: ident(name),
            required: true,
            available: true,
            detail: None,
        })),
        rule_health: Some(Box::new(RuleHealth {
            content: Some(List::from_items(
                [
                    ("ioc.sha256", 1),
                    ("ioc.ip", 0),
                    ("ioc.local_skipped", 0),
                    ("ioc.lists", 1),
                    ("yara.rules", 1),
                ]
                .map(counter),
            )),
            ..RuleHealth::default()
        })),
        coverage: None,
    };
    let mut coverage = Coverage {
        delivery: Some(DeliveryHealth {
            last_write_age_s: Some(0),
            ..DeliveryHealth::default()
        }),
        ..Coverage::default()
    };
    coverage.observe(&status, |name| {
        matches!(name, "process" | "file" | "scanner" | "observer")
    });
    status.coverage = Some(Box::new(coverage));
    assert_eq!(status.health_problems(), Vec::<String>::new());
    status
}
