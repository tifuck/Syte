#[path = "fixture.rs"]
mod fixture;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;

use syte_common::{
    Acknowledged, ActorKind, Alert, AlertAudit, AlertHistory, AuditAction, AuthEvent, AuthService,
    BootId, Capability, Category, Confidence, Connection, Counter, Cursor, Direction, EventId,
    Evidence, Exec, Exit, FileEvent, FileEvidence, FileRename, Fork, HostId, Ident, KernelModule,
    List, MessageText, MonoTime, NameText, Outcome, PathText, ProcessKey, ProcessRef,
    ProcessSnapshot, Protocol, RuleHealth, SensorStatus, Severity, TitleText, User,
};

use super::*;

const HOST: &str = "01234567-89ab-cdef-0123-456789abcdef";
const BOOT: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
/// 2025-12-13T00:00:01.234567891Z
const WALL: u64 = 1_765_584_001_234_567_891;

fn ident(name: &str) -> Ident {
    Ident::new(name).unwrap()
}

fn event(payload: EventPayload, name: Option<&str>) -> Event {
    let snapshot = ProcessSnapshot {
        name: name.map(NameText::from),
        ..ProcessSnapshot::default()
    };
    Event {
        event_id: EventId::new(7),
        boot_id: BOOT.parse::<BootId>().unwrap(),
        host_id: HOST.parse::<HostId>().unwrap(),
        ts_mono_ns: MonoTime::from_nanos(1),
        ts_wall: WallTime::from_unix_nanos(WALL),
        proc: Some(ProcessRef::with_snapshot(
            ProcessKey::new(4242, 9),
            Arc::new(snapshot),
        )),
        payload,
    }
}

#[test]
fn control_characters_and_escape_sequences_are_escaped() {
    assert_eq!(escape("plain /usr/bin/ls é ✓"), "plain /usr/bin/ls é ✓");
    assert_eq!(escape("a\nb\rc\td"), "a\\nb\\rc\\td");
    assert_eq!(
        escape("\u{1b}[2J\u{1b}]0;title\u{7}"),
        "\\x1b[2J\\x1b]0;title\\x07"
    );
    assert_eq!(escape("\0\u{7f}"), "\\x00\\x7f");
    assert_eq!(escape("back\\slash"), "back\\\\slash");
    assert_eq!(
        escape("\u{85}\u{9b}31m"),
        "\\u{0085}\\u{009b}31m",
        "C1 controls"
    );
}

#[test]
fn line_and_bidi_controls_are_escaped() {
    assert_eq!(escape("a\u{2028}b\u{2029}c"), "a\\u{2028}b\\u{2029}c");
    // "evil\u{202e}txt.exe" would show as "evilexe.txt".
    assert_eq!(escape("evil\u{202e}txt.exe"), "evil\\u{202e}txt.exe");
    for c in [
        '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}',
        '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ] {
        let out = escape(&c.to_string());
        assert_eq!(out, format!("\\u{{{:04x}}}", u32::from(c)));
    }
    assert_eq!(escape("\u{200d}"), "\u{200d}", "joiners stay (emoji)");
}

#[test]
fn bytes_that_are_not_utf8_show_as_hex() {
    assert_eq!(escape_bytes(b"/tmp/\xff\xfeok"), "/tmp/\\xff\\xfeok");
    assert_eq!(escape_bytes(b"\xc3\x28"), "\\xc3(");
    assert_eq!(escape_bytes(b"\x1b\xff\n"), "\\x1b\\xff\\n");
    let hex = PathText::from_bytes(b"/tmp/\x80name\x1b");
    assert_eq!(text(&hex), "/tmp/\\x80name\\x1b");
    let cut = NameText::from_partial_bytes(b"long");
    assert_eq!(text(&cut), "long…");
    // Every escaped form is free of control and bidi characters.
    let all: Vec<u8> = (0..=255).collect();
    let out = escape_bytes(&all);
    assert!(!out.chars().any(is_unsafe), "{out}");
    let chars: String = ('\u{0}'..='\u{3000}').collect();
    assert!(!escape(&chars).chars().any(is_unsafe));
}

#[test]
fn times_are_readable() {
    assert_eq!(
        wall(WallTime::from_unix_nanos(WALL)),
        "2025-12-13T00:00:01.234Z"
    );
    assert_eq!(uptime(0), "00:00:00");
    assert_eq!(uptime(3_723_000_000_000), "01:02:03");
    assert_eq!(uptime(90_061_000_000_000), "1d 01:01:01");
}

#[test]
fn status_is_aligned_and_escaped() {
    let mut status = Status {
        agent_version: NameText::from("0.1.0\u{1b}[31m"),
        schema_version: 1,
        host_id: HOST.parse().unwrap(),
        boot_id: BOOT.parse().unwrap(),
        uptime_ns: 3_723_000_000_000,
        sensors: List::from_items([SensorStatus {
            name: ident("process"),
            seen: 10,
            filtered: 1,
            sent: 9,
            dropped: 0,
        }]),
        pipeline: List::from_items([
            Counter {
                name: ident("queue.capacity"),
                value: 16384,
            },
            Counter {
                name: ident("control.clients"),
                value: 1,
            },
        ]),
        capabilities: List::from_items([Capability {
            name: ident("btf"),
            available: true,
            required: false,
            detail: None,
        }]),
        coverage: None,
        rule_health: None,
    };
    let problems = status.health_problems();
    for problem in [
        "alert store unavailable (alerts.store_available not reported)",
        "process.exec not covered (sensor.process.attached not reported)",
    ] {
        assert!(problems.iter().any(|p| p == problem), "{problems:?}");
    }
    let expected = format!(
        "\
agent version   0.1.0\\x1b[31m
schema version  1
host id         01234567-89ab-cdef-0123-456789abcdef
boot id         0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0
pre-exec        unavailable (no preexec-lab counters)
outbound TCP    attempt hook: unknown (includes refused attempts; no outcomes)
IP indicators   unknown (not rule status)
local IP dates  unknown
session losses  TCP ring=? unreadable=? malformed=?; shared queue evicted=? refused=?
TCP flows       not reported
UDP packets     not reported
DNS questions   not reported
system watches  not reported
home watches    not reported
live scans      not reported
download scans  not reported
uptime          01:02:03
health          degraded
  {}

sensors
  name             seen      filtered          sent       dropped
  process            10             1             9             0

counters
  queue.capacity          16384
  control.clients             1

capabilities
  btf  available

behavior rules: report only; active=unknown overrides=unknown (see `rules list` for effective modes)
  off is a rule default, not a collection switch; pre-exec arming is separate
  live and download scans: checked counts digests, not detector verdicts
coverage unknown (not reported)
delivery unknown
last manual scan unknown
",
        problems.join("\n  ")
    );
    assert_eq!(output_status(&status), expected);

    status.rule_health = Some(Box::new(RuleHealth {
        homes_dropped: 1,
        homes_unresolved: 2,
        home_read_failures: 3,
        evaluations_exhausted: u64::MAX,
        content: Some(List::from_items([Counter {
            name: ident("yara.rules"),
            value: 42,
        }])),
        ip_quality: None,
    }));
    let section = "
rule health
  homes_dropped                     1
  homes_unresolved                  2
  home_read_failures                3
  evaluations_exhausted  18446744073709551615
";
    assert!(output_status(&status).contains(section));
    assert!(output_status(&status).contains("  yara.rules                       42\n"));
    assert!(!output_status(&status).contains("ioc.ip.local."));
    status.rule_health.as_mut().unwrap().ip_quality = Some(List::from_items([Counter {
        name: ident("ioc.ip.local.stale"),
        value: 0,
    }]));
    assert!(output_status(&status).contains("  ioc.ip.local.stale                0\n"));

    let empty = Status {
        sensors: List::new(),
        capabilities: List::new(),
        ..status
    };
    let text = output_status(&empty);
    assert!(text.contains("sensors\n  (none)\n"), "{text}");
    assert!(text.contains("capabilities\n  (not probed)\n"), "{text}");
}

fn output_status(status: &Status) -> String {
    super::status(status)
}

#[test]
fn tcp_status_separates_attempts_list_dates_and_shared_queue_losses() {
    let count = |name: &str, value| Counter {
        name: ident(name),
        value,
    };
    let hook = count("sensor.process.connect.attached", 1);
    let ring = count("sensor.process.connect.lost.ring", u64::MAX);
    let ip = count("ioc.ip", 0);
    let quality = |lists| {
        List::from_items([
            count("ioc.ip.local.lists", lists),
            count("ioc.ip.local.stale", 2),
            count("ioc.ip.local.future", 1),
            count("ioc.ip.local.undated", 3),
        ])
    };
    let mut status = Status {
        agent_version: NameText::from("1"),
        schema_version: 1,
        host_id: HOST.parse().unwrap(),
        boot_id: BOOT.parse().unwrap(),
        uptime_ns: 0,
        sensors: List::new(),
        pipeline: List::from_items([
            hook.clone(),
            ring.clone(),
            count("sensor.process.connect.lost.unreadable", 2),
            count("sensor.process.connect.records.malformed", 3),
            count("sensor.process.count_read_failed", 7),
            count("queue.evicted", 4),
            count("queue.refused", 5),
        ]),
        capabilities: List::new(),
        coverage: None,
        rule_health: Some(Box::new(RuleHealth {
            content: Some(List::from_items([
                ip.clone(),
                count("ioc.local_skipped", 1),
            ])),
            ip_quality: Some(quality(6)),
            ..RuleHealth::default()
        })),
    };
    let shown = output_status(&status);
    for line in [
        "outbound TCP    attempt hook: attached (includes refused attempts; no outcomes)",
        "IP indicators   0 loaded (not rule status); local IOC skips (all types)=1",
        "local IP dates  lists=6 stale (>30 days)=2 future=1 undated=3 (advisory)",
        "session losses  TCP ring=18446744073709551615 unreadable=2 malformed=3; \
         shared queue evicted=4 refused=5; process counter read failures=7",
        "health          degraded",
    ] {
        assert!(shown.lines().any(|l| l == line), "{line}: {shown}");
    }

    let health = status.rule_health.as_mut().unwrap();
    health.content = Some(List::from_items([ip.clone(), ip]));
    health.ip_quality = Some(quality(5));
    status.pipeline = List::from_items([hook.clone(), hook.clone(), ring.clone(), ring]);
    assert!(tcp_hook(&status).contains("unknown"));
    assert!(session_losses(&status).contains("ring=?"));
    assert!(ip_indicators(&status).starts_with("unknown"));
    assert_eq!(ip_dates(&status), None);

    let absent = count("sensor.process.built_in", 0);
    status.pipeline = List::from_items([absent.clone()]);
    assert!(tcp_hook(&status).contains("not built in"));
    status.pipeline = List::from_items([absent.clone(), absent, hook.clone()]);
    assert!(tcp_hook(&status).contains("unknown"));
    status.pipeline = List::from_items([count("sensor.process.connect.attached", 2)]);
    assert!(tcp_hook(&status).contains("unknown"));
    status.pipeline = List::from_items([count("sensor.process.connect.attached", 0)]);
    assert!(tcp_hook(&status).contains("not attached"));
    let mut cut = vec![count("queue.length", 0); 4096];
    cut[0] = hook;
    cut[1] = count("queue.refused", 0);
    status.pipeline = List::from_items(cut);
    assert!(tcp_hook(&status).contains("unknown"));
    assert!(session_losses(&status).contains("refused=?"));
}

#[test]
fn pre_exec_requires_two_unambiguous_live_flags() {
    let state = |flags: &[(&str, u64)]| {
        pre_exec_state(&Status {
            agent_version: NameText::from("1"),
            schema_version: 1,
            host_id: HOST.parse().unwrap(),
            boot_id: BOOT.parse().unwrap(),
            uptime_ns: 0,
            sensors: List::new(),
            pipeline: List::from_items(flags.iter().map(|&(name, value)| Counter {
                name: ident(name),
                value,
            })),
            capabilities: List::new(),
            coverage: None,
            rule_health: None,
        })
    };
    let configured = "preexec.configured";
    let armed = "preexec.armed";
    assert_eq!(state(&[(configured, 0), (armed, 0)]), "not configured");
    assert_eq!(
        state(&[(configured, 1), (armed, 0), ("preexec.denied", 3)]),
        "configured, not armed (needs protect, positive timeout, eligible list and host; \
         0 ms allows immediately)"
    );
    assert_eq!(
        state(&[(armed, 1), (configured, 1)]),
        "armed (eligible files directly in /var/tmp; selected local SHA-256 list only)"
    );
    for flags in [
        &[(configured, 1)][..],
        &[(armed, 1)],
        &[(configured, 0), (armed, 1)],
        &[(configured, 1), (armed, 2)],
        &[(configured, 1), (armed, 1), (armed, 0)],
    ] {
        assert_eq!(state(flags), "unknown (missing or invalid flags)");
    }
    let mut over_limit = vec![("queue.capacity", 1); 4096];
    assert_eq!(state(&over_limit), "unknown (incomplete counters)");
    over_limit[0] = (configured, 1);
    over_limit[1] = (armed, 1);
    assert_eq!(state(&over_limit), "unknown (incomplete counters)");
}

#[test]
fn coverage_distinguishes_zero_from_missing_or_ambiguous_counters() {
    let mut status = Status {
        agent_version: NameText::from("1"),
        schema_version: 1,
        host_id: HOST.parse().unwrap(),
        boot_id: BOOT.parse().unwrap(),
        uptime_ns: 0,
        sensors: List::new(),
        pipeline: List::from_items(
            [
                ("sensor.process.tcp.available", 1),
                ("sensor.process.tcp.closed", 8),
                ("sensor.process.tcp.failed", 3),
                ("sensor.process.tcp.lost", 4),
                ("network.udp.active", 1),
                ("network.udp.dropped", 2),
                ("network.udp.pauses", 7),
                ("network.dns.enabled", 0),
                ("network.dns.queries", 0),
                ("sensor.file.profile_d.watched", 1),
                ("sensor.home.downloads.watched", 5),
                ("sensor.home.roots.unsupported", 2),
                ("sensor.home.passwd.failed", 4),
                ("sensor.home.roots.late", 0),
                ("sensor.home.lost.overflow", 1),
                ("sensor.home.failed", 3),
                ("alerts.live_missed", 9),
                ("alerts.download_checked", 6),
                ("alerts.download_missed", 1),
                ("alerts.download_missed", 2),
            ]
            .map(|(name, value)| Counter {
                name: ident(name),
                value,
            }),
        ),
        capabilities: List::new(),
        coverage: None,
        rule_health: None,
    };
    let shown = output_status(&status);
    for line in [
        "TCP flows       available=1 established=? closed=8 failed=3 missed=? lost=4 invalid=?",
        "UDP packets     active=1 sent=? received=? dropped=2 invalid=? pauses=7",
        "DNS questions   enabled=0 queries=0",
        "system watches  shell_startup.watched=? profile_d.watched=1",
        "home watches    downloads.watched=5 persistence.watched=?",
        "roots.unsupported=2 passwd.failed=4 roots.late=0",
        "roots.expired=? lost.overflow=1 records.rejected=? failed=3",
        "live scans      checked=? missed=9",
        "download scans  checked=6 missed=? saturated=?",
    ] {
        assert!(shown.contains(line), "{line}: {shown}");
    }
    status.pipeline = List::from_items(std::iter::repeat_n(
        Counter {
            name: ident("network.udp.active"),
            value: 1,
        },
        4096,
    ));
    assert!(output_status(&status).contains("UDP packets     unknown (incomplete counters)"));
}

#[test]
fn udp_drops_require_a_consistent_split_and_exclude_failed_stats_reads() {
    let mut status = fixture::healthy();
    let mut show = |counts: &[(&str, u64)]| {
        status.pipeline = List::from_items(counts.iter().map(|&(name, value)| Counter {
            name: ident(name),
            value,
        }));
        output_status(&status)
    };
    let mut rows = vec![("config.reloads", 0), ("network.udp.dropped", 3)];
    assert!(!show(&rows).contains("UDP drops"));
    rows.extend([
        ("network.udp.kernel_dropped", 1),
        ("network.udp.recheck_discarded", 2),
        ("network.udp.other_discarded", 0),
        ("network.udp.stats_failed", 4),
    ]);
    let text = show(&rows);
    assert!(text.contains("dropped=3 invalid=?"));
    assert!(text.contains("UDP drops       kernel=1 address_recheck_discards=2 other_discards=0"));
    assert!(text.contains("UDP stats       failed reads=4 (not packets)"));
    rows[1].1 = u64::MAX;
    assert!(show(&rows).contains("UDP drops       unknown"));
    rows[2].1 = u64::MAX - 1;
    assert!(show(&rows).contains("UDP drops       kernel=18446744073709551614"));
    rows[0].1 = 1;
    assert!(show(&rows).contains("UDP drops       unknown\nUDP stats       failed reads=unknown"));
    rows[0].1 = 0;
    rows.push(rows[3]);
    assert!(show(&rows).contains("UDP drops       unknown\nUDP stats       failed reads=4"));
    rows.resize(
        syte_common::limits::STATUS_COUNTERS_MAX + 1,
        ("queue.length", 0),
    );
    assert!(show(&rows).contains("UDP drops       unknown\nUDP stats       failed reads=unknown"));
}

#[test]
fn ages_identify_the_successful_operation() {
    let mut status = fixture::healthy();
    let report = status.coverage.as_mut().unwrap();
    let mut checks = report.checks.items().to_vec();
    let scopes = [
        ("configuration", "configuration published"),
        ("rule_pack", "verified rule pack published"),
        (
            "ip_list_dates",
            "loaded local IP list dates current at load",
        ),
        ("detectors", "one applicable detector ran this generation"),
        ("ioc_sha256", "SHA-256 lookup this generation"),
        ("ioc_ip", "IP lookup this generation"),
        ("yara", "public YARA check this generation"),
        ("behavior_rules", "behavior rule pass this generation"),
        ("first_seen", "path lookup or write confirmed"),
        ("consumer", "event processing completed"),
        ("process_tree", "tree update confirmed"),
        ("store", "verified write"),
        ("delivery", "verified write"),
        ("scan_worker", "complete manual scan in this generation"),
        ("last_scan", "complete manual scan in this generation"),
        ("process_exec", "event admitted to queue"),
        (
            "tcp_connect",
            "connect attempt queued; not network delivery",
        ),
        ("tcp_flows", "validated TCP transition"),
        ("shell_startup", "/etc watch root rechecked"),
        (
            "live_file_checks",
            "content check completed in this generation",
        ),
        ("event_stream", "stream line written; not client receipt"),
    ];
    for (name, _) in scopes {
        let row = checks.iter_mut().find(|c| c.name.as_str() == name).unwrap();
        row.last_success_age_s = Some(0);
    }
    report.checks = List::from_items(checks);
    let text = output_status(&status);
    for (name, scope) in scopes {
        let (_, row) = text.split_once(&format!(" {name} state=")).unwrap();
        assert_eq!(
            row.lines().nth(1).unwrap(),
            format!("    last_success_age_s=0 ({scope})")
        );
    }
}

#[test]
fn status_reports_active_rules_only_for_an_unambiguous_inventory() {
    let mut status = fixture::healthy();
    status.coverage = None;
    let loaded = "rules.loaded";
    let active = "rules.active";
    let mut check = |counts: &[(&str, u64)], expected: &str| {
        status.pipeline = List::from_items(counts.iter().map(|&(name, value)| Counter {
            name: ident(name),
            value,
        }));
        let summary = format!("behavior rules: report only; active={expected} overrides=");
        assert!(output_status(&status).contains(&summary), "{counts:?}");
    };
    check(&[(loaded, 0)], "0");
    check(&[(loaded, 0), (active, 0)], "0");
    check(&[(loaded, 2), (active, 0)], "0");
    check(&[(loaded, 2), (active, 1)], "1");
    check(&[(active, 0)], "unknown");
    check(&[(loaded, 2)], "unknown");
    check(&[(loaded, 0), (active, 1)], "unknown");
    check(&[(loaded, 1), (active, 2)], "unknown");
    check(&[(loaded, 0), (loaded, 0)], "unknown");
    check(&[(loaded, 0), (active, 0), (active, 0)], "unknown");
    check(&[(loaded, 2), (active, 1), (active, 1)], "unknown");
    let mut cut = vec![("queue.length", 0); syte_common::limits::STATUS_COUNTERS_MAX + 1];
    cut[0] = (loaded, 0);
    check(&cut, "unknown");
}

#[test]
fn observations_show_optional_context_and_escape_unverified_package_names() {
    use syte_common::{FileId, ObservedExecutable, ObservedProcess};

    let mut process = ObservedProcess {
        key: ProcessKey::new(42, 9),
        state: 'S',
        cpu_ticks: 2,
        rss_bytes: 123,
        service: None,
        session_leader: None,
        net_namespace: None,
        executable: Some(ObservedExecutable {
            id: FileId::new(1, 2),
            path: Text::from("/bin/example"),
            size_bytes: 100,
            mode: 0o755,
            mtime_secs: 3,
            package: None,
            package_checksum: None,
        }),
    };
    let render = |p| {
        observations(&ObservationSample {
            boot_id: BOOT.parse().unwrap(),
            observed_ns: MonoTime::from_nanos(1),
            age_ns: 0,
            stale: false,
            incomplete: false,
            offered: 1,
            eligible: 1,
            processes: List::from_items([p]),
            sockets: List::new(),
            gaps: ObservationGaps::default(),
            socket_gaps: ObservationGaps::default(),
            tcp_flows: None,
            udp_activity: None,
        })
    };
    assert!(render(process.clone()).contains(
        "  42@9 state=S cpu_ticks=2 rss_bytes=123 service=? exe=/bin/example id=1:2 size=100 mode=755 mtime=3\n"
    ));
    process.session_leader = Some(ProcessKey::new(13, 4));
    process.net_namespace = Some(FileId::new(5, 6));
    process.executable.as_mut().unwrap().package = Some(NameText::from("ex\nample"));
    let line = render(process.clone());
    assert!(line.contains(" session_leader=13@4 net_namespace=5:6 "));
    assert!(
        line.contains(" package=ex\\nample (host dpkg path hint only, executable not verified)\n")
    );
    for (agrees, label) in [(false, "differs"), (true, "agrees")] {
        process.executable.as_mut().unwrap().package_checksum = Some(agrees);
        let line = render(process.clone());
        assert!(line.contains(&format!(
            " package=ex\\nample (host dpkg checksum {label}, content untrusted)\n"
        )));
    }
    process.executable.as_mut().unwrap().package = None;
    let line = render(process);
    assert!(!line.contains("package="));
    assert!(!line.contains("checksum"));
    assert!(line.contains("TCP flows: not reported\nUDP packets: not reported\n"));
}

#[test]
fn health_is_ok_only_with_full_coverage_and_every_requirement() {
    let counter = |name: &str, value| Counter {
        name: ident(name),
        value,
    };
    let capability = |name: &str, available, required, detail: Option<&str>| Capability {
        name: ident(name),
        available,
        required,
        detail: detail.map(MessageText::from),
    };
    let with = |changes: &[(&str, u64)], capabilities: Vec<Capability>| {
        let mut status = fixture::healthy();
        status.pipeline = List::from_items(status.pipeline.items().iter().filter_map(|c| {
            let name = c.name.as_str();
            match changes.iter().find(|(n, _)| *n == name) {
                Some((_, u64::MAX)) => None,
                Some(&(_, v)) => Some(counter(name, v)),
                None => Some(c.clone()),
            }
        }));
        let keep = status
            .capabilities
            .items()
            .iter()
            .filter(|probe| !capabilities.iter().any(|p| p.name == probe.name));
        status.capabilities = List::from_items(keep.chain(&capabilities).cloned());
        status
    };
    let optional = || {
        vec![
            capability("kernel.btf", true, true, None),
            capability("bpf.lsm", false, false, Some("bpf is not in the list")),
        ]
    };
    let ok = with(&[], optional());
    assert!(ok.health_problems().is_empty());
    let text = output_status(&ok);
    assert!(
        text.contains("uptime          00:00:00\nhealth          ok\n\nsensors\n"),
        "{text}"
    );
    assert!(text.contains("  core process_exec state=live reason=attached\n"));
    assert!(text.contains("  optional udp_monitor state=off reason=not_requested\n"));
    assert!(text.contains("last_write_age_s=0 over_budget=false"));
    assert!(text.contains("last_success_age_s=0 (verified write)"));
    assert!(text.contains("last_success_age_s=unknown (complete published process sample)"));
    assert!(text.contains(
        "process_exec state=live reason=attached\n    last_success_age_s=unknown (this check, not event age)"
    ));
    let mut partial = ok.clone();
    partial.capabilities = List::from_items(optional());
    let text = output_status(&partial);
    assert!(text.contains("health          degraded\n"));
    assert!(
        text.contains("  kernel.btf  available    required\n"),
        "{text}"
    );
    assert!(
        text.contains("  bpf.lsm     unavailable            bpf is not in the list\n"),
        "{text}"
    );

    let cases: [(&[(&str, u64)], &str); 8] = [
        (
            &[("sensor.process.attached", 0)],
            "process.exec not covered (sensor.process.attached 0)",
        ),
        (
            &[("sensor.process.attached", u64::MAX)],
            "process.exec not covered (sensor.process.attached not reported)",
        ),
        (
            &[("sensor.process.built_in", 0)],
            "no process sensor in this build: process events are not covered",
        ),
        (
            &[("sensor.process.fork.attached", 0)],
            "process.fork not covered (sensor.process.fork.attached 0)",
        ),
        (
            &[("sensor.process.exit.attached", u64::MAX)],
            "process.exit not covered (sensor.process.exit.attached not reported)",
        ),
        (
            &[("alerts.store_available", 0)],
            "alert store unavailable (alerts.store_available 0)",
        ),
        (
            &[("alerts.failed", 1)],
            "the alert service failed (alerts.failed 1)",
        ),
        (
            &[("consumer.failed", 1)],
            "the event consumer failed (consumer.failed 1)",
        ),
    ];
    for (changes, problem) in cases {
        let status = with(changes, optional());
        let problems = status.health_problems();
        assert_eq!(problems[0], problem, "{changes:?}");
        assert!(problems.len() > 1, "missing coverage reason: {changes:?}");
        let mut legacy = status.clone();
        legacy.coverage = None;
        assert_eq!(
            legacy.health_problems(),
            [problem, "coverage unknown (not reported)"],
            "{changes:?}"
        );
        let text = output_status(&status);
        assert!(
            text.contains(&format!("health          degraded\n  {problem}\n")),
            "{text}"
        );
    }

    let mut missing = ok.clone();
    missing.capabilities = List::from_items([
        capability(
            "kernel.btf",
            false,
            true,
            Some("no /sys/kernel/btf/vmlinux\u{1b}"),
        ),
        capability(
            "bpf.ring_buffer",
            false,
            true,
            Some("not determined: needs root"),
        ),
        capability("fanotify", false, false, None),
    ]);
    assert_eq!(
        missing.health_problems(),
        [
            "required capability kernel.btf unavailable",
            "required capability bpf.ring_buffer unavailable",
            "probes unknown (missing_evidence)",
        ]
    );
    let text = output_status(&missing);
    assert!(
        text.contains(
            "  kernel.btf       unavailable  required  no /sys/kernel/btf/vmlinux\\x1b\n"
        ),
        "{text}"
    );
    assert!(text.contains("  fanotify         unavailable\n"), "{text}");
}

#[test]
fn missing_loss_evidence_is_not_zero_and_ordinary_activity_is_not_loss() {
    let mut status = fixture::healthy();
    let ordinary = [
        "tree.expired",
        "sensor.process.fork.records.threads",
        "sensor.process.exit.records.threads",
        "sensor.process.tcp.failed",
    ];
    status.pipeline = List::from_items(status.pipeline.items().iter().cloned().chain(
        ordinary.map(|name| Counter {
            name: ident(name),
            value: 1,
        }),
    ));
    assert!(output_status(&status).contains("health          ok\n"));
    for key in [
        "sensor.process.records.no_key",
        "sensor.process.fork.records.no_key",
        "sensor.process.exit.records.no_key",
        "sensor.process.records.unknown_kind",
        "sensor.process.exit.last_thread_unknown",
        "sensor.file.roots.late",
        "tree.evicted",
        "tree.seeds_rejected",
    ] {
        let mut missing = status.clone();
        missing.pipeline = List::from_items(
            status
                .pipeline
                .items()
                .iter()
                .filter(|c| c.name.as_str() != key)
                .cloned(),
        );
        let text = output_status(&missing);
        assert!(text.contains("health          degraded\n"), "{key}: {text}");
        assert!(text.contains("unknown (missing_evidence)"), "{key}: {text}");

        let mut observed = missing;
        observed.pipeline =
            List::from_items(observed.pipeline.items().iter().cloned().chain([Counter {
                name: ident(key),
                value: 1,
            }]));
        let mut coverage = observed.coverage.take().unwrap();
        coverage.observe(&observed, |_| true);
        observed.coverage = Some(coverage);
        let text = output_status(&observed);
        if key == "tree.seeds_rejected" {
            // A live event can legitimately supersede a startup record.
            assert!(text.contains("health          ok\n"), "{text}");
            assert!(text.contains("optional tree_seed_history state=unknown"));
        } else {
            assert!(text.contains("health          degraded\n"), "{key}: {text}");
        }
    }
    assert!(output_status(&status).contains("optional yara state=live reason=public_rules_loaded"));
}

#[test]
fn coverage_distinguishes_policy_from_observation_and_reports_delivery_and_last_job() {
    let mut status = fixture::healthy();
    status.uptime_ns = u64::MAX;
    let mut coverage = status.coverage.take().unwrap();
    coverage.requested.scan_downloads = true;
    coverage.running.udp_monitor = true;
    coverage.requested.udp_monitor = true;
    status.pipeline = List::from_items(status.pipeline.items().iter().cloned().chain([
        Counter {
            name: ident("network.udp.active"),
            value: 0,
        },
        Counter {
            name: ident("network.udp.pauses"),
            value: 1,
        },
    ]));
    coverage.delivery = Some(syte_common::DeliveryHealth {
        degraded: true,
        episodes: u64::MAX,
        losses: 7,
        retries: 2,
        last_write_age_s: None,
        over_budget: true,
    });
    coverage.last_scan = Some(ScanSummary {
        boot_id: status.boot_id,
        generation: 0,
        ioc_hashes: 3,
        yara_rules: 1,
        files: 1,
        matched: 1,
        clean: 0,
        skipped: 0,
        timed_out: 0,
        bytes: 12,
        elapsed_ns: 9,
        stopped: Some(ident("time_limit")),
        complete: Some(false),
        findings_queued: Some(0),
        findings_dropped: Some(1),
    });
    // The latest job was incomplete. Its predecessor's successful check
    // still has an age, independent of the process sample and delivery.
    coverage.observe_with_ages(&status, |_| true, Some(42), Some(9));
    status.coverage = Some(coverage);
    let shown = output_status(&status);
    for row in [
        "health          degraded",
        "active=13 overrides=0",
        "generation=0 observed_uptime_ns=18446744073709551615",
        "udp_monitor requested=true running=true",
        "scan_downloads requested=true running=false",
        "dns_queries requested=false running=false",
        "watch_user_persistence requested=false running=false",
        "optional udp_monitor state=paused reason=capture_suspended",
        "optional scan_downloads state=restart_required reason=still_off",
        "core delivery state=degraded reason=over_budget",
        "last_success_age_s=4294967295 (startup probes; uptime bound)",
        "last_success_age_s=unknown (verified write)",
        "last_success_age_s=42 (complete manual scan in this generation)",
        "last_success_age_s=9 (complete published process sample)",
        "degraded=true episodes=18446744073709551615 losses=7 retries=2 last_write_age_s=unknown over_budget=true",
        "last manual scan  boot=",
        "1 entries: 1 matched",
        "scan complete=false  findings: queued=0 dropped=1 (queued does not mean committed)",
        "stopped early (time_limit)",
    ] {
        assert!(shown.contains(row), "missing {row}: {shown}");
    }
    let coverage = status.coverage.as_mut().unwrap();
    coverage.delivery = None;
    coverage.checks = List::from_items(std::iter::repeat_n(coverage.checks.items()[0].clone(), 65));
    let shown = output_status(&status);
    assert!(shown.contains("coverage checks cut at their limit"));
    assert!(shown.contains("delivery unknown (not reported)"));
    assert!(!shown.contains("health          ok"));
}

#[test]
fn a_digest_without_complete_engine_evidence_is_not_a_verdict() {
    let mut file = ScanFile {
        path: PathText::from("/fixture\n\u{1b}"),
        outcome: ident("clean"),
        reason: None,
        sha256: Some(syte_common::Sha256::from_bytes([0; 32])),
        matches: List::new(),
        ioc_check: Some(ident("checked")),
        yara_check: Some(ident("not_target")),
    };
    let line = scan_file(&file);
    assert!(line.starts_with("clean      /fixture\\n\\x1b\n"));
    assert!(line.contains("digest=read ioc=checked yara=not_target"));
    for state in [None, Some("timed_out"), Some("skipped"), Some("failed")] {
        file.yara_check = state.map(ident);
        let line = scan_file(&file);
        assert!(line.starts_with("unverified"), "{line}");
        assert!(!line.contains("clean"));
    }
    file.yara_check = Some(ident("checked"));
    file.sha256 = None;
    assert!(scan_file(&file).starts_with("unverified"));
    file.matches = List::from_items(std::iter::repeat_n(NameText::from("ioc:sample\n"), 18));
    let line = scan_file(&file);
    assert!(line.starts_with("matched"));
    assert!(line.contains("ioc:sample\\n (matches truncated)"));
    assert_eq!(line.lines().count(), 2);
}

#[test]
fn events_print_on_one_line_per_kind() {
    let exec = event(
        EventPayload::ProcessExec(Exec {
            argv: Argv::from_args(["/bin/sh", "-c", "echo \u{1b}[2J; id"]),
            requested_path: None,
            cwd: Some(PathText::from("/root")),
            env: None,
            stdio: None,
            fileless: None,
            caps: None,
        }),
        Some("sh"),
    );
    let exit = event(
        EventPayload::ProcessExit(Exit {
            code: None,
            signal: Some(9),
        }),
        Some("sleep"),
    );
    let fork = event(
        EventPayload::ProcessFork(Fork {
            child: ProcessKey::new(4343, 10),
        }),
        Some("bash"),
    );
    let file = event(
        EventPayload::FileCreate(FileEvent {
            path: PathText::from_bytes(b"/tmp/\xffx\nforged"),
            id: None,
            meta: None,
        }),
        Some("touch"),
    );
    let rename = event(
        EventPayload::FileRenameTo(FileRename {
            path: PathText::from("/etc/passwd"),
            id: None,
            from: PathText::from("/tmp/p"),
            meta: None,
        }),
        Some("mv"),
    );
    let connect = event(
        EventPayload::NetConnect(Connection {
            protocol: Protocol::Tcp,
            direction: Some(Direction::Outbound),
            local: None,
            remote: Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
                443,
            )),
        }),
        Some("curl"),
    );
    let sudo = event(
        EventPayload::AuthSudo(AuthEvent {
            service: AuthService::Sudo,
            outcome: Outcome::Failure,
            user: Some(User {
                id: None,
                name: Some(NameText::from("mallory\u{202e}")),
            }),
            target_user: Some(User {
                id: Some("0".parse().unwrap()),
                name: None,
            }),
            source: None,
            session: None,
            tty: None,
        }),
        Some("sudo"),
    );
    let module = event(
        EventPayload::KernelModuleLoad(KernelModule {
            name: NameText::from("rootkit"),
            path: Some(PathText::from("/tmp/r.ko")),
            id: None,
        }),
        Some("insmod"),
    );
    let alert = event(
        EventPayload::AlertRaise(Alert {
            rule_id: NameText::from("LNX-0001"),
            title: TitleText::from("Shell from web server"),
            category: Category::Behavior,
            severity: Severity::High,
            confidence: Confidence::Medium,
            attack: List::new(),
            count: NonZeroU32::MIN,
            evidence: Evidence::default(),
        }),
        None,
    );
    let t = "2025-12-13T00:00:01.234Z";
    let cases = [
        (
            exec,
            format!("{t} process.exec pid=4242 sh argv: /bin/sh -c echo \\x1b[2J; id cwd=/root"),
        ),
        (exit, format!("{t} process.exit pid=4242 sleep signal=9")),
        (fork, format!("{t} process.fork pid=4242 bash child=4343")),
        (
            file,
            format!("{t} file.create pid=4242 touch path=/tmp/\\xffx\\nforged"),
        ),
        (
            rename,
            format!("{t} file.rename_to pid=4242 mv path=/etc/passwd from=/tmp/p"),
        ),
        (
            connect,
            format!("{t} net.connect pid=4242 curl tcp remote=192.0.2.7:443"),
        ),
        (
            sudo,
            format!("{t} auth.sudo pid=4242 sudo sudo failure user=mallory\\u{{202e}} target=0"),
        ),
        (
            module,
            format!("{t} kernel.module_load pid=4242 insmod module=rootkit path=/tmp/r.ko"),
        ),
        (
            alert,
            format!("{t} alert.raise pid=4242 - [high] LNX-0001 Shell from web server"),
        ),
    ];
    for (event, expected) in cases {
        let line = super::event(&event);
        assert_eq!(line, expected);
        assert!(!line.chars().any(is_unsafe), "{line}");
    }

    let mut orphan = event(
        EventPayload::ProcessExit(Exit {
            code: Some(0),
            signal: None,
        }),
        None,
    );
    orphan.proc = None;
    assert_eq!(
        super::event(&orphan),
        format!("{t} process.exit pid=- - code=0")
    );
}

fn cited_key(event_id: u64) -> EventKey {
    EventKey {
        boot_id: BOOT.parse::<BootId>().unwrap(),
        event_id: EventId::new(event_id),
    }
}

#[test]
fn respond_separates_confirmation_and_receipt_and_escapes_untrusted_text() {
    let mut result = RespondResult {
        boot_id: BOOT.parse().unwrap(),
        alert: cited_key(7),
        action: ManualAction::SuspendTree,
        seq: 9,
        dry_run: true,
        outcome: ActionOutcome::Simulated,
        summary: MessageText::from("target\n\x1b\u{009b}\u{202e}"),
    };
    let shown = respond(&result);
    assert!(shown.contains("manual preview: suspend-tree"));
    assert!(shown.contains(r"target\n\x1b\u{009b}\u{202e}"));
    assert!(shown.contains(&format!("--apply {BOOT}/9")));
    assert!(!shown.contains("--receipt"));

    result.seq = 10;
    result.dry_run = false;
    result.outcome = ActionOutcome::Done;
    let shown = respond(&result);
    assert!(shown.contains(&format!("respond resume {BOOT}/7 --receipt 10")));
    assert!(!shown.contains("--apply"));

    result.outcome = ActionOutcome::Failed {
        reason: MessageText::from("failed\r\u{2028}"),
    };
    let shown = respond(&result);
    assert!(shown.contains(r"reason: failed\r\u{2028}"));
    assert!(!shown.contains("--receipt") && !shown.contains("--apply"));
    let encoded = terminal_json(&result).unwrap();
    assert!(!encoded.trim_end_matches('\n').chars().any(is_unsafe));
    assert_eq!(
        serde_json::from_str::<RespondResult>(&encoded).unwrap(),
        result
    );
}

/// An alert item with hostile text, and its payload.
fn sample_alert(state: Option<AlertState>) -> (AlertItem, Alert) {
    let alert = Alert {
        rule_id: NameText::from("LNX-0001\u{1b}[31m"),
        title: TitleText::from("Shell\u{202e}gpj.exe"),
        category: Category::Behavior,
        severity: Severity::High,
        confidence: Confidence::Medium,
        attack: List::from_items(["T1059.004".parse().unwrap()]),
        count: NonZeroU32::new(3).unwrap(),
        evidence: Evidence {
            events: List::from_items([cited_key(6), cited_key(5)]),
            processes: List::from_items([ProcessEvidence {
                key: ProcessKey::new(4242, 9),
                snapshot: Some(Arc::new(ProcessSnapshot {
                    name: Some(NameText::from("sh")),
                    exe: Some(PathText::from_bytes(b"/tmp/\xffsh")),
                    ..ProcessSnapshot::default()
                })),
                argv: Some(Argv::from_args(["sh", "-c", "id\n"])),
                provenance: None,
            }]),
            user: Some(User {
                id: Some("1000".parse().unwrap()),
                name: Some(NameText::from("eve\u{1b}")),
            }),
            login_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4))),
            files: List::from_items([FileEvidence {
                path: PathText::from("/etc/cron.d/x\r"),
                id: None,
                sha256: None,
            }]),
            last_seen: Some(WallTime::from_unix_nanos(WALL + 60_000_000_000)),
            ..Evidence::default()
        },
    };
    let item = AlertItem {
        cursor: Cursor::new("c-9").unwrap(),
        alert: event(EventPayload::AlertRaise(alert.clone()), Some("sh")),
        state,
    };
    (item, alert)
}

fn root() -> User {
    User {
        id: Some("0".parse().unwrap()),
        name: Some(NameText::from("root")),
    }
}

fn acknowledged() -> AlertState {
    AlertState {
        acknowledged: Some(Acknowledged {
            at: WallTime::from_unix_nanos(WALL),
            by: root(),
        }),
        reopened: false,
        history: AlertHistory::latest(
            vec![
                AlertAudit {
                    at: WallTime::from_unix_nanos(WALL),
                    action: AuditAction::Reopen,
                    actor: ActorKind::Agent,
                    user: None,
                },
                AlertAudit {
                    at: WallTime::from_unix_nanos(WALL),
                    action: AuditAction::Acknowledge,
                    actor: ActorKind::Operator,
                    user: Some(root()),
                },
            ],
            false,
        )
        .unwrap(),
    }
}

fn reopened() -> AlertState {
    AlertState {
        reopened: true,
        ..AlertState::default()
    }
}

const T: &str = "2025-12-13T00:00:01.234Z";
const LATER: &str = "2025-12-13T00:01:01.234Z";

#[test]
fn alert_lines_show_the_id_state_count_and_times_escaped() {
    let (item, alert) = sample_alert(Some(AlertState::default()));
    let line = alert_line(&item, &alert);
    assert_eq!(
        line,
        format!(
            "{BOOT}/7 high     open         count=3 first={T} last={LATER} \
             LNX-0001\\x1b[31m Shell\\u{{202e}}gpj.exe"
        )
    );
    assert!(!line.chars().any(is_unsafe), "{line}");
    for (state, word) in [
        (None, "unknown"),
        (Some(AlertState::default()), "open"),
        (Some(reopened()), "reopened"),
        (Some(acknowledged()), "acknowledged"),
    ] {
        assert_eq!(alert_state(state.as_ref()), word);
    }
}

#[test]
fn alert_details_show_state_evidence_history_and_cited_events() {
    let row = |name: &str, value: &str| format!("{name:<16}{value}\n");
    let (item, alert) = sample_alert(Some(acknowledged()));
    let mut cited = event(
        EventPayload::FileCreate(FileEvent {
            path: PathText::from("/tmp/\u{1b}]0;x"),
            id: None,
            meta: None,
        }),
        Some("touch"),
    );
    cited.event_id = EventId::new(6);
    let detail = alert_detail(&item, &alert, &[cited], &[]);
    for needle in [
        row("alert", &format!("{BOOT}/7")),
        row("rule", "LNX-0001\\x1b[31m"),
        row("title", "Shell\\u{202e}gpj.exe"),
        row("severity", "high"),
        row("confidence", "medium"),
        row("category", "behavior"),
        row("attack", "T1059.004"),
        row("count", "3"),
        row("first seen", T),
        row("last seen", LATER),
        row("state", &format!("acknowledged by root (uid 0) at {T}")),
        row("process", "pid=4242 sh"),
        row("user", "eve\\x1b (uid 1000)"),
        row("login from", "198.51.100.4"),
        "\nprocess chain\n  pid=4242 sh exe=/tmp/\\xffsh argv: sh -c id\\n\n".to_owned(),
        "\nfiles\n  /etc/cron.d/x\\r\n".to_owned(),
        "\nconnections\n  (none)\n".to_owned(),
        format!(
            "\nhistory\n  {T} alert.reopen by agent\n  {T} alert.acknowledge by operator \
             root (uid 0)\n"
        ),
        format!(
            "\ncited events\n  {T} file.create pid=4242 touch path=/tmp/\\x1b]0;x\n  \
             {BOOT}/5 (not kept by the store)\n"
        ),
    ] {
        assert!(detail.contains(&needle), "{needle:?} in\n{detail}");
    }
    assert!(
        !detail.chars().any(|c| c != '\n' && is_unsafe(c)),
        "{detail}"
    );

    let (item, alert) = sample_alert(None);
    let detail = alert_detail(&item, &alert, &[], &[]);
    assert!(detail.contains(&row("state", "unknown: the agent did not report it")));
    assert!(detail.contains("\nhistory\n  (not reported by the agent)\n"));
    assert!(detail.contains(&format!("\n  {BOOT}/6 (not kept by the store)\n")));
    let detail = alert_detail(&item, &alert, &[], &[cited_key(5)]);
    assert!(detail.contains(&format!(
        "\n  {BOOT}/5 (of a kind this ctl does not know; --json prints it)\n"
    )));
    let (item, alert) = sample_alert(Some(reopened()));
    let detail = alert_detail(&item, &alert, &[], &[]);
    assert!(detail.contains(&row(
        "state",
        "reopened: acknowledged before, repeated since"
    )));
    assert!(detail.contains("\nhistory\n  (none)\n"));
    let (item, alert) = sample_alert(Some(AlertState::default()));
    let detail = alert_detail(&item, &alert, &[], &[]);
    assert!(detail.contains(&row("state", "open: not acknowledged")));
}

/// The store's window of `stored` records: the latest 16, oldest first,
/// with times that run backwards (a clock step), so audit order is not
/// time order.
fn history_of(stored: u64) -> AlertHistory {
    let first = stored.saturating_sub(16);
    let records = (first..stored)
        .map(|n| AlertAudit {
            at: WallTime::from_unix_nanos(WALL - n * 1_000_000_000),
            action: AuditAction::Acknowledge,
            actor: ActorKind::Operator,
            user: Some(User {
                id: Some(n.to_string().parse().unwrap()),
                name: None,
            }),
        })
        .collect();
    AlertHistory::latest(records, stored > 16).unwrap()
}

#[test]
fn alert_history_is_shown_latest_window_in_audit_order() {
    for stored in [0_u64, 16, 17] {
        let state = AlertState {
            history: history_of(stored),
            ..AlertState::default()
        };
        let (item, alert) = sample_alert(Some(state));
        let detail = alert_detail(&item, &alert, &[], &[]);
        let first = stored.saturating_sub(16);
        let mut expected = String::from("\nhistory\n");
        if stored > 16 {
            expected.push_str("  (earlier records left out)\n");
        }
        for n in first..stored {
            let at = wall(WallTime::from_unix_nanos(WALL - n * 1_000_000_000));
            expected.push_str(&format!("  {at} alert.acknowledge by operator uid {n}\n"));
        }
        if stored == 0 {
            expected.push_str("  (none)\n");
        }
        expected.push_str("\ncited events\n");
        assert!(
            detail.contains(&expected),
            "{stored}: {expected:?} in\n{detail}"
        );
        assert!(!detail.contains("cut at its limit"), "{stored}");
    }
}

#[test]
fn acknowledgements_name_the_operator_escaped() {
    let state = AlertState {
        acknowledged: Some(Acknowledged {
            at: WallTime::from_unix_nanos(WALL),
            by: User {
                id: Some("1000".parse().unwrap()),
                name: Some(NameText::from("eve\u{1b}[2J")),
            },
        }),
        ..AlertState::default()
    };
    let (item, _) = sample_alert(Some(state));
    let line = super::acknowledged(&item);
    assert_eq!(
        line,
        format!("{BOOT}/7 acknowledged by eve\\x1b[2J (uid 1000) at {T}")
    );
    assert!(!line.chars().any(is_unsafe), "{line}");
}
