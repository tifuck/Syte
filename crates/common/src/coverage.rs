//! One interpretation of the bounded evidence for the agent and its readers.
//! A startup probe, a running worker, and a completed operation are different
//! facts. Cumulative counters cover this boot, not an interval or a rate.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::{Counter, Coverage, CoverageCheck, Ident, List, Status};

type Finding = (&'static str, &'static str);
const UNKNOWN: Finding = ("unknown", "missing_evidence");
const LOSS: Finding = ("degraded", "loss_since_start");
const OFF: Finding = ("off", "not_requested");

fn value(counters: &[Counter], name: &str) -> Option<u64> {
    let mut matches = counters.iter().filter(|c| c.name.as_str() == name);
    let first = matches.next()?;
    matches.next().is_none().then_some(first.value)
}

fn gauge(v: Option<u64>, live: &'static str, missing: &'static str) -> Finding {
    match v {
        Some(1) => ("live", live),
        Some(0) => ("unavailable", missing),
        _ => UNKNOWN,
    }
}

fn losses(counters: &[Counter], names: &[&str]) -> Finding {
    let mut finding = ("live", "no_reported_loss");
    for name in names {
        match value(counters, name) {
            Some(0) => (),
            Some(_) => finding = LOSS,
            None => return UNKNOWN,
        }
    }
    finding
}

impl Status {
    /// Why required coverage is not established at this observation. Keep
    /// the original diagnostics even for agents predating coverage rows.
    /// At most 133 short reasons fit the original desktop contract.
    pub fn health_problems(&self) -> Vec<String> {
        let get = |name: &str| value(self.pipeline.items(), name);
        let not_one = |name: &str| match get(name) {
            Some(1) => None,
            Some(v) => Some(format!("{name} {v}")),
            None => Some(format!("{name} not reported")),
        };
        let mut out = Vec::new();
        for (name, what) in [
            ("consumer.failed", "the event consumer failed"),
            ("alerts.failed", "the alert service failed"),
        ] {
            if get(name) == Some(1) {
                out.push(format!("{what} ({name} 1)"));
            }
        }
        if let Some(why) = not_one("alerts.store_available") {
            out.push(format!("alert store unavailable ({why})"));
        }
        if get("sensor.process.built_in") == Some(0) {
            out.push("no process sensor in this build: process events are not covered".to_owned());
        } else if let Some(why) = not_one("sensor.process.attached") {
            out.push(format!("process.exec not covered ({why})"));
        } else {
            for hook in ["fork", "exit"] {
                if let Some(why) = not_one(&format!("sensor.process.{hook}.attached")) {
                    out.push(format!("process.{hook} not covered ({why})"));
                }
            }
        }
        for c in self.capabilities.items() {
            if c.required && !c.available {
                out.push(format!("required capability {} unavailable", c.name));
            }
        }
        if let Some(coverage) = self.coverage.as_deref() {
            coverage.problems(self, &mut out);
        } else {
            out.push("coverage unknown (not reported)".to_owned());
        }
        if out.len() > 133 {
            out.truncate(132);
            out.push("additional coverage problems omitted".to_owned());
        }
        out
    }
}

fn monitor(requested: bool, running: bool, observed: Finding) -> Finding {
    if requested != running {
        // A pending opt-out changes neither the running policy nor an
        // existing capture outage. Keep the observed reason in that case.
        let reason = match (running, observed) {
            (false, _) => "still_off",
            (true, ("live", _)) => "still_on",
            (true, (_, reason)) => reason,
        };
        ("restart_required", reason)
    } else if !running {
        OFF
    } else {
        observed
    }
}

// A zero aggregate can race the component updates. Only older agents
// may omit the entire breakdown; partial or duplicate detail is ambiguous.
fn udp_without_drops(counters: &[Counter]) -> Finding {
    const DETAILS: [&str; 4] = [
        "network.udp.kernel_dropped",
        "network.udp.recheck_discarded",
        "network.udp.other_discarded",
        "network.udp.stats_failed",
    ];
    let mut topology = counters
        .iter()
        .filter(|c| c.name.as_str() == "network.udp.partial");
    let live = match (topology.next().map(|c| c.value), topology.next()) {
        (Some(1), None) => ("degraded", "partial_topology"),
        (None | Some(0), None) => ("live", "capture_active"),
        _ => UNKNOWN,
    };
    if !counters.iter().any(|c| DETAILS.contains(&c.name.as_str())) {
        return live;
    }
    match DETAILS.map(|key| value(counters, key)) {
        [_, _, _, Some(1..)] => ("degraded", "drop_stats_failed"),
        [Some(0), Some(0), Some(0), Some(0)] => live,
        _ => UNKNOWN,
    }
}

// Keep the atomic slots and their coverage row names in one table.
macro_rules! check_scopes {
    ($($scope:ident => $name:literal,)+) => {
        /// The coverage row for a completed operation. The producer must
        /// choose the scope explicitly; this enum is not sent on the wire.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum CheckScope {
            $(#[doc = concat!("The `", $name, "` coverage row.")] $scope,)+
        }

        const CHECK_NAMES: &[&str] = &[$($name,)+];

        impl CheckScope {
            fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$scope),)+
                    _ => None,
                }
            }
        }
    };
}

check_scopes! {
    ProcessExec => "process_exec",
    ProcessFork => "process_fork",
    ProcessExit => "process_exit",
    TcpConnect => "tcp_connect",
    TcpFlows => "tcp_flows",
    UdpMonitor => "udp_monitor",
    DnsQueries => "dns_queries",
    ScanDownloads => "scan_downloads",
    WatchUserPersistence => "watch_user_persistence",
    Configuration => "configuration",
    RulePack => "rule_pack",
    BehaviorRules => "behavior_rules",
    IocSha256 => "ioc_sha256",
    IocIp => "ioc_ip",
    Yara => "yara",
    Detectors => "detectors",
    IpListDates => "ip_list_dates",
    ExecIocChecks => "exec_ioc_checks",
    LiveFileChecks => "live_file_checks",
    FirstSeen => "first_seen",
    EventStream => "event_stream",
    AlertStream => "alert_stream",
    Consumer => "consumer",
    ProcessTree => "process_tree",
}

/// Per-producer completion times. Keep generation-specific history on
/// the published rules, not on a worker that outlives them.
#[derive(Debug, Default)]
pub struct CheckHistory([AtomicU64; CHECK_NAMES.len()]);

impl CheckHistory {
    /// Record a completion in nanoseconds on `CLOCK_BOOTTIME`. Only the
    /// maximum nonzero timestamp for this scope is retained.
    pub fn record(&self, scope: CheckScope, boot_ns: u64) {
        if boot_ns != 0 {
            self.0[scope as usize].fetch_max(boot_ns, Ordering::Release);
        }
    }
}

/// In-memory input to one status snapshot. Start empty on each read and
/// include only producers belonging to the sampled run and publication.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CheckTimes([u64; CHECK_NAMES.len()]);

impl CheckTimes {
    /// Merge this producer's most recent completions, independently per scope.
    pub fn include(&mut self, history: &CheckHistory) {
        for (time, stamp) in self.0.iter_mut().zip(&history.0) {
            *time = (*time).max(stamp.load(Ordering::Acquire));
        }
    }

    /// Whole seconds, capped at `u32::MAX`, at a `CLOCK_BOOTTIME` reading in
    /// nanoseconds after collection. Missing or future stamps return `None`.
    pub fn age_s(&self, scope: CheckScope, boot_ns: u64) -> Option<u32> {
        let stamp = self.0[scope as usize];
        if stamp == 0 {
            return None;
        }
        Some(seconds(boot_ns.checked_sub(stamp)?))
    }
}

fn seconds(ns: u64) -> u32 {
    u32::try_from(ns / 1_000_000_000).unwrap_or(u32::MAX)
}

/// Seconds since the last successful same-directory recheck of each
/// system watch root. These are inputs to status, not pipeline counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WatchAges {
    /// Both exact-name checks share the `/etc` directory.
    pub etc: Option<u32>,
    /// `/etc/cron.d`.
    pub cron_d: Option<u32>,
    /// `/etc/systemd/system`.
    pub systemd_system: Option<u32>,
    /// `/etc/profile.d`.
    pub profile_d: Option<u32>,
}

impl Coverage {
    /// Populate the checks at the status source, before encoding. `running`
    /// supplies the live sensor thread states (`process`, `file`, `home`)
    /// and the health of the `scanner` and `observer` workers. It must not
    /// start work, sample files or probe the store on a reader's behalf.
    pub fn observe(&mut self, status: &Status, running: impl Fn(&str) -> bool) {
        self.observe_with_ages(status, running, None, None);
    }

    /// As [`Self::observe`], with the age of the last complete manual job
    /// for this generation and the last complete process sample published.
    /// A failed refresh or later incomplete job need not erase earlier success.
    pub fn observe_with_ages(
        &mut self,
        status: &Status,
        running: impl Fn(&str) -> bool,
        last_scan_age_s: Option<u32>,
        observation_age_s: Option<u32>,
    ) {
        self.observe_with_rechecks(
            status,
            running,
            last_scan_age_s,
            observation_age_s,
            WatchAges::default(),
        );
    }

    /// As [`Self::observe_with_ages`], including system watch history.
    /// History is independent of the current sensor state and mark gauges.
    pub fn observe_with_rechecks(
        &mut self,
        status: &Status,
        running: impl Fn(&str) -> bool,
        last_scan_age_s: Option<u32>,
        observation_age_s: Option<u32>,
        watches: WatchAges,
    ) {
        self.observe_with_successes(
            status,
            running,
            last_scan_age_s,
            observation_age_s,
            watches,
            (&CheckTimes::default(), 0),
        );
    }

    /// As [`Self::observe_with_rechecks`], with one CLOCK_BOOTTIME reading
    /// after collecting producer histories. Ages never change check states.
    pub fn observe_with_successes(
        &mut self,
        status: &Status,
        running: impl Fn(&str) -> bool,
        last_scan_age_s: Option<u32>,
        observation_age_s: Option<u32>,
        watches: WatchAges,
        (times, boot_ns): (&CheckTimes, u64),
    ) {
        let mut checks = Vec::new();
        self.visit(status, running, |name, required, (state, reason)| {
            let last_success_age_s = match name {
                // Startup probes run once. Uptime bounds their age, not
                // the age of the last event received on a sensor hook.
                "probes" if state == "live" && !status.capabilities.is_truncated() => {
                    Some(seconds(status.uptime_ns))
                }
                "store" | "delivery" => self.delivery.and_then(|d| d.last_write_age_s),
                "scan_worker" | "last_scan" if !self.stale_scan(status) => last_scan_age_s,
                "observations" => observation_age_s,
                "ld_so_preload" | "shell_startup" => watches.etc,
                "cron_d" => watches.cron_d,
                "systemd_system" => watches.systemd_system,
                "profile_d" => watches.profile_d,
                _ => CheckScope::from_name(name).and_then(|scope| times.age_s(scope, boot_ns)),
            };
            if let (Ok(name), Ok(state), Ok(reason)) =
                (Ident::new(name), Ident::new(state), Ident::new(reason))
            {
                checks.push(CoverageCheck {
                    name,
                    state,
                    reason,
                    required,
                    last_success_age_s,
                });
            }
        });
        self.checks = List::from_items(checks);
    }

    fn stale_scan(&self, status: &Status) -> bool {
        self.last_scan
            .as_ref()
            .is_some_and(|s| s.boot_id != status.boot_id || s.generation != self.generation)
    }

    fn problems(&self, status: &Status, out: &mut Vec<String>) {
        if self.checks.is_truncated()
            || status.pipeline.is_truncated()
            || status.sensors.is_truncated()
            || status.capabilities.is_truncated()
            || status.rule_health.as_ref().is_some_and(|health| {
                health.content.as_ref().is_some_and(List::is_truncated)
                    || health.ip_quality.as_ref().is_some_and(List::is_truncated)
            })
        {
            out.push("coverage unknown (truncated evidence)".to_owned());
        }
        let checks = self.checks.items();
        for (i, check) in checks.iter().enumerate() {
            if checks[..i].iter().any(|c| c.name == check.name) {
                out.push(format!("{} coverage ambiguous", check.name));
            } else if check.required && check.state.as_str() != "live" {
                out.push(format!("{} {} ({})", check.name, check.state, check.reason));
            }
        }
        // Only the agent can observe threads. Even assuming they all run,
        // a missing gauge, stale publication or failed write vetoes 'live'.
        self.visit(
            status,
            |_| true,
            |name, required, (state, reason)| {
                if !required {
                    return;
                }
                match checks.iter().find(|c| c.name.as_str() == name) {
                    Some(row) if row.required => {
                        if row.state.as_str() == "live" && state != "live" {
                            out.push(format!("{name} {state} ({reason})"));
                        }
                    }
                    _ => out.push(format!("{name} required coverage not reported")),
                }
            },
        );
    }

    fn visit(
        &self,
        status: &Status,
        running: impl Fn(&str) -> bool,
        mut emit: impl FnMut(&'static str, bool, Finding),
    ) {
        let counters = status.pipeline.items();
        let get = |name: &str| value(counters, name);
        let sensor = |name: &str| {
            let mut sensors = status
                .sensors
                .items()
                .iter()
                .filter(|s| s.name.as_str() == name);
            match (sensors.next(), sensors.next()) {
                (Some(_), None) if !running(name) => ("unavailable", "sensor_stopped"),
                (Some(s), None) if s.dropped != 0 => LOSS,
                (Some(_), None) => ("live", "sensor_running"),
                _ => UNKNOWN,
            }
        };
        let probes = [
            "namespace.pid.initial",
            "namespace.time.initial",
            "kernel.btf",
            "bpf.ring_buffer",
            "fanotify",
        ];
        let caps = status.capabilities.items();
        let probes = if probes.iter().any(|&name| {
            let mut found = caps.iter().filter(|c| c.name.as_str() == name);
            !found.next().is_some_and(|c| c.required) || found.next().is_some()
        }) {
            UNKNOWN
        } else if caps.iter().any(|c| c.required && !c.available) {
            ("unavailable", "probe_failed")
        } else {
            ("live", "startup_probes_passed")
        };
        emit("probes", true, probes);
        let process = match get("sensor.process.built_in") {
            Some(1) => sensor("process"),
            Some(0) => ("unavailable", "not_built"),
            _ => UNKNOWN,
        };
        for (name, key) in [
            ("process_exec", "sensor.process.attached"),
            ("process_fork", "sensor.process.fork.attached"),
            ("process_exit", "sensor.process.exit.attached"),
            ("tcp_connect", "sensor.process.connect.attached"),
            ("tcp_flows", "sensor.process.tcp.available"),
        ] {
            let hook = gauge(get(key), "attached", "not_attached");
            emit(name, true, if process.0 == "live" { hook } else { process });
        }
        let file = sensor("file");
        for (name, key) in [
            ("ld_so_preload", "sensor.file.ld_so_preload.watched"),
            ("shell_startup", "sensor.file.shell_startup.watched"),
            ("cron_d", "sensor.file.cron_d.watched"),
            ("profile_d", "sensor.file.profile_d.watched"),
            ("systemd_system", "sensor.file.systemd_system.watched"),
        ] {
            let watch = gauge(get(key), "watched", "not_watched");
            emit(name, true, if file.0 == "live" { watch } else { file });
        }
        // A TCP attempt that failed is an observed outcome, not a lost event.
        const LOSS_COUNTERS: &[(&str, &[&str])] = &[
            (
                "process_loss",
                &[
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
                ],
            ),
            (
                "tcp_loss",
                &[
                    "sensor.process.connect.lost.ring",
                    "sensor.process.connect.lost.unreadable",
                    "sensor.process.connect.records.malformed",
                    "sensor.process.tcp.missed",
                    "sensor.process.tcp.lost",
                    "sensor.process.tcp.invalid",
                ],
            ),
            (
                "file_loss",
                &[
                    "sensor.file.lost.overflow",
                    "sensor.file.records.malformed",
                    "sensor.file.marks.failed",
                    "sensor.file.marks.unsupported_filesystem",
                    "sensor.file.roots.late",
                ],
            ),
            (
                "queue",
                &[
                    "queue.refused",
                    "queue.evicted",
                    "queue.losing",
                    "consumer.unstamped",
                    "alerts.unstamped",
                ],
            ),
        ];
        for &(name, keys) in LOSS_COUNTERS {
            let mut finding = losses(counters, keys);
            if name == "file_loss" && finding == LOSS && get("sensor.file.roots.late") != Some(0) {
                // A late mark leaves an unobserved interval, not a known event count.
                finding = ("degraded", "watch_gap_since_start");
            }
            emit(name, true, finding);
        }
        let consumer = match get("consumer.failed") {
            Some(0) => ("live", "consumer_running"),
            Some(1) => ("unavailable", "consumer_failed"),
            _ => UNKNOWN,
        };
        emit("consumer", true, consumer);
        // A seed can lose to a live event or be a zombie. Require the
        // counter, but do not infer live loss from this mixed total.
        let rejected = get("tree.seeds_rejected");
        let tree = match get("tree.seed_pending") {
            Some(1) => ("unknown", "seeding"),
            Some(0) => match losses(
                counters,
                &[
                    "tree.seed_incomplete",
                    "tree.refused",
                    "tree.guard_overflow",
                    "tree.evicted",
                ],
            ) {
                ("live", _) if rejected.is_none() => UNKNOWN,
                other => other,
            },
            _ => UNKNOWN,
        };
        emit("process_tree", true, tree);
        if rejected.is_some_and(|n| n > 0) {
            emit(
                "tree_seed_history",
                false,
                ("unknown", "partial_seed_possible"),
            );
        }
        let content = self.detectors(status, &mut emit);
        self.monitors(status, sensor("home"), content, &mut emit);
        for (name, key) in [("scan_worker", "scanner"), ("observations", "observer")] {
            let worker = if running(key) {
                ("live", "worker_healthy")
            } else {
                ("unavailable", "worker_unavailable")
            };
            emit(name, true, worker);
        }
        let max_hits = u32::try_from(crate::SCAN_MATCHES_MAX).unwrap_or(u32::MAX);
        let scan = match &self.last_scan {
            None => ("unknown", "no_scan_summary"),
            Some(_) if self.stale_scan(status) => ("stale", "different_generation"),
            Some(s) if s.findings_dropped.is_some_and(|n| n > 0) => ("degraded", "finding_dropped"),
            Some(s) if s.complete == Some(false) => ("degraded", "incomplete_scan"),
            Some(s)
                if s.complete == Some(true)
                    && s.findings_queued.is_some_and(|n| {
                        n >= s.matched && n <= s.matched.saturating_mul(max_hits)
                    })
                    && s.findings_dropped == Some(0)
                    && s.stopped.is_none()
                    && s.skipped == 0
                    && s.timed_out == 0
                    && s.files != 0
                    && s.matched.checked_add(s.clean) == Some(s.files)
                    && (s.ioc_hashes > 0
                        || get("yara.public_rules")
                            .is_some_and(|n| n > 0 && n <= s.yara_rules)) =>
            {
                ("live", "checks_complete")
            }
            _ => UNKNOWN,
        };
        emit("last_scan", false, scan);
        self.outputs(counters, &mut emit);
    }

    fn detectors(
        &self,
        status: &Status,
        emit: &mut impl FnMut(&'static str, bool, Finding),
    ) -> bool {
        let counters = status.pipeline.items();
        let get = |name: &str| value(counters, name);
        let generation = match (get("config.reloads"), get("config.last_reload_failed")) {
            (Some(n), _) if n != self.generation => ("stale", "generation_mismatch"),
            (Some(_), Some(1)) => ("stale", "reload_refused"),
            (Some(_), Some(0)) => ("live", "published"),
            _ => UNKNOWN,
        };
        emit("configuration", true, generation);
        let mut versions = counters.iter().filter(|c| {
            let name = c.name.as_str();
            name.starts_with("rules.pack.") && name.ends_with(".version")
        });
        let pack = versions.next().is_some_and(|c| c.value > 0) && versions.next().is_none();
        let loaded = get("rules.loaded");
        let active = match (loaded, get("rules.active")) {
            (Some(0), None) => Some(0),
            (Some(n), Some(active)) if active <= n => Some(active),
            _ => None,
        };
        let behavior = match active {
            None => UNKNOWN,
            Some(0) if loaded == Some(0) => ("unavailable", "no_rules"),
            Some(0) => ("off", "all_rules_off"),
            Some(_) => ("live", "report_only"),
        };
        emit("behavior_rules", false, behavior);
        let health = status.rule_health.as_deref();
        let counts = health.and_then(|h| h.content.as_ref());
        let count = |key: &str| value(counts?.items(), key);
        let hashes = count("ioc.sha256");
        let yara = count("yara.rules");
        let public = match (yara, get("yara.public_rules")) {
            (Some(0), None) => Some(0),
            (Some(total), Some(n)) if n <= total => Some(n),
            _ => None,
        };
        let yara_state = match public {
            Some(0) if yara == Some(0) => ("unavailable", "none_loaded"),
            Some(0) => ("unavailable", "private_helpers_only"),
            Some(_) => ("live", "public_rules_loaded"),
            None => UNKNOWN,
        };
        emit("yara", false, yara_state);
        for (name, count, reason) in [
            ("ioc_sha256", hashes, "hashes_loaded"),
            ("ioc_ip", count("ioc.ip"), "networks_loaded"),
        ] {
            let state = match count {
                Some(0) => ("unavailable", "none_loaded"),
                Some(_) => ("live", reason),
                None => UNKNOWN,
            };
            emit(name, false, state);
        }
        let quality = health.and_then(|h| h.ip_quality.as_ref());
        let dates = match quality {
            Some(q) if !q.is_truncated() => {
                let ip = |key| value(q.items(), key);
                match (
                    ip("ioc.ip.local.lists"),
                    ip("ioc.ip.local.stale"),
                    ip("ioc.ip.local.future"),
                    ip("ioc.ip.local.undated"),
                ) {
                    (Some(0), Some(0), Some(0), Some(0)) => ("off", "no_local_ip_lists"),
                    (Some(_), Some(0), Some(0), Some(0)) => ("live", "dates_current"),
                    (Some(_), Some(_), Some(_), Some(_)) => ("stale", "check_list_dates"),
                    _ => UNKNOWN,
                }
            }
            _ => UNKNOWN,
        };
        emit("ip_list_dates", false, dates);
        // An IP list needs a behavior rule. YARA's definition count includes
        // private helpers, which cannot by themselves raise findings.
        let content = hashes.is_some_and(|n| n != 0) || public.is_some_and(|n| n != 0);
        let effective = active.is_some_and(|n| n != 0) || content;
        let loader = match (get("rules.last_pack_refused"), pack) {
            (Some(0), true) => ("live", "verified_pack"),
            (Some(1), true) => ("stale", "previous_pack_kept"),
            (Some(1), false) if effective => ("degraded", "local_fallback"),
            (Some(1), false) => ("unavailable", "pack_refused"),
            _ => UNKNOWN,
        };
        emit("rule_pack", true, loader);
        let detectors = if active.is_none()
            || health.is_none()
            || get("rules.local_skipped").is_none()
            || counts.is_some_and(|list| {
                list.is_truncated()
                    || hashes.is_none()
                    || yara.is_none()
                    || count("ioc.local_skipped").is_none()
                    || count("ioc.ip").is_none()
                    || count("ioc.lists").is_none()
            }) {
            UNKNOWN
        } else if !effective && yara.is_some_and(|n| n > 0) && public.is_none() {
            ("unknown", "public_yara_count_unknown")
        } else if !effective {
            ("unavailable", "no_effective_detector")
        } else if get("rules.local_skipped") != Some(0)
            || count("ioc.local_skipped").is_some_and(|n| n != 0)
        {
            ("degraded", "local_input_skipped")
        } else if health.is_some_and(|h| {
            h.home_read_failures != 0 || h.homes_dropped != 0 || h.evaluations_exhausted != 0
        }) {
            ("degraded", "rule_input_or_evaluation_gap")
        } else {
            ("live", "detectors_enabled")
        };
        emit("detectors", true, detectors);
        content
    }

    fn monitors(
        &self,
        status: &Status,
        home: Finding,
        content: bool,
        emit: &mut impl FnMut(&'static str, bool, Finding),
    ) {
        let counters = status.pipeline.items();
        let get = |key: &str| value(counters, key);
        let (requested, running) = (self.requested, self.running);
        let udp = match (
            get("network.udp.active"),
            get("network.udp.pauses"),
            get("network.udp.dropped"),
        ) {
            (Some(0), Some(0), _) => ("unavailable", "capture_inactive"),
            (Some(0), Some(_), _) => ("paused", "capture_suspended"),
            (Some(1), Some(_), Some(1..)) => LOSS,
            (Some(1), Some(_), Some(0)) if !status.pipeline.is_truncated() => {
                udp_without_drops(counters)
            }
            _ => UNKNOWN,
        };
        let dns = if udp.0 == "live" {
            gauge(
                get("network.dns.enabled"),
                "questions_enabled",
                "questions_inactive",
            )
        } else {
            udp
        };
        emit(
            "udp_monitor",
            false,
            monitor(requested.udp_monitor, running.udp_monitor, udp),
        );
        emit(
            "dns_queries",
            false,
            monitor(requested.dns_queries, running.dns_queries, dns),
        );
        let gaps = losses(
            counters,
            &[
                "sensor.home.roots.missing",
                "sensor.home.roots.unsupported",
                "sensor.home.homes.limited",
                "sensor.home.passwd.failed",
                "sensor.home.roots.expired",
                "sensor.home.failed",
                "sensor.home.lost.overflow",
                "sensor.home.roots.late",
            ],
        );
        let watched = |key| match get(key) {
            None => UNKNOWN,
            Some(0) => ("unavailable", "no_watched_roots"),
            Some(_) if home.0 != "live" => home,
            Some(_) if gaps == LOSS => ("degraded", "home_watch_gaps"),
            Some(_) if gaps == UNKNOWN => UNKNOWN,
            Some(_) => ("live", "watched"),
        };
        let downloads = match watched("sensor.home.downloads.watched") {
            ("live", _) if !content => ("unavailable", "no_content_detector"),
            ("live", _) => match losses(
                counters,
                &[
                    "alerts.download_missed",
                    "alerts.download_saturated",
                    "alerts.live_missed",
                ],
            ) {
                ("live", _) => ("live", "watched_for_checks"),
                other => other,
            },
            other => other,
        };
        emit(
            "scan_downloads",
            false,
            monitor(requested.scan_downloads, running.scan_downloads, downloads),
        );
        emit(
            "watch_user_persistence",
            false,
            monitor(
                requested.watch_user_persistence,
                running.watch_user_persistence,
                watched("sensor.home.persistence.watched"),
            ),
        );
    }

    fn outputs(&self, counters: &[Counter], emit: &mut impl FnMut(&'static str, bool, Finding)) {
        let get = |name: &str| value(counters, name);
        let store = match (get("alerts.store_available"), get("alerts.failed")) {
            (Some(0), _) => ("unavailable", "store_not_open"),
            (_, Some(1)) => ("unavailable", "service_failed"),
            (Some(1), Some(0)) => ("live", "store_open"),
            _ => UNKNOWN,
        };
        emit("store", true, store);
        let errors = losses(
            counters,
            &[
                "alerts.store_refused",
                "alerts.update_refused",
                "alerts.store_failed",
                "alerts.update_failed",
                "alerts.forget_lost",
                "alerts.incidents_record_failed",
                "alerts.incidents_record_lost",
            ],
        );
        let delivery = match self.delivery {
            _ if store.0 != "live" => store,
            Some(d) if d.over_budget => ("degraded", "over_budget"),
            Some(d) if d.degraded => ("degraded", "delivery_failure"),
            Some(_) if errors == UNKNOWN => UNKNOWN,
            Some(d) if (errors == LOSS || d.losses > 0) && d.episodes == 0 => {
                ("degraded", "delivery_failure")
            }
            Some(d) if d.last_write_age_s.is_some() => ("live", "write_verified"),
            Some(_) => ("unknown", "no_verified_write"),
            None => UNKNOWN,
        };
        emit("delivery", true, delivery);
        let history = match self.delivery {
            Some(d) if d.losses > 0 => LOSS,
            Some(_) => ("live", "no_reported_loss"),
            None => UNKNOWN,
        };
        emit("delivery_history", false, history);
        emit(
            "event_stream",
            false,
            losses(counters, &["control.events.lost"]),
        );
        emit(
            "alert_stream",
            false,
            losses(counters, &["control.alerts.lost", "alerts.publish_failed"]),
        );
        // Digests are cumulative across publications. No per-generation
        // timestamp or verdict can be recovered from those totals.
        let checks = |checked, gaps: &[&str]| match losses(counters, gaps) {
            ("live", _) => match get(checked) {
                Some(0) => ("unknown", "no_digest_observed"),
                Some(_) => ("unknown", "historical_digest_only"),
                None => UNKNOWN,
            },
            other => other,
        };
        emit(
            "exec_ioc_checks",
            false,
            checks(
                "alerts.exec_ioc_checked",
                &[
                    "alerts.exec_ioc_failed",
                    "alerts.exec_ioc_saturated",
                    "alerts.exec_ioc_timed_out",
                    "alerts.exec_ioc_abandoned",
                ],
            ),
        );
        emit(
            "live_file_checks",
            false,
            checks(
                "alerts.live_checked",
                &[
                    "alerts.live_missed",
                    "alerts.live_saturated",
                    "alerts.live_abandoned",
                ],
            ),
        );
        emit(
            "first_seen",
            false,
            losses(
                counters,
                &[
                    "alerts.first_seen_failed",
                    "alerts.first_seen_full",
                    "alerts.first_seen_saturated",
                ],
            ),
        );
    }
}

#[cfg(test)]
mod tests;
