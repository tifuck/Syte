//! What `ctl` prints: escaping and the human-readable forms.
//!
//! # Escaping
//!
//! Every string that came from the agent, and through it from the
//! monitored system (process names, paths, arguments, user names), goes
//! through [`escape`] or [`text`] before it reaches a terminal:
//!
//! - ASCII control characters, DEL and `\` become `\n`, `\r`, `\t`,
//!   `\\` or `\xNN` (ESC is `\x1b`), so no escape sequence, cursor
//!   movement or forged line can reach the terminal;
//! - the C1 controls (U+0080 to U+009F), the line and paragraph separators
//!   (U+2028, U+2029) and the bidirectional controls a terminal or editor
//!   can be fooled with (U+061C, U+200E, U+200F, U+202A to U+202E,
//!   U+2066 to U+2069) become `\u{NNNN}`;
//! - bytes that are not UTF-8 (a [`Text`] kept as hex) become `\xNN`,
//!   with the valid parts around them shown as text.
//!
//! Streams keep the agent's JSON lines. `respond --json` and `network --json`
//! re-encode the validated body and escape controls JSON permits literally.
//!
//! # Human-readable forms
//!
//! `status` prints aligned `name  value` lines; `events tail` one line per
//! event: wall time (UTC, milliseconds), kind, pid, process name and the
//! most useful payload fields; `alerts list` one line per alert: its id,
//! severity, state, count, first and last seen, rule and title; `alerts
//! show` `name  value` lines, then the evidence, the audit history (in
//! audit order as received, never sorted by time) and the cited events;
//! `incidents list` one line per incident: its id, severity, state, alert
//! count, first and last seen and root pid; `incidents show` `name  value`
//! lines, then the alert ids; `scan` one line per entry: outcome, path,
//! and the skip reason or the matched rule ids, then a summary. These
//! are for people and may change;
//! `--json` is the stable form for scripts.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::time::Duration;

use syte_common::{
    ActionOutcome, ActionsPage, Alert, AlertItem, AlertState, AllowlistChanged, AllowlistPage,
    Argv, Event, EventKey, EventPayload, IncidentDetail, IncidentRow, ManualAction,
    ObservationGaps, ObservationSample, PolicyChanged, ProcessEvidence, ProcessKey, ProcessList,
    PublicConfig, RespondResult, RuleList, ScanFile, ScanSummary, Status, Text, User, WallTime,
};

mod network;
pub use network::network;

/// Whether `c` must be escaped (module docs).
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}'
                | '\u{2029}'
                | '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn push_escaped(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if is_unsafe(c) => {
                let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
}

/// `text` escaped for a terminal (module docs).
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    push_escaped(&mut out, text);
    out
}

/// Bytes escaped for a terminal: valid UTF-8 as [`escape`], every other
/// byte as `\xNN`.
pub fn escape_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        push_escaped(&mut out, chunk.valid());
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

/// A [`Text`] escaped, with `…` when it was truncated.
pub fn text<const MAX: usize>(value: &Text<MAX>) -> String {
    let mut out = escape_bytes(value.as_bytes());
    if value.is_truncated() {
        out.push('…');
    }
    out
}

fn argv(args: &Argv) -> String {
    let mut out: Vec<String> = args.args().iter().map(text).collect();
    if args.is_truncated() {
        out.push("…".to_owned());
    }
    out.join(" ")
}

/// Wall time as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn wall(time: WallTime) -> String {
    let full = time.to_string();
    match full.get(..23) {
        Some(head) => format!("{head}Z"),
        None => full,
    }
}

/// Nanoseconds as `[Nd ]HH:MM:SS`.
pub fn uptime(nanos: u64) -> String {
    let secs = nanos / 1_000_000_000;
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let clock = format!("{:02}:{:02}:{:02}", rest / 3600, rest / 60 % 60, rest % 60);
    if days > 0 {
        format!("{days}d {clock}")
    } else {
        clock
    }
}

/// Render a forest by full lifetime key, including parents outside the
/// page as unresolved links. Visit rootless cycles once, without recursion.
pub fn processes(list: &ProcessList) -> String {
    let mut out = format!("Observed processes (boot {})\n", list.boot_id);
    if list.seeding {
        out.push_str("Startup scan pending\n");
    }
    if list.incomplete {
        out.push_str("Coverage incomplete\n");
    }
    if list.processes.is_truncated() {
        let _ = writeln!(
            out,
            "List truncated to {} processes",
            list.processes.items().len()
        );
    }
    let mut rows: Vec<_> = list.processes.items().iter().collect();
    if rows.is_empty() {
        out.push_str("No live processes observed\n");
        return out;
    }
    rows.sort_by_key(|p| (p.key.pid(), p.key.start_ns()));
    let keys: HashSet<_> = rows.iter().map(|p| p.key).collect();
    let mut children = HashMap::new();
    let mut roots = Vec::new();
    for &p in &rows {
        if let Some(parent) = p.parent.filter(|key| keys.contains(key)) {
            children.entry(parent).or_insert_with(Vec::new).push(p);
        } else {
            roots.push(p);
        }
    }
    let mut seen = HashSet::new();
    for root in roots.into_iter().chain(rows) {
        let mut stack = vec![(root, 0usize)];
        while let Some((p, depth)) = stack.pop() {
            if !seen.insert(p.key) {
                continue;
            }
            let name = p.name.as_ref().map(text).unwrap_or_else(|| "?".into());
            let exe = p.exe.as_ref().map(text).unwrap_or_else(|| "?".into());
            let uid = p.uid.map_or_else(|| "?".into(), |id| id.to_string());
            let tty = p.tty.as_ref().map(text).unwrap_or_else(|| match p.has_tty {
                Some(true) => "present".into(),
                Some(false) => "none".into(),
                None => "?".into(),
            });
            let parent = p.parent.map_or_else(|| "?".into(), |key| key.to_string());
            let _ = writeln!(
                out,
                "{}{} {name}  parent={parent} uid={uid} tty={tty} observed_ns={} exe={exe}",
                "  ".repeat(depth),
                p.key,
                p.observed_ns.as_nanos()
            );
            if let Some(kids) = children.remove(&p.key) {
                stack.extend(kids.into_iter().rev().map(|kid| (kid, depth + 1)));
            }
        }
    }
    out
}

/// Public running settings, not the candidate file on disk.
pub fn config(config: &PublicConfig) -> String {
    let mut out = format!(
        "Boot {} generation {}\nConfigured mode: {}\nEffective mode: {} (behavior rules only)\n\
         Enforcement supported: {} (behavior rules only)\n\
         Experimental pre-exec denial: separate opt-in; see `status`\n\
         Log level: {}\nQueue capacity: {}\nQueue bytes: {}\n\
         Client buffer bytes: {}\n",
        config.boot_id,
        config.generation,
        config.configured_mode,
        config.effective_mode,
        config.enforcement_supported,
        config.log_level,
        config.queue_capacity,
        config.queue_bytes,
        config.client_buffer_bytes,
    );
    for capability in config.capabilities.items() {
        let _ = writeln!(out, "{}: {}", capability.name, capability.available);
    }
    if config.capabilities.is_truncated() {
        out.push_str("(capabilities list cut at its limit)\n");
    }
    out
}

/// Stored entries, not a claim about which exemptions are in force.
pub fn allowlist(page: &AllowlistPage) -> String {
    let mut out = format!(
        "Boot {}  stored allowlist entries on this page: {}\n",
        page.boot_id,
        page.entries.items().len()
    );
    for entry in page.entries.items() {
        let _ = write!(out, "{} {} {}", entry.id, entry.scope, text(&entry.value));
        if let Some(rule) = &entry.rule {
            let _ = write!(out, " rule={}", text(rule));
        }
        let _ = writeln!(
            out,
            " added={} by={} expires={} reason={}",
            wall(entry.added),
            user(&entry.added_by),
            entry
                .expires
                .map(wall)
                .unwrap_or_else(|| "never".to_owned()),
            text(&entry.reason)
        );
    }
    if let Some(next) = page.next_before {
        let _ = writeln!(out, "Next page: allowlist list --before {next}");
    }
    out
}

/// The answer to `allowlist add` or `remove`: the entry, and that the
/// agent's set already follows the change.
pub fn allowlist_changed(changed: &AllowlistChanged) -> String {
    let entry = &changed.entry;
    let what = if changed.removed { "removed" } else { "added" };
    let mut out = format!(
        "{what} allowlist entry {}: {} {}",
        entry.id,
        entry.scope,
        text(&entry.value)
    );
    if let Some(rule) = &entry.rule {
        let _ = write!(out, " rule={}", text(rule));
    }
    let _ = writeln!(
        out,
        " expires={} by={} reason={}",
        entry
            .expires
            .map(wall)
            .unwrap_or_else(|| "never".to_owned()),
        user(&entry.added_by),
        text(&entry.reason)
    );
    out.push_str("the agent's allowlist in force already includes this change\n");
    out
}

fn reported(value: Option<impl ToString>) -> String {
    value.map_or_else(|| "unknown".into(), |v| v.to_string())
}

/// An old agent could report `clean` after only hashing a file.
pub fn scan_file(file: &ScanFile) -> String {
    let check = |value: &Option<syte_common::Ident>| reported(value.as_ref());
    let ioc = check(&file.ioc_check);
    let yara = check(&file.yara_check);
    let verified = !file.path.is_truncated()
        && !file.path.as_bytes().contains(&0)
        && file.sha256.is_some()
        && file.reason.is_none()
        && !file.matches.is_truncated()
        && matches!(
            (ioc.as_str(), yara.as_str()),
            ("checked", "checked" | "not_target" | "unavailable") | ("unavailable", "checked")
        );
    let outcome = match file.outcome.as_str() {
        _ if !file.matches.items().is_empty() => "matched",
        "clean" if !verified => "unverified",
        other => other,
    };
    let mut line = format!("{outcome:<10} {}", text(&file.path));
    if let Some(reason) = &file.reason {
        let _ = write!(line, "  ({reason})");
    }
    if !file.matches.items().is_empty() {
        let ids: Vec<String> = file.matches.items().iter().map(text).collect();
        let _ = write!(line, "  {}", ids.join(", "));
    }
    if file.matches.is_truncated() {
        line.push_str(" (matches truncated)");
    }
    let digest = if file.sha256.is_some() {
        "read"
    } else {
        "unknown"
    };
    let _ = writeln!(line, "\n  digest={digest} ioc={ioc} yara={yara}");
    line
}

/// The `scan` summary.
pub fn scan_summary(summary: &ScanSummary) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} entries: {} matched, {} no match reported, {} skipped, {} timed out; {} bytes read in {:.1} s",
        summary.files,
        summary.matched,
        summary.clean,
        summary.skipped,
        summary.timed_out,
        summary.bytes,
        Duration::from_nanos(summary.elapsed_ns).as_secs_f64()
    );
    let _ = writeln!(
        out,
        "content: {} IOC hashes, {} YARA rules (generation {})",
        summary.ioc_hashes, summary.yara_rules, summary.generation
    );
    let _ = writeln!(
        out,
        "scan complete={}  findings: queued={} dropped={} (queued does not mean committed)",
        reported(summary.complete),
        reported(summary.findings_queued),
        reported(summary.findings_dropped),
    );
    if summary.complete == Some(false) {
        out.push_str(
            "Overall scan incomplete. Per-file verdicts apply only to completed checks.\n",
        );
    }
    if let Some(why) = &summary.stopped {
        let _ = writeln!(
            out,
            "stopped early ({why}): entries after the last one listed were not scanned"
        );
    }
    out
}

/// The answer to `rules set`, `rules reset` and `config.reload`.
pub fn policy(changed: &PolicyChanged) -> String {
    let mut out = String::new();
    if let (Some(file), Some(what)) = (&changed.file, &changed.file_change) {
        let _ = writeln!(out, "{} {what} in the local rule directory", text(file));
    }
    match &changed.refused {
        None if changed.reloaded => {
            let _ = writeln!(
                out,
                "reloaded: in force now (generation {})",
                changed.generation
            );
        }
        refused => {
            let why = refused.as_ref().map_or_else(|| "?".to_owned(), text);
            let _ = writeln!(
                out,
                "not in force: the reload was refused ({why}); the files stay as written and \
                 apply at the next reload or start that accepts them"
            );
        }
    }
    out
}

fn gaps(name: &str, g: &ObservationGaps) -> String {
    format!(
        "{name} gaps: missing={} denied={} failed={} malformed={} stale={} limited={} \
         other_namespace={} unmatched={}\n",
        g.missing,
        g.denied,
        g.failed,
        g.malformed,
        g.stale,
        g.limited,
        g.other_namespace,
        g.unmatched
    )
}

/// One sample of a window of the live list: unknown values print `?`,
/// both gap groups print in full, and nothing read is shown as zero.
pub fn observations(sample: &ObservationSample) -> String {
    let mut out = format!(
        "Observations (boot {}) observed_ns={} age={:.3}s\n\
         Offered {} of {} live processes\n",
        sample.boot_id,
        sample.observed_ns.as_nanos(),
        Duration::from_nanos(sample.age_ns).as_secs_f64(),
        sample.offered,
        sample.eligible
    );
    if sample.stale {
        out.push_str("Stale: the last refresh failed or the sample is old\n");
    }
    if sample.incomplete {
        out.push_str("Coverage incomplete\n");
    }
    out.push_str(&gaps("Process", &sample.gaps));
    out.push_str(&gaps("Socket", &sample.socket_gaps));
    let _ = writeln!(out, "Processes: {}", sample.processes.items().len());
    for p in sample.processes.items() {
        let service = p.service.as_ref().map(text).unwrap_or_else(|| "?".into());
        let _ = write!(
            out,
            "  {} state={} cpu_ticks={} rss_bytes={} service={service}",
            p.key,
            escape(&p.state.to_string()),
            p.cpu_ticks,
            p.rss_bytes
        );
        if let Some(leader) = p.session_leader {
            let _ = write!(out, " session_leader={leader}");
        }
        if let Some(namespace) = p.net_namespace {
            let _ = write!(out, " net_namespace={namespace}");
        }
        match &p.executable {
            Some(exe) => {
                let _ = write!(
                    out,
                    " exe={} id={} size={} mode={:o} mtime={}",
                    text(&exe.path),
                    exe.id,
                    exe.size_bytes,
                    exe.mode,
                    exe.mtime_secs
                );
                if let Some(package) = &exe.package {
                    let hint = match exe.package_checksum {
                        Some(true) => "checksum agrees, content untrusted",
                        Some(false) => "checksum differs, content untrusted",
                        None => "path hint only, executable not verified",
                    };
                    let _ = write!(out, " package={} (host dpkg {hint})", text(package));
                }
                out.push('\n');
            }
            None => out.push_str(" exe=?\n"),
        }
    }
    let _ = writeln!(
        out,
        "Sockets: {} (sampled holders; no direction, traffic, outcome or history)",
        sample.sockets.items().len()
    );
    for s in sample.sockets.items() {
        let addr =
            |a: Option<std::net::SocketAddr>| a.map_or_else(|| "-".into(), |a| a.to_string());
        let _ = write!(
            out,
            "  {} {} local={} peer={}",
            s.owner,
            escape(&s.connection.protocol.to_string()),
            addr(s.connection.local),
            addr(s.connection.remote)
        );
        if s.connection.protocol == syte_common::Protocol::Tcp {
            let state = match s.tcp_state {
                Some(state) => state.as_str(),
                None if s.listening => "unknown listening",
                None => "unknown",
            };
            let _ = write!(out, " tcp_state={state}");
        }
        let _ = writeln!(out, " inode={}", s.inode);
    }
    recent_activity(&mut out, sample);
    out
}

fn recent_activity(out: &mut String, sample: &ObservationSample) {
    out.push_str("Recent activity (independent of sampled holders; CLOCK_BOOTTIME ns)\n");
    if let Some(flows) = &sample.tcp_flows {
        let _ = writeln!(
            out,
            "TCP flows: {} (original connector; socket bytes at close, not wire totals)",
            flows.items().len()
        );
        let number = |n: Option<u64>| n.map_or_else(|| "?".into(), |n| n.to_string());
        for flow in flows.items() {
            let state = if flow.failed {
                "failed"
            } else if flow.closed.is_some() {
                "closed"
            } else {
                "establishment observed; close not observed"
            };
            let _ = writeln!(
                out,
                "  {state} connector={} remote={} started_ns={} established_ns={} closed_ns={} \
                 sent_bytes={} received_bytes={}",
                flow.process,
                flow.remote,
                flow.started.as_nanos(),
                number(flow.established.map(|t| t.as_nanos())),
                number(flow.closed.map(|t| t.as_nanos())),
                number(flow.sent),
                number(flow.received)
            );
        }
    } else {
        out.push_str("TCP flows: not reported\n");
    }
    if let Some(packets) = &sample.udp_activity {
        let _ = writeln!(
            out,
            "UDP packets: {} (local observations only; no proof of delivery or response)",
            packets.items().len()
        );
        for packet in packets.items() {
            let _ = write!(
                out,
                "  {} local={} remote={} at_ns={} payload_bytes={}",
                if packet.outbound {
                    "outbound"
                } else {
                    "inbound"
                },
                packet.local,
                packet.remote,
                packet.at.as_nanos(),
                packet.bytes
            );
            if let Some(query) = &packet.query {
                let _ = write!(out, " dns_query={}", text(query));
            }
            out.push('\n');
        }
    } else {
        out.push_str("UDP packets: not reported\n");
    }
}

/// Only a successful preview gives a confirmation token. Only a reversible
/// effect gives a recovery receipt.
pub fn respond(result: &RespondResult) -> String {
    let phase = if result.dry_run { "preview" } else { "apply" };
    let mut out = format!(
        "manual {phase}: {} alert={} outcome={} seq={}\nsummary: {}\n",
        result.action.as_str().replace('_', "-"),
        result.alert,
        result.outcome,
        result.seq,
        text(&result.summary)
    );
    match &result.outcome {
        ActionOutcome::Simulated => {
            let _ = writeln!(
                out,
                "No effect. After review, use the same arguments with --apply {}/{} (once, 60 s).",
                result.boot_id, result.seq
            );
        }
        ActionOutcome::Done => {
            let recovery = match result.action {
                ManualAction::Suspend | ManualAction::SuspendTree => "resume",
                ManualAction::Quarantine => "restore",
                ManualAction::BlockIp => "unblock",
                _ => return out,
            };
            let _ = writeln!(
                out,
                "Recovery preview: respond {recovery} {} --receipt {}",
                result.alert, result.seq
            );
        }
        ActionOutcome::Refused { guard } => {
            let _ = writeln!(out, "guard: {}", escape(guard.as_str()));
        }
        ActionOutcome::Failed { reason } => {
            let _ = writeln!(out, "reason: {}", text(reason));
            if !result.dry_run {
                out.push_str("Check for partial effects before any further action.\n");
            }
        }
    }
    out
}

/// Escape C1, line and bidi controls without changing the decoded strings.
pub fn terminal_json(result: &impl serde::Serialize) -> serde_json::Result<String> {
    let encoded = serde_json::to_string(result)?;
    let mut out = String::with_capacity(encoded.len() + 1);
    for c in encoded.chars() {
        if is_unsafe(c) {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out.push('\n');
    Ok(out)
}

/// Keep audit sequence order even when the wall clock moved backwards.
pub fn actions(page: &ActionsPage) -> String {
    let mut out = format!(
        "Boot {}  action records on this page: {}\n",
        page.boot_id,
        page.actions.items().len()
    );
    for row in page.actions.items() {
        let _ = write!(
            out,
            "{} {} {} actor={} outcome={} dry_run={}",
            row.seq,
            wall(row.at),
            row.action,
            row.actor,
            row.outcome,
            row.dry_run
        );
        if let Some(alert) = row.alert {
            let _ = write!(out, " alert={alert}");
        }
        if let Some(entry) = &row.allowlist {
            let _ = write!(out, " allowlist={} scope={}", entry.id, entry.scope);
        }
        out.push('\n');
    }
    if let Some(next) = page.next_before {
        let _ = writeln!(out, "Next page: actions list --before {next}");
    }
    out
}

/// One page of loaded rules; an off rule is not an active detector.
pub fn rules(list: &RuleList) -> String {
    let mut out = format!(
        "Boot {} generation {} configured={}\n\
         Loaded: {} offset: {} overrides: {} skipped: {} diagnostics: {} pack refused: {}\n",
        list.boot_id,
        list.generation,
        list.configured_mode,
        list.total,
        list.offset,
        list.overrides,
        list.local_skipped,
        list.diagnostics,
        list.pack_refused,
    );
    if let Some(pack) = &list.pack {
        let _ = writeln!(
            out,
            "Pack: {} version {} manifest {}",
            text(&pack.id),
            pack.version,
            pack.manifest_sha256
        );
    }
    for rule in list.rules.items() {
        let _ = writeln!(
            out,
            "{} {} [{} {}] severity={} policy={} effective={}\n  {}",
            text(&rule.id),
            text(&rule.title),
            rule.source,
            rule.status,
            rule.severity,
            rule.policy_mode,
            rule.effective_mode,
            text(&rule.description)
        );
        if let Some(settings) = &rule.overrides {
            let fields = join([
                opt("mode", settings.mode),
                opt("severity", settings.severity),
                opt("min_confidence", settings.min_confidence),
                opt("response_replaced", Some(settings.response_replaced)),
            ]);
            let _ = writeln!(out, "  override: {fields}");
        }
        if !rule.techniques.items().is_empty() {
            out.push_str("  techniques:");
            for technique in rule.techniques.items() {
                let _ = write!(out, " {technique}");
            }
            if rule.techniques.is_truncated() {
                out.push_str(" …");
            }
            out.push('\n');
        }
    }
    if list.rules.is_truncated() {
        out.push_str("(rule page cut at its limit)\n");
    }
    if let Some(next) = list.next_offset {
        let _ = writeln!(out, "Next page: rules list --offset {next}");
    }
    out
}

fn counter<const N: usize>(
    list: &syte_common::List<syte_common::Counter, N>,
    name: &str,
) -> Option<u64> {
    if list.is_truncated() {
        return None;
    }
    let mut matches = list.items().iter().filter(|c| c.name.as_str() == name);
    let value = matches.next()?.value;
    matches.next().is_none().then_some(value)
}

fn pre_exec_state(status: &Status) -> &'static str {
    if status.pipeline.is_truncated() {
        return "unknown (incomplete counters)";
    }
    let counters = status.pipeline.items();
    if !counters
        .iter()
        .any(|c| c.name.as_str().starts_with("preexec."))
    {
        return "unavailable (no preexec-lab counters)";
    }
    let flag = |name| counter(&status.pipeline, name);
    match (flag("preexec.configured"), flag("preexec.armed")) {
        (Some(0), Some(0)) => "not configured",
        (Some(1), Some(0)) => {
            "configured, not armed (needs protect, positive timeout, eligible list and host; \
             0 ms allows immediately)"
        }
        (Some(1), Some(1)) => {
            "armed (eligible files directly in /var/tmp; selected local SHA-256 list only)"
        }
        _ => "unknown (missing or invalid flags)",
    }
}

fn tcp_hook(status: &Status) -> String {
    let built = "sensor.process.built_in";
    let attached = "sensor.process.connect.attached";
    let flag = |name| counter(&status.pipeline, name);
    let counters = status.pipeline.items();
    let reported = |name| counters.iter().any(|c| c.name.as_str() == name);
    let hook = match (flag(built), flag(attached)) {
        (None, _) if reported(built) => "unknown",
        (Some(0), None) if !reported(attached) => "not built in",
        (Some(0), Some(0)) => "not built in",
        (None | Some(1), Some(1)) => "attached",
        (None | Some(1), Some(0)) => "not attached",
        _ => "unknown",
    };
    format!("attempt hook: {hook} (includes refused attempts; no outcomes)")
}

fn ip_indicators(status: &Status) -> String {
    let health = status.rule_health.as_deref();
    let content = |name| counter(health?.content.as_ref()?, name);
    let mut summary = match content("ioc.ip") {
        Some(count) => format!("{count} loaded"),
        None => "unknown".into(),
    };
    summary.push_str(" (not rule status)");
    if let Some(skipped @ 1..) = content("ioc.local_skipped") {
        let _ = write!(summary, "; local IOC skips (all types)={skipped}");
    }
    summary
}

fn ip_dates(status: &Status) -> Option<String> {
    let quality = status.rule_health.as_ref()?.ip_quality.as_ref()?;
    let lists = counter(quality, "ioc.ip.local.lists")?;
    let stale = counter(quality, "ioc.ip.local.stale")?;
    let future = counter(quality, "ioc.ip.local.future")?;
    let undated = counter(quality, "ioc.ip.local.undated")?;
    if stale.checked_add(future)?.checked_add(undated)? > lists {
        return None;
    }
    Some(format!(
        "lists={lists} stale (>30 days)={stale} future={future} undated={undated} (advisory)"
    ))
}

fn session_losses(status: &Status) -> String {
    let count = |name| match counter(&status.pipeline, name) {
        Some(value) => value.to_string(),
        None => "?".into(),
    };
    let mut summary = format!(
        "TCP ring={} unreadable={} malformed={}; shared queue evicted={} refused={}",
        count("sensor.process.connect.lost.ring"),
        count("sensor.process.connect.lost.unreadable"),
        count("sensor.process.connect.records.malformed"),
        count("queue.evicted"),
        count("queue.refused")
    );
    if let Some(failed @ 1..) = counter(&status.pipeline, "sensor.process.count_read_failed") {
        let _ = write!(summary, "; process counter read failures={failed}");
    }
    summary
}

fn coverage(status: &Status, prefix: &str, fields: &str) -> String {
    if status.pipeline.is_truncated() {
        return "unknown (incomplete counters)".into();
    }
    if !status
        .pipeline
        .items()
        .iter()
        .any(|c| c.name.as_str().starts_with(prefix))
    {
        return "not reported".into();
    }
    fields
        .split_ascii_whitespace()
        .map(|field| {
            let value = counter(&status.pipeline, &format!("{prefix}{field}"));
            match value {
                Some(2..) if matches!(field, "available" | "active" | "enabled") => {
                    format!("{field}=?")
                }
                Some(n) => format!("{field}={n}"),
                None => format!("{field}=?"),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn udp_diagnostics(status: &Status, udp: &mut String) {
    let pipeline = &status.pipeline;
    let names = [
        "network.udp.kernel_dropped",
        "network.udp.recheck_discarded",
        "network.udp.other_discarded",
        "network.udp.stats_failed",
    ];
    if !pipeline
        .items()
        .iter()
        .any(|c| names.contains(&c.name.as_str()))
    {
        return;
    }
    let current = status
        .coverage
        .as_ref()
        .is_none_or(|report| counter(pipeline, "config.reloads") == Some(report.generation));
    let [kernel, recheck, other, failed] = if current {
        names.map(|name| counter(pipeline, name))
    } else {
        [None; 4]
    };
    let dropped = counter(pipeline, "network.udp.dropped");
    let sources = match (kernel, recheck, other) {
        (Some(k), Some(r), Some(o)) if Some(k.saturating_add(r).saturating_add(o)) == dropped => {
            format!("kernel={k} address_recheck_discards={r} other_discards={o}")
        }
        _ => "unknown".into(),
    };
    let _ = write!(
        udp,
        "\n{:<16}{sources}\n{:<16}failed reads={} (not packets)",
        "UDP drops",
        "UDP stats",
        reported(failed),
    );
}

fn coverage_report(out: &mut String, status: &Status) {
    let loaded = counter(&status.pipeline, "rules.loaded");
    let counters = status.pipeline.items();
    let name = "rules.active";
    let active = match (loaded, counter(&status.pipeline, name)) {
        // Empty sets omit the counter. A duplicate also reads as None.
        (Some(0), None) if !counters.iter().any(|c| c.name.as_str() == name) => Some(0),
        (Some(total), Some(n)) if n <= total => Some(n),
        _ => None,
    };
    let _ = writeln!(
        out,
        "\nbehavior rules: report only; active={} overrides={} (see `rules list` for effective modes)",
        reported(active),
        reported(counter(&status.pipeline, "rules.overrides"))
    );
    out.push_str("  off is a rule default, not a collection switch; pre-exec arming is separate\n");
    out.push_str("  live and download scans: checked counts digests, not detector verdicts\n");
    let Some(report) = status.coverage.as_deref() else {
        out.push_str(
            "coverage unknown (not reported)\ndelivery unknown\nlast manual scan unknown\n",
        );
        return;
    };
    let _ = writeln!(
        out,
        "coverage  generation={} observed_uptime_ns={}",
        report.generation, status.uptime_ns
    );
    let want = &report.requested;
    let run = &report.running;
    for (name, requested, running) in [
        ("udp_monitor", want.udp_monitor, run.udp_monitor),
        ("dns_queries", want.dns_queries, run.dns_queries),
        ("scan_downloads", want.scan_downloads, run.scan_downloads),
        (
            "watch_user_persistence",
            want.watch_user_persistence,
            run.watch_user_persistence,
        ),
    ] {
        let _ = writeln!(out, "  {name} requested={requested} running={running}");
    }
    if report.checks.is_truncated() {
        out.push_str("  (coverage checks cut at their limit; incomplete)\n");
    } else if report.checks.items().is_empty() {
        out.push_str("  checks unknown\n");
    }
    for check in report.checks.items() {
        let scope = if check.required { "core" } else { "optional" };
        let success = match (check.name.as_str(), check.last_success_age_s) {
            ("probes", _) => "startup probes; uptime bound",
            ("delivery", _) | ("store", Some(_)) => "verified write",
            ("last_scan", _) | ("scan_worker", Some(_)) => {
                "complete manual scan in this generation"
            }
            ("observations", _) => "complete published process sample",
            ("configuration", Some(_)) => "configuration published",
            ("rule_pack", Some(_)) => "verified rule pack published",
            ("ip_list_dates", Some(_)) => "loaded local IP list dates current at load",
            ("detectors", Some(_)) => "one applicable detector ran this generation",
            ("ioc_sha256", Some(_)) => "SHA-256 lookup this generation",
            ("ioc_ip", Some(_)) => "IP lookup this generation",
            ("yara", Some(_)) => "public YARA check this generation",
            ("behavior_rules", Some(_)) => "behavior rule pass this generation",
            ("first_seen", Some(_)) => "path lookup or write confirmed",
            ("consumer", Some(_)) => "event processing completed",
            ("process_tree", Some(_)) => "tree update confirmed",
            ("process_exec" | "process_fork" | "process_exit", Some(_)) => {
                "event admitted to queue"
            }
            ("tcp_connect", Some(_)) => "connect attempt queued; not network delivery",
            ("tcp_flows", Some(_)) => "validated TCP transition",
            ("udp_monitor", Some(_)) => "local addresses revalidated",
            ("dns_queries", Some(_)) => "parsed local DNS query",
            ("ld_so_preload" | "shell_startup", Some(_)) => "/etc watch root rechecked",
            ("cron_d" | "profile_d" | "systemd_system", Some(_)) => "watch root rechecked",
            ("scan_downloads", Some(_)) => "Downloads watch root rechecked; not a scan",
            ("watch_user_persistence", Some(_)) => "persistence watch root rechecked",
            ("exec_ioc_checks" | "live_file_checks", Some(_)) => {
                "content check completed in this generation"
            }
            ("event_stream" | "alert_stream", Some(_)) => "stream line written; not client receipt",
            _ => "this check, not event age",
        };
        let _ = writeln!(
            out,
            "  {scope} {} state={} reason={}\n    last_success_age_s={} ({success})",
            check.name,
            check.state,
            check.reason,
            reported(check.last_success_age_s),
        );
    }
    if let Some(delivery) = &report.delivery {
        let _ = writeln!(
            out,
            "delivery  degraded={} episodes={} losses={} retries={} last_write_age_s={} over_budget={}",
            delivery.degraded,
            delivery.episodes,
            delivery.losses,
            delivery.retries,
            reported(delivery.last_write_age_s),
            delivery.over_budget,
        );
    } else {
        out.push_str("delivery unknown (not reported)\n");
    }
    out.push_str("  this agent run only; gaps across restarts unknown\n");
    if let Some(summary) = &report.last_scan {
        let _ = writeln!(out, "last manual scan  boot={}", summary.boot_id);
        out.push_str(&scan_summary(summary));
    } else {
        out.push_str("last manual scan not reported\n");
    }
}

/// The human-readable `status`.
pub fn status(status: &Status) -> String {
    let mut out = String::new();
    let problems = status.health_problems();
    let mut udp = coverage(
        status,
        "network.udp.",
        "active sent received dropped invalid",
    );
    if let Some(pauses) = counter(&status.pipeline, "network.udp.pauses") {
        let _ = write!(udp, " pauses={pauses}");
    }
    udp_diagnostics(status, &mut udp);
    let rows = [
        ("agent version", text(&status.agent_version)),
        ("schema version", status.schema_version.to_string()),
        ("host id", status.host_id.to_string()),
        ("boot id", status.boot_id.to_string()),
        ("pre-exec", pre_exec_state(status).to_owned()),
        ("outbound TCP", tcp_hook(status)),
        ("IP indicators", ip_indicators(status)),
        (
            "local IP dates",
            ip_dates(status).unwrap_or_else(|| "unknown".into()),
        ),
        ("session losses", session_losses(status)),
        (
            "TCP flows",
            coverage(
                status,
                "sensor.process.tcp.",
                "available established closed failed missed lost invalid",
            ),
        ),
        ("UDP packets", udp),
        (
            "DNS questions",
            coverage(status, "network.dns.", "enabled queries"),
        ),
        (
            "system watches",
            coverage(
                status,
                "sensor.file.",
                "shell_startup.watched profile_d.watched marks.failed lost.overflow roots.late",
            ),
        ),
        (
            "home watches",
            coverage(
                status,
                "sensor.home.",
                "downloads.watched persistence.watched homes.limited roots.missing \
                 roots.unsupported passwd.failed roots.late roots.expired lost.overflow \
                 records.rejected failed",
            ),
        ),
        (
            "live scans",
            coverage(status, "alerts.live_", "checked missed saturated abandoned"),
        ),
        (
            "download scans",
            coverage(status, "alerts.download_", "checked missed saturated"),
        ),
        ("uptime", uptime(status.uptime_ns)),
        (
            "health",
            if problems.is_empty() {
                "ok"
            } else {
                "degraded"
            }
            .to_owned(),
        ),
    ];
    for (name, value) in rows {
        let _ = writeln!(out, "{name:<16}{value}");
    }
    for problem in problems {
        let _ = writeln!(out, "  {problem}");
    }

    let sensors = status.sensors.items();
    out.push_str("\nsensors\n");
    if sensors.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let width = sensors
            .iter()
            .map(|s| s.name.as_str().len())
            .max()
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "  {:<width$}  {:>12}  {:>12}  {:>12}  {:>12}",
            "name", "seen", "filtered", "sent", "dropped"
        );
        for s in sensors {
            let _ = writeln!(
                out,
                "  {:<width$}  {:>12}  {:>12}  {:>12}  {:>12}",
                s.name.as_str(),
                s.seen,
                s.filtered,
                s.sent,
                s.dropped
            );
        }
    }

    let counters = status.pipeline.items();
    out.push_str("\ncounters\n");
    let width = counters
        .iter()
        .map(|c| c.name.as_str().len())
        .max()
        .unwrap_or(0);
    for c in counters {
        let _ = writeln!(out, "  {:<width$}  {:>12}", c.name.as_str(), c.value);
    }
    if counters.is_empty() {
        out.push_str("  (none)\n");
    }

    if let Some(health) = &status.rule_health {
        out.push_str("\nrule health\n");
        for (name, value) in [
            ("homes_dropped", health.homes_dropped),
            ("homes_unresolved", health.homes_unresolved),
            ("home_read_failures", health.home_read_failures),
            ("evaluations_exhausted", health.evaluations_exhausted),
        ] {
            let _ = writeln!(out, "  {name:<21}  {value:>12}");
        }
        for c in health
            .content
            .iter()
            .flat_map(|list| list.items())
            .chain(health.ip_quality.iter().flat_map(|list| list.items()))
        {
            let _ = writeln!(out, "  {:<21}  {:>12}", c.name.as_str(), c.value);
        }
        if health.content.as_ref().is_some_and(|c| c.is_truncated()) {
            out.push_str("  (content counters cut at their limit)\n");
        }
        if health.ip_quality.as_ref().is_some_and(|c| c.is_truncated()) {
            out.push_str("  (IP counters cut at their limit)\n");
        }
    }

    let capabilities = status.capabilities.items();
    out.push_str("\ncapabilities\n");
    if capabilities.is_empty() {
        out.push_str("  (not probed)\n");
    }
    let width = capabilities
        .iter()
        .map(|c| c.name.as_str().len())
        .max()
        .unwrap_or(0);
    for c in capabilities {
        let state = if c.available {
            "available"
        } else {
            "unavailable"
        };
        let required = if c.required { "required" } else { "" };
        let mut line = format!("  {:<width$}  {state:<11}  {required:<8}", c.name.as_str());
        if let Some(detail) = &c.detail {
            let _ = write!(line, "  {}", text(detail));
        }
        let _ = writeln!(out, "{}", line.trim_end());
    }
    for (list, truncated) in [
        ("sensors", status.sensors.is_truncated()),
        ("counters", status.pipeline.is_truncated()),
        ("capabilities", status.capabilities.is_truncated()),
    ] {
        if truncated {
            let _ = writeln!(out, "({list} list cut at its limit)");
        }
    }
    coverage_report(&mut out, status);
    out
}

fn pid(key: ProcessKey) -> u32 {
    key.pid()
}

/// One event on one line (module docs).
pub fn event(event: &Event) -> String {
    let (pid, name) = match &event.proc {
        Some(proc) => {
            let name = proc
                .snapshot
                .as_ref()
                .and_then(|s| s.name.as_ref().map(text))
                .unwrap_or_else(|| "-".to_owned());
            (proc.key.pid().to_string(), name)
        }
        None => ("-".to_owned(), "-".to_owned()),
    };
    let mut line = format!("{} {} pid={pid} {name}", wall(event.ts_wall), event.kind());
    let detail = payload(&event.payload);
    if !detail.is_empty() {
        line.push(' ');
        line.push_str(&detail);
    }
    line
}

fn opt<T: ToString>(label: &str, value: Option<T>) -> Option<String> {
    value.map(|v| format!("{label}={}", v.to_string()))
}

fn join(parts: impl IntoIterator<Item = Option<String>>) -> String {
    parts.into_iter().flatten().collect::<Vec<_>>().join(" ")
}

/// The most useful payload fields of each kind.
fn payload(payload: &EventPayload) -> String {
    match payload {
        EventPayload::ProcessExec(exec) => join([
            Some(format!("argv: {}", argv(&exec.argv))),
            opt("cwd", exec.cwd.as_ref().map(text)),
            exec.fileless
                .map(|f| format!("fileless={f:?}").to_lowercase()),
        ]),
        EventPayload::ProcessFork(fork) => format!("child={}", pid(fork.child)),
        EventPayload::ProcessExit(exit) => {
            join([opt("code", exit.code), opt("signal", exit.signal)])
        }
        EventPayload::ProcessCredChange(change) => format!(
            "uid {}->{} euid {}->{}",
            change.old.uid, change.new.uid, change.old.euid, change.new.euid
        ),
        EventPayload::ProcessRename(rename) => format!(
            "name {} -> {}",
            rename
                .old
                .as_ref()
                .map(text)
                .unwrap_or_else(|| "?".to_owned()),
            text(&rename.new)
        ),
        EventPayload::ProcessPtrace(access) | EventPayload::ProcessVmWrite(access) => {
            format!("target={}", pid(access.target))
        }
        EventPayload::ProcessMemfdCreate(memfd) => format!("name={}", text(&memfd.name)),
        EventPayload::FileCreate(file)
        | EventPayload::FileWriteClose(file)
        | EventPayload::FileDelete(file)
        | EventPayload::FileAttrChange(file) => format!("path={}", text(&file.path)),
        EventPayload::FileRenameTo(rename) => {
            format!("path={} from={}", text(&rename.path), text(&rename.from))
        }
        EventPayload::FileSensitiveRead(read) => join([
            Some(format!("path={}", text(&read.path))),
            opt("target", read.target.map(pid)),
        ]),
        EventPayload::NetConnect(conn)
        | EventPayload::NetAccept(conn)
        | EventPayload::NetListen(conn)
        | EventPayload::NetClose(conn) => join([
            Some(escape(conn.protocol.as_str())),
            opt("local", conn.local),
            opt("remote", conn.remote),
        ]),
        EventPayload::NetRawSocket(raw) => {
            format!("family={:?} protocol={}", raw.family, raw.protocol).to_lowercase()
        }
        EventPayload::NetPromisc(promisc) => format!(
            "interface={} {}",
            text(&promisc.interface),
            if promisc.enabled { "on" } else { "off" }
        ),
        EventPayload::AuthLogin(auth)
        | EventPayload::AuthSudo(auth)
        | EventPayload::AuthSu(auth) => {
            let user = |u: &syte_common::User| {
                u.name
                    .as_ref()
                    .map(text)
                    .or_else(|| u.id.map(|id| id.to_string()))
                    .unwrap_or_else(|| "?".to_owned())
            };
            join([
                Some(escape(auth.service.as_str())),
                Some(format!("{:?}", auth.outcome).to_lowercase()),
                opt("user", auth.user.as_ref().map(user)),
                opt("target", auth.target_user.as_ref().map(user)),
                opt("from", auth.source),
            ])
        }
        EventPayload::KernelModuleLoad(module) | EventPayload::KernelModuleUnload(module) => {
            join([
                Some(format!("module={}", text(&module.name))),
                opt("path", module.path.as_ref().map(text)),
            ])
        }
        EventPayload::KernelBpfLoad(bpf) => join([
            opt("name", bpf.name.as_ref().map(text)),
            opt("type", bpf.prog_type.as_ref().map(text)),
            opt("id", bpf.prog_id),
        ]),
        EventPayload::KernelKexecLoad(kexec) => join([opt("path", kexec.path.as_ref().map(text))]),
        EventPayload::KernelMount(mount) => join([
            Some(format!("target={}", text(&mount.target))),
            opt("source", mount.source.as_ref().map(text)),
            opt("type", mount.fs_type.as_ref().map(text)),
        ]),
        EventPayload::AlertRaise(alert) => format!(
            "[{}] {} {}",
            alert.severity,
            text(&alert.rule_id),
            text(&alert.title)
        ),
    }
}

/// The key of `event`; for an alert, its id: `<boot id>/<event id>`, what
/// `alerts show` takes.
pub fn key(event: &Event) -> EventKey {
    EventKey {
        boot_id: event.boot_id,
        event_id: event.event_id,
    }
}

/// When the alert first and last matched: the evidence's times, else the
/// event's wall time (the store's rule for alerts written before dedupe).
fn seen(event: &Event, alert: &Alert) -> (WallTime, WallTime) {
    (
        alert.evidence.first_seen.unwrap_or(event.ts_wall),
        alert.evidence.last_seen.unwrap_or(event.ts_wall),
    )
}

/// The state of an alert in one word. `unknown` when the agent sent no
/// state: never shown as unacknowledged.
pub fn alert_state(state: Option<&AlertState>) -> &'static str {
    match state {
        None => "unknown",
        Some(state) if state.acknowledged.is_some() => "acknowledged",
        Some(state) if state.reopened => "reopened",
        Some(_) => "open",
    }
}

/// A user as `name (uid N)`, or the part that is known.
fn user(user: &User) -> String {
    match (&user.name, user.id) {
        (Some(name), Some(id)) => format!("{} (uid {id})", text(name)),
        (Some(name), None) => text(name),
        (None, Some(id)) => format!("uid {id}"),
        (None, None) => "?".to_owned(),
    }
}

/// One alert on one line (module docs). `alert` is the payload of
/// `item.alert`.
pub fn alert_line(item: &AlertItem, alert: &Alert) -> String {
    let (first, last) = seen(&item.alert, alert);
    format!(
        "{} {:<8} {:<12} count={} first={} last={} {} {}",
        key(&item.alert),
        alert.severity.as_str(),
        alert_state(item.state.as_ref()),
        alert.count,
        wall(first),
        wall(last),
        text(&alert.rule_id),
        text(&alert.title)
    )
}

/// The answer to `alerts ack`: the alert's id and its acknowledgement,
/// which may be an earlier one (acknowledging is idempotent).
pub fn acknowledged(item: &AlertItem) -> String {
    format!("{} {}", key(&item.alert), state_detail(item.state.as_ref()))
}

fn state_detail(state: Option<&AlertState>) -> String {
    let Some(state) = state else {
        return "unknown: the agent did not report it".to_owned();
    };
    match &state.acknowledged {
        Some(ack) => format!("acknowledged by {} at {}", user(&ack.by), wall(ack.at)),
        None if state.reopened => "reopened: acknowledged before, repeated since".to_owned(),
        None => "open: not acknowledged".to_owned(),
    }
}

fn process_evidence(process: &ProcessEvidence) -> String {
    let snapshot = process.snapshot.as_deref();
    join([
        Some(format!("pid={}", process.key.pid())),
        snapshot.and_then(|s| s.name.as_ref()).map(text),
        opt("exe", snapshot.and_then(|s| s.exe.as_ref()).map(text)),
        process.provenance.as_ref().map(|p| match &p.package {
            Some(package) => format!("provenance={} ({})", p.label, text(package)),
            None => format!("provenance={}", p.label),
        }),
        process
            .argv
            .as_ref()
            .map(|args| format!("argv: {}", argv(args))),
    ])
}

/// A section of indented lines; `(none)` when empty.
fn section(out: &mut String, title: &str, lines: Vec<String>, truncated: bool) {
    let _ = writeln!(out, "\n{title}");
    if lines.is_empty() {
        out.push_str("  (none)\n");
    }
    for line in lines {
        let _ = writeln!(out, "  {line}");
    }
    if truncated {
        out.push_str("  (list cut at its limit)\n");
    }
}

/// One alert in full (module docs): `alert` is the payload of
/// `item.alert`, `events` the cited events the agent sent, `unknown` the
/// keys of those it sent of kinds this `ctl` does not know.
pub fn alert_detail(
    item: &AlertItem,
    alert: &Alert,
    events: &[Event],
    unknown: &[EventKey],
) -> String {
    let event = &item.alert;
    let evidence = &alert.evidence;
    let (first, last) = seen(event, alert);
    let mut attack: Vec<String> = alert
        .attack
        .items()
        .iter()
        .map(ToString::to_string)
        .collect();
    if alert.attack.is_truncated() {
        attack.push("…".to_owned());
    }
    let attack = if attack.is_empty() {
        "-".to_owned()
    } else {
        attack.join(", ")
    };
    let process = event.proc.as_ref().map(|proc| {
        let name = proc.snapshot.as_ref().and_then(|s| s.name.as_ref());
        join([Some(format!("pid={}", proc.key.pid())), name.map(text)])
    });
    let rows = [
        ("alert", key(event).to_string()),
        ("rule", text(&alert.rule_id)),
        ("title", text(&alert.title)),
        ("severity", alert.severity.to_string()),
        ("confidence", alert.confidence.to_string()),
        ("category", alert.category.to_string()),
        ("attack", attack),
        ("count", alert.count.to_string()),
        ("first seen", wall(first)),
        ("last seen", wall(last)),
        ("state", state_detail(item.state.as_ref())),
        ("process", process.unwrap_or_else(|| "-".to_owned())),
        (
            "user",
            evidence.user.as_ref().map_or_else(|| "-".to_owned(), user),
        ),
        (
            "login from",
            evidence
                .login_ip
                .map_or_else(|| "-".to_owned(), |ip| ip.to_string()),
        ),
    ];
    let mut out = String::new();
    for (name, value) in rows {
        let _ = writeln!(out, "{name:<16}{value}");
    }

    let chain = evidence
        .processes
        .items()
        .iter()
        .map(process_evidence)
        .collect();
    let truncated = evidence.processes.is_truncated();
    section(&mut out, "process chain", chain, truncated);
    if let Some(target) = &evidence.target {
        section(&mut out, "target", vec![process_evidence(target)], false);
    }
    let files = evidence
        .files
        .items()
        .iter()
        .map(|f| {
            join([
                Some(text(&f.path)),
                opt("id", f.id.as_ref()),
                opt("sha256", f.sha256.as_ref()),
            ])
        })
        .collect();
    section(&mut out, "files", files, evidence.files.is_truncated());
    let connections = evidence
        .connections
        .items()
        .iter()
        .map(|c| {
            join([
                Some(escape(c.protocol.as_str())),
                opt("local", c.local),
                opt("remote", c.remote),
            ])
        })
        .collect();
    let truncated = evidence.connections.is_truncated();
    section(&mut out, "connections", connections, truncated);
    if let Some(dedupe) = &evidence.dedupe {
        let parts = dedupe
            .object
            .items()
            .iter()
            .map(|part| Some(format!("{}={}", part.field, text(&part.value))));
        let process = opt("process", dedupe.process);
        let line = join(std::iter::once(process).chain(parts));
        section(&mut out, "repeats merge on", vec![line], false);
    }

    match &item.state {
        Some(state) => {
            // Audit order, as received: not sorted by time, which can jump.
            let earlier = state
                .history
                .earlier_omitted()
                .then(|| "(earlier records left out)".to_owned());
            let records = state.history.records().iter().map(|record| {
                join([
                    Some(wall(record.at)),
                    Some(record.action.to_string()),
                    Some(format!("by {}", record.actor)),
                    record.user.as_ref().map(user),
                ])
            });
            let history = earlier.into_iter().chain(records).collect();
            section(&mut out, "history", history, false);
        }
        None => out.push_str("\nhistory\n  (not reported by the agent)\n"),
    }

    let cited = evidence
        .events
        .items()
        .iter()
        .map(|cited| match events.iter().find(|e| key(e) == *cited) {
            Some(e) => self::event(e),
            None if unknown.contains(cited) => {
                format!("{cited} (of a kind this ctl does not know; --json prints it)")
            }
            None => format!("{cited} (not kept by the store)"),
        })
        .collect();
    let truncated = evidence.events.is_truncated();
    section(&mut out, "cited events", cited, truncated);
    out
}

/// An incident's state in one word: `open`, or `closed:` and the reason.
fn incident_state(row: &IncidentRow) -> String {
    match &row.closed {
        Some(closed) => format!("closed:{}", closed.reason),
        None => "open".to_owned(),
    }
}

/// A process key as `pid=N start=NS`, or `-`.
fn process_key(key: Option<ProcessKey>) -> String {
    key.map_or_else(
        || "-".to_owned(),
        |k| format!("pid={} start={}", k.pid(), k.start_ns()),
    )
}

/// One incident on one line (module docs).
pub fn incident_line(row: &IncidentRow) -> String {
    format!(
        "{} {:<8} {:<16} alerts={} first={} last={} root={}",
        row.id,
        row.severity.as_str(),
        incident_state(row),
        row.alert_count,
        wall(row.first_seen),
        wall(row.last_seen),
        row.root
            .map_or_else(|| "-".to_owned(), |k| k.pid().to_string())
    )
}

/// One incident in full (module docs).
pub fn incident_detail(detail: &IncidentDetail) -> String {
    let row = &detail.incident;
    let state = match &row.closed {
        Some(closed) => format!("closed at {} ({})", wall(closed.at), closed.reason),
        None => "open".to_owned(),
    };
    let rows = [
        ("incident", row.id.to_string()),
        ("severity", row.severity.to_string()),
        ("state", state),
        ("first seen", wall(row.first_seen)),
        ("last seen", wall(row.last_seen)),
        ("root process", process_key(row.root)),
        ("session leader", process_key(row.session)),
        ("alert count", row.alert_count.to_string()),
        ("cursor", escape(row.cursor.as_str())),
    ];
    let mut out = String::new();
    for (name, value) in rows {
        let _ = writeln!(out, "{name:<16}{value}");
    }
    let alerts = detail
        .alerts
        .items()
        .iter()
        .map(ToString::to_string)
        .collect();
    let truncated = detail.alerts.is_truncated();
    section(&mut out, "alerts (alerts show <id>)", alerts, truncated);
    out
}

#[cfg(test)]
mod tests;
