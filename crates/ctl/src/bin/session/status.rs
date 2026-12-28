//! What the indicator shows, read on a separate short connection: `status`,
//! `config.show` and a bounded scan of unacknowledged alerts. Only confirmed
//! facts give watching; anything unknown shows as limited, stale or unavailable.

use std::collections::HashSet;
use std::io::{self, ErrorKind};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use syte_common::{
    Alert, AlertsListParams, BootId, Category, Confidence, ConfigShowParams, Cursor, EndReason,
    EventKey, HostId, Mode, PageSize, PublicConfig, Request, RequestId, Response, Severity, Status,
    StatusParams,
};

use crate::{Reader, Stop, TIMEOUT, send};

const STATUS: RequestId = RequestId::new(1);
const CONFIG: RequestId = RequestId::new(2);
const OPEN_PAGE_SIZE: u32 = 32;
const OPEN_PAGES: u64 = 8;
/// How often the state is read without a change on the alert stream.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(30);
/// The shortest time between two reads, however many changes arrive.
pub const PROBE_GAP: Duration = Duration::from_secs(2);
/// How long the last confirmed state may show as stale before it counts
/// as unavailable.
pub const STALE_LIMIT: Duration = Duration::from_secs(120);

/// Why the agent's protection cannot be confirmed as complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// Missing or degraded evidence in the common health assessment.
    Coverage,
    /// The status and policy observations span a reload.
    Generation,
    /// Alert delivery is degraded independently of the store-open flag.
    Delivery,
    /// The alert store is not available.
    Store,
    /// A full scan budget of activity cannot rule out later alerts.
    Review,
    /// The consumer or the alert service failed.
    Failed,
}

/// Why no state is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Checking,
    Stopped,
    Denied,
    Incompatible,
    NotResponding,
}

impl Limit {
    fn label(self) -> &'static str {
        match self {
            Self::Coverage => "coverage degraded or unknown; check Syte status",
            Self::Generation => "policy changed during check",
            Self::Delivery => "alert delivery degraded",
            Self::Store => "alert store unavailable",
            Self::Review => "open alert check incomplete",
            Self::Failed => "an agent component failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub configured: Mode,
    pub effective: Mode,
    pub overrides: Option<u64>,
    pub armed: Option<bool>,
    pub monitor_gaps: Option<usize>,
}

impl Policy {
    fn read(status: &Status, config: &PublicConfig) -> Self {
        let armed = match (
            counter(status, "preexec.configured"),
            counter(status, "preexec.armed"),
        ) {
            (Some(0 | 1), Some(0)) => Some(false),
            (Some(1), Some(1)) => Some(true),
            _ => None,
        };
        let monitor_gaps = status.coverage.as_deref().map(|coverage| {
            [
                "udp_monitor",
                "dns_queries",
                "scan_downloads",
                "watch_user_persistence",
            ]
            .iter()
            .filter(|&&name| {
                let mut rows = coverage
                    .checks
                    .items()
                    .iter()
                    .filter(|c| c.name.as_str() == name);
                !rows
                    .next()
                    .is_some_and(|c| matches!(c.state.as_str(), "live" | "off"))
                    || rows.next().is_some()
            })
            .count()
        });
        Self {
            configured: config.configured_mode,
            effective: config.effective_mode,
            overrides: counter(status, "rules.overrides"),
            armed,
            monitor_gaps,
        }
    }

    fn label(self) -> String {
        let overrides = self
            .overrides
            .map_or_else(|| "unknown".into(), |n| n.to_string());
        let monitors = match self.monitor_gaps {
            Some(0) => String::new(),
            Some(n) => format!("Optional monitor gaps: {n}. "),
            None => "Optional monitor status unknown. ".to_owned(),
        };
        let arming = match self.armed {
            Some(true) => "armed",
            Some(false) => "not armed",
            None => "arming unknown",
        };
        let mode = match self.effective {
            Mode::Off => "off; overrides and collection may still run",
            Mode::Audit => "audit (report only)",
            Mode::Protect => "protect",
        };
        format!(
            "{monitors}Rule default {}; effective {mode}. Overrides: {overrides}. Pre-exec {arming}",
            self.configured
        )
    }
}

/// The state of the top bar indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Indication {
    Watching(Policy),
    Alert {
        policy: Policy,
        limit: Option<Limit>,
    },
    DefaultOff(Policy),
    Limited(Limit, Policy),
    Stale,
    Unavailable(Why),
}

impl Indication {
    /// The text for menus, tooltips and screen readers. Never derived from
    /// agent strings.
    pub fn label(self) -> String {
        match self {
            Self::Watching(policy) => {
                format!("Watching. No open alerts need review. {}", policy.label())
            }
            Self::Alert { policy, limit } => {
                let mut text = String::from("Open alerts need review. ");
                if let Some(why) = limit {
                    text.push_str(&format!("Limited: {}. ", why.label()));
                }
                text.push_str(&policy.label());
                text
            }
            Self::DefaultOff(policy) => format!("No open alerts need review. {}", policy.label()),
            Self::Limited(limit, policy) => {
                format!("Limited: {}. {}", limit.label(), policy.label())
            }
            Self::Stale => "Status not current: agent not answering".into(),
            Self::Unavailable(Why::Checking) => "Not confirmed: checking the agent".into(),
            Self::Unavailable(Why::Stopped) => "Not watching: agent not running".into(),
            Self::Unavailable(Why::Denied) => "Not watching: read access denied".into(),
            Self::Unavailable(Why::Incompatible) => "Not watching: unexpected agent reply".into(),
            Self::Unavailable(Why::NotResponding) => "Not watching: agent not responding".into(),
        }
    }
}

/// One confirmed read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub policy: Policy,
    /// Whether open alerts need review. `None` when the check was incomplete.
    pub open: Option<bool>,
    pub limit: Option<Limit>,
}

impl Reading {
    pub fn indication(self) -> Indication {
        let limit = self.limit.or(self.open.is_none().then_some(Limit::Store));
        if self.open == Some(true) {
            Indication::Alert {
                policy: self.policy,
                limit,
            }
        } else if let Some(limit) = limit {
            Indication::Limited(limit, self.policy)
        } else if self.policy.effective == Mode::Off {
            Indication::DefaultOff(self.policy)
        } else {
            Indication::Watching(self.policy)
        }
    }
}

fn counter(status: &Status, name: &str) -> Option<u64> {
    if status.pipeline.is_truncated() {
        return None;
    }
    let mut entries = status
        .pipeline
        .items()
        .iter()
        .filter(|c| c.name.as_str() == name);
    let value = entries.next()?.value;
    entries.next().is_none().then_some(value)
}

/// The common assessment decides health. Only the closed, local label
/// for a problem is selected here.
pub fn limit(status: &Status) -> Option<Limit> {
    if status.health_problems().is_empty() {
        return None;
    }
    if counter(status, "alerts.failed") == Some(1) || counter(status, "consumer.failed") == Some(1)
    {
        Some(Limit::Failed)
    } else if counter(status, "alerts.store_available") == Some(0) {
        Some(Limit::Store)
    } else if status
        .coverage
        .as_ref()
        .and_then(|c| c.delivery)
        .is_some_and(|d| d.degraded || d.over_budget)
    {
        Some(Limit::Delivery)
    } else {
        Some(Limit::Coverage)
    }
}

// Cursors are opaque. Overlap one passive row across probes to verify the
// position: a reset store can answer an old cursor with an empty page.
#[derive(Debug)]
struct Prefix {
    since: Cursor,
    last: (EventKey, Cursor),
}

#[derive(Debug)]
pub struct Progress {
    host: HostId,
    boot: BootId,
    generation: u64,
    uptime_ns: u64,
    prefix: Prefix,
}

/// Reads the state on a fresh connection. An interrupted read invalidates
/// the checkpoint, including errors before the first alert page.
pub fn probe(
    stream: UnixStream,
    progress: &mut Option<Progress>,
    observe_delivery: impl FnOnce(&Status),
) -> Result<Reading, Stop> {
    let previous = progress.take();
    stream.set_write_timeout(Some(TIMEOUT))?;
    let mut reader = Reader::new(stream);
    send(&mut reader.stream, STATUS, Request::Status(StatusParams {}))?;
    send(
        &mut reader.stream,
        CONFIG,
        Request::ConfigShow(ConfigShowParams {}),
    )?;
    let Response::Status(status) = reader.reply(STATUS)? else {
        return Err(Stop::Protocol);
    };
    // Independent of the alert list: SQLite may not even have opened.
    observe_delivery(&status);
    let Response::Config(config) = reader.reply(CONFIG)? else {
        return Err(Stop::Protocol);
    };
    if status.boot_id != config.boot_id {
        return Err(Stop::Protocol);
    }
    // The daemon opens its store once per boot. Never reuse positions
    // across agents, generations, or an unavailable store.
    let changed = status
        .coverage
        .as_ref()
        .is_some_and(|c| c.generation != config.generation);
    let available = !changed && counter(&status, "alerts.store_available") == Some(1);
    let health = limit(&status).or(changed.then_some(Limit::Generation));
    let mut prefix = previous
        .filter(|p| {
            available
                && p.host == status.host_id
                && p.boot == status.boot_id
                && p.generation == config.generation
                && p.uptime_ns <= status.uptime_ns
        })
        .map(|p| p.prefix);
    let (open, limit) = match needs_review(&mut reader, &mut prefix) {
        Ok(open) => (Some(open), health),
        Err(Stop::Full) => (None, health.or(Some(Limit::Review))),
        Err(Stop::Unavailable) => {
            prefix = None;
            (None, Some(Limit::Store))
        }
        Err(e) => return Err(e),
    };
    if available {
        *progress = prefix.map(|prefix| Progress {
            host: status.host_id,
            boot: status.boot_id,
            generation: config.generation,
            uptime_ns: status.uptime_ns,
            prefix,
        });
    }
    Ok(Reading {
        policy: Policy::read(&status, &config),
        open,
        limit,
    })
}

fn activity(alert: &Alert) -> bool {
    if alert.rule_id.is_truncated() {
        return false;
    }
    match alert.rule_id.as_str() {
        Some("LNX-EXEC-0009") => {
            alert.category == Category::Anomaly
                && alert.confidence == Confidence::Low
                && matches!(alert.severity, Severity::Low | Severity::Info)
        }
        Some("fim:content-changed") => {
            alert.category == Category::Integrity && alert.severity == Severity::Info
        }
        _ => false,
    }
}

// Only a short, complete page proves there are no more open alerts. Share
// one read deadline across pages rather than extending it for each row.
fn needs_review(reader: &mut Reader, prefix: &mut Option<Prefix>) -> Result<bool, Stop> {
    let deadline = Instant::now() + TIMEOUT;
    let mut since = prefix.as_ref().map(|p| p.since.clone());
    let mut seen = HashSet::new();
    for page in 0..OPEN_PAGES {
        let id = RequestId::new(3 + page);
        let list = AlertsListParams {
            since: since.clone(),
            limit: PageSize::new(OPEN_PAGE_SIZE),
            acknowledged: Some(false),
        };
        send(&mut reader.stream, id, Request::AlertsList(list))?;
        let mut review = false;
        let mut verified = page != 0 || prefix.is_none();
        let mut penultimate = None;
        let mut last = None;
        for n in 0..=OPEN_PAGE_SIZE {
            match reader.next(id, false, Some(deadline))?.ok_or(Stop::Link)? {
                Response::Alert(item) if n < OPEN_PAGE_SIZE => {
                    if item.state.as_ref().is_none_or(|s| s.acknowledged.is_some())
                        || since.as_ref() == Some(&item.cursor)
                        || !seen.insert(item.cursor.clone())
                    {
                        return Err(Stop::Protocol);
                    }
                    review |= !activity(item.alert.alert().ok_or(Stop::Protocol)?);
                    let row = (item.alert.key(), item.cursor);
                    if n == 0 && !verified {
                        verified = prefix.as_ref().is_some_and(|p| p.last == row);
                    }
                    penultimate = last.replace(row).map(|(_, cursor)| cursor);
                }
                Response::End(end) if end.reason == EndReason::Complete => {
                    let cursor = end.cursor.ok_or(Stop::Protocol)?;
                    if n > 0
                        && (since.as_ref() == Some(&cursor)
                            || ((n == OPEN_PAGE_SIZE || seen.contains(&cursor))
                                && last.as_ref().is_none_or(|(_, c)| c != &cursor)))
                    {
                        return Err(Stop::Protocol);
                    }
                    if !verified {
                        // The overlap was changed, pruned or lost. Restart
                        // within this same budget unless review is certain.
                        *prefix = None;
                        seen.clear();
                        if review {
                            return Ok(true);
                        }
                        since = None;
                        break;
                    }
                    if review || n < OPEN_PAGE_SIZE {
                        return Ok(review);
                    }
                    // Never checkpoint a page containing an actionable row.
                    *prefix = Some(Prefix {
                        since: penultimate.ok_or(Stop::Protocol)?,
                        last: last.ok_or(Stop::Protocol)?,
                    });
                    since = Some(cursor);
                    break;
                }
                _ => return Err(Stop::Protocol),
            }
        }
    }
    Err(Stop::Full)
}

/// Turns reads into indications; keeps when the last one succeeded.
#[derive(Debug, Default)]
pub struct Monitor {
    confirmed: Option<Instant>,
}

impl Monitor {
    /// The indication after a connection attempt and, if it connected,
    /// a read.
    pub fn observe(
        &mut self,
        result: Result<Result<Reading, Stop>, io::Error>,
        now: Instant,
    ) -> Indication {
        match result {
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                Indication::Unavailable(Why::Denied)
            }
            Err(_) => {
                self.confirmed = None;
                Indication::Unavailable(Why::Stopped)
            }
            Ok(Ok(reading)) => {
                self.confirmed = Some(now);
                reading.indication()
            }
            Ok(Err(Stop::Denied)) => Indication::Unavailable(Why::Denied),
            Ok(Err(Stop::Protocol | Stop::Reset | Stop::Unavailable)) => {
                Indication::Unavailable(Why::Incompatible)
            }
            Ok(Err(Stop::Link | Stop::Busy | Stop::Gap | Stop::Full)) => {
                if self
                    .confirmed
                    .is_some_and(|at| now.saturating_duration_since(at) < STALE_LIMIT)
                {
                    Indication::Stale
                } else {
                    Indication::Unavailable(Why::NotResponding)
                }
            }
        }
    }
}

fn probe_delay(result: &io::Result<Result<Reading, Stop>>, has_progress: bool) -> Duration {
    if has_progress && matches!(result, Ok(Ok(Reading { open: None, .. }))) {
        PROBE_GAP
    } else {
        PROBE_INTERVAL
    }
}

/// These notices come from live status, never from the alert queue or
/// the SQLite rows whose delivery is in doubt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Warning {
    Failure,
    Recovered,
    Gap,
}

impl Warning {
    pub fn body(self) -> &'static str {
        match self {
            Self::Failure => "Alert delivery failed. Alerts may be missing. Check Syte status.",
            Self::Recovered => {
                "Alert delivery resumed after a verified write. Earlier gaps may remain."
            }
            Self::Gap => {
                "Alert delivery failed and a later write succeeded. Check Syte status for gaps."
            }
        }
    }

    pub fn urgent(self) -> bool {
        self != Self::Recovered
    }
}

#[derive(Default)]
struct Episodes {
    boot: Option<BootId>,
    number: u64,
    // Gap and Recovered require a verified sample, even on retry.
    pending: Option<Warning>,
    // Independent counters can reveal an outage before its number is visible.
    unnumbered: bool,
    retry: Option<Instant>,
}

impl Episodes {
    fn observe(&mut self, status: &Status, now: Instant, submit: impl FnOnce(Warning) -> bool) {
        let delivery = status.coverage.as_ref().and_then(|c| c.delivery);
        if self.boot != Some(status.boot_id) {
            // A write in a new boot says nothing about an earlier failure.
            *self = Self {
                boot: Some(status.boot_id),
                ..Self::default()
            };
        }
        // A whole failure and recovery may predate the first login probe.
        if let Some(d) = delivery {
            if d.episodes > self.number && !self.unnumbered {
                self.pending = Some(Warning::Failure);
            }
            self.number = self.number.max(d.episodes);
            self.unnumbered = false;
        }
        let store = counter(status, "alerts.store_available");
        let failed = counter(status, "alerts.failed");
        let down = store == Some(0)
            || failed == Some(1)
            || delivery.is_some_and(|d| d.degraded || d.over_budget);
        if down && matches!(self.pending, None | Some(Warning::Gap)) {
            self.pending = Some(Warning::Failure);
            self.unnumbered = delivery.is_none();
        }
        let verified = !down
            && store == Some(1)
            && failed == Some(0)
            && delivery.is_some_and(|d| d.episodes == self.number && d.last_write_age_s.is_some());
        if verified && self.pending == Some(Warning::Failure) {
            self.pending = Some(Warning::Gap);
        }
        let notice = match self.pending {
            Some(notice) if verified || notice == Warning::Failure => notice,
            _ => return,
        };
        if self.retry.is_some_and(|until| now < until) {
            return;
        }
        if submit(notice) {
            self.pending = (!verified).then_some(Warning::Recovered);
            self.retry = None;
        } else {
            eprintln!("syte-session: delivery health notification failed; retrying");
            self.retry = Some(now + crate::NOTICE_INTERVAL);
        }
    }
}

/// Reads the state every [`PROBE_INTERVAL`], after a change on `changed`
/// or after [`PROBE_GAP`] when a capped scan can continue. Publishes each
/// new indication and returns once `changed` has no sender left.
pub fn watch(
    mut connect: impl FnMut() -> io::Result<UnixStream>,
    changed: &Receiver<()>,
    mut publish: impl FnMut(Indication),
    mut notify: impl FnMut(Warning) -> bool,
) {
    let mut monitor = Monitor::default();
    let mut episodes = Episodes::default();
    let mut progress = None;
    let mut shown = None;
    loop {
        let started = Instant::now();
        let result = connect().map(|stream| {
            probe(stream, &mut progress, |status| {
                episodes.observe(status, Instant::now(), &mut notify);
            })
        });
        if result.is_err() {
            progress = None;
        }
        let delay = probe_delay(&result, progress.is_some());
        let indication = monitor.observe(result, Instant::now());
        if shown != Some(indication) {
            publish(indication);
            shown = Some(indication);
        }
        match changed.recv_timeout(delay) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        thread::sleep((started + PROBE_GAP).saturating_duration_since(Instant::now()));
    }
}

#[cfg(test)]
#[path = "status/tests.rs"]
mod tests;
