//! What the indicator shows, read on a separate short connection: `status`,
//! `config.show` and a bounded scan of unacknowledged alerts. Only confirmed
//! facts give watching; anything unknown shows as limited, stale or unavailable.

use std::io::{self, ErrorKind};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use syte_common::{
    Alert, AlertsListParams, BootId, Category, Confidence, ConfigShowParams, Cursor, EndReason,
    EventKey, HostId, Mode, PageSize, Request, RequestId, Response, Severity, Status, StatusParams,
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
    /// `sensor.process.attached` is not 1.
    Coverage,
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

/// The state of the top bar indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Indication {
    Watching,
    Alert { paused: bool, limited: bool },
    Paused,
    Limited(Limit),
    Stale,
    Unavailable(Why),
}

impl Indication {
    /// The text for menus, tooltips and screen readers. Never derived from
    /// agent strings.
    pub fn label(self) -> String {
        match self {
            Self::Watching => "Watching. No open alerts need review".into(),
            Self::Alert { paused, limited } => {
                let mut text = String::from("Open alerts need review");
                if paused {
                    text.push_str(". Paused: mode off");
                }
                if limited {
                    text.push_str(". Coverage limited");
                }
                text
            }
            Self::Paused => "Paused: mode off".into(),
            Self::Limited(Limit::Coverage) => "Limited: process monitoring not active".into(),
            Self::Limited(Limit::Store) => "Limited: alert store unavailable".into(),
            Self::Limited(Limit::Review) => "Limited: open alert check incomplete".into(),
            Self::Limited(Limit::Failed) => "Limited: an agent component failed".into(),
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
    pub paused: bool,
    /// Whether open alerts need review. `None` when the check was incomplete.
    pub open: Option<bool>,
    pub limit: Option<Limit>,
}

impl Reading {
    pub fn indication(self) -> Indication {
        let limit = self.limit.or(self.open.is_none().then_some(Limit::Store));
        if self.open == Some(true) {
            Indication::Alert {
                paused: self.paused,
                limited: limit.is_some(),
            }
        } else if self.paused {
            Indication::Paused
        } else if let Some(limit) = limit {
            Indication::Limited(limit)
        } else {
            Indication::Watching
        }
    }
}

fn counter(status: &Status, name: &str) -> Option<u64> {
    status
        .pipeline
        .items()
        .iter()
        .find(|c| c.name.as_str() == name)
        .map(|c| c.value)
}

/// Coverage from the counters. A missing counter (also in a truncated
/// list) is not coverage.
pub fn limit(status: &Status) -> Option<Limit> {
    let value = |name| counter(status, name);
    if value("alerts.failed") == Some(1) || value("consumer.failed") == Some(1) {
        Some(Limit::Failed)
    } else if value("alerts.store_available") != Some(1) {
        Some(Limit::Store)
    } else if value("sensor.process.attached") != Some(1) {
        Some(Limit::Coverage)
    } else {
        None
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
pub fn probe(stream: UnixStream, progress: &mut Option<Progress>) -> Result<Reading, Stop> {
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
    let Response::Config(config) = reader.reply(CONFIG)? else {
        return Err(Stop::Protocol);
    };
    if status.boot_id != config.boot_id {
        return Err(Stop::Protocol);
    }
    // The daemon opens its store once per boot. Never reuse positions
    // across agents, generations, or an unavailable store.
    let available = counter(&status, "alerts.store_available") == Some(1);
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
        Ok(open) => (Some(open), limit(&status)),
        Err(Stop::Full) => (None, limit(&status).or(Some(Limit::Review))),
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
        paused: config.effective_mode == Mode::Off,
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
                    if item.state.as_ref().is_none_or(|s| s.acknowledged.is_some()) {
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
                    if n > 0 && since.as_ref() == Some(&cursor) {
                        return Err(Stop::Protocol);
                    }
                    if !verified {
                        // The overlap was changed, pruned or lost. Restart
                        // within this same budget unless review is certain.
                        *prefix = None;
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

/// Reads the state every [`PROBE_INTERVAL`], after a change on `changed`
/// or after [`PROBE_GAP`] when a capped scan can continue. Publishes each
/// new indication and returns once `changed` has no sender left.
pub fn watch(
    mut connect: impl FnMut() -> io::Result<UnixStream>,
    changed: &Receiver<()>,
    mut publish: impl FnMut(Indication),
) {
    let mut monitor = Monitor::default();
    let mut progress = None;
    let mut shown = None;
    loop {
        let started = Instant::now();
        let result = connect().map(|stream| probe(stream, &mut progress));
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
