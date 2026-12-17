//! What the indicator shows, read on a separate short connection: `status`,
//! `config.show` and one unacknowledged alert. Only confirmed facts give
//! watching; anything unknown shows as limited, stale or unavailable.

use std::io::{self, ErrorKind};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use antimalware_common::{
    AlertsListParams, ConfigShowParams, Mode, PageSize, Request, RequestId, Response, Status,
    StatusParams,
};

use crate::{Reader, Stop, TIMEOUT, send};

const STATUS: RequestId = RequestId::new(1);
const CONFIG: RequestId = RequestId::new(2);
const OPEN: RequestId = RequestId::new(3);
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
            Self::Watching => "Watching. No open alerts".into(),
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
    /// `None` when the agent cannot list alerts.
    pub open: Option<bool>,
    pub limit: Option<Limit>,
}

impl Reading {
    pub fn indication(self) -> Indication {
        let limit = if self.open.is_none() {
            Some(Limit::Store)
        } else {
            self.limit
        };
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

/// Coverage from the counters. A missing counter (also in a truncated
/// list) is not coverage.
pub fn limit(status: &Status) -> Option<Limit> {
    let value = |name: &str| {
        status
            .pipeline
            .items()
            .iter()
            .find(|c| c.name.as_str() == name)
            .map(|c| c.value)
    };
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

/// Reads the state on a fresh connection.
pub fn probe(stream: UnixStream) -> Result<Reading, Stop> {
    stream.set_write_timeout(Some(TIMEOUT))?;
    let mut reader = Reader::new(stream);
    let list = AlertsListParams {
        since: None,
        limit: PageSize::new(1),
        acknowledged: Some(false),
    };
    send(&mut reader.stream, STATUS, Request::Status(StatusParams {}))?;
    send(
        &mut reader.stream,
        CONFIG,
        Request::ConfigShow(ConfigShowParams {}),
    )?;
    send(&mut reader.stream, OPEN, Request::AlertsList(list))?;
    let Response::Status(status) = reader.reply(STATUS)? else {
        return Err(Stop::Protocol);
    };
    let Response::Config(config) = reader.reply(CONFIG)? else {
        return Err(Stop::Protocol);
    };
    let open = match reader.reply(OPEN) {
        Ok(Response::Alert(item)) => {
            if item.state.as_ref().is_none_or(|s| s.acknowledged.is_some()) {
                return Err(Stop::Protocol);
            }
            match reader.reply(OPEN)? {
                Response::End(_) => Some(true),
                _ => return Err(Stop::Protocol),
            }
        }
        Ok(Response::End(_)) => Some(false),
        Err(Stop::Unavailable) => None,
        Ok(_) => return Err(Stop::Protocol),
        Err(e) => return Err(e),
    };
    Ok(Reading {
        paused: config.effective_mode == Mode::Off,
        open,
        limit: limit(&status),
    })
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

/// Reads the state every [`PROBE_INTERVAL`] and after a change on
/// `changed`, at most once per [`PROBE_GAP`], and publishes each new
/// indication. Returns once `changed` has no sender left.
pub fn watch(
    mut connect: impl FnMut() -> io::Result<UnixStream>,
    changed: &Receiver<()>,
    mut publish: impl FnMut(Indication),
) {
    let mut monitor = Monitor::default();
    let mut shown = None;
    loop {
        let started = Instant::now();
        let result = connect().map(probe);
        let indication = monitor.observe(result, Instant::now());
        if shown != Some(indication) {
            publish(indication);
            shown = Some(indication);
        }
        match changed.recv_timeout(PROBE_INTERVAL) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        thread::sleep((started + PROBE_GAP).saturating_duration_since(Instant::now()));
    }
}

#[cfg(test)]
#[path = "status/tests.rs"]
mod tests;
