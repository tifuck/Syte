//! Incidents: alerts of one activity, the same process tree or the same
//! login session, grouped with their own id, severity and time span
//! (INCIDENTS.md).
//!
//! The tracker is fed by the alert flow (module docs of
//! [`crate::alert`]): [`Incidents::raised`] with each stored, stamped
//! `alert.raise` event, [`Incidents::repeated`] with each applied
//! [`AlertUpdate`]. Each returns the [`IncidentChange`]s the caller writes
//! to the store, in order. Suppressed and merged matches reach no
//! incident. Health alerts (`agent:` rule ids) join none.
//!
//! Pure: no clock, no I/O. Times come from the alerts; the caller may
//! close idle incidents early with [`Incidents::expire`]. State is
//! bounded: at most [`INCIDENTS_OPEN_MAX`] open incidents of at most
//! [`INCIDENT_ALERTS_MAX`] alerts each. At a limit an alert opens an
//! incident of its own; no alert is ever dropped.

mod keys;

use std::collections::HashMap;
use std::time::Duration;

use antimalware_common::{Event, EventKey, MonoTime, NameText, ProcessKey, Severity, WallTime};

use crate::alert::{AGENT_RULE_PREFIX, AlertUpdate};

/// How long an incident stays open without a member alert raised or
/// repeated.
pub const INCIDENT_IDLE: Duration = Duration::from_secs(30 * 60);

/// How long after it opened an incident closes, active or not.
pub const INCIDENT_SPAN_MAX: Duration = Duration::from_secs(24 * 60 * 60);

/// Most open incidents tracked. Past it, an alert that joins none opens an
/// incident closed at once ([`CloseReason::Overflow`]).
pub const INCIDENTS_OPEN_MAX: usize = 256;

/// Most alerts in one incident. The next alert that would join closes it
/// ([`CloseReason::Full`]) and opens a new one.
pub const INCIDENT_ALERTS_MAX: usize = 64;

/// Distinct rules of at least `low` severity that raise an incident one
/// level above its highest alert (at most to `high`).
pub const INCIDENT_ESCALATION_RULES: usize = 3;

/// [`INCIDENT_IDLE`] in nanoseconds.
const IDLE_NS: u64 = 1_800_000_000_000;

/// [`INCIDENT_SPAN_MAX`] in nanoseconds.
const SPAN_NS: u64 = 86_400_000_000_000;

/// Identifies an incident: the key of the `alert.raise` event of the
/// alert that opened it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IncidentId(EventKey);

impl IncidentId {
    /// The incident opened by the alert with this key.
    pub const fn new(alert: EventKey) -> Self {
        Self(alert)
    }

    /// The key of the alert that opened it.
    pub const fn get(self) -> EventKey {
        self.0
    }
}

/// Why an incident closed (INCIDENTS.md section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// No member alert for [`INCIDENT_IDLE`].
    Idle,
    /// Opened [`INCIDENT_SPAN_MAX`] ago.
    Span,
    /// It held [`INCIDENT_ALERTS_MAX`] alerts and another would join.
    Full,
    /// Opened while [`INCIDENTS_OPEN_MAX`] incidents were open.
    Overflow,
}

impl CloseReason {
    /// The name the store keeps: `idle`, `span`, `full` or `overflow`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Span => "span",
            Self::Full => "full",
            Self::Overflow => "overflow",
        }
    }
}

/// When and why an incident closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Closed {
    /// The wall time of the alert, repeat or [`Incidents::expire`] call
    /// that closed it.
    pub at: WallTime,
    /// Why.
    pub reason: CloseReason,
}

/// An incident's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Incident {
    /// Its id.
    pub id: IncidentId,
    /// Never below its highest alert; see INCIDENTS.md section 4.
    pub severity: Severity,
    /// The earliest first seen of its alerts (wall clock).
    pub first_seen: WallTime,
    /// The latest last seen of its alerts and their repeats (wall clock).
    pub last_seen: WallTime,
    /// The process of the alert that opened it, if that alert had one.
    pub root: Option<ProcessKey>,
    /// The login session leader of that alert's process, if it had one.
    pub session: Option<ProcessKey>,
    /// How many alerts it holds.
    pub alerts: usize,
    /// `None` while open.
    pub closed: Option<Closed>,
}

/// A change for the caller to write to the store: the incident's whole
/// state, and the alert to link to it when one joined or opened it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IncidentChange {
    /// The incident after the change.
    pub incident: Incident,
    /// The alert to link to it.
    pub alert: Option<EventKey>,
}

/// What the tracker did, for `ctl status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct IncidentCounters {
    /// Incidents opened, overflow ones included.
    pub opened: u64,
    /// Alerts that joined an open incident.
    pub joined: u64,
    /// Tracked incidents closed (idle, span, full).
    pub closed: u64,
    /// Incidents opened and closed at once because the table was full.
    pub overflow: u64,
}

/// An open incident and what the tracker needs to grow and close it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Open {
    incident: Incident,
    /// The highest severity of its alerts.
    highest: Severity,
    /// Distinct rules of at least `low`, at most
    /// [`INCIDENT_ESCALATION_RULES`].
    rules: Vec<NameText>,
    /// The monotonic time it opened and of its latest activity.
    opened: u64,
    active: u64,
    /// The keys it owns in the tracker's maps.
    alerts: Vec<EventKey>,
    processes: Vec<ProcessKey>,
    sessions: Vec<ProcessKey>,
}

/// The bounded incident tracker. One per engine; not shared between
/// threads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Incidents {
    /// Open incidents, oldest first.
    open: Vec<Open>,
    by_alert: HashMap<EventKey, IncidentId>,
    by_process: HashMap<ProcessKey, IncidentId>,
    by_session: HashMap<ProcessKey, IncidentId>,
    /// The newest monotonic time seen.
    clock: u64,
    counters: IncidentCounters,
}

impl Incidents {
    /// An empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Groups a raised alert: `alert` is the stamped `alert.raise` event,
    /// after it was stored. Closes expired incidents first, then joins
    /// the alert to an open incident (process tree first, then session)
    /// or opens one. The last change names the alert. Nothing for an
    /// event that is not an alert, a health alert, or an alert already
    /// grouped.
    pub fn raised(&mut self, alert: &Event) -> Vec<IncidentChange> {
        let Some(payload) = alert.alert() else {
            return Vec::new();
        };
        if payload
            .rule_id
            .as_bytes()
            .starts_with(AGENT_RULE_PREFIX.as_bytes())
        {
            return Vec::new();
        }
        let mut changes = self.expire(alert.ts_mono_ns, alert.ts_wall);
        let key = alert.key();
        if self.by_alert.contains_key(&key) {
            return changes;
        }
        let keys = keys::of(alert, payload);
        let member = Member {
            key,
            process: keys.chain.last().copied(),
            session: keys.session,
            severity: payload.severity,
            rule: &payload.rule_id,
            mono: alert.ts_mono_ns.as_nanos(),
            first_seen: payload.evidence.first_seen.unwrap_or(alert.ts_wall),
            last_seen: payload.evidence.last_seen.unwrap_or(alert.ts_wall),
        };
        let found = keys
            .chain
            .iter()
            .rev()
            .find_map(|process| self.by_process.get(process))
            .or_else(|| keys.session.and_then(|s| self.by_session.get(&s)))
            .and_then(|id| self.position(*id));
        if let Some(at) = found {
            if self.open[at].alerts.len() < INCIDENT_ALERTS_MAX {
                self.counters.joined += 1;
                changes.push(self.absorb(at, &member));
                return changes;
            }
            changes.push(self.close(at, alert.ts_wall, CloseReason::Full));
        }
        changes.push(self.open(&member, alert.ts_wall));
        changes
    }

    /// Applies a repeat of a grouped alert: closes expired incidents
    /// first, then moves its incident's last seen and activity time.
    /// Nothing more when the alert is in no open incident.
    pub fn repeated(&mut self, update: &AlertUpdate) -> Vec<IncidentChange> {
        let mut changes = self.expire(update.last_mono, update.last_seen);
        let Some(at) = self
            .by_alert
            .get(&update.alert)
            .and_then(|id| self.position(*id))
        else {
            return changes;
        };
        let open = &mut self.open[at];
        open.active = open.active.max(update.last_mono.as_nanos());
        let incident = &mut open.incident;
        incident.last_seen = incident.last_seen.max(update.last_seen);
        changes.push(IncidentChange {
            incident: *incident,
            alert: None,
        });
        changes
    }

    /// Closes the incidents idle for [`INCIDENT_IDLE`] or opened
    /// [`INCIDENT_SPAN_MAX`] ago at monotonic time `mono` (or the newest
    /// time seen, if later), with close time `wall`.
    pub fn expire(&mut self, mono: MonoTime, wall: WallTime) -> Vec<IncidentChange> {
        self.clock = self.clock.max(mono.as_nanos());
        let clock = self.clock;
        let mut changes = Vec::new();
        let mut at = 0;
        while let Some(open) = self.open.get(at) {
            let reason = if clock >= open.opened.saturating_add(SPAN_NS) {
                CloseReason::Span
            } else if clock >= open.active.saturating_add(IDLE_NS) {
                CloseReason::Idle
            } else {
                at += 1;
                continue;
            };
            changes.push(self.close(at, wall, reason));
        }
        changes
    }

    /// The open incident with this id, if any.
    pub fn get(&self, id: IncidentId) -> Option<&Incident> {
        self.position(id).map(|at| &self.open[at].incident)
    }

    /// The counters so far.
    pub const fn counters(&self) -> IncidentCounters {
        self.counters
    }

    /// Open incidents now.
    pub fn len(&self) -> usize {
        self.open.len()
    }

    /// Whether no incident is open.
    pub fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    fn position(&self, id: IncidentId) -> Option<usize> {
        self.open.iter().position(|open| open.incident.id == id)
    }

    /// Opens an incident for `member`; closed at once when the table is
    /// full.
    fn open(&mut self, member: &Member<'_>, wall: WallTime) -> IncidentChange {
        self.counters.opened += 1;
        let open = Open {
            incident: Incident {
                id: IncidentId(member.key),
                severity: member.severity,
                first_seen: member.first_seen,
                last_seen: member.last_seen,
                root: member.process,
                session: member.session,
                alerts: 0,
                closed: None,
            },
            highest: member.severity,
            rules: Vec::new(),
            opened: member.mono,
            active: member.mono,
            alerts: Vec::new(),
            processes: Vec::new(),
            sessions: Vec::new(),
        };
        if self.open.len() >= INCIDENTS_OPEN_MAX {
            self.counters.overflow += 1;
            let mut incident = open.incident;
            incident.alerts = 1;
            incident.closed = Some(Closed {
                at: wall,
                reason: CloseReason::Overflow,
            });
            return IncidentChange {
                incident,
                alert: Some(member.key),
            };
        }
        self.open.push(open);
        self.absorb(self.open.len() - 1, member)
    }

    /// Adds `member` to the open incident at `at`.
    fn absorb(&mut self, at: usize, member: &Member<'_>) -> IncidentChange {
        let open = &mut self.open[at];
        let id = open.incident.id;
        open.alerts.push(member.key);
        self.by_alert.insert(member.key, id);
        if let Some(process) = member.process
            && !self.by_process.contains_key(&process)
        {
            self.by_process.insert(process, id);
            open.processes.push(process);
        }
        if let Some(session) = member.session
            && !self.by_session.contains_key(&session)
        {
            self.by_session.insert(session, id);
            open.sessions.push(session);
        }
        open.highest = open.highest.max(member.severity);
        // Rules past the escalation count change nothing; the cap only
        // bounds what an incident holds.
        if member.severity >= Severity::Low
            && open.rules.len() < INCIDENT_ESCALATION_RULES
            && !open.rules.contains(member.rule)
        {
            open.rules.push(member.rule.clone());
        }
        open.active = open.active.max(member.mono);
        let incident = &mut open.incident;
        incident.severity = incident
            .severity
            .max(escalated(open.highest, open.rules.len()));
        incident.first_seen = incident.first_seen.min(member.first_seen);
        incident.last_seen = incident.last_seen.max(member.last_seen);
        incident.alerts = open.alerts.len();
        IncidentChange {
            incident: *incident,
            alert: Some(member.key),
        }
    }

    /// Closes the open incident at `at` and drops its keys.
    fn close(&mut self, at: usize, wall: WallTime, reason: CloseReason) -> IncidentChange {
        let open = self.open.remove(at);
        for key in &open.alerts {
            self.by_alert.remove(key);
        }
        for key in &open.processes {
            self.by_process.remove(key);
        }
        for key in &open.sessions {
            self.by_session.remove(key);
        }
        self.counters.closed += 1;
        let mut incident = open.incident;
        incident.closed = Some(Closed { at: wall, reason });
        IncidentChange {
            incident,
            alert: None,
        }
    }
}

/// An alert as the tracker groups it.
struct Member<'a> {
    key: EventKey,
    process: Option<ProcessKey>,
    session: Option<ProcessKey>,
    severity: Severity,
    rule: &'a NameText,
    mono: u64,
    first_seen: WallTime,
    last_seen: WallTime,
}

/// The incident severity for alerts whose highest severity is `highest`
/// from `rules` distinct rules of at least `low`.
const fn escalated(highest: Severity, rules: usize) -> Severity {
    if rules < INCIDENT_ESCALATION_RULES {
        return highest;
    }
    match highest {
        Severity::Low => Severity::Medium,
        Severity::Medium | Severity::High => Severity::High,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_nanosecond_constants_match_the_durations() {
        assert_eq!(u128::from(IDLE_NS), INCIDENT_IDLE.as_nanos());
        assert_eq!(u128::from(SPAN_NS), INCIDENT_SPAN_MAX.as_nanos());
    }
}
