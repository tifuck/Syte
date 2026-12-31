//! The alert model (DETECTION.md, alert model; RULES.md section 8): how a
//! match becomes an `alert.raise` event, and how repeats merge into it.
//!
//! The engine builds and deduplicates alerts and knows nothing about
//! storage; the store (`syte-store`) persists them and knows
//! nothing about rules. The agent (P1.6.1) connects the two from the
//! [`AlertOutcome`] of each match:
//!
//! - [`AlertOutcome::Raise`]: stamp the event with the pipeline's
//!   `EventStamper`, then at once [`Alerter::bind`] the ticket to the
//!   stamped key (or [`Alerter::abandon`] it if the event could not be
//!   stamped). Store the alert with the cited events still held
//!   (`Store::store_alert`); if `bind` returned an update, apply it after
//!   the alert is stored.
//! - [`AlertOutcome::Update`]: apply it to the stored alert
//!   (`Store::update_alert`).
//! - [`AlertOutcome::Merged`]: nothing yet; `bind` returns the update.
//! - [`AlertOutcome::Suppressed`]: an allowlist entry exempts the match;
//!   nothing is stored or sent.
//!
//! Then incidents (INCIDENTS.md section 6): after an alert is stored, pass
//! the stamped event to [`Incidents::raised`]; after an update is applied,
//! pass it to [`Incidents::repeated`]; store the changes either returns.
//!
//! [`Incidents::raised`]: crate::incident::Incidents::raised
//! [`Incidents::repeated`]: crate::incident::Incidents::repeated
//!
//! Every match is checked against the allowlist set with
//! [`Alerter::set_allowlist`] before dedupe (ALLOWLISTS.md section 5): a
//! suppressed match takes no dedupe entry and updates no stored alert, so
//! an entry added while an alert is open stops its repeats at once. Health
//! alerts and `critical` alerts are never suppressed.
//!
//! If storing or updating fails for an alert, the caller calls
//! [`Alerter::forget`] with its key, so the next match raises a full alert.
//! Updates are applied in the order they were produced; the store ignores
//! one that would not raise the count, so a retried or late update is
//! harmless.
//!
//! Builders are pure: no clock reads, no I/O, no lookups. Times come from
//! the triggering event; process facts the event lacks come from the
//! caller ([`Context`]). The dedupe rules (window, repeats, bounds) are in
//! the docs of [`Deduper`].

mod build;
mod dedupe;
mod object;

use std::sync::Arc;

use syte_common::{
    DedupeKey, Event, EventKey, EventPayload, FileId, MonoTime, NameText, PathText, SensorEvent,
    Sha256, WallTime,
};

pub use build::{
    AGENT_RULE_PREFIX, AgentAlert, Cited, Context, IOC_RULE_PREFIX, KNOWN_BAD_TITLE, KnownBad,
    Matched, RuleMatch, Trigger, YARA_RULE_PREFIX, YARA_TITLE, YaraMatch, build_agent_alert,
    build_known_bad_alert, build_rule_alert, build_yara_alert,
};
pub use dedupe::{
    Admission, AlertUpdate, DEDUPE_ENTRIES_MAX, DEDUPE_WINDOW, DedupeCounters, Deduper, Ticket,
};
pub use object::key_part;

use crate::allowlist::{Allowlist, EntryId};
use crate::network::NetworkFinding;

/// What the caller does with a match (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertOutcome {
    /// A new alert.
    Raise(Box<Raise>),
    /// A repeat of a stored alert.
    Update(AlertUpdate),
    /// A repeat of an alert raised but not bound yet.
    Merged,
    /// The allowlist entry with this id exempts the match.
    Suppressed(EntryId),
}

/// A new alert to emit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raise {
    /// The `alert.raise` event, to stamp and store.
    pub event: SensorEvent,
    /// For [`Alerter::bind`] after stamping; `None` when the dedupe table
    /// was full (the alert stands alone and nothing merges into it).
    pub ticket: Option<Ticket>,
}

/// Builds alerts, drops those an allowlist entry exempts and merges the
/// repeats of the rest: the builders, the [`Allowlist`] and the
/// [`Deduper`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Alerter {
    dedupe: Deduper,
    allowlist: Arc<Allowlist>,
}

impl Alerter {
    /// An alerter with an empty dedupe table.
    pub fn new() -> Self {
        Self::default()
    }

    /// An alerter whose table holds at most `capacity` entries (tests).
    #[cfg(test)]
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            dedupe: Deduper::with_capacity(capacity),
            allowlist: Arc::default(),
        }
    }

    /// Replaces the allowlist set; it applies from the next match.
    pub fn set_allowlist(&mut self, allowlist: Arc<Allowlist>) {
        self.allowlist = allowlist;
    }

    /// A behavior rule matched.
    pub fn rule_match(&mut self, m: &RuleMatch<'_>) -> AlertOutcome {
        let last = m.matched.last();
        let (rule_id, key) = build::rule_key(m);
        self.admit(
            rule_id,
            key,
            last.ts_mono_ns,
            last.ts_wall,
            build_rule_alert(m),
        )
    }

    /// Admit one live network finding to the normal allowlist and dedupe
    /// path. `None` for transient activity, stale evidence or a changed
    /// policy. No response action is associated with these built-in ids.
    pub fn network(
        &mut self,
        finding: NetworkFinding,
        now: MonoTime,
        wall: WallTime,
    ) -> Option<AlertOutcome> {
        if !finding.current(now, wall) {
            return None;
        }
        let (rule, key, event) = build::network_alert(&finding)?;
        Some(self.admit(rule, key, event.ts_mono_ns, event.ts_wall, event))
    }

    /// A file matched a SHA-256 IOC list.
    pub fn known_bad(&mut self, m: &KnownBad<'_>) -> AlertOutcome {
        let (mono, wall) = m.trigger.times();
        let (rule_id, key) = build::known_bad_key(m);
        self.admit(rule_id, key, mono, wall, build_known_bad_alert(m))
    }

    /// A watched path's verified SHA-256 changed. The caller supplies the
    /// triggering event and the current file's identity, not the baseline's.
    pub fn integrity(
        &mut self,
        event: &Event,
        path: &PathText,
        id: FileId,
        previous: Sha256,
        digest: Sha256,
    ) -> AlertOutcome {
        let (rule_id, key, alert) = build::integrity_alert(event, path, id, previous, digest);
        self.admit(rule_id, key, event.ts_mono_ns, event.ts_wall, alert)
    }

    /// A YARA rule matched a file.
    pub fn yara(&mut self, m: &YaraMatch<'_>) -> AlertOutcome {
        let (mono, wall) = m.trigger.times();
        let (rule_id, key) = build::yara_key(m);
        self.admit(rule_id, key, mono, wall, build_yara_alert(m))
    }

    /// The agent raises `alert` about itself at `mono` and `wall`.
    pub fn agent(&mut self, alert: AgentAlert, mono: MonoTime, wall: WallTime) -> AlertOutcome {
        let (rule_id, key) = build::agent_key(alert);
        self.admit(
            rule_id,
            key,
            mono,
            wall,
            build_agent_alert(alert, mono, wall),
        )
    }

    fn admit(
        &mut self,
        rule_id: NameText,
        key: DedupeKey,
        mono: MonoTime,
        wall: WallTime,
        event: SensorEvent,
    ) -> AlertOutcome {
        if let EventPayload::AlertRaise(alert) = &event.payload
            && let Some(entry) = self.allowlist.check(alert, wall)
        {
            return AlertOutcome::Suppressed(entry.id());
        }
        match self.dedupe.admit(rule_id, key, mono, wall) {
            Admission::New(ticket) => AlertOutcome::Raise(Box::new(Raise { event, ticket })),
            Admission::Repeat(update) => AlertOutcome::Update(update),
            Admission::Pending => AlertOutcome::Merged,
        }
    }

    /// See [`Deduper::bind`].
    pub fn bind(&mut self, ticket: Ticket, alert: EventKey) -> Option<AlertUpdate> {
        self.dedupe.bind(ticket, alert)
    }

    /// See [`Deduper::abandon`].
    pub fn abandon(&mut self, ticket: Ticket) {
        self.dedupe.abandon(ticket);
    }

    /// See [`Deduper::forget`].
    pub fn forget(&mut self, alert: EventKey) {
        self.dedupe.forget(alert);
    }

    /// The dedupe counters, for `ctl status`.
    pub const fn counters(&self) -> DedupeCounters {
        self.dedupe.counters()
    }

    /// Dedupe entries held now.
    pub fn len(&self) -> usize {
        self.dedupe.len()
    }

    /// Whether no dedupe entry is held.
    pub fn is_empty(&self) -> bool {
        self.dedupe.is_empty()
    }
}

#[cfg(test)]
mod tests;
