//! Allowlists (docs/architecture/ALLOWLISTS.md): entries that exempt an
//! alert from alerting and response by path, hash, lineage, user or rule.
//!
//! Pure: no clock, no I/O, no store. The agent reads the entries from the
//! store, validates each with [`Entry::parse`] (an invalid row is left out
//! and counted), builds an [`Allowlist`] and hands it to the alerter
//! ([`Alerter::set_allowlist`](crate::alert::Alerter::set_allowlist)),
//! which checks every alert before dedupe. Manual response checks each
//! current entry with [`Entry::blocks_manual`] instead.
//!
//! Entry values are hostile input: every part is bounded, over-broad paths
//! and the superuser are refused, and a path from an alert that is
//! truncated or not normal never matches. Health alerts (`agent:`) and
//! `critical` alerts are never suppressed. That exception does not authorize
//! an operator to act on an exempt target.

mod entry;

use std::fmt;

use syte_common::limits::PATH_MAX_BYTES;
use syte_common::{Alert, Event, PathText, Severity, WallTime};

pub use entry::{Entry, EntryError, EntryId, RULE_ID_MAX_BYTES, Scope, Value};

use crate::alert::AGENT_RULE_PREFIX;

/// Most entries in one set.
pub const ENTRIES_MAX: usize = 4096;

/// Fewest paths in a lineage value.
pub const LINEAGE_MIN: usize = 2;

/// Most paths in a lineage value.
pub const LINEAGE_MAX: usize = 4;

/// Longest value of any scope, in bytes: a lineage of [`LINEAGE_MAX`]
/// paths at their limit and the separators between them.
pub const VALUE_MAX_BYTES: usize = LINEAGE_MAX * PATH_MAX_BYTES + LINEAGE_MAX - 1;

/// Fewest components of a directory value: `/opt/tool/`, not `/opt/`.
pub const DIRECTORY_COMPONENTS_MIN: usize = 2;

/// A set of more than [`ENTRIES_MAX`] entries was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TooManyEntries {
    /// How many there were.
    pub count: usize,
}

impl fmt::Display for TooManyEntries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} allowlist entries, more than the limit of {ENTRIES_MAX}",
            self.count
        )
    }
}

impl std::error::Error for TooManyEntries {}

impl Entry {
    /// Whether this live entry could exempt a manual target. Unlike alert
    /// suppression, even a critical alert and any one file in a sequence
    /// must be checked. Missing evidence is not proof of a non-match.
    /// The caller checks expiry and guards tree descendants separately.
    pub fn blocks_manual(&self, event: &Event) -> bool {
        let Some(alert) = event.alert() else {
            return true;
        };
        if alert.rule_id.is_truncated() || alert.rule_id.is_empty() {
            return true;
        }
        if self
            .rule()
            .is_some_and(|rule| rule != alert.rule_id.as_bytes())
        {
            return false;
        }
        let evidence = &alert.evidence;
        let files = evidence.files.items();
        let chain = evidence.processes.items();
        let subject = chain.last();
        let snapshot = subject.and_then(|process| process.snapshot.as_deref());
        let observed = event.proc.as_ref().and_then(|p| p.snapshot.as_deref());
        let incomplete = evidence.processes.is_truncated()
            || subject.map(|p| p.key) != event.proc.as_ref().map(|p| p.key)
            || observed.and_then(|s| s.exe.as_ref()) != snapshot.and_then(|s| s.exe.as_ref())
            || observed.and_then(|s| s.exe_id) != snapshot.and_then(|s| s.exe_id);
        match self.value() {
            Value::Rule(_) => self.matches(alert),
            Value::User(id) => {
                let user = evidence.user.as_ref().and_then(|u| u.id);
                user.is_none_or(|uid| uid == *id)
                    || snapshot.and_then(|s| s.effective_user()) == Some(*id)
                    || observed.and_then(|s| s.effective_user()) == Some(*id)
            }
            Value::Lineage(paths) => {
                incomplete
                    || chain.len() < paths.len()
                    || chain.iter().rev().take(paths.len()).any(|p| {
                        manual_path(p.snapshot.as_deref().and_then(|s| s.exe.as_ref())).is_none()
                    })
                    || self.matches(alert)
            }
            Value::Path(path) => {
                let possible = |candidate| {
                    manual_path(candidate).is_none_or(|bytes| {
                        bytes == path.as_ref() || (path.ends_with(b"/") && bytes.starts_with(path))
                    })
                };
                incomplete
                    || evidence.files.is_truncated()
                    || files.iter().any(|file| possible(Some(&file.path)))
                    || (subject.is_some() && possible(snapshot.and_then(|s| s.exe.as_ref())))
                    || (subject.is_none() && files.is_empty())
            }
            Value::Hash(hash) => {
                let exe = snapshot.and_then(|s| s.exe_id);
                incomplete
                    || evidence.files.is_truncated()
                    || files.is_empty()
                    || files.iter().any(|f| f.sha256.is_none_or(|h| h == *hash))
                    || (subject.is_some()
                        && !exe.is_some_and(|id| files.iter().any(|f| f.id == Some(id))))
            }
        }
    }
}

/// Only a complete, normal file path can rule out a path exemption.
fn manual_path(path: Option<&PathText>) -> Option<&[u8]> {
    let path = path?;
    let bytes = path.as_bytes();
    if path.is_truncated() || bytes.ends_with(b"/") {
        return None;
    }
    Value::parse(Scope::Path, bytes).ok().map(|_| bytes)
}

/// The entries in force, ordered by id. Immutable: the agent builds a new
/// set after every change and swaps it in whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allowlist {
    entries: Vec<Entry>,
}

impl Allowlist {
    /// A set of these entries, at most [`ENTRIES_MAX`]; more are refused
    /// whole, since which ones to drop is not the engine's choice.
    pub fn new(mut entries: Vec<Entry>) -> Result<Self, TooManyEntries> {
        if entries.len() > ENTRIES_MAX {
            return Err(TooManyEntries {
                count: entries.len(),
            });
        }
        entries.sort_by_key(Entry::id);
        Ok(Self { entries })
    }

    /// The entries, ordered by id.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The entry with the lowest id that is live at `now` and matches
    /// `alert`, or `None`. `now` is the alert's wall time (ALLOWLISTS.md
    /// section 6). Agent health alerts and `critical` alerts get `None`
    /// whatever the entries.
    pub fn check(&self, alert: &Alert, now: WallTime) -> Option<&Entry> {
        if alert.severity == Severity::Critical
            || alert
                .rule_id
                .as_bytes()
                .starts_with(AGENT_RULE_PREFIX.as_bytes())
        {
            return None;
        }
        self.entries
            .iter()
            .find(|entry| entry.is_live(now) && entry.matches(alert))
    }
}
