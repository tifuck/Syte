//! Allowlists (docs/architecture/ALLOWLISTS.md): entries that exempt an
//! alert from alerting and response by path, hash, lineage, user or rule.
//!
//! Pure: no clock, no I/O, no store. The agent reads the entries from the
//! store, validates each with [`Entry::parse`] (an invalid row is left out
//! and counted), builds an [`Allowlist`] and hands it to the alerter
//! ([`Alerter::set_allowlist`](crate::alert::Alerter::set_allowlist)),
//! which checks every alert before dedupe. Response (P4.1.2) calls
//! [`Allowlist::check`] on the alert it acts on.
//!
//! Entry values are hostile input: every part is bounded, over-broad paths
//! and the superuser are refused, and a path from an alert that is
//! truncated or not normal never matches. Health alerts (`agent:`) and
//! `critical` alerts are never exempt.

mod entry;

use std::fmt;

use antimalware_common::limits::PATH_MAX_BYTES;
use antimalware_common::{Alert, Severity, WallTime};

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
