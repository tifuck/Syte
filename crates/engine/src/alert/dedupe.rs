//! Dedupe: repeats of an alert inside its window are one alert with a
//! count (DETECTION.md, alert model; RULES.md 8.3).
//!
//! # Window
//!
//! A window is fixed from the first match of a key: it ends
//! [`DEDUPE_WINDOW`] after that match's `ts_mono_ns`, however many repeats
//! follow. A match of the key at or after the end starts a new alert with
//! fresh evidence. A sliding window would suppress a steady drip forever;
//! a fixed one makes a condition that goes on resurface at least every
//! window, so at most 6 alerts per hour per key reach the store and the
//! outputs. RULES.md has no rule key for the window, so it is one
//! constant.
//!
//! # Repeats
//!
//! A repeat inside the window adds 1 to the count (saturating at
//! `u32::MAX`) and moves last seen to its `ts_wall` if it is the newest
//! match by `ts_mono_ns`. Evidence, category and severity stay as first
//! raised: the update the caller applies is the count and last seen only.
//! Events can arrive slightly out of order (RULES.md B.3): a repeat whose
//! `ts_mono_ns` is before the first match is inside the window too; it
//! counts and moves neither time. Arithmetic saturates; nothing
//! underflows.
//!
//! # Identity
//!
//! A new alert has no [`EventKey`] until the pipeline stamps its
//! `alert.raise` event, so the table holds the entry without one and hands
//! out a [`Ticket`]. The caller stamps the event and calls
//! [`Deduper::bind`] with the key it got, right after stamping. Repeats
//! before that are merged in memory, and `bind` returns the update they
//! add up to, to apply after the alert is stored. The store is told about
//! a repeat only by alert key, which is unique, so an update can never
//! reach another alert. If the alert was never emitted the caller calls
//! [`Deduper::abandon`]; if storing it or updating it failed (the store
//! answers "not found" for an alert it does not have), the caller calls
//! [`Deduper::forget`] and the next match raises a full alert again.
//!
//! Addressing stored alerts by the dedupe key itself instead was rejected:
//! two stored alerts can share a key (one raised while the table was full,
//! one raised again after an agent restart cleared the table), and the
//! first-seen time that would tell them apart is a wall time, which can
//! repeat after a clock step. An update would then reach the wrong alert
//! or several; and the store would have to understand dedupe keys.
//!
//! # Bounds
//!
//! At most [`DEDUPE_ENTRIES_MAX`] keys. When the table is full, expired
//! entries (window ended by the newest `ts_mono_ns` seen) are removed
//! first. If every entry is live, the match gets no entry: it is raised as
//! a full new alert, never dropped, and counted. An attacker who floods
//! distinct objects can cause many alerts (noise) but not silence;
//! incident grouping (P3.2.2) and output rate limits (P5.2) address the
//! noise.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::time::Duration;

use antimalware_common::{DedupeKey, EventKey, MonoTime, NameText, WallTime};

/// How long after its first match an alert absorbs repeats.
pub const DEDUPE_WINDOW: Duration = Duration::from_secs(600);

/// Most keys the table holds. A key holds the rule id, the process key and
/// the object: at most one path of 4096 bytes (RULES.md 8.3) and some
/// short parts, so the worst case is about 1024 entries of under 5 KiB
/// (about 5 MiB) and typical entries are under 200 bytes. 1024 live keys
/// within one window is already a flood; past it, matches raise full
/// alerts.
pub const DEDUPE_ENTRIES_MAX: usize = 1024;

/// [`DEDUPE_WINDOW`] in nanoseconds.
const WINDOW_NS: u64 = 600_000_000_000;

/// The table key: rule id plus dedupe key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    rule_id: NameText,
    key: DedupeKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    /// Tells an entry from a later one of the same key.
    incarnation: u64,
    /// The stored alert, once bound.
    alert: Option<EventKey>,
    count: NonZeroU32,
    /// The newest match, by monotonic time, and its wall time.
    last_mono: u64,
    last_wall: WallTime,
    /// The first match's monotonic time plus the window.
    end: u64,
}

impl Entry {
    fn update(&self, alert: EventKey) -> AlertUpdate {
        AlertUpdate {
            alert,
            count: self.count,
            last_seen: self.last_wall,
            last_mono: MonoTime::from_nanos(self.last_mono),
        }
    }
}

/// What the caller must do with a stored alert after repeats: set its
/// count and last seen (the store's dedupe update, P3.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AlertUpdate {
    /// The stored alert: the key of its `alert.raise` event.
    pub alert: EventKey,
    /// The count it now stands for.
    pub count: NonZeroU32,
    /// The wall time of its newest match.
    pub last_seen: WallTime,
    /// The monotonic time of its newest match: incidents measure activity
    /// by it (INCIDENTS.md section 3).
    pub last_mono: MonoTime,
}

/// Hands a new alert's table entry to [`Deduper::bind`] or
/// [`Deduper::abandon`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "bind the ticket to the stamped alert's key, or abandon it"]
pub struct Ticket {
    key: Key,
    incarnation: u64,
}

/// The table's answer to a match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// Raise a new alert. With a ticket, bind it once the alert is
    /// stamped; without one the table was full and repeats will not merge
    /// into this alert.
    New(Option<Ticket>),
    /// A repeat of a stored alert: apply the update.
    Repeat(AlertUpdate),
    /// A repeat of an alert not bound yet: nothing to do now;
    /// [`Deduper::bind`] returns the update.
    Pending,
}

/// What the table did, for `ctl status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct DedupeCounters {
    /// New alerts (every [`Admission::New`]).
    pub raised: u64,
    /// Repeats merged into an alert.
    pub merged: u64,
    /// Expired entries removed to make room.
    pub evicted: u64,
    /// Matches raised without an entry because every entry was live.
    pub table_full: u64,
}

/// The bounded dedupe table. One per engine; not shared between threads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deduper {
    entries: HashMap<Key, Entry>,
    capacity: usize,
    next_incarnation: u64,
    /// The newest monotonic time seen.
    clock: u64,
    /// No entry ends before this: a lower bound, so a sweep before it
    /// would find nothing.
    earliest_end: u64,
    counters: DedupeCounters,
}

impl Default for Deduper {
    fn default() -> Self {
        Self::new()
    }
}

impl Deduper {
    /// An empty table of [`DEDUPE_ENTRIES_MAX`] entries.
    pub fn new() -> Self {
        Self::with_capacity(DEDUPE_ENTRIES_MAX)
    }

    /// An empty table of at most `capacity` entries (tests).
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            next_incarnation: 0,
            clock: 0,
            earliest_end: u64::MAX,
            counters: DedupeCounters::default(),
        }
    }

    /// Admits a match of `key` for rule `rule_id` at the triggering event's
    /// times.
    pub fn admit(
        &mut self,
        rule_id: NameText,
        key: DedupeKey,
        mono: MonoTime,
        wall: WallTime,
    ) -> Admission {
        let at = mono.as_nanos();
        self.clock = self.clock.max(at);
        let key = Key { rule_id, key };
        if let Some(entry) = self.entries.get_mut(&key) {
            if at < entry.end {
                entry.count = entry.count.saturating_add(1);
                if at >= entry.last_mono {
                    entry.last_mono = at;
                    entry.last_wall = wall;
                }
                self.counters.merged += 1;
                return match entry.alert {
                    Some(alert) => Admission::Repeat(entry.update(alert)),
                    None => Admission::Pending,
                };
            }
            // The window is over: the key starts a new alert in place.
            let (fresh, ticket) = self.fresh(key.clone(), at, wall);
            self.entries.insert(key, fresh);
            self.counters.raised += 1;
            return Admission::New(Some(ticket));
        }
        if self.entries.len() >= self.capacity {
            self.sweep();
        }
        self.counters.raised += 1;
        if self.entries.len() >= self.capacity {
            self.counters.table_full += 1;
            return Admission::New(None);
        }
        let (fresh, ticket) = self.fresh(key.clone(), at, wall);
        self.earliest_end = self.earliest_end.min(fresh.end);
        self.entries.insert(key, fresh);
        Admission::New(Some(ticket))
    }

    /// A new unbound entry first matched at `at` and its ticket.
    fn fresh(&mut self, key: Key, at: u64, wall: WallTime) -> (Entry, Ticket) {
        let incarnation = self.next_incarnation;
        self.next_incarnation = self.next_incarnation.wrapping_add(1);
        let entry = Entry {
            incarnation,
            alert: None,
            count: NonZeroU32::MIN,
            last_mono: at,
            last_wall: wall,
            end: at.saturating_add(WINDOW_NS),
        };
        (entry, Ticket { key, incarnation })
    }

    /// Removes the entries whose window ended by the newest time seen.
    fn sweep(&mut self) {
        if self.clock < self.earliest_end {
            return;
        }
        let clock = self.clock;
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.end > clock);
        self.counters.evicted += (before - self.entries.len()) as u64;
        self.earliest_end = self
            .entries
            .values()
            .map(|e| e.end)
            .min()
            .unwrap_or(u64::MAX);
    }

    /// Binds a new alert's entry to the key its stamped `alert.raise`
    /// event got. Returns the update to apply after storing the alert when
    /// repeats merged before the bind; `None` when there were none, or
    /// when the entry is gone or was replaced (nothing to do then).
    pub fn bind(&mut self, ticket: Ticket, alert: EventKey) -> Option<AlertUpdate> {
        let entry = self.entries.get_mut(&ticket.key)?;
        if entry.incarnation != ticket.incarnation || entry.alert.is_some() {
            return None;
        }
        entry.alert = Some(alert);
        (entry.count > NonZeroU32::MIN).then(|| entry.update(alert))
    }

    /// Drops a new alert's entry whose `alert.raise` event was never
    /// emitted (for example the stamper ran out of ids). Repeats merged
    /// into it are lost with it; the next match raises a new alert.
    pub fn abandon(&mut self, ticket: Ticket) {
        let unbound = self
            .entries
            .get(&ticket.key)
            .is_some_and(|e| e.incarnation == ticket.incarnation && e.alert.is_none());
        if unbound {
            self.entries.remove(&ticket.key);
        }
    }

    /// Drops the entry bound to `alert`, after the store failed to store it
    /// or answered that it does not have it: the next match raises a full
    /// new alert instead of updating one that does not exist.
    pub fn forget(&mut self, alert: EventKey) {
        self.entries.retain(|_, entry| entry.alert != Some(alert));
    }

    /// Sets every entry's count (tests of saturation).
    #[cfg(test)]
    pub(super) fn set_counts(&mut self, count: NonZeroU32) {
        for entry in self.entries.values_mut() {
            entry.count = count;
        }
    }

    /// The counters so far.
    pub const fn counters(&self) -> DedupeCounters {
        self.counters
    }

    /// Entries held now.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
