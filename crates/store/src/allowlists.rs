//! Allowlist entries and their audit trail (docs/architecture/ALLOWLISTS.md
//! section 8).
//!
//! The store checks what it can without knowing rules or alerts: the scope
//! name, the byte bounds, the reason, the expiry, the count and duplicates.
//! The full validation of a value is the engine's (`allowlist::Entry`); the
//! agent runs it before [`Store::add_allowlist_entry`] and again when it
//! builds the engine's set from [`Store::list_allowlist_entries`], so a row
//! the engine refuses never matches.

use rusqlite::{OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use syte_common::{NameText, Text, User, WallTime};

use crate::sql::{u64_from_sql, u64_to_sql};
use crate::{Error, Result, Store};

/// Most entries the store holds.
pub const ALLOWLIST_ENTRIES_MAX: usize = 4096;

/// Most rows returned by [`Store::list_allowlist_page`].
pub const ALLOWLIST_PAGE_MAX: usize = 64;

/// Longest value, in bytes: a lineage of 4 paths of 4096 bytes and 3
/// separators.
pub const ALLOWLIST_VALUE_MAX_BYTES: usize = 16_387;

/// Longest rule id an entry is narrowed to, in bytes.
pub const ALLOWLIST_RULE_MAX_BYTES: usize = 256;

/// Longest reason, in bytes.
pub const ALLOWLIST_REASON_MAX_BYTES: usize = 512;

/// The scope names (ALLOWLISTS.md section 3).
pub const ALLOWLIST_SCOPES: [&str; 5] = ["path", "hash", "lineage", "user", "rule"];

/// A stored entry's id: assigned when the entry is added, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AllowlistId(u64);

impl AllowlistId {
    /// Wraps an id, for example one a client sent back.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The id.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// As bound to SQL; a value above `i64::MAX` names no stored entry and
    /// becomes `-1`, which names none either.
    fn to_sql(self) -> i64 {
        i64::try_from(self.0).unwrap_or(-1)
    }
}

/// An entry to add. Bytes are as ALLOWLISTS.md section 3 encodes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewAllowlistEntry<'a> {
    /// One of [`ALLOWLIST_SCOPES`].
    pub scope: &'a str,
    /// The value, 1 to [`ALLOWLIST_VALUE_MAX_BYTES`] bytes.
    pub value: &'a [u8],
    /// The one rule it applies to, 1 to [`ALLOWLIST_RULE_MAX_BYTES`]
    /// bytes; not for scope `rule`.
    pub rule: Option<&'a [u8]>,
    /// When it stops matching; after the time it is added.
    pub expires: Option<WallTime>,
    /// Why, 1 to [`ALLOWLIST_REASON_MAX_BYTES`] bytes, no control
    /// character.
    pub reason: &'a str,
}

/// An entry as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAllowlistEntry {
    /// Its id.
    pub id: AllowlistId,
    /// Its scope name.
    pub scope: String,
    /// Its value bytes.
    pub value: Vec<u8>,
    /// The rule it is narrowed to.
    pub rule: Option<Vec<u8>>,
    /// When it stops matching.
    pub expires: Option<WallTime>,
    /// When it was added.
    pub added: WallTime,
    /// Who added it.
    pub added_by: User,
    /// Why.
    pub reason: String,
}

const LIST: &str = "SELECT id, scope, value, rule_id, expires_ns, added_ns, added_by, reason \
     FROM allowlists ORDER BY id LIMIT ?1";

// Bound even damaged columns before copying them. An oversized rule must
// fail the page, not turn into NULL (an unrestricted entry). A serialized
// User fits in 2 KiB even with six-byte JSON escapes for every name byte.
const PAGE: &str = "SELECT id, CASE WHEN octet_length(scope) <= 7 THEN scope END, \
     CASE WHEN octet_length(value) <= 16387 THEN value END, \
     CASE WHEN octet_length(rule_id) > 256 THEN x'' ELSE rule_id END, \
     expires_ns, added_ns, CASE WHEN octet_length(added_by) <= 2048 THEN added_by END, \
     CASE WHEN octet_length(reason) <= 512 THEN reason END \
     FROM allowlists WHERE id <= ?1 ORDER BY id DESC LIMIT ?2";

const GET: &str = "SELECT id, scope, value, rule_id, expires_ns, added_ns, added_by, reason \
     FROM allowlists WHERE id = ?1";

const EXPIRED: &str = "SELECT id, scope, value, rule_id, expires_ns, added_ns, added_by, reason \
     FROM allowlists WHERE expires_ns IS NOT NULL AND expires_ns <= ?1 ORDER BY id";

const FIND: &str =
    "SELECT id FROM allowlists WHERE scope = ?1 AND value = ?2 AND rule_id IS ?3 LIMIT 1";

const COUNT: &str = "SELECT count(*) FROM allowlists";

const INSERT: &str = "INSERT INTO allowlists (scope, value, rule_id, expires_ns, added_ns, \
     added_by, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";

const DELETE: &str = "DELETE FROM allowlists WHERE id = ?1";

const AUDIT: &str = "INSERT INTO action_audit (at_ns, action, actor_kind, actor_user, target, \
     outcome, dry_run) VALUES (?1, ?2, ?3, ?4, ?5, 'ok', 0)";

/// The columns of an entry row before decoding.
struct EntryRow {
    id: i64,
    scope: String,
    value: Vec<u8>,
    rule: Option<Vec<u8>>,
    expires: Option<i64>,
    added: i64,
    added_by: String,
    reason: String,
}

impl EntryRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            scope: row.get(1)?,
            value: row.get(2)?,
            rule: row.get(3)?,
            expires: row.get(4)?,
            added: row.get(5)?,
            added_by: row.get(6)?,
            reason: row.get(7)?,
        })
    }

    fn decode(self) -> Result<StoredAllowlistEntry> {
        Ok(StoredAllowlistEntry {
            id: AllowlistId(u64::try_from(self.id).map_err(|_| Error::Malformed("allowlists.id"))?),
            scope: self.scope,
            value: self.value,
            rule: self.rule,
            expires: self
                .expires
                .map(|ns| WallTime::from_unix_nanos(u64_from_sql(ns))),
            added: WallTime::from_unix_nanos(u64_from_sql(self.added)),
            added_by: serde_json::from_str(&self.added_by)
                .map_err(|_| Error::Malformed("allowlists.added_by"))?,
            reason: self.reason,
        })
    }
}

/// The checks the store makes on a new entry added at `at`; the error
/// names the field.
fn check(entry: &NewAllowlistEntry<'_>, at: WallTime) -> Result<()> {
    let invalid = Error::InvalidAllowlistEntry;
    if !ALLOWLIST_SCOPES.contains(&entry.scope) {
        return Err(invalid("scope"));
    }
    if !(1..=ALLOWLIST_VALUE_MAX_BYTES).contains(&entry.value.len()) {
        return Err(invalid("value"));
    }
    if let Some(rule) = entry.rule
        && (entry.scope == "rule" || !(1..=ALLOWLIST_RULE_MAX_BYTES).contains(&rule.len()))
    {
        return Err(invalid("rule"));
    }
    let reason = entry.reason;
    if !(1..=ALLOWLIST_REASON_MAX_BYTES).contains(&reason.len())
        || reason.chars().any(char::is_control)
    {
        return Err(invalid("reason"));
    }
    if entry.expires.is_some_and(|expires| expires <= at) {
        return Err(invalid("expires"));
    }
    Ok(())
}

/// The audit `target` of an entry: the whole entry as JSON, so the record
/// outlives the row. Fields not set are omitted; times are decimal strings.
fn target(entry: &StoredAllowlistEntry) -> Result<String> {
    let mut value = json!({
        "id": entry.id.get().to_string(),
        "scope": entry.scope,
        "value": Text::<ALLOWLIST_VALUE_MAX_BYTES>::from_bytes(&entry.value),
        "rule": entry.rule.as_deref().map(NameText::from_bytes),
        "expires": entry.expires.map(|at| at.as_unix_nanos().to_string()),
        "reason": entry.reason,
        "added_by": entry.added_by,
        "added": entry.added.as_unix_nanos().to_string(),
    });
    if let Value::Object(fields) = &mut value {
        fields.retain(|_, field| !field.is_null());
    }
    // Keys sorted at every level, as stored records have them, also when
    // serde_json's `preserve_order` feature is on in the build.
    value.sort_all_objects();
    serde_json::to_string(&value).map_err(|_| Error::Encode)
}

/// Writes one audit record of an allowlist change.
fn audit(
    tx: &Transaction<'_>,
    at: WallTime,
    action: &str,
    by: Option<&str>,
    entry: &StoredAllowlistEntry,
) -> Result<()> {
    let actor = if by.is_some() { "operator" } else { "agent" };
    tx.prepare_cached(AUDIT)?.execute(params![
        u64_to_sql(at.as_unix_nanos()),
        action,
        actor,
        by,
        target(entry)?,
    ])?;
    Ok(())
}

impl Store {
    /// Adds an entry by `by` at `at` and writes an `allowlist.add` record to
    /// the action audit, in one transaction.
    ///
    /// Refused with nothing written: a field out of bounds
    /// ([`Error::InvalidAllowlistEntry`], naming it), an `expires` not
    /// after `at`, an entry with the same scope, value and rule
    /// ([`Error::DuplicateAllowlistEntry`], naming it), and a store that
    /// holds [`ALLOWLIST_ENTRIES_MAX`] entries ([`Error::AllowlistFull`]).
    pub fn add_allowlist_entry(
        &mut self,
        entry: &NewAllowlistEntry<'_>,
        by: &User,
        at: WallTime,
    ) -> Result<AllowlistId> {
        check(entry, at)?;
        let by_json = serde_json::to_string(by).map_err(|_| Error::Encode)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<i64> = tx
            .prepare_cached(FIND)?
            .query_row(params![entry.scope, entry.value, entry.rule], |row| {
                row.get(0)
            })
            .optional()?;
        if let Some(id) = existing {
            let id = u64::try_from(id).map_err(|_| Error::Malformed("allowlists.id"))?;
            return Err(Error::DuplicateAllowlistEntry(AllowlistId(id)));
        }
        let count: i64 = tx.prepare_cached(COUNT)?.query_row([], |row| row.get(0))?;
        if usize::try_from(count).map_or(true, |count| count >= ALLOWLIST_ENTRIES_MAX) {
            return Err(Error::AllowlistFull);
        }
        tx.prepare_cached(INSERT)?.execute(params![
            entry.scope,
            entry.value,
            entry.rule,
            entry.expires.map(|at| u64_to_sql(at.as_unix_nanos())),
            u64_to_sql(at.as_unix_nanos()),
            by_json,
            entry.reason,
        ])?;
        let id = u64::try_from(tx.last_insert_rowid())
            .map(AllowlistId)
            .map_err(|_| Error::Malformed("allowlists.id"))?;
        let stored = StoredAllowlistEntry {
            id,
            scope: entry.scope.to_owned(),
            value: entry.value.to_vec(),
            rule: entry.rule.map(<[u8]>::to_vec),
            expires: entry.expires,
            added: at,
            added_by: by.clone(),
            reason: entry.reason.to_owned(),
        };
        audit(&tx, at, "allowlist.add", Some(&by_json), &stored)?;
        tx.commit()?;
        Ok(id)
    }

    /// Every entry, expired or not, by id; at most
    /// [`ALLOWLIST_ENTRIES_MAX`] (a file with more was changed outside the
    /// store, and fewer entries only exempt less).
    pub fn list_allowlist_entries(&self) -> Result<Vec<StoredAllowlistEntry>> {
        let limit = i64::try_from(ALLOWLIST_ENTRIES_MAX).map_err(|_| Error::Encode)?;
        let mut stmt = self.conn.prepare_cached(LIST)?;
        let rows = stmt.query_map([limit], EntryRow::read)?;
        rows.map(|row| row?.decode()).collect()
    }

    /// Newest stored entries first, strictly before `before` (or from the
    /// newest for `None`), up to `limit` capped at [`ALLOWLIST_PAGE_MAX`].
    /// Like [`Self::list_allowlist_entries`], includes rows awaiting expiry.
    pub fn list_allowlist_page(
        &self,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<StoredAllowlistEntry>> {
        let last = before.unwrap_or(u64::MAX).saturating_sub(1);
        let last = i64::try_from(last).unwrap_or(i64::MAX);
        let limit = i64::try_from(limit.min(ALLOWLIST_PAGE_MAX)).map_err(|_| Error::Encode)?;
        let mut stmt = self.conn.prepare_cached(PAGE)?;
        let rows = stmt.query_map([last, limit], EntryRow::read)?;
        rows.map(|row| {
            let entry = row?.decode()?;
            if entry.id.get() == 0 {
                return Err(Error::Malformed("allowlists.id"));
            }
            let fields = NewAllowlistEntry {
                scope: &entry.scope,
                value: &entry.value,
                rule: entry.rule.as_deref(),
                expires: entry.expires,
                reason: &entry.reason,
            };
            check(&fields, entry.added).map_err(|_| Error::Malformed("allowlists"))?;
            Ok(entry)
        })
        .collect()
    }

    /// Removes an entry, by `by` at `at`, and writes an `allowlist.remove`
    /// record with the whole entry to the action audit, in one transaction.
    /// Returns the removed entry; `None`, writing nothing, if no entry has
    /// this id.
    pub fn remove_allowlist_entry(
        &mut self,
        id: AllowlistId,
        by: &User,
        at: WallTime,
    ) -> Result<Option<StoredAllowlistEntry>> {
        let by = serde_json::to_string(by).map_err(|_| Error::Encode)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .prepare_cached(GET)?
            .query_row([id.to_sql()], EntryRow::read)
            .optional()?;
        let Some(row) = row else {
            return Ok(None);
        };
        let entry = row.decode()?;
        tx.prepare_cached(DELETE)?.execute([id.to_sql()])?;
        audit(&tx, at, "allowlist.remove", Some(&by), &entry)?;
        tx.commit()?;
        Ok(Some(entry))
    }

    /// Removes every entry whose expiry is at or before `now` and writes an
    /// `allowlist.expire` record (actor `agent`) for each, in one
    /// transaction. Returns their ids, ascending.
    pub fn expire_allowlist_entries(&mut self, now: WallTime) -> Result<Vec<AllowlistId>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expired = tx
            .prepare_cached(EXPIRED)?
            .query_map([u64_to_sql(now.as_unix_nanos())], EntryRow::read)?
            .map(|row| row?.decode())
            .collect::<Result<Vec<_>>>()?;
        for entry in &expired {
            tx.prepare_cached(DELETE)?.execute([entry.id.to_sql()])?;
            audit(&tx, now, "allowlist.expire", None, entry)?;
        }
        tx.commit()?;
        Ok(expired.into_iter().map(|entry| entry.id).collect())
    }
}
