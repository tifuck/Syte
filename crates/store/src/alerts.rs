//! Alerts with the events they cite.

use std::num::NonZeroU32;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use syte_common::{Alert, Event, EventKey, EventPayload, Severity, User, WallTime};

use crate::sql::{confidence_rank, severity_rank, u64_from_sql, u64_to_sql};
use crate::{Error, Result, Store};

/// Most alerts one [`Store::list_alerts`] call returns.
pub const ALERT_PAGE_MAX: usize = 500;

/// The position of an alert in store order: assigned when the alert is
/// stored, larger for later alerts, never reused (also after alerts are
/// deleted). Use it as the cursor for paging and for catching up.
///
/// Store order is the order alerts were stored, not their timestamps: the
/// wall clock can jump and alerts from different boots have no common
/// clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlertSeq(u64);

impl AlertSeq {
    /// Wraps a sequence number, for example one a client sent back.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The sequence number.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// As bound to SQL. Store-assigned values fit in `i64`; a larger value
    /// from a client becomes `i64::MAX`, which is above every stored seq.
    fn to_sql(self) -> i64 {
        i64::try_from(self.0).unwrap_or(i64::MAX)
    }
}

/// The position of an alert's latest change: every write to an alert
/// (stored, updated by dedupe, acknowledged) takes the next value of one
/// counter, larger than every value before it, never reused (also after
/// alerts are deleted or the store is reopened). Use it as the cursor for
/// catching up with [`Store::list_alert_changes`]: an alert that changed
/// after the cursor is listed again, once, with its current state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChangeSeq(u64);

impl ChangeSeq {
    /// Wraps a change position, for example one a client sent back.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The change position.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// As bound to SQL; as for [`AlertSeq`], a value above `i64::MAX`
    /// becomes `i64::MAX`.
    pub(crate) fn to_sql(self) -> i64 {
        i64::try_from(self.0).unwrap_or(i64::MAX)
    }
}

/// What [`Store::update_alert`] changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AlertChange {
    /// The alert's new change position.
    pub changed: ChangeSeq,
    /// Whether the alert was acknowledged and is open again: a repeat after
    /// an acknowledgement is new activity.
    pub reopened: bool,
}

/// Most audit records one [`Store::alert_history`] call returns.
pub const ALERT_AUDIT_MAX: usize = 64;

/// What [`Store::list_alert_change_page`] lists: alerts whose latest change
/// is after `after`, oldest change first, optionally of one
/// acknowledgement state only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertChangeQuery {
    /// Only alerts whose latest change is after this one; all without it.
    pub after: Option<ChangeSeq>,
    /// Only acknowledged (`Some(true)`) or unacknowledged (`Some(false)`,
    /// reopened ones included) alerts, by their state when the page is
    /// read; `None` for both.
    pub acknowledged: Option<bool>,
    /// Most alerts to return; values above [`ALERT_PAGE_MAX`] are lowered to
    /// it.
    pub limit: usize,
}

impl Default for AlertChangeQuery {
    /// Every alert from the oldest change on, a page of [`ALERT_PAGE_MAX`].
    fn default() -> Self {
        Self {
            after: None,
            acknowledged: None,
            limit: ALERT_PAGE_MAX,
        }
    }
}

/// One page of [`Store::list_alert_change_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertChangePage {
    /// The alerts that match, oldest change first.
    pub alerts: Vec<ListedAlert>,
    /// Where the next page starts: pass it as `after`. It moves past the
    /// alerts the filter left out, so paging until a page is empty misses
    /// no alert that matches; it never falls below the query's `after`.
    pub next: ChangeSeq,
}

/// A stored alert with its current reopened state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedAlert {
    /// The alert.
    pub alert: StoredAlert,
    /// Unacknowledged after a repeat reached it while acknowledged: the
    /// alert has an `alert.reopen` audit record and no acknowledgement
    /// since. Never true while acknowledged.
    pub reopened: bool,
}

/// One acknowledgement or reopen record of an alert from the action audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertAuditRecord {
    /// Its position in the action audit: larger for later records.
    pub seq: u64,
    /// When (wall clock). Not ordered: the clock can jump, and a reopen
    /// carries the repeat's last seen time, which can be earlier than the
    /// acknowledgement before it. Order records by `seq`.
    pub at: WallTime,
    /// What: `alert.acknowledge` or `alert.reopen`.
    pub action: String,
    /// Who: `operator` or `agent`.
    pub actor_kind: String,
    /// The operator, for operator records.
    pub actor_user: Option<User>,
}

/// What [`Store::alert_history`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertHistory {
    /// As [`ListedAlert::reopened`], from the whole audit, not from
    /// `records`.
    pub reopened: bool,
    /// The latest records, oldest first by `seq` (audit order, not `at`).
    pub records: Vec<AlertAuditRecord>,
    /// Older records exist that `records` leaves out.
    pub truncated: bool,
}

/// What [`Store::list_alerts`] returns: alerts newest first (highest
/// [`AlertSeq`] first), at most `limit` of them.
///
/// To page backwards, pass the smallest seq of the last page as `before`.
/// To catch up after a disconnect, pass the largest seq already seen as
/// `after` and page with `before` until a page is empty. That finds new
/// alerts only; [`Store::list_alert_changes`] also finds older alerts
/// whose count grew or that were acknowledged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertQuery {
    /// Only alerts with a seq above this one.
    pub after: Option<AlertSeq>,
    /// Only alerts with a seq below this one.
    pub before: Option<AlertSeq>,
    /// Only acknowledged (`Some(true)`) or unacknowledged (`Some(false)`)
    /// alerts; `None` for both.
    pub acknowledged: Option<bool>,
    /// Only alerts of at least this severity.
    pub min_severity: Option<Severity>,
    /// Most alerts to return; values above [`ALERT_PAGE_MAX`] are lowered to
    /// it.
    pub limit: usize,
}

impl Default for AlertQuery {
    /// Every alert, a page of [`ALERT_PAGE_MAX`].
    fn default() -> Self {
        Self {
            after: None,
            before: None,
            acknowledged: None,
            min_severity: None,
            limit: ALERT_PAGE_MAX,
        }
    }
}

/// An alert as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAlert {
    /// Its position in store order.
    pub seq: AlertSeq,
    /// The position of its latest change.
    pub changed: ChangeSeq,
    /// The `alert.raise` event, exactly as stored. Its key identifies the
    /// alert.
    pub event: Event,
    /// When the alert first matched (wall clock): the evidence's
    /// `first_seen`, else the event's `ts_wall`.
    pub first_seen: WallTime,
    /// When the alert last matched (wall clock): the evidence's
    /// `last_seen`, else the event's `ts_wall`; [`Store::update_alert`]
    /// moves it.
    pub last_seen: WallTime,
    /// Who acknowledged the alert and when; `None` while unacknowledged.
    pub acknowledged: Option<Acknowledgement>,
}

impl StoredAlert {
    /// The alert payload. Always `Some` for alerts the store returns: it
    /// stores and returns only `alert.raise` events.
    pub fn alert(&self) -> Option<&Alert> {
        self.event.alert()
    }
}

/// Who acknowledged an alert and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acknowledgement {
    /// When (wall clock).
    pub at: WallTime,
    /// The operator.
    pub by: User,
}

/// What [`Store::acknowledge_alert_if`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionalAck {
    /// Acknowledged the reviewed revision and recorded it in the audit.
    Acknowledged,
    /// The alert changed or was already acknowledged. Nothing to publish.
    Stale,
}

/// One alert with the events it cites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertDetail {
    /// The alert.
    pub alert: StoredAlert,
    /// The cited events the store holds, in the order the alert's evidence
    /// lists them. Cited events the caller did not pass to
    /// [`Store::store_alert`] (for example ones that had left the in-memory
    /// window) are missing here; their keys stay in the evidence.
    pub events: Vec<Event>,
}

const ALERT_EXISTS: &str = "SELECT seq FROM alerts WHERE boot_id = ?1 AND event_id = ?2";

const INSERT_ALERT: &str = "INSERT INTO alerts (boot_id, event_id, rule_id, title, category, \
     severity, confidence, count, pid, proc_start_ns, first_seen_ns, last_seen_ns, event, \
     changed_seq) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)";

const INSERT_EVENT: &str = "INSERT INTO events (boot_id, event_id, kind, ts_mono_ns, \
     ts_wall_ns, pid, proc_start_ns, event) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
     ON CONFLICT (boot_id, event_id) DO NOTHING";

const INSERT_LINK: &str =
    "INSERT INTO alert_events (alert_seq, boot_id, event_id, position) VALUES (?1, ?2, ?3, ?4)";

const LIST_ALERTS: &str = "SELECT seq, event, first_seen_ns, last_seen_ns, acked_at_ns, \
     acked_by, changed_seq FROM alerts WHERE seq > ?1 AND seq < ?2 \
     AND (?3 IS NULL OR (acked_at_ns IS NOT NULL) = ?3) AND severity >= ?4 \
     ORDER BY seq DESC LIMIT ?5";

const LIST_CHANGES: &str = "SELECT seq, event, first_seen_ns, last_seen_ns, acked_at_ns, \
     acked_by, changed_seq, acked_at_ns IS NULL AND EXISTS (SELECT 1 FROM action_audit AS a \
     WHERE a.alert_boot_id = alerts.boot_id AND a.alert_event_id = alerts.event_id \
     AND a.action = 'alert.reopen') FROM alerts WHERE changed_seq > ?1 \
     ORDER BY changed_seq LIMIT ?2";

/// [`LIST_CHANGES`] of one acknowledgement state. The filter expression is
/// the one of index `alerts_by_ack_change` (migration 5), so the page is
/// read from that index in change order and stops at the limit.
const LIST_CHANGES_BY_ACK: &str = "SELECT seq, event, first_seen_ns, last_seen_ns, \
     acked_at_ns, acked_by, changed_seq, acked_at_ns IS NULL AND EXISTS (SELECT 1 \
     FROM action_audit AS a WHERE a.alert_boot_id = alerts.boot_id \
     AND a.alert_event_id = alerts.event_id AND a.action = 'alert.reopen') FROM alerts \
     WHERE (acked_at_ns IS NOT NULL) = ?2 AND changed_seq > ?1 \
     ORDER BY changed_seq LIMIT ?3";

const LAST_CHANGE: &str = "SELECT last_seq FROM alert_change_counter WHERE id = 1";

const GET_REOPENED: &str = "SELECT acked_at_ns IS NULL AND EXISTS (SELECT 1 FROM action_audit \
     AS a WHERE a.alert_boot_id = alerts.boot_id AND a.alert_event_id = alerts.event_id \
     AND a.action = 'alert.reopen') FROM alerts WHERE boot_id = ?1 AND event_id = ?2";

const GET_HISTORY: &str = "SELECT seq, at_ns, action, actor_kind, actor_user FROM action_audit \
     WHERE alert_boot_id = ?1 AND alert_event_id = ?2 \
     AND action IN ('alert.acknowledge', 'alert.reopen') ORDER BY seq DESC LIMIT ?3";

const GET_ALERT: &str = "SELECT seq, event, first_seen_ns, last_seen_ns, acked_at_ns, \
     acked_by, changed_seq FROM alerts WHERE boot_id = ?1 AND event_id = ?2";

const NEXT_CHANGE: &str =
    "UPDATE alert_change_counter SET last_seq = last_seq + 1 WHERE id = 1 RETURNING last_seq";

const GET_FOR_UPDATE: &str = "SELECT count, first_seen_ns, acked_at_ns, event FROM alerts \
     WHERE boot_id = ?1 AND event_id = ?2";

const UPDATE_ALERT: &str = "UPDATE alerts SET count = ?3, last_seen_ns = ?4, event = ?5, \
     changed_seq = ?6, acked_at_ns = NULL, acked_by = NULL \
     WHERE boot_id = ?1 AND event_id = ?2";

const AUDIT_REOPEN: &str = "INSERT INTO action_audit (at_ns, action, alert_boot_id, \
     alert_event_id, actor_kind, outcome, dry_run) \
     VALUES (?1, 'alert.reopen', ?2, ?3, 'agent', 'ok', 0)";

const GET_EVENTS: &str = "SELECT e.event FROM alert_events AS l JOIN events AS e \
     ON e.boot_id = l.boot_id AND e.event_id = l.event_id \
     WHERE l.alert_seq = ?1 ORDER BY l.position";

const GET_FOR_ACK: &str = "SELECT changed_seq, acked_at_ns IS NULL FROM alerts \
     WHERE boot_id = ?1 AND event_id = ?2";

const ACKNOWLEDGE: &str = "UPDATE alerts SET acked_at_ns = ?3, acked_by = ?4, changed_seq = ?5 \
     WHERE boot_id = ?1 AND event_id = ?2 AND acked_at_ns IS NULL";

const AUDIT_ACKNOWLEDGE: &str = "INSERT INTO action_audit (at_ns, action, alert_boot_id, \
     alert_event_id, actor_kind, actor_user, outcome, dry_run) \
     VALUES (?1, 'alert.acknowledge', ?2, ?3, 'operator', ?4, 'ok', 0)";

/// The columns of an alert row before decoding.
struct AlertRow {
    seq: i64,
    event: String,
    first_seen: i64,
    last_seen: i64,
    acked_at: Option<i64>,
    acked_by: Option<String>,
    changed: i64,
}

impl AlertRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            seq: row.get(0)?,
            event: row.get(1)?,
            first_seen: row.get(2)?,
            last_seen: row.get(3)?,
            acked_at: row.get(4)?,
            acked_by: row.get(5)?,
            changed: row.get(6)?,
        })
    }

    fn decode(self) -> Result<StoredAlert> {
        let event = decode_event(&self.event, "alerts.event")?;
        if event.alert().is_none() {
            return Err(Error::Malformed("alerts.event"));
        }
        let acknowledged = match (self.acked_at, self.acked_by) {
            (Some(at), Some(by)) => Some(Acknowledgement {
                at: WallTime::from_unix_nanos(u64_from_sql(at)),
                by: serde_json::from_str(&by).map_err(|_| Error::Malformed("alerts.acked_by"))?,
            }),
            (None, None) => None,
            _ => return Err(Error::Malformed("alerts.acked_by")),
        };
        Ok(StoredAlert {
            seq: AlertSeq(u64::try_from(self.seq).map_err(|_| Error::Malformed("alerts.seq"))?),
            changed: ChangeSeq(
                u64::try_from(self.changed).map_err(|_| Error::Malformed("alerts.changed_seq"))?,
            ),
            event,
            first_seen: WallTime::from_unix_nanos(u64_from_sql(self.first_seen)),
            last_seen: WallTime::from_unix_nanos(u64_from_sql(self.last_seen)),
            acknowledged,
        })
    }
}

/// A row of [`LIST_CHANGES`] or [`LIST_CHANGES_BY_ACK`]: the alert and
/// its reopened state.
fn read_listed(row: &Row<'_>) -> rusqlite::Result<(AlertRow, bool)> {
    Ok((AlertRow::read(row)?, row.get(7)?))
}

fn decode_event(json: &str, column: &'static str) -> Result<Event> {
    serde_json::from_str(json).map_err(|_| Error::Malformed(column))
}

fn encode_event(event: &Event) -> Result<String> {
    serde_json::to_string(event).map_err(|_| Error::Encode)
}

/// The process key columns of an event: pid and biased start time.
fn process_columns(event: &Event) -> (Option<i64>, Option<i64>) {
    match &event.proc {
        Some(proc) => (
            Some(i64::from(proc.key.pid())),
            Some(u64_to_sql(proc.key.start_ns())),
        ),
        None => (None, None),
    }
}

/// Takes the next change position, inside the caller's transaction: a
/// rolled back write does not use it up.
pub(crate) fn next_change(tx: &Transaction<'_>) -> Result<i64> {
    Ok(tx
        .prepare_cached(NEXT_CHANGE)?
        .query_row([], |row| row.get(0))?)
}

pub(crate) fn alert_seq(tx: &Transaction<'_>, key: EventKey) -> Result<Option<i64>> {
    Ok(tx
        .prepare_cached(ALERT_EXISTS)?
        .query_row(
            params![&key.boot_id.as_bytes()[..], u64_to_sql(key.event_id.get())],
            |row| row.get(0),
        )
        .optional()?)
}

/// Leave room for two in-place retries to start within the agent's one
/// second window. Only acquiring the insert/update lock gets a short wait.
/// Restore the normal timeout even on BUSY, before any changes can commit.
fn begin_alert_write(conn: &mut Connection) -> Result<Transaction<'_>> {
    conn.busy_timeout(Duration::from_millis(200))?;
    // Keep the exclusive borrow at this boundary, but allow the timeout
    // to be reset through the same connection on both success and failure.
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate);
    conn.busy_timeout(crate::open::BUSY_TIMEOUT)?;
    Ok(tx?)
}

impl Store {
    /// Stores an alert and the cited events the caller still holds, in one
    /// transaction: all of it or nothing.
    ///
    /// `alert` must be an `alert.raise` event; its key identifies the alert.
    /// Each of `events` must be cited in the alert's evidence
    /// ([`Error::EventNotCited`] otherwise); passing the same event twice is
    /// an error. An event already stored for another alert is stored once
    /// and linked to both; the first stored copy is kept.
    ///
    /// A second call with the key of a stored alert fails with
    /// [`Error::DuplicateAlert`] and changes nothing, so a retried call
    /// cannot store an alert twice. Dedupe raises the count of an existing
    /// alert through [`update_alert`](Store::update_alert), not through
    /// this call.
    ///
    /// First and last seen are the evidence's `first_seen` and
    /// `last_seen`, each the event's `ts_wall` when absent. The alert
    /// takes the next change position.
    pub fn store_alert(&mut self, alert: &Event, events: &[Event]) -> Result<AlertSeq> {
        self.store_alert_bounded(alert, events, u64::MAX)
    }

    /// [`Store::store_alert`] with a ceiling on live database pages, in
    /// bytes, including [`crate::ACK_HEADROOM_BYTES`] for acknowledgements.
    /// Checks the complete insert, including links and indices, under the
    /// write lock. Only if needed, tries to reclaim space from the oldest
    /// acknowledged alerts (at most eight, 32 links, 1 MiB of payload,
    /// 25 ms cooperative time budget). [`Error::Capacity`] rolls back
    /// all removals and both sequence numbers with the failed insert.
    /// A slice larger than the evidence list can represent is [`Error::Encode`].
    pub fn store_alert_bounded(
        &mut self,
        alert: &Event,
        events: &[Event],
        max_bytes: u64,
    ) -> Result<AlertSeq> {
        let Some(payload) = alert.alert() else {
            return Err(Error::NotAnAlert);
        };
        if events.len() > syte_common::limits::ALERT_EVENTS_MAX {
            return Err(Error::Encode);
        }
        let key = alert.key();
        let cited = payload.evidence.events.items();
        let mut rows = Vec::with_capacity(events.len());
        for event in events {
            let event_key = event.key();
            let position = cited
                .iter()
                .position(|cited| *cited == event_key)
                .ok_or(Error::EventNotCited(event_key))?;
            let position = i64::try_from(position).map_err(|_| Error::Encode)?;
            rows.push((event, event_key, position, encode_event(event)?));
        }
        let alert_json = encode_event(alert)?;
        let (pid, start) = process_columns(alert);
        let evidence = &payload.evidence;
        let first_seen = u64_to_sql(evidence.first_seen.unwrap_or(alert.ts_wall).as_unix_nanos());
        let last_seen = u64_to_sql(evidence.last_seen.unwrap_or(alert.ts_wall).as_unix_nanos());

        let tx = begin_alert_write(&mut self.conn)?;
        if alert_seq(&tx, key)?.is_some() {
            return Err(Error::DuplicateAlert(key));
        }
        let changed = next_change(&tx)?;
        tx.prepare_cached(INSERT_ALERT)?.execute(params![
            &key.boot_id.as_bytes()[..],
            u64_to_sql(key.event_id.get()),
            payload.rule_id.as_bytes(),
            payload.title.as_bytes(),
            payload.category.as_str(),
            severity_rank(payload.severity),
            confidence_rank(payload.confidence),
            i64::from(payload.count.get()),
            pid,
            start,
            first_seen,
            last_seen,
            alert_json,
            changed,
        ])?;
        let seq = tx.last_insert_rowid();
        for (event, event_key, position, json) in rows {
            let (pid, start) = process_columns(event);
            let boot = &event_key.boot_id.as_bytes()[..];
            let id = u64_to_sql(event_key.event_id.get());
            tx.prepare_cached(INSERT_EVENT)?.execute(params![
                boot,
                id,
                event.kind().as_str(),
                u64_to_sql(event.ts_mono_ns.as_nanos()),
                u64_to_sql(event.ts_wall.as_unix_nanos()),
                pid,
                start,
                json,
            ])?;
            tx.prepare_cached(INSERT_LINK)?
                .execute(params![seq, boot, id, position])?;
        }
        self.pruning.commit_alert(tx, changed, max_bytes)?;
        u64::try_from(seq)
            .map(AlertSeq)
            .map_err(|_| Error::Malformed("alerts.seq"))
    }

    /// Lists alerts newest first, filtered and paged by `query`.
    pub fn list_alerts(&self, query: &AlertQuery) -> Result<Vec<StoredAlert>> {
        let limit = query.limit.min(ALERT_PAGE_MAX);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit).map_err(|_| Error::Encode)?;
        let mut stmt = self.conn.prepare_cached(LIST_ALERTS)?;
        let rows = stmt.query_map(
            params![
                query.after.map_or(0, AlertSeq::to_sql),
                query.before.map_or(i64::MAX, AlertSeq::to_sql),
                query.acknowledged,
                query.min_severity.map_or(0, severity_rank),
                limit,
            ],
            AlertRow::read,
        )?;
        rows.map(|row| row?.decode()).collect()
    }

    /// Lists alerts whose latest change is after `after` (all alerts
    /// without it), oldest change first, at most `limit` (lowered to
    /// [`ALERT_PAGE_MAX`]).
    ///
    /// For clients catching up: pass the largest [`ChangeSeq`] already
    /// seen and page until a page is empty. An alert appears once, at its
    /// latest change, with its current count, last seen and
    /// acknowledgement; a client that has it already replaces its copy by
    /// alert key.
    pub fn list_alert_changes(
        &self,
        after: Option<ChangeSeq>,
        limit: usize,
    ) -> Result<Vec<StoredAlert>> {
        let page = self.list_alert_change_page(&AlertChangeQuery {
            after,
            acknowledged: None,
            limit,
        })?;
        Ok(page.alerts.into_iter().map(|listed| listed.alert).collect())
    }

    /// [`list_alert_changes`](Store::list_alert_changes) with an
    /// acknowledgement filter, each alert's reopened state and the position
    /// the next page starts from.
    ///
    /// The filter is applied before the limit: a page holds up to `limit`
    /// alerts that match. `next` is the last listed alert's position when
    /// the page is full, else the last position handed out when the page
    /// was read (alerts and incidents share the counter), never below
    /// `after`. The page and `next` come from one read transaction.
    pub fn list_alert_change_page(&self, query: &AlertChangeQuery) -> Result<AlertChangePage> {
        let after = query.after.unwrap_or(ChangeSeq(0));
        let limit = query.limit.min(ALERT_PAGE_MAX);
        if limit == 0 {
            return Ok(AlertChangePage {
                alerts: Vec::new(),
                next: after,
            });
        }
        let sql_limit = i64::try_from(limit).map_err(|_| Error::Encode)?;
        let from = query.after.map_or(i64::MIN, ChangeSeq::to_sql);
        let tx = self.conn.unchecked_transaction()?;
        let rows = match query.acknowledged {
            None => tx
                .prepare_cached(LIST_CHANGES)?
                .query_map(params![from, sql_limit], read_listed)?
                .collect::<rusqlite::Result<Vec<_>>>()?,
            Some(acknowledged) => tx
                .prepare_cached(LIST_CHANGES_BY_ACK)?
                .query_map(params![from, acknowledged, sql_limit], read_listed)?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        };
        let alerts = rows
            .into_iter()
            .map(|(row, reopened)| {
                Ok(ListedAlert {
                    alert: row.decode()?,
                    reopened,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let next = match alerts.last() {
            Some(last) if alerts.len() == limit => last.alert.changed,
            _ => {
                let last: i64 = tx
                    .prepare_cached(LAST_CHANGE)?
                    .query_row([], |row| row.get(0))?;
                let last = u64::try_from(last)
                    .map_err(|_| Error::Malformed("alert_change_counter.last_seq"))?;
                ChangeSeq(last).max(after)
            }
        };
        tx.commit()?;
        Ok(AlertChangePage { alerts, next })
    }

    /// The last change position handed out, to an alert or an incident
    /// (they share the counter); 0 before the first. One read of the
    /// counter row, no scan. Every later change takes a larger position,
    /// so a caller that owns the store and writes nothing in between can
    /// use it as the boundary between changes made before and after.
    pub fn last_change(&self) -> Result<ChangeSeq> {
        let last: i64 = self
            .conn
            .prepare_cached(LAST_CHANGE)?
            .query_row([], |row| row.get(0))?;
        let last =
            u64::try_from(last).map_err(|_| Error::Malformed("alert_change_counter.last_seq"))?;
        Ok(ChangeSeq(last))
    }

    /// The reopened state and the latest acknowledgement and reopen records
    /// of one alert, or `None` if no alert has this key.
    ///
    /// Records are those of this exact alert key, at most `limit` (lowered
    /// to [`ALERT_AUDIT_MAX`]), the latest ones, returned oldest first in
    /// audit order (not wall clock order). `truncated` says older records
    /// exist. `reopened` is read from the alert and its whole audit, so a
    /// short `limit` does not change it.
    pub fn alert_history(&self, key: EventKey, limit: usize) -> Result<Option<AlertHistory>> {
        let boot = &key.boot_id.as_bytes()[..];
        let id = u64_to_sql(key.event_id.get());
        let limit = limit.min(ALERT_AUDIT_MAX);
        let fetch = i64::try_from(limit + 1).map_err(|_| Error::Encode)?;
        let tx = self.conn.unchecked_transaction()?;
        let reopened: Option<bool> = tx
            .prepare_cached(GET_REOPENED)?
            .query_row(params![boot, id], |row| row.get(0))
            .optional()?;
        let Some(reopened) = reopened else {
            return Ok(None);
        };
        let mut records = tx
            .prepare_cached(GET_HISTORY)?
            .query_map(params![boot, id, fetch], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            })?
            .map(|row| {
                let (seq, at, action, actor_kind, actor_user) = row?;
                Ok(AlertAuditRecord {
                    seq: u64::try_from(seq).map_err(|_| Error::Malformed("action_audit.seq"))?,
                    at: WallTime::from_unix_nanos(u64_from_sql(at)),
                    action,
                    actor_kind,
                    actor_user: actor_user
                        .map(|user| serde_json::from_str::<User>(&user))
                        .transpose()
                        .map_err(|_| Error::Malformed("action_audit.actor_user"))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        tx.commit()?;
        let truncated = records.len() > limit;
        records.truncate(limit);
        records.reverse();
        Ok(Some(AlertHistory {
            reopened,
            records,
            truncated,
        }))
    }

    /// Records repeats of a stored alert (dedupe): sets its count and last
    /// seen in the stored event and in the columns, in one transaction, and
    /// gives it the next change position.
    ///
    /// Applied only if `count` is above the stored count; otherwise nothing
    /// changes and the result is `None`, so an update that is retried or
    /// arrives after a newer one is harmless. An acknowledged alert becomes
    /// unacknowledged again (a repeat after an acknowledgement is new
    /// activity) and an `alert.reopen` record by the agent at `last_seen`
    /// goes to the action audit; the acknowledgement stays in the audit.
    /// [`Error::NotFound`] if no alert has this key.
    pub fn update_alert(
        &mut self,
        key: EventKey,
        count: NonZeroU32,
        last_seen: WallTime,
    ) -> Result<Option<AlertChange>> {
        self.update_alert_bounded(key, count, last_seen, u64::MAX)
    }

    /// [`Store::update_alert`] with the same budget and bounded reclamation
    /// as [`Store::store_alert_bounded`]. A stale repeat is still
    /// a no-op. [`Error::Capacity`] rolls back the revision and any reopen
    /// audit record together, leaving the acknowledgement intact.
    pub fn update_alert_bounded(
        &mut self,
        key: EventKey,
        count: NonZeroU32,
        last_seen: WallTime,
        max_bytes: u64,
    ) -> Result<Option<AlertChange>> {
        let boot = &key.boot_id.as_bytes()[..];
        let id = u64_to_sql(key.event_id.get());
        let tx = begin_alert_write(&mut self.conn)?;
        let row: Option<(i64, i64, Option<i64>, String)> = tx
            .prepare_cached(GET_FOR_UPDATE)?
            .query_row(params![boot, id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .optional()?;
        let Some((stored, first_seen, acked_at, json)) = row else {
            return Err(Error::NotFound(key));
        };
        if i64::from(count.get()) <= stored {
            return Ok(None);
        }
        let mut event = decode_event(&json, "alerts.event")?;
        let EventPayload::AlertRaise(alert) = &mut event.payload else {
            return Err(Error::Malformed("alerts.event"));
        };
        alert.count = count;
        let evidence = &mut alert.evidence;
        evidence
            .first_seen
            .get_or_insert(WallTime::from_unix_nanos(u64_from_sql(first_seen)));
        evidence.last_seen = Some(last_seen);
        let json = encode_event(&event)?;
        let changed = next_change(&tx)?;
        let last_seen = u64_to_sql(last_seen.as_unix_nanos());
        tx.prepare_cached(UPDATE_ALERT)?.execute(params![
            boot,
            id,
            i64::from(count.get()),
            last_seen,
            json,
            changed,
        ])?;
        let reopened = acked_at.is_some();
        if reopened {
            tx.prepare_cached(AUDIT_REOPEN)?
                .execute(params![last_seen, boot, id])?;
        }
        self.pruning.commit_alert(tx, changed, max_bytes)?;
        Ok(Some(AlertChange {
            changed: ChangeSeq(
                u64::try_from(changed).map_err(|_| Error::Malformed("alerts.changed_seq"))?,
            ),
            reopened,
        }))
    }

    /// One alert with the cited events the store holds, or `None` if no
    /// alert has this key.
    pub fn get_alert(&self, key: EventKey) -> Result<Option<AlertDetail>> {
        let tx = self.conn.unchecked_transaction()?;
        let row = tx
            .prepare_cached(GET_ALERT)?
            .query_row(
                params![&key.boot_id.as_bytes()[..], u64_to_sql(key.event_id.get())],
                AlertRow::read,
            )
            .optional()?;
        let Some(row) = row else {
            return Ok(None);
        };
        let seq = row.seq;
        let alert = row.decode()?;
        let mut stmt = tx.prepare_cached(GET_EVENTS)?;
        let events = stmt
            .query_map([seq], |row| row.get::<_, String>(0))?
            .map(|json| decode_event(&json?, "events.event"))
            .collect::<Result<Vec<_>>>()?;
        drop(stmt);
        tx.commit()?;
        Ok(Some(AlertDetail { alert, events }))
    }

    /// Marks an alert acknowledged by `by` at `at` and writes an
    /// `alert.acknowledge` record to the action audit, in one transaction.
    ///
    /// Idempotent: returns `true` if this call acknowledged the alert and
    /// `false` if it already was, in which case nothing changes and no audit
    /// record is written. [`Error::NotFound`] if no alert has this key.
    /// Acknowledging gives the alert the next change position.
    pub fn acknowledge_alert(&mut self, key: EventKey, by: &User, at: WallTime) -> Result<bool> {
        self.acknowledge(key, None, by, at)
    }

    /// Acknowledges only an unacknowledged alert at exactly `expected`.
    /// A repeat, reopen or prior acknowledgement returns [`ConditionalAck::Stale`]
    /// without taking a change position or writing an audit record.
    /// [`Error::NotFound`] if no alert has this key. The caller checks the
    /// running agent's boot separately from the alert's boot in `key`.
    pub fn acknowledge_alert_if(
        &mut self,
        key: EventKey,
        expected: ChangeSeq,
        by: &User,
        at: WallTime,
    ) -> Result<ConditionalAck> {
        if self.acknowledge(key, Some(expected), by, at)? {
            Ok(ConditionalAck::Acknowledged)
        } else {
            Ok(ConditionalAck::Stale)
        }
    }

    fn acknowledge(
        &mut self,
        key: EventKey,
        expected: Option<ChangeSeq>,
        by: &User,
        at: WallTime,
    ) -> Result<bool> {
        let by = serde_json::to_string(by).map_err(|_| Error::Encode)?;
        let boot = &key.boot_id.as_bytes()[..];
        let id = u64_to_sql(key.event_id.get());
        let at = u64_to_sql(at.as_unix_nanos());
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(expected) = expected {
            // BEGIN IMMEDIATE excludes other writers through the audit and commit.
            // Compare exactly, without the saturation used for paging cursors.
            let (seq, open): (i64, bool) = tx
                .prepare_cached(GET_FOR_ACK)?
                .query_row(params![boot, id], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()?
                .ok_or(Error::NotFound(key))?;
            let current = u64::try_from(seq).map_err(|_| Error::Malformed("alerts.changed_seq"))?;
            if !open || current != expected.get() {
                return Ok(false);
            }
        }
        let position = next_change(&tx)?;
        let changed = tx
            .prepare_cached(ACKNOWLEDGE)?
            .execute(params![boot, id, at, by, position])?;
        if changed == 0 {
            return match alert_seq(&tx, key)? {
                Some(_) => Ok(false),
                None => Err(Error::NotFound(key)),
            };
        }
        tx.prepare_cached(AUDIT_ACKNOWLEDGE)?
            .execute(params![at, boot, id, by])?;
        tx.commit()?;
        Ok(true)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use rusqlite::ToSql;

    use super::*;
    use crate::support::TempDir;

    /// The detail of each `EXPLAIN QUERY PLAN` row of `sql` with `values`.
    pub(crate) fn plan(store: &Store, sql: &str, values: &[&dyn ToSql]) -> Vec<String> {
        // Test-only: `sql` is one of this module's statement literals.
        let mut stmt = store
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        stmt.query_map(values, |row| row.get(3))
            .unwrap()
            .map(|detail| detail.unwrap())
            .collect()
    }

    /// Neither a scan of the whole table nor a sort of its rows.
    fn bounded(details: &[String]) {
        assert!(
            !details.iter().any(|d| d.starts_with("SCAN alerts")),
            "{details:?}"
        );
        assert!(
            !details.iter().any(|d| d.contains("TEMP B-TREE")),
            "{details:?}"
        );
    }

    /// Some step reads `table` through `index` with all of `terms`.
    fn searches(details: &[String], table: &str, index: &str, terms: &[&str]) -> bool {
        details.iter().any(|d| {
            d.starts_with(&format!("SEARCH {table} USING INDEX {index} "))
                && terms.iter().all(|term| d.contains(term))
        })
    }

    #[test]
    fn acquiring_an_alert_lock_restores_the_other_operations_timeout() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        let mut store = Store::open(&dir).unwrap();
        let mut other = Store::open(&dir).unwrap();
        let normal = |store: &Store| {
            let ms: u32 = store
                .conn
                .pragma_query_value(None, "busy_timeout", |row| row.get(0))
                .unwrap();
            assert_eq!(
                Duration::from_millis(u64::from(ms)),
                crate::open::BUSY_TIMEOUT
            );
        };
        let lock = begin_alert_write(&mut other.conn).unwrap();
        assert!(begin_alert_write(&mut store.conn).is_err());
        normal(&store);
        drop(lock);
        normal(&other);
        begin_alert_write(&mut store.conn)
            .unwrap()
            .commit()
            .unwrap();
        normal(&store);
    }

    #[test]
    fn change_pages_read_an_index_in_change_order_without_sorting() {
        let tmp = TempDir::new();
        let store = Store::open(&tmp.path().join("state")).unwrap();
        let reopened = ["alert_boot_id=?", "alert_event_id=?"];

        let all = plan(&store, LIST_CHANGES, &[&0i64, &10i64]);
        bounded(&all);
        assert!(
            searches(&all, "alerts", "alerts_by_change", &["changed_seq>?"]),
            "{all:?}"
        );
        assert!(
            searches(&all, "a", "action_audit_by_alert", &reopened),
            "{all:?}"
        );

        for acknowledged in [false, true] {
            let one = plan(&store, LIST_CHANGES_BY_ACK, &[&0i64, &acknowledged, &10i64]);
            bounded(&one);
            assert!(
                searches(
                    &one,
                    "alerts",
                    "alerts_by_ack_change",
                    &["=?", "changed_seq>?"]
                ),
                "{acknowledged}: {one:?}"
            );
            assert!(
                searches(&one, "a", "action_audit_by_alert", &reopened),
                "{one:?}"
            );
        }
    }

    #[test]
    fn history_reads_one_alert_newest_first_without_sorting() {
        let tmp = TempDir::new();
        let store = Store::open(&tmp.path().join("state")).unwrap();
        let details = plan(&store, GET_HISTORY, &[&[7u8; 16].as_slice(), &0i64, &17i64]);
        assert!(
            !details.iter().any(|d| d.contains("TEMP B-TREE")),
            "{details:?}"
        );
        assert!(
            searches(
                &details,
                "action_audit",
                "action_audit_by_alert",
                &["alert_boot_id=?", "alert_event_id=?"]
            ),
            "{details:?}"
        );
    }
}
