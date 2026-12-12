//! Alerts with the events they cite.

use antimalware_common::{Alert, Event, EventKey, EventPayload, Severity, User, WallTime};
use rusqlite::{OptionalExtension, Row, Transaction, TransactionBehavior, params};

use crate::sql::{category_name, confidence_rank, severity_rank, u64_from_sql, u64_to_sql};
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

/// What [`Store::list_alerts`] returns: alerts newest first (highest
/// [`AlertSeq`] first), at most `limit` of them.
///
/// To page backwards, pass the smallest seq of the last page as `before`.
/// To catch up after a disconnect, pass the largest seq already seen as
/// `after` and page with `before` until a page is empty.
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
    /// The `alert.raise` event, exactly as stored. Its key identifies the
    /// alert.
    pub event: Event,
    /// When the alert first matched (wall clock). Today the event's
    /// `ts_wall`; dedupe (P3.2.1) keeps it.
    pub first_seen: WallTime,
    /// When the alert last matched (wall clock). Today the event's
    /// `ts_wall`; dedupe (P3.2.1) moves it.
    pub last_seen: WallTime,
    /// Who acknowledged the alert and when; `None` while unacknowledged.
    pub acknowledged: Option<Acknowledgement>,
}

impl StoredAlert {
    /// The alert payload. Always `Some` for alerts the store returns: it
    /// stores and returns only `alert.raise` events.
    pub fn alert(&self) -> Option<&Alert> {
        match &self.event.payload {
            EventPayload::AlertRaise(alert) => Some(alert),
            _ => None,
        }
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
     severity, confidence, count, pid, proc_start_ns, first_seen_ns, last_seen_ns, event) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)";

const INSERT_EVENT: &str = "INSERT INTO events (boot_id, event_id, kind, ts_mono_ns, \
     ts_wall_ns, pid, proc_start_ns, event) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
     ON CONFLICT (boot_id, event_id) DO NOTHING";

const INSERT_LINK: &str =
    "INSERT INTO alert_events (alert_seq, boot_id, event_id, position) VALUES (?1, ?2, ?3, ?4)";

const LIST_ALERTS: &str = "SELECT seq, event, first_seen_ns, last_seen_ns, acked_at_ns, \
     acked_by FROM alerts WHERE seq > ?1 AND seq < ?2 \
     AND (?3 IS NULL OR (acked_at_ns IS NOT NULL) = ?3) AND severity >= ?4 \
     ORDER BY seq DESC LIMIT ?5";

const GET_ALERT: &str = "SELECT seq, event, first_seen_ns, last_seen_ns, acked_at_ns, \
     acked_by FROM alerts WHERE boot_id = ?1 AND event_id = ?2";

const GET_EVENTS: &str = "SELECT e.event FROM alert_events AS l JOIN events AS e \
     ON e.boot_id = l.boot_id AND e.event_id = l.event_id \
     WHERE l.alert_seq = ?1 ORDER BY l.position";

const ACKNOWLEDGE: &str = "UPDATE alerts SET acked_at_ns = ?3, acked_by = ?4 \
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
        })
    }

    fn decode(self) -> Result<StoredAlert> {
        let event = decode_event(&self.event, "alerts.event")?;
        if !matches!(event.payload, EventPayload::AlertRaise(_)) {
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
            event,
            first_seen: WallTime::from_unix_nanos(u64_from_sql(self.first_seen)),
            last_seen: WallTime::from_unix_nanos(u64_from_sql(self.last_seen)),
            acknowledged,
        })
    }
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

fn alert_seq(tx: &Transaction<'_>, key: EventKey) -> Result<Option<i64>> {
    Ok(tx
        .prepare_cached(ALERT_EXISTS)?
        .query_row(
            params![&key.boot_id.as_bytes()[..], u64_to_sql(key.event_id.get())],
            |row| row.get(0),
        )
        .optional()?)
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
    /// cannot store an alert twice. Dedupe (P3.2.1) raises the count of an
    /// existing alert through its own update, not through this call.
    pub fn store_alert(&mut self, alert: &Event, events: &[Event]) -> Result<AlertSeq> {
        let EventPayload::AlertRaise(payload) = &alert.payload else {
            return Err(Error::NotAnAlert);
        };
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
        let seen = u64_to_sql(alert.ts_wall.as_unix_nanos());

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if alert_seq(&tx, key)?.is_some() {
            return Err(Error::DuplicateAlert(key));
        }
        tx.prepare_cached(INSERT_ALERT)?.execute(params![
            &key.boot_id.as_bytes()[..],
            u64_to_sql(key.event_id.get()),
            payload.rule_id.as_bytes(),
            payload.title.as_bytes(),
            category_name(payload.category),
            severity_rank(payload.severity),
            confidence_rank(payload.confidence),
            i64::from(payload.count.get()),
            pid,
            start,
            seen,
            seen,
            alert_json,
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
        tx.commit()?;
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
    pub fn acknowledge_alert(&mut self, key: EventKey, by: &User, at: WallTime) -> Result<bool> {
        let by = serde_json::to_string(by).map_err(|_| Error::Encode)?;
        let boot = &key.boot_id.as_bytes()[..];
        let id = u64_to_sql(key.event_id.get());
        let at = u64_to_sql(at.as_unix_nanos());
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx
            .prepare_cached(ACKNOWLEDGE)?
            .execute(params![boot, id, at, by])?;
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
