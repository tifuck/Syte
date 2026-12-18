//! Incidents and the alerts they group (docs/architecture/INCIDENTS.md).

use rusqlite::{OptionalExtension, Row, Transaction, TransactionBehavior, params};
use syte_common::{BootId, EventId, EventKey, ProcessKey, Severity, WallTime};

use crate::alerts::{alert_seq, next_change};
use crate::sql::{severity_from_rank, severity_rank, u64_from_sql, u64_to_sql};
use crate::{ChangeSeq, Error, Result, Store};

/// Most incidents one [`Store::list_incident_changes`] call returns.
pub const INCIDENT_PAGE_MAX: usize = 100;

/// The close reason [`Store::close_open_incidents`] writes.
pub const RESTART_REASON: &str = "restart";

/// The close reason of an incident [`Store::recover_unlinked_alerts`]
/// gives an alert that lost its incident.
pub const RECOVERED_REASON: &str = "recovered";

/// The rule id prefix of health alerts, which belong to no incident
/// (INCIDENTS.md section 7).
const HEALTH_RULE_PREFIX: &[u8] = b"agent:";

/// An incident's state as the engine reports it (INCIDENTS.md section 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentRecord {
    /// Its id: the key of the alert that opened it.
    pub id: EventKey,
    /// Its severity.
    pub severity: Severity,
    /// The earliest first seen of its alerts (wall clock).
    pub first_seen: WallTime,
    /// The latest last seen of its alerts (wall clock).
    pub last_seen: WallTime,
    /// The process of the alert that opened it.
    pub root: Option<ProcessKey>,
    /// The login session leader of that process.
    pub session: Option<ProcessKey>,
    /// `None` while open.
    pub closed: Option<IncidentClose>,
}

/// When and why an incident closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentClose {
    /// When (wall clock).
    pub at: WallTime,
    /// Why: `idle`, `span`, `full`, `overflow` (the engine's names) or
    /// [`RESTART_REASON`].
    pub reason: String,
}

/// An incident as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIncident {
    /// The position of its latest change, from the counter alert writes
    /// use.
    pub changed: ChangeSeq,
    /// Its state.
    pub incident: IncidentRecord,
    /// The keys of its stored alerts, in store order.
    pub alerts: Vec<EventKey>,
}

const GET_INCIDENT: &str = "SELECT seq, boot_id, event_id, severity, first_seen_ns, \
     last_seen_ns, root_pid, root_start_ns, session_pid, session_start_ns, closed_ns, \
     close_reason, changed_seq FROM incidents WHERE boot_id = ?1 AND event_id = ?2";

const LIST_INCIDENT_CHANGES: &str = "SELECT seq, boot_id, event_id, severity, first_seen_ns, \
     last_seen_ns, root_pid, root_start_ns, session_pid, session_start_ns, closed_ns, \
     close_reason, changed_seq FROM incidents WHERE changed_seq > ?1 \
     ORDER BY changed_seq LIMIT ?2";

const INSERT_INCIDENT: &str = "INSERT INTO incidents (boot_id, event_id, severity, \
     first_seen_ns, last_seen_ns, root_pid, root_start_ns, session_pid, session_start_ns, \
     closed_ns, close_reason, changed_seq) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";

const UPDATE_INCIDENT: &str = "UPDATE incidents SET severity = ?2, first_seen_ns = ?3, \
     last_seen_ns = ?4, closed_ns = ?5, close_reason = ?6, changed_seq = ?7 WHERE seq = ?1";

const INSERT_INCIDENT_LINK: &str = "INSERT INTO incident_alerts (alert_seq, incident_seq) \
     VALUES (?1, ?2) ON CONFLICT (alert_seq) DO NOTHING";

const INCIDENT_ALERTS: &str = "SELECT a.boot_id, a.event_id FROM incident_alerts AS l \
     JOIN alerts AS a ON a.seq = l.alert_seq WHERE l.incident_seq = ?1 ORDER BY a.seq";

const OPEN_INCIDENTS: &str = "SELECT seq FROM incidents WHERE closed_ns IS NULL ORDER BY seq";

const CLOSE_INCIDENT: &str = "UPDATE incidents SET closed_ns = ?2, close_reason = ?3, \
     changed_seq = ?4 WHERE seq = ?1";

const UNLINKED_ALERTS: &str = "SELECT a.seq, a.boot_id, a.event_id, a.severity, a.pid, \
     a.proc_start_ns, a.first_seen_ns, a.last_seen_ns FROM alerts AS a \
     WHERE substr(a.rule_id, 1, length(?1)) <> ?1 AND NOT EXISTS \
     (SELECT 1 FROM incident_alerts AS l WHERE l.alert_seq = a.seq) ORDER BY a.seq LIMIT ?2";

const UNLINKED_COUNT: &str = "SELECT count(*) FROM alerts AS a \
     WHERE substr(a.rule_id, 1, length(?1)) <> ?1 AND NOT EXISTS \
     (SELECT 1 FROM incident_alerts AS l WHERE l.alert_seq = a.seq)";

const INCIDENT_SEQ: &str = "SELECT seq FROM incidents WHERE boot_id = ?1 AND event_id = ?2";

const TOUCH_INCIDENT: &str = "UPDATE incidents SET changed_seq = ?2 WHERE seq = ?1";

/// An alert without an incident, in its stored column forms, which the
/// incident columns share.
struct UnlinkedAlert {
    seq: i64,
    boot: Vec<u8>,
    event_id: i64,
    severity: i64,
    process: (Option<i64>, Option<i64>),
    first_seen: i64,
    last_seen: i64,
}

impl UnlinkedAlert {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            seq: row.get(0)?,
            boot: row.get(1)?,
            event_id: row.get(2)?,
            severity: row.get(3)?,
            process: (row.get(4)?, row.get(5)?),
            first_seen: row.get(6)?,
            last_seen: row.get(7)?,
        })
    }
}

/// What [`Store::recover_unlinked_alerts`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnlinkedRecovery {
    /// Alerts linked again to the incident they opened.
    pub linked: usize,
    /// Alerts given an incident of their own, closed with
    /// [`RECOVERED_REASON`].
    pub split: usize,
    /// Alerts still without an incident: those past the call's maximum.
    pub left: usize,
}

/// The columns of an incident row before decoding.
struct IncidentRow {
    seq: i64,
    boot: Vec<u8>,
    event_id: i64,
    severity: i64,
    first_seen: i64,
    last_seen: i64,
    root: (Option<i64>, Option<i64>),
    session: (Option<i64>, Option<i64>),
    closed: (Option<i64>, Option<String>),
    changed: i64,
}

impl IncidentRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            seq: row.get(0)?,
            boot: row.get(1)?,
            event_id: row.get(2)?,
            severity: row.get(3)?,
            first_seen: row.get(4)?,
            last_seen: row.get(5)?,
            root: (row.get(6)?, row.get(7)?),
            session: (row.get(8)?, row.get(9)?),
            closed: (row.get(10)?, row.get(11)?),
            changed: row.get(12)?,
        })
    }

    fn decode(self) -> Result<(i64, ChangeSeq, IncidentRecord)> {
        let changed =
            u64::try_from(self.changed).map_err(|_| Error::Malformed("incidents.changed_seq"))?;
        let closed = match self.closed {
            (Some(at), Some(reason)) => Some(IncidentClose {
                at: WallTime::from_unix_nanos(u64_from_sql(at)),
                reason,
            }),
            (None, None) => None,
            _ => return Err(Error::Malformed("incidents.closed_ns")),
        };
        let incident = IncidentRecord {
            id: event_key(&self.boot, self.event_id, "incidents.boot_id")?,
            severity: severity_from_rank(self.severity)
                .ok_or(Error::Malformed("incidents.severity"))?,
            first_seen: WallTime::from_unix_nanos(u64_from_sql(self.first_seen)),
            last_seen: WallTime::from_unix_nanos(u64_from_sql(self.last_seen)),
            root: process_key(self.root, "incidents.root_pid")?,
            session: process_key(self.session, "incidents.session_pid")?,
            closed,
        };
        Ok((self.seq, ChangeSeq::new(changed), incident))
    }
}

fn event_key(boot: &[u8], event_id: i64, column: &'static str) -> Result<EventKey> {
    let boot: [u8; 16] = boot.try_into().map_err(|_| Error::Malformed(column))?;
    Ok(EventKey {
        boot_id: BootId::from_bytes(boot),
        event_id: EventId::new(u64_from_sql(event_id)),
    })
}

fn process_key(
    (pid, start): (Option<i64>, Option<i64>),
    column: &'static str,
) -> Result<Option<ProcessKey>> {
    match (pid, start) {
        (Some(pid), Some(start)) => Ok(Some(ProcessKey::new(
            u32::try_from(pid).map_err(|_| Error::Malformed(column))?,
            u64_from_sql(start),
        ))),
        (None, None) => Ok(None),
        _ => Err(Error::Malformed(column)),
    }
}

/// The process key columns: pid and biased start time.
fn process_columns(key: Option<ProcessKey>) -> (Option<i64>, Option<i64>) {
    match key {
        Some(key) => (Some(i64::from(key.pid())), Some(u64_to_sql(key.start_ns()))),
        None => (None, None),
    }
}

/// The incident row with this id, decoded: its seq, change position and
/// state.
fn get_row(tx: &Transaction<'_>, id: EventKey) -> Result<Option<(i64, ChangeSeq, IncidentRecord)>> {
    tx.prepare_cached(GET_INCIDENT)?
        .query_row(
            params![&id.boot_id.as_bytes()[..], u64_to_sql(id.event_id.get())],
            IncidentRow::read,
        )
        .optional()?
        .map(IncidentRow::decode)
        .transpose()
}

/// The incident of a decoded row with the keys of its alerts.
fn with_alerts(
    tx: &Transaction<'_>,
    (seq, changed, incident): (i64, ChangeSeq, IncidentRecord),
) -> Result<StoredIncident> {
    let mut stmt = tx.prepare_cached(INCIDENT_ALERTS)?;
    let alerts = stmt
        .query_map([seq], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
        })?
        .map(|r| {
            let (boot, id) = r?;
            event_key(&boot, id, "alerts.boot_id")
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(StoredIncident {
        changed,
        incident,
        alerts,
    })
}

/// The close columns: time and reason.
fn close_columns(closed: Option<&IncidentClose>) -> (Option<i64>, Option<&str>) {
    match closed {
        Some(close) => (
            Some(u64_to_sql(close.at.as_unix_nanos())),
            Some(close.reason.as_str()),
        ),
        None => (None, None),
    }
}

/// `stored` with `new` merged in: severity and last seen only rise, first
/// seen only falls, root and session stay, a close is final.
fn merge(stored: &IncidentRecord, new: &IncidentRecord) -> IncidentRecord {
    IncidentRecord {
        id: stored.id,
        severity: stored.severity.max(new.severity),
        first_seen: stored.first_seen.min(new.first_seen),
        last_seen: stored.last_seen.max(new.last_seen),
        root: stored.root,
        session: stored.session,
        closed: stored.closed.clone().or_else(|| new.closed.clone()),
    }
}

impl Store {
    /// Records an incident change from the engine and links `alert` to the
    /// incident, in one transaction (INCIDENTS.md section 6).
    ///
    /// Inserts the incident if the store lacks it; otherwise merges
    /// `incident` into the stored state: severity and last seen only rise,
    /// first seen only falls, root and session stay as first stored, and a
    /// close is final. An alert already linked keeps its incident. The
    /// incident takes the next change position if anything changed, the
    /// link included, and the result is that position; `None` when nothing
    /// changed, so a retried call is harmless.
    ///
    /// [`Error::NotFound`] if `alert` is not stored; nothing is written
    /// then.
    pub fn record_incident(
        &mut self,
        incident: &IncidentRecord,
        alert: Option<EventKey>,
    ) -> Result<Option<ChangeSeq>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let alert = match alert {
            Some(key) => Some(alert_seq(&tx, key)?.ok_or(Error::NotFound(key))?),
            None => None,
        };
        let stored = get_row(&tx, incident.id)?;
        let mut position = None;
        let seq = match &stored {
            Some((seq, _, _)) => *seq,
            None => {
                let changed = next_change(&tx)?;
                let (root_pid, root_start) = process_columns(incident.root);
                let (session_pid, session_start) = process_columns(incident.session);
                let (closed_at, reason) = close_columns(incident.closed.as_ref());
                tx.prepare_cached(INSERT_INCIDENT)?.execute(params![
                    &incident.id.boot_id.as_bytes()[..],
                    u64_to_sql(incident.id.event_id.get()),
                    severity_rank(incident.severity),
                    u64_to_sql(incident.first_seen.as_unix_nanos()),
                    u64_to_sql(incident.last_seen.as_unix_nanos()),
                    root_pid,
                    root_start,
                    session_pid,
                    session_start,
                    closed_at,
                    reason,
                    changed,
                ])?;
                position = Some(changed);
                tx.last_insert_rowid()
            }
        };
        let linked = match alert {
            Some(alert) => {
                tx.prepare_cached(INSERT_INCIDENT_LINK)?
                    .execute(params![alert, seq])?
                    == 1
            }
            None => false,
        };
        if let Some((_, _, stored)) = stored {
            let merged = merge(&stored, incident);
            if merged != stored || linked {
                let changed = next_change(&tx)?;
                let (closed_at, reason) = close_columns(merged.closed.as_ref());
                tx.prepare_cached(UPDATE_INCIDENT)?.execute(params![
                    seq,
                    severity_rank(merged.severity),
                    u64_to_sql(merged.first_seen.as_unix_nanos()),
                    u64_to_sql(merged.last_seen.as_unix_nanos()),
                    closed_at,
                    reason,
                    changed,
                ])?;
                position = Some(changed);
            }
        }
        tx.commit()?;
        position
            .map(|changed| {
                u64::try_from(changed)
                    .map(ChangeSeq::new)
                    .map_err(|_| Error::Malformed("incidents.changed_seq"))
            })
            .transpose()
    }

    /// Closes every open incident at `at` with reason [`RESTART_REASON`],
    /// each with the next change position, in one transaction. The agent
    /// calls it on start: its tracker is empty, so nothing can join them
    /// any more. Returns how many it closed.
    pub fn close_open_incidents(&mut self, at: WallTime) -> Result<usize> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let open: Vec<i64> = tx
            .prepare_cached(OPEN_INCIDENTS)?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let at = u64_to_sql(at.as_unix_nanos());
        for seq in &open {
            let changed = next_change(&tx)?;
            tx.prepare_cached(CLOSE_INCIDENT)?.execute(params![
                seq,
                at,
                RESTART_REASON,
                changed
            ])?;
        }
        tx.commit()?;
        Ok(open.len())
    }

    /// Gives stored alerts that lost their incident one again, at most
    /// `max`, oldest first, in one transaction (INCIDENTS.md section 6).
    /// The agent calls it on start, before
    /// [`close_open_incidents`](Store::close_open_incidents).
    ///
    /// Every stored alert but a health alert (rule id `agent:...`) belongs
    /// to one incident. An alert without a link lost it to a failed or
    /// interrupted incident write. If the incident it opened is stored
    /// (same id as the alert), the alert is linked to it again. Otherwise
    /// which incident it joined is unknown: like any other gap, it splits.
    /// The alert gets an incident of its own with its severity, first and
    /// last seen and process, no session, closed at `at` with reason
    /// [`RECOVERED_REASON`]. Each change takes the next change position. A
    /// second call finds nothing to do.
    pub fn recover_unlinked_alerts(
        &mut self,
        at: WallTime,
        max: usize,
    ) -> Result<UnlinkedRecovery> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let limit = i64::try_from(max.saturating_add(1)).unwrap_or(i64::MAX);
        let unlinked: Vec<UnlinkedAlert> = tx
            .prepare_cached(UNLINKED_ALERTS)?
            .query_map(params![HEALTH_RULE_PREFIX, limit], UnlinkedAlert::read)?
            .collect::<rusqlite::Result<_>>()?;
        let at = u64_to_sql(at.as_unix_nanos());
        let mut done = UnlinkedRecovery::default();
        for alert in unlinked.iter().take(max) {
            let opened: Option<i64> = tx
                .prepare_cached(INCIDENT_SEQ)?
                .query_row(params![alert.boot, alert.event_id], |row| row.get(0))
                .optional()?;
            let changed = next_change(&tx)?;
            let incident = match opened {
                Some(seq) => {
                    tx.prepare_cached(TOUCH_INCIDENT)?
                        .execute(params![seq, changed])?;
                    done.linked += 1;
                    seq
                }
                None => {
                    let (pid, start) = alert.process;
                    tx.prepare_cached(INSERT_INCIDENT)?.execute(params![
                        alert.boot,
                        alert.event_id,
                        alert.severity,
                        alert.first_seen,
                        alert.last_seen,
                        pid,
                        start,
                        None::<i64>,
                        None::<i64>,
                        at,
                        RECOVERED_REASON,
                        changed,
                    ])?;
                    done.split += 1;
                    tx.last_insert_rowid()
                }
            };
            tx.prepare_cached(INSERT_INCIDENT_LINK)?
                .execute(params![alert.seq, incident])?;
        }
        if unlinked.len() > max {
            let left: i64 = tx
                .prepare_cached(UNLINKED_COUNT)?
                .query_row(params![HEALTH_RULE_PREFIX], |row| row.get(0))?;
            done.left = usize::try_from(left).unwrap_or(usize::MAX);
        }
        tx.commit()?;
        Ok(done)
    }

    /// One incident with its alerts, or `None` if none has this id.
    pub fn get_incident(&self, id: EventKey) -> Result<Option<StoredIncident>> {
        let tx = self.conn.unchecked_transaction()?;
        let Some(row) = get_row(&tx, id)? else {
            return Ok(None);
        };
        let incident = with_alerts(&tx, row)?;
        tx.commit()?;
        Ok(Some(incident))
    }

    /// Lists incidents whose latest change is after `after` (all without
    /// it), oldest change first, at most `limit` (lowered to
    /// [`INCIDENT_PAGE_MAX`]), each with its alerts.
    ///
    /// The cursor is the one of [`Store::list_alert_changes`]: positions
    /// come from one counter, so a client passes the same [`ChangeSeq`]
    /// to both lists.
    pub fn list_incident_changes(
        &self,
        after: Option<ChangeSeq>,
        limit: usize,
    ) -> Result<Vec<StoredIncident>> {
        let limit = limit.min(INCIDENT_PAGE_MAX);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit).map_err(|_| Error::Encode)?;
        let tx = self.conn.unchecked_transaction()?;
        let rows = tx
            .prepare_cached(LIST_INCIDENT_CHANGES)?
            .query_map(
                params![after.map_or(i64::MIN, ChangeSeq::to_sql), limit],
                IncidentRow::read,
            )?
            .map(|row| row?.decode())
            .collect::<Result<Vec<_>>>()?;
        let incidents = rows
            .into_iter()
            .map(|row| with_alerts(&tx, row))
            .collect::<Result<Vec<_>>>()?;
        tx.commit()?;
        Ok(incidents)
    }
}
