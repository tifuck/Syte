//! Retention and the size cap (P5.3.3): what the store removes, oldest
//! first, a bounded batch per call, each call one transaction.

use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use syte_common::WallTime;

use crate::sql::u64_to_sql;
use crate::{Error, Result, Store};

/// Most alerts one [`Store::prune`] call removes by age, and again by the
/// size cap.
pub const PRUNE_BATCH_MAX: usize = 1024;

/// What the store keeps (P5.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// How long an acknowledged alert stays after its acknowledgement.
    pub max_age: Duration,
    /// How long an action audit record stays after it was written, once
    /// its alert is gone or if it names none.
    pub audit_max_age: Duration,
    /// The size cap: bytes of database pages in use (free pages not
    /// counted). Above it the least recently changed alerts go, the
    /// acknowledged ones first, whatever their age and incident.
    pub max_bytes: u64,
}

/// What one [`Store::prune`] call did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Alerts removed by age.
    pub expired: usize,
    /// Alerts removed by the size cap.
    pub capped: usize,
    /// Closed incidents removed with their last alert.
    pub incidents: usize,
    /// Cited events removed with the last alert citing them.
    pub events: usize,
    /// Action audit records removed by age.
    pub audit: usize,
    /// Bytes of pages in use after the call.
    pub bytes: u64,
    /// A batch was full, the store is still above the cap or free pages
    /// are left to give back: call again.
    pub more: bool,
}

/// Acknowledged alerts in acknowledgement order (an acknowledgement takes
/// a change position and only a reopen, which ends it, takes another),
/// each with whether an open incident holds it. Reads index
/// `alerts_by_ack_change`.
const ACKED_OLDEST: &str = "SELECT seq, acked_at_ns, EXISTS (SELECT 1 FROM incident_alerts AS l \
     JOIN incidents AS i ON i.seq = l.incident_seq WHERE l.alert_seq = alerts.seq \
     AND i.closed_ns IS NULL) FROM alerts WHERE (acked_at_ns IS NOT NULL) = 1 \
     ORDER BY changed_seq LIMIT ?1";

/// Alerts of one acknowledgement state, least recently changed first.
const OLDEST_CHANGED: &str = "SELECT seq FROM alerts WHERE (acked_at_ns IS NOT NULL) = ?1 \
     ORDER BY changed_seq LIMIT ?2";

const CITED: &str = "SELECT boot_id, event_id FROM alert_events WHERE alert_seq = ?1";

const LINKED: &str = "SELECT incident_seq FROM incident_alerts WHERE alert_seq = ?1";

const DELETE_ALERT: &str = "DELETE FROM alerts WHERE seq = ?1";

const DELETE_UNCITED_EVENT: &str = "DELETE FROM events WHERE boot_id = ?1 AND event_id = ?2 \
     AND NOT EXISTS (SELECT 1 FROM alert_events WHERE boot_id = ?1 AND event_id = ?2)";

const DELETE_EMPTY_INCIDENT: &str = "DELETE FROM incidents WHERE seq = ?1 \
     AND closed_ns IS NOT NULL \
     AND NOT EXISTS (SELECT 1 FROM incident_alerts WHERE incident_seq = ?1)";

// The nft timeout is 600 s from commit, not from the earlier intent. Keep
// another full timeout for dispatch, execution and wall-clock skew. A claim
// protects the original until the recovery is resolved even past this window.
const BLOCK_WINDOW: Duration = Duration::from_secs(1_200);

// One primary-key seek, no walk over receipts. AUTOINCREMENT prevents a
// later insert from inheriting the age of a previously observed sequence.
const LATEST_AUDIT: &str = "SELECT seq FROM action_audit WHERE seq > 0 ORDER BY seq DESC LIMIT 1";

#[derive(Debug, Default)]
pub(super) struct BlockAge {
    observed: Option<(Instant, i64)>,
    mature: i64,
}

impl BlockAge {
    // Sample only after BEGIN IMMEDIATE excludes concurrent inserts. A long
    // pause can mature the old observation, never the new one. Reopening
    // starts with no proof, even if the wall clock has jumped forward.
    fn through(&mut self, tx: &Transaction<'_>, now: Instant) -> Result<i64> {
        if let Some((since, seq)) = self.observed {
            if now.saturating_duration_since(since) < BLOCK_WINDOW {
                return Ok(self.mature);
            }
            self.mature = seq;
        }
        let latest = tx
            .query_row(LATEST_AUDIT, [], |row| row.get(0))
            .optional()?
            .unwrap_or(0);
        self.observed = Some((now, latest));
        Ok(self.mature)
    }
}

/// Audit records older than the cutoff whose alert is not stored, oldest
/// first. Walks the primary key and passes the records of stored alerts:
/// the audit grows with operator actions only, and the records of an
/// alert stay as long as the alert does.
/// Recovery uses the receipt itself, not the alert or its cited events.
/// Keep unresolved intents for investigation. For time-limited blocks only,
/// release unclaimed originals after the window, never before audit expiry.
/// Parse only bounded valid JSON; malformed claim evidence stays pinned.
const DELETE_OLD_AUDIT: &str = "DELETE FROM action_audit WHERE seq IN (SELECT a.seq \
     FROM action_audit AS a WHERE a.at_ns < ?1 AND NOT (\
     CASE WHEN octet_length(a.detail) = 9 THEN a.detail END IS NOT '\"retired\"' AND (\
     (a.outcome = 'pending' AND a.action = 'block_exec' AND a.actor_kind = 'rule') OR \
     (a.outcome = 'pending' AND a.action GLOB 'manual.*' AND a.action != 'manual.block_ip') OR \
     (a.outcome = 'done' AND a.action IN ('manual.suspend', 'manual.suspend_tree', \
     'manual.quarantine')) OR (a.action = 'manual.block_ip' AND a.dry_run = 0 AND \
     a.outcome IN ('pending', 'done', 'failed') AND a.target IS NOT NULL AND CASE \
     WHEN octet_length(a.detail) > 4096 THEN 1 WHEN json_valid(a.detail) THEN \
     json_type(a.detail, '$[2]') IS NOT 'null' OR ((a.at_ns >= ?3 OR a.seq > ?5) AND \
     (a.outcome != 'failed' OR json_extract(a.detail, '$[1].reason') IS ?4)) ELSE 1 END))) \
     AND (a.alert_boot_id IS NULL OR NOT EXISTS (SELECT 1 FROM alerts \
     WHERE alerts.boot_id = a.alert_boot_id AND alerts.event_id = a.alert_event_id)) \
     ORDER BY a.seq LIMIT ?2)";

const LIVE_BYTES: &str = "SELECT p.page_count - f.freelist_count, s.page_size \
     FROM pragma_page_count AS p, pragma_freelist_count AS f, pragma_page_size AS s";

const FREE_PAGES: &str = "SELECT freelist_count FROM pragma_freelist_count";

/// `auto_vacuum` of a database made by this store (2, incremental): free
/// pages can be given back to the file system.
const INCREMENTAL: i64 = 2;

/// Gives back at most 1024 free pages (4 MiB at the default page size):
/// one bounded write per call.
const VACUUM: &str = "PRAGMA incremental_vacuum(1024)";

/// Bytes of the pages in use, as the connection sees them (inside a
/// transaction, with its changes).
fn live_bytes(conn: &Connection) -> Result<u64> {
    let (pages, size): (i64, i64) =
        conn.query_row(LIVE_BYTES, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
    let pages = u64::try_from(pages).map_err(|_| Error::Malformed("page_count"))?;
    let size = u64::try_from(size).map_err(|_| Error::Malformed("page_size"))?;
    Ok(pages.saturating_mul(size))
}

/// Removes alert `seq` with its links, the cited events no other alert
/// cites, and its incident if that is closed and has no alert left.
fn remove_alert(tx: &Transaction<'_>, seq: i64, done: &mut Pruned) -> Result<()> {
    let cited: Vec<(Vec<u8>, i64)> = tx
        .prepare_cached(CITED)?
        .query_map([seq], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let incident: Option<i64> = tx
        .prepare_cached(LINKED)?
        .query_row([seq], |row| row.get(0))
        .optional()?;
    tx.prepare_cached(DELETE_ALERT)?.execute([seq])?;
    for (boot, id) in &cited {
        done.events += tx
            .prepare_cached(DELETE_UNCITED_EVENT)?
            .execute(params![boot, id])?;
    }
    if let Some(incident) = incident {
        done.incidents += tx
            .prepare_cached(DELETE_EMPTY_INCIDENT)?
            .execute([incident])?;
    }
    Ok(())
}

impl Store {
    /// Removes what `retention` no longer keeps at `now`, at most `batch`
    /// alerts (1 to [`PRUNE_BATCH_MAX`]) by age and as many again by
    /// the size cap, in one transaction; then gives back at most 4 MiB of
    /// free pages. Call again while [`Pruned::more`] is set.
    ///
    /// - By age: acknowledged alerts whose acknowledgement is older than
    ///   `retention.max_age`, oldest acknowledgement first, except those an
    ///   open incident holds. It stops at the first one too young.
    ///   Unacknowledged alerts never age out.
    /// - Action audit records older than `retention.audit_max_age` whose
    ///   alert is not stored, or that name no alert, oldest first. Pending
    ///   pre-exec and manual intents and outstanding recovery evidence stay, except
    ///   unclaimed IP blocks past their timeout and safety margin by
    ///   both wall time and monotonic observation on this connection.
    /// - By the size cap: while the pages in use exceed
    ///   `retention.max_bytes`, the least recently changed alerts,
    ///   acknowledged ones first, whatever their age or incident.
    /// - An alert goes with its event links, its incident link, the cited
    ///   events no other alert cites and its incident when that is closed
    ///   and has no other alert. No incident ever lists a removed alert;
    ///   an open incident stays, also without alerts.
    ///
    /// Removals take no change position: a client catching up does not
    /// see them.
    pub fn prune(&mut self, retention: &Retention, now: WallTime, batch: usize) -> Result<Pruned> {
        self.prune_with_clock(retention, now, batch, Instant::now)
    }

    fn prune_with_clock(
        &mut self,
        retention: &Retention,
        now: WallTime,
        batch: usize,
        clock: impl FnOnce() -> Instant,
    ) -> Result<Pruned> {
        let batch = batch.clamp(1, PRUNE_BATCH_MAX);
        let limit = i64::try_from(batch).map_err(|_| Error::Encode)?;
        let cutoff = |age: Duration| {
            let age = u64::try_from(age.as_nanos()).unwrap_or(u64::MAX);
            u64_to_sql(now.as_unix_nanos().saturating_sub(age))
        };
        let block_cutoff = cutoff(BLOCK_WINDOW);
        let (cutoff, audit_cutoff) = (cutoff(retention.max_age), cutoff(retention.audit_max_age));
        let mut done = Pruned::default();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mature = self.block_age.through(&tx, clock())?;

        let acked: Vec<(i64, i64, bool)> = tx
            .prepare_cached(ACKED_OLDEST)?
            .query_map([limit], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut kept = false;
        for &(seq, acked_at, open) in &acked {
            if acked_at >= cutoff {
                kept = true;
                break;
            }
            if open {
                kept = true;
                continue;
            }
            remove_alert(&tx, seq, &mut done)?;
            done.expired += 1;
        }
        let mut more = !kept && acked.len() == batch;

        done.audit = tx.prepare_cached(DELETE_OLD_AUDIT)?.execute(params![
            audit_cutoff,
            limit,
            block_cutoff,
            crate::manual::NFT_UNKNOWN,
            mature,
        ])?;
        more |= done.audit == batch;

        let mut bytes = live_bytes(&tx)?;
        for acknowledged in [true, false] {
            if bytes <= retention.max_bytes || done.capped == batch {
                break;
            }
            let left = i64::try_from(batch - done.capped).map_err(|_| Error::Encode)?;
            let oldest: Vec<i64> = tx
                .prepare_cached(OLDEST_CHANGED)?
                .query_map(params![acknowledged, left], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            for seq in oldest {
                remove_alert(&tx, seq, &mut done)?;
                done.capped += 1;
                bytes = live_bytes(&tx)?;
                if bytes <= retention.max_bytes {
                    break;
                }
            }
        }
        more |= done.capped > 0 && bytes > retention.max_bytes;
        tx.commit()?;

        let vacuum: i64 = self
            .conn
            .pragma_query_value(None, "auto_vacuum", |row| row.get(0))?;
        if vacuum == INCREMENTAL {
            self.conn.execute_batch(VACUUM)?;
            let free: i64 = self.conn.query_row(FREE_PAGES, [], |row| row.get(0))?;
            more |= free > 0;
        }
        done.bytes = bytes;
        done.more = more;
        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::alerts::tests::plan;
    use crate::support::TempDir;
    use crate::{migrate, open};

    /// Some step searches \`table\` (its alias) through \`key\` (an index
    /// or the primary key) with \`terms\`, and no step sorts.
    fn uses(details: &[String], table: &str, key: &str, terms: &str) {
        assert!(
            !details.iter().any(|d| d.contains("TEMP B-TREE")),
            "{details:?}"
        );
        assert!(
            details
                .iter()
                .any(|d| d.starts_with(&format!("SEARCH {table} "))
                    && d.contains(&format!("{key} ({terms})"))),
            "{table} by {key}: {details:?}"
        );
    }

    #[test]
    fn prune_reads_indices_in_order_without_sorting() {
        let tmp = TempDir::new();
        let store = Store::open(&tmp.path().join("state")).unwrap();
        let boot: &[u8] = &[7; 16];

        let acked = plan(&store, ACKED_OLDEST, &[&10i64]);
        uses(&acked, "alerts", "alerts_by_ack_change", "<expr>=?");
        uses(&acked, "l", "INTEGER PRIMARY KEY", "rowid=?");
        uses(&acked, "i", "INTEGER PRIMARY KEY", "rowid=?");
        let oldest = plan(&store, OLDEST_CHANGED, &[&true, &10i64]);
        uses(&oldest, "alerts", "alerts_by_ack_change", "<expr>=?");

        let cited = plan(&store, CITED, &[&1i64]);
        uses(&cited, "alert_events", "PRIMARY KEY", "alert_seq=?");
        let linked = plan(&store, LINKED, &[&1i64]);
        uses(&linked, "incident_alerts", "INTEGER PRIMARY KEY", "rowid=?");
        let event = plan(&store, DELETE_UNCITED_EVENT, &[&boot, &1i64]);
        let key = "boot_id=? AND event_id=?";
        uses(&event, "events", "sqlite_autoindex_events_1", key);
        uses(&event, "alert_events", "alert_events_by_event", key);
        let incident = plan(&store, DELETE_EMPTY_INCIDENT, &[&1i64]);
        uses(&incident, "incidents", "INTEGER PRIMARY KEY", "rowid=?");
        uses(
            &incident,
            "incident_alerts",
            "incident_alerts_by_incident",
            "incident_seq=?",
        );

        let latest = plan(&store, LATEST_AUDIT, &[]);
        uses(&latest, "action_audit", "INTEGER PRIMARY KEY", "rowid>?");

        // The audit walk passes the records of stored alerts in key order:
        // one lookup per record, no sort.
        let audit = plan(
            &store,
            DELETE_OLD_AUDIT,
            &[&0i64, &10i64, &0i64, &crate::manual::NFT_UNKNOWN, &0i64],
        );
        uses(&audit, "alerts", "sqlite_autoindex_alerts_1", key);
        assert!(audit.iter().any(|d| d == "SCAN a"), "{audit:?}");
    }

    #[test]
    fn block_expiry_requires_both_clocks_for_each_observed_sequence() {
        use syte_common::{ActionOutcome, ManualAction, ManualTarget, MessageText, User, UserId};

        let tmp = TempDir::new();
        let mut store = Store::open(&tmp.path().join("state")).unwrap();
        let by = User {
            id: Some(UserId::from_uid(0)),
            name: None,
        };
        let target = ManualTarget::Address {
            ip: "192.0.2.1".parse().unwrap(),
        };
        // Synthetic intents whose alert has already aged out.
        let insert = |store: &Store| {
            store
                .conn
                .execute(
                    "INSERT INTO action_audit (at_ns, action, alert_boot_id, alert_event_id, \
                     actor_kind, actor_user, target, outcome, dry_run, detail) VALUES \
                     (?1, 'manual.block_ip', zeroblob(16), ?2, 'operator', ?3, ?4, \
                     'pending', 0, '[null,null,null]')",
                    params![
                        u64_to_sql(0),
                        u64_to_sql(1),
                        serde_json::to_string(&by).unwrap(),
                        serde_json::to_string(&target).unwrap(),
                    ],
                )
                .unwrap();
            u64::try_from(store.conn.last_insert_rowid()).unwrap()
        };
        let first = insert(&store);
        let done = insert(&store);
        store.finish_manual(done, &ActionOutcome::Done).unwrap();
        let uncertain = insert(&store);
        let unknown = ActionOutcome::Failed {
            reason: MessageText::from(crate::manual::NFT_UNKNOWN),
        };
        store.finish_manual(uncertain, &unknown).unwrap();
        let claimed = insert(&store);
        let receipt = store.manual_receipt(claimed).unwrap().unwrap();
        let undo = crate::ManualLog {
            action: ManualAction::Unblock,
            alert: receipt.alert,
            by: by.clone(),
            at: WallTime::from_unix_nanos(0),
            target: Some(receipt.target),
            receipt: Some(claimed),
            dry_run: false,
            outcome: None,
        };
        let claim = store.record_manual(&undo).unwrap();
        let start = Instant::now();
        let prune = |store: &mut Store, elapsed, wall: u64, age| {
            let limits = Retention {
                max_age: Duration::ZERO,
                audit_max_age: Duration::from_secs(age),
                max_bytes: u64::MAX,
            };
            let now = WallTime::from_unix_nanos(wall * 1_000_000_000_u64);
            store
                .prune_with_clock(&limits, now, 8, || start + Duration::from_secs(elapsed))
                .unwrap()
                .audit
        };
        assert_eq!(prune(&mut store, 0, 1, 0), 0);
        assert_eq!(prune(&mut store, 1_199, 86_400, 0), 0);
        let later = insert(&store);
        assert_eq!(prune(&mut store, 1_200, 1_200, 0), 0);
        assert_eq!(prune(&mut store, 1_200, 1_201, 86_400), 0);
        assert_eq!(prune(&mut store, 1_200, 1_201, 0), 3);
        for seq in [first, done, uncertain] {
            assert!(store.manual_receipt(seq).unwrap().is_none());
        }
        assert!(store.manual_receipt(later).unwrap().is_some());
        assert_eq!(prune(&mut store, 2_399, 86_400, 0), 0);
        assert_eq!(prune(&mut store, 2_400, 86_400, 0), 1);
        assert!(store.manual_receipt(later).unwrap().is_none());
        store.finish_manual(claim, &ActionOutcome::Done).unwrap();
        assert_eq!(prune(&mut store, 2_400, 86_400, 0), 2);
    }

    /// A database as stores before P5.3.3 made it: `auto_vacuum` NONE.
    fn without_incremental(dir: &Path) {
        let db = open::prepare(dir).unwrap();
        let mut conn = open::connect(&db).unwrap();
        open::configure(&conn, false).unwrap();
        migrate::migrate(&mut conn, migrate::MIGRATIONS).unwrap();
    }

    #[test]
    fn an_older_database_keeps_its_vacuum_mode_and_prunes() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        without_incremental(&dir);
        let mut store = Store::open(&dir).unwrap();
        let mode: i64 = store
            .conn
            .pragma_query_value(None, "auto_vacuum", |row| row.get(0))
            .unwrap();
        assert_eq!(mode, 0, "never converted on open");
        let cap = Retention {
            max_age: Duration::MAX,
            audit_max_age: Duration::MAX,
            max_bytes: 0,
        };
        let now = WallTime::from_unix_nanos(1);
        let done = store.prune(&cap, now, 8).unwrap();
        assert_eq!((done.capped, done.more), (0, false), "nothing to remove");
        assert!(done.bytes > 0);
    }
}
