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

/// Headroom inside the agent's live-page budget for acknowledgements and
/// their audit records (16 default SQLite pages). Not a disk reservation:
/// operator and recovery writes remain possible even above the budget.
pub const ACK_HEADROOM_BYTES: u64 = 64 * 1024;

/// What the store keeps (P5.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// How long an acknowledged alert stays after its acknowledgement.
    pub max_age: Duration,
    /// How long an action audit record stays after it was written, once
    /// its alert is gone or if it names none.
    pub audit_max_age: Duration,
    /// Bytes of database pages in use (free pages not counted). The agent
    /// passes this ceiling to [`Store::store_alert_bounded`] and
    /// [`Store::update_alert_bounded`], which leave [`ACK_HEADROOM_BYTES`]
    /// untouched, and uses [`Store::prune_acknowledged`] to reclaim space.
    pub max_bytes: u64,
}

/// Removals from one pruning call. [`Store::prune_acknowledged`] also reports
/// committed admission removals since the last successful call, once.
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
    /// Run another batch now. Being over the cap alone is not enough:
    /// there may be nothing eligible for removal.
    pub more: bool,
}

/// Connection-local walks and unreported counts, never an eviction request.
/// Neither walk changes the client's durable replay cursor.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct PruneProgress {
    acked_after: i64,
    audit_after: i64,
    admissions: Pruned,
}

/// Acknowledged alerts in acknowledgement order (an acknowledgement takes
/// a change position and only a reopen, which ends it, takes another),
/// each with whether an open incident holds it. Reads index
/// `alerts_by_ack_change`.
const ACKED_OLDEST: &str = "SELECT seq, acked_at_ns, EXISTS (SELECT 1 FROM incident_alerts AS l \
     JOIN incidents AS i ON i.seq = l.incident_seq WHERE l.alert_seq = alerts.seq \
     AND i.closed_ns IS NULL), changed_seq FROM alerts WHERE (acked_at_ns IS NOT NULL) = 1 \
     AND changed_seq > ?2 ORDER BY changed_seq LIMIT ?1";

/// Alerts of one acknowledgement state, least recently changed first.
const OLDEST_CHANGED: &str = "SELECT seq FROM alerts WHERE (acked_at_ns IS NOT NULL) = ?1 \
     ORDER BY changed_seq LIMIT ?2";

// One small pass inside the pending alert's transaction. Bound payload
// bytes even for shared events; octet_length reads SQLite's record headers.
const RECLAIM_ALERTS: i64 = 8;
const RECLAIM_LINKS: i64 = 32;
const RECLAIM_BYTES: i64 = 1 << 20;
const RECLAIM_TIME: Duration = Duration::from_millis(25);

// The just-inserted or reopened target is already unacknowledged. Its new
// change position also excludes it explicitly, even if it was oldest before.
const RECLAIM_OLDEST: &str = "SELECT seq, octet_length(event) FROM alerts \
     WHERE (acked_at_ns IS NOT NULL) = 1 AND changed_seq < ?1 ORDER BY changed_seq LIMIT ?2";

const RECLAIM_FILES: &str = "SELECT octet_length(e.event) FROM alert_events AS l \
     LEFT JOIN events AS e ON e.boot_id = l.boot_id AND e.event_id = l.event_id \
     WHERE l.alert_seq = ?1 LIMIT ?2";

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

/// First audit sequence beyond a batch, seeking from the previous page.
/// The offset is at most PRUNE_BATCH_MAX, even with many pinned receipts.
const NEXT_AUDIT: &str =
    "SELECT seq FROM action_audit WHERE seq > ?1 ORDER BY seq LIMIT 1 OFFSET ?2";

/// Audit records older than the cutoff whose alert is not stored, oldest
/// first. Walks the primary key and passes the records of stored alerts:
/// the audit grows with operator actions only, and the records of an
/// alert stay as long as the alert does.
/// Recovery uses the receipt itself, not the alert or its cited events.
/// Keep unresolved intents for investigation. For time-limited blocks only,
/// release unclaimed originals after the window, never before audit expiry.
/// Parse only bounded valid JSON; malformed claim evidence stays pinned.
const DELETE_OLD_AUDIT: &str = "DELETE FROM action_audit WHERE seq IN (SELECT a.seq \
     FROM action_audit AS a WHERE a.seq > ?6 AND a.seq <= ?7 AND a.at_ns < ?1 AND NOT (\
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

/// Live bytes as the connection sees them, including the current transaction.
fn live_bytes(conn: &Connection) -> Result<u64> {
    let (pages, size): (i64, i64) = conn
        .prepare_cached(LIVE_BYTES)?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    let pages = u64::try_from(pages).map_err(|_| Error::Malformed("page_count"))?;
    let size = u64::try_from(size).map_err(|_| Error::Malformed("page_size"))?;
    Ok(pages.saturating_mul(size))
}

/// The new evidence links are already visible, so removing an older alert
/// cannot orphan a shared event. An unsuccessful pass aborts the entire
/// write. The time bound is cooperative: it cannot interrupt SQLite I/O.
fn reclaim(tx: &Transaction<'_>, changed: i64, target: u64) -> Result<Pruned> {
    let start = Instant::now();
    let candidates: Vec<(i64, i64)> = tx
        .prepare_cached(RECLAIM_OLDEST)?
        .query_map([changed, RECLAIM_ALERTS], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut done = Pruned::default();
    let mut links = RECLAIM_LINKS;
    let mut budget = RECLAIM_BYTES;
    for (seq, bytes) in candidates {
        budget -= bytes;
        if budget < 0 || start.elapsed() >= RECLAIM_TIME {
            return Err(Error::Capacity);
        }
        let mut sizes = tx.prepare_cached(RECLAIM_FILES)?;
        for size in sizes.query_map([seq, links + 1], |row| row.get::<_, i64>(0))? {
            budget -= size?;
            links -= 1;
            if links < 0 || budget < 0 {
                return Err(Error::Capacity);
            }
        }
        if start.elapsed() >= RECLAIM_TIME {
            return Err(Error::Capacity);
        }
        remove_alert(tx, seq, &mut done)?;
        done.capped += 1;
        if live_bytes(tx)? <= target && start.elapsed() < RECLAIM_TIME {
            return Ok(done);
        }
    }
    Err(Error::Capacity)
}

impl Pruned {
    fn include_admissions(&mut self, other: Self) {
        self.capped = self.capped.saturating_add(other.capped);
        self.events = self.events.saturating_add(other.events);
        self.incidents = self.incidents.saturating_add(other.incidents);
    }
}

impl PruneProgress {
    pub(super) fn commit_alert(
        &mut self,
        tx: Transaction<'_>,
        changed: i64,
        max_bytes: u64,
    ) -> Result<()> {
        let target = max_bytes.saturating_sub(ACK_HEADROOM_BYTES);
        if max_bytes == u64::MAX || live_bytes(&tx)? <= target {
            return tx.commit().map_err(Error::from);
        }
        if target == 0 {
            return Err(Error::Capacity);
        }
        let reclaimed = reclaim(&tx, changed, target)?;
        tx.commit()?;
        self.admissions.include_admissions(reclaimed);
        Ok(())
    }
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
    /// Agent retention (ADR-0016). As with [`Store::prune`], except that
    /// even the size cap can remove **only acknowledged** alerts. Age and
    /// audit walks resume past pinned or young rows. The batch limit applies
    /// to new work; the counts also include earlier successful admission
    /// reclamation on this connection, without scheduling more work for it.
    pub fn prune_acknowledged(
        &mut self,
        retention: &Retention,
        now: WallTime,
        batch: usize,
    ) -> Result<Pruned> {
        let mut done = self.prune_with_clock(retention, now, batch, true, Instant::now)?;
        done.include_admissions(std::mem::take(&mut self.pruning.admissions));
        Ok(done)
    }

    /// Low-level pruning, **not for agent use**: may delete open alerts.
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
        self.prune_with_clock(retention, now, batch, false, Instant::now)
    }

    fn prune_with_clock(
        &mut self,
        retention: &Retention,
        now: WallTime,
        batch: usize,
        acknowledged_only: bool,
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
        let mut progress = if acknowledged_only {
            self.pruning
        } else {
            PruneProgress::default()
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mature = self.block_age.through(&tx, clock())?;

        let acked: Vec<(i64, i64, bool, i64)> = tx
            .prepare_cached(ACKED_OLDEST)?
            .query_map([limit + 1, progress.acked_after], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        for &(seq, acked_at, open, _) in acked.iter().take(batch) {
            if acked_at >= cutoff && !acknowledged_only {
                break;
            }
            if open || acked_at >= cutoff {
                continue;
            }
            remove_alert(&tx, seq, &mut done)?;
            done.expired += 1;
        }

        let mut through = i64::MAX;
        if acknowledged_only {
            let next: Option<i64> = tx
                .prepare_cached(NEXT_AUDIT)?
                .query_row([progress.audit_after, limit], |row| row.get(0))
                .optional()?;
            if let Some(next) = next {
                through = next - 1;
            }
        }
        done.audit = tx.prepare_cached(DELETE_OLD_AUDIT)?.execute(params![
            audit_cutoff,
            limit,
            block_cutoff,
            crate::manual::NFT_UNKNOWN,
            mature,
            progress.audit_after,
            through,
        ])?;
        // A pinned prefix must not hide later rows. Resume at the next
        // periodic run instead of spinning if a page freed nothing.
        progress.acked_after = if acked.len() > batch {
            acked[batch - 1].3
        } else {
            0
        };
        progress.audit_after = if through < i64::MAX { through } else { 0 };
        let mut more = if acknowledged_only {
            (done.expired > 0 && progress.acked_after > 0)
                || (done.audit > 0 && progress.audit_after > 0)
        } else {
            done.expired == batch || done.audit == batch
        };

        let mut bytes = live_bytes(&tx)?;
        let target = retention.max_bytes;
        let states: &[bool] = if acknowledged_only {
            &[true]
        } else {
            &[true, false]
        };
        for &acknowledged in states {
            if bytes <= target || done.capped == batch {
                break;
            }
            let left = batch - done.capped;
            let fetch = i64::try_from(left + 1).map_err(|_| Error::Encode)?;
            let oldest: Vec<i64> = tx
                .prepare_cached(OLDEST_CHANGED)?
                .query_map(params![acknowledged, fetch], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let pending = oldest.len() > left;
            for seq in oldest.into_iter().take(left) {
                remove_alert(&tx, seq, &mut done)?;
                done.capped += 1;
                bytes = live_bytes(&tx)?;
                if bytes <= target {
                    break;
                }
            }
            more |= bytes > target && pending;
        }
        more |= !acknowledged_only && done.capped > 0 && bytes > target;
        tx.commit()?;
        if acknowledged_only {
            self.pruning = progress;
        }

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

        let acked = plan(&store, ACKED_OLDEST, &[&10i64, &0i64]);
        uses(
            &acked,
            "alerts",
            "alerts_by_ack_change",
            "<expr>=? AND changed_seq>?",
        );
        uses(&acked, "l", "INTEGER PRIMARY KEY", "rowid=?");
        uses(&acked, "i", "INTEGER PRIMARY KEY", "rowid=?");
        let oldest = plan(&store, OLDEST_CHANGED, &[&true, &10i64]);
        uses(&oldest, "alerts", "alerts_by_ack_change", "<expr>=?");
        let reclaim = plan(&store, RECLAIM_OLDEST, &[&10i64, &RECLAIM_ALERTS]);
        uses(
            &reclaim,
            "alerts",
            "alerts_by_ack_change",
            "<expr>=? AND changed_seq<?",
        );
        let sizes = plan(&store, RECLAIM_FILES, &[&1i64, &RECLAIM_LINKS]);
        uses(&sizes, "l", "PRIMARY KEY", "alert_seq=?");
        uses(
            &sizes,
            "e",
            "sqlite_autoindex_events_1",
            "boot_id=? AND event_id=?",
        );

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
        // one lookup per record, no sort. Seek directly to the bounded page.
        let next = plan(&store, NEXT_AUDIT, &[&1i64, &10i64]);
        uses(&next, "action_audit", "INTEGER PRIMARY KEY", "rowid>?");
        let audit = plan(
            &store,
            DELETE_OLD_AUDIT,
            &[
                &0i64,
                &10i64,
                &0i64,
                &crate::manual::NFT_UNKNOWN,
                &0i64,
                &1i64,
                &11i64,
            ],
        );
        uses(&audit, "alerts", "sqlite_autoindex_alerts_1", key);
        uses(&audit, "a", "INTEGER PRIMARY KEY", "rowid>? AND rowid<?");
        assert!(!audit.iter().any(|d| d == "SCAN a"), "{audit:?}");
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
            let at = start + Duration::from_secs(elapsed);
            store
                .prune_with_clock(&limits, now, 8, false, || at)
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
