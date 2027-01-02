//! Opt-in socket history for display only, independent of alerts and their cursors.

use std::collections::VecDeque;
use std::time::Duration;

use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use syte_common::{
    List, NETWORK_PAGE_SIZE, NetworkCoverage, NetworkHistoryMs, NetworkParams, NetworkRecord,
    Protocol, WallTime,
};

use crate::sql::u64_to_sql;
use crate::{ACK_HEADROOM_BYTES, Error, Result, Store};

/// Maximum retained rows. Even a complete opt-out purge is one bounded batch.
pub const NETWORK_ROWS_MAX: u32 = 1024;
/// Maximum retained JSON bytes, independent of the live-page check.
pub const NETWORK_BYTES_MAX: u32 = 512 * 1024;
/// Leave space for alert writes as well as acknowledgements inside `store.max_bytes`.
pub const NETWORK_HEADROOM_BYTES: u64 = (2 << 20) + ACK_HEADROOM_BYTES;

const RECORD_MAX: u32 = 2048;

/// Result of admitting an entire batch. No part of a refused batch is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum NetworkAppend {
    /// Committed, with the number of earlier records removed by retention.
    Stored {
        /// Expired, out-of-scope or evicted by the history caps.
        removed: usize,
    },
    /// The live-page budget would not leave [`NETWORK_HEADROOM_BYTES`].
    Full,
}

/// The persistent part of a `network.list` response, not a live detection input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkHistory {
    /// Newest first by database admission, retaining each row's agent boot id.
    pub records: List<NetworkRecord, NETWORK_PAGE_SIZE>,
    /// Exclusive database cursor, absent at the end or after a gap.
    pub next_before: Option<u64>,
    /// The promised next record is gone or no longer visible. Restart from the newest.
    pub cursor_lost: bool,
}

fn features(udp: bool, accounting: bool) -> i64 {
    i64::from(udp) | (i64::from(accounting) << 1)
}

fn required(record: &NetworkRecord) -> i64 {
    features(
        record.fact.connection.protocol == Protocol::Udp,
        record.fact.traffic.is_some(),
    )
}

// Inclusive bounds in the column encoding. The age limit itself is exclusive.
struct Window {
    first: i64,
    last: i64,
    forbidden: i64,
}

fn window(scope: &NetworkCoverage, now: WallTime) -> Result<Option<Window>> {
    if !scope.enabled || scope.history_ms == 0 {
        return Ok(None);
    }
    if scope.history_ms > NetworkHistoryMs::MAX || (scope.dns && !scope.udp) {
        return Err(Error::Encode);
    }
    let span = u64::from(scope.history_ms) * 1_000_000;
    let now = now.as_unix_nanos();
    Ok(Some(Window {
        first: u64_to_sql(now.saturating_sub(span - 1)),
        last: u64_to_sql(now),
        forbidden: features(!scope.udp, !scope.accounting),
    }))
}

// Never wait behind another writer for low-priority history. Restore the
// connection's own timeout even if BEGIN IMMEDIATE failed.
pub(super) fn begin_network(conn: &Connection) -> Result<Transaction<'_>> {
    let ms: u32 = conn.pragma_query_value(None, "busy_timeout", |row| row.get(0))?;
    conn.busy_timeout(Duration::ZERO)?;
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate);
    conn.busy_timeout(Duration::from_millis(u64::from(ms)))?;
    Ok(tx?)
}

fn begin(conn: &Connection) -> Result<Transaction<'_>> {
    let tx = begin_network(conn)?;
    check_size(&tx)?;
    Ok(tx)
}

// A filtered read or a purge must be bounded even on a swapped file.
fn check_size(tx: &Transaction<'_>) -> Result<()> {
    let extra: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM network_history LIMIT 1 OFFSET ?1)",
        [NETWORK_ROWS_MAX],
        |row| row.get(0),
    )?;
    if extra {
        return Err(Error::Malformed("network history size"));
    }
    Ok(())
}

pub(super) fn fits(tx: &Transaction<'_>, max_bytes: u64) -> Result<bool> {
    let limit = max_bytes.saturating_sub(NETWORK_HEADROOM_BYTES);
    // Same live pages as alert admission, including indices and the pending transaction.
    Ok(tx.query_row(
        "SELECT p.page_count - f.freelist_count <= ?1 / s.page_size \
         FROM pragma_page_count AS p, pragma_freelist_count AS f, pragma_page_size AS s",
        [i64::try_from(limit).unwrap_or(i64::MAX)],
        |row| row.get(0),
    )?)
}

fn retain(tx: &Transaction<'_>, window: &Window) -> Result<usize> {
    let removed = tx.execute(
        "DELETE FROM network_history WHERE wall_ns NOT BETWEEN ?1 AND ?2 OR features & ?3 != 0",
        [window.first, window.last, window.forbidden],
    )?;
    // At most NETWORK_ROWS_MAX + NETWORK_PAGE_SIZE headers, never the JSON bodies.
    let (mut count, mut bytes): (u32, u32) = tx.query_row(
        "SELECT count(*), coalesce(sum(octet_length(record)), 0) FROM network_history",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if count <= NETWORK_ROWS_MAX && bytes <= NETWORK_BYTES_MAX {
        return Ok(removed);
    }
    // Keep a page of transitions even if a flood rotates every UDP operation.
    // Walk oldest first, deferring up to a page of non-operations. The next
    // transition releases the oldest deferred one. A page plus the incoming
    // batch always fits both caps. Inspect UDP JSON only on overflow.
    let mut deferred = VecDeque::new();
    let mut evict = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT cursor, octet_length(record), CASE WHEN features & 1 != 0 \
             AND octet_length(record) <= ?1 THEN json_extract(record, '$.fact.phase') \
             IN ('udp_send', 'udp_receive', 'transfer') ELSE 0 END FROM network_history ORDER BY cursor",
        )?;
        let mut rows = stmt.query([RECORD_MAX])?;
        while count > NETWORK_ROWS_MAX || bytes > NETWORK_BYTES_MAX {
            let row = rows
                .next()?
                .ok_or(Error::Malformed("network history size"))?;
            let mut candidate = (row.get::<_, i64>(0)?, row.get::<_, u32>(1)?);
            if !row.get::<_, bool>(2)? {
                deferred.push_back(candidate);
                if deferred.len() <= NETWORK_PAGE_SIZE {
                    continue;
                }
                candidate = deferred
                    .pop_front()
                    .ok_or(Error::Malformed("network history size"))?;
            }
            evict.push(candidate.0);
            count -= 1;
            bytes = bytes
                .checked_sub(candidate.1)
                .ok_or(Error::Malformed("network history size"))?;
        }
    }
    let mut delete = tx.prepare_cached("DELETE FROM network_history WHERE cursor = ?1")?;
    for cursor in &evict {
        delete.execute([cursor])?;
    }
    Ok(removed + evict.len())
}

const INSERT: &str = "INSERT INTO network_history (boot_id, record_seq, wall_ns, features, record) \
     SELECT ?1, ?2, ?3, ?4, ?5 WHERE NOT EXISTS (SELECT 1 FROM network_history \
     WHERE boot_id = ?1 AND record_seq >= ?2)";

const PAGE: &str = "SELECT cursor, CASE WHEN length(boot_id) = 16 THEN boot_id ELSE x'' END, \
     record_seq, wall_ns, features, CASE WHEN octet_length(record) <= ?5 THEN record ELSE '' END \
     FROM network_history WHERE cursor <= ?1 AND wall_ns BETWEEN ?2 AND ?3 AND features & ?4 = 0 \
     ORDER BY cursor DESC LIMIT ?6";

fn decode(row: &rusqlite::Row<'_>) -> Result<NetworkRecord> {
    let error = || Error::Malformed("network record");
    let json: String = row.get(5)?;
    let record: NetworkRecord = serde_json::from_str(&json).map_err(|_| error())?;
    if !record.valid()
        || record.boot_id.as_bytes()[..] != row.get::<_, Vec<u8>>(1)?
        || u64_to_sql(record.seq) != row.get::<_, i64>(2)?
        || u64_to_sql(record.fact.wall.as_unix_nanos()) != row.get::<_, i64>(3)?
        || required(&record) != row.get::<_, i64>(4)?
        || serde_json::to_string(&record).map_err(|_| error())? != json
    {
        return Err(error());
    }
    Ok(record)
}

impl Store {
    /// Admit 1 to `NETWORK_PAGE_SIZE` records in order on the store worker. Supply
    /// the effective scope, current wall time and the store's whole `max_bytes`.
    /// Invalid, expired, future, duplicate, out-of-order or out-of-scope input is
    /// [`Error::Encode`]. Failure or [`NetworkAppend::Full`] rolls back the batch,
    /// its cursor positions and all attempted removals. Never evicts alerts.
    pub fn append_network(
        &mut self,
        records: &[NetworkRecord],
        scope: &NetworkCoverage,
        now: WallTime,
        max_bytes: u64,
    ) -> Result<NetworkAppend> {
        let window = window(scope, now)?.ok_or(Error::Encode)?;
        if scope.paused || records.is_empty() || records.len() > NETWORK_PAGE_SIZE {
            return Err(Error::Encode);
        }
        let tx = begin(&self.conn)?;
        {
            let mut insert = tx.prepare_cached(INSERT)?;
            for record in records {
                let at = u64_to_sql(record.fact.wall.as_unix_nanos());
                let flags = required(record);
                if !record.valid()
                    || !(window.first..=window.last).contains(&at)
                    || flags & window.forbidden != 0
                {
                    return Err(Error::Encode);
                }
                let json = serde_json::to_string(record).map_err(|_| Error::Encode)?;
                if u32::try_from(json.len()).map_err(|_| Error::Encode)? > RECORD_MAX
                    || serde_json::from_str::<NetworkRecord>(&json).map_err(|_| Error::Encode)?
                        != *record
                    || insert.execute(params![
                        &record.boot_id.as_bytes()[..],
                        u64_to_sql(record.seq),
                        at,
                        flags,
                        json
                    ])? != 1
                {
                    return Err(Error::Encode);
                }
            }
        }
        let removed = retain(&tx, &window)?;
        if !fits(&tx, max_bytes)? {
            return Ok(NetworkAppend::Full);
        }
        tx.commit()?;
        Ok(NetworkAppend::Stored { removed })
    }

    /// Read one snapshot, applying scope and expiry before the limit, even when
    /// maintenance has not run yet. An inaccessible scope yields no records.
    /// Discard cached pages on agent boot, generation or access changes.
    pub fn list_network(
        &self,
        params: &NetworkParams,
        scope: &NetworkCoverage,
        now: WallTime,
    ) -> Result<NetworkHistory> {
        if !params.valid() {
            return Err(Error::Encode);
        }
        let unavailable = NetworkHistory {
            cursor_lost: params.before.is_some(),
            ..Default::default()
        };
        let Some(window) = window(scope, now)?.filter(|_| !scope.paused) else {
            return Ok(unavailable);
        };
        let upper = match params.before {
            None => i64::MAX,
            Some(n) => match i64::try_from(n) {
                Ok(n) => n - 1,
                Err(_) => return Ok(unavailable),
            },
        };
        let tx = self.conn.unchecked_transaction()?;
        check_size(&tx)?;
        let mut stmt = tx.prepare_cached(PAGE)?;
        let mut rows = stmt.query(params![
            upper,
            window.first,
            window.last,
            window.forbidden,
            RECORD_MAX,
            i64::from(params.limit) + 1,
        ])?;
        let mut records = Vec::<NetworkRecord>::with_capacity(usize::from(params.limit));
        let mut next_before = None;
        while let Some(row) = rows.next()? {
            let cursor: i64 = row.get(0)?;
            if cursor <= 0 {
                return Err(Error::Malformed("network cursor"));
            }
            if records.is_empty() && params.before.is_some() && cursor != upper {
                return Ok(unavailable);
            }
            if records.len() == usize::from(params.limit) {
                // Promise this exact next row, including across holes from out-of-order
                // expiry. Its disappearance must not look like a clean end of history.
                next_before = Some(cursor.cast_unsigned() + 1);
                break;
            }
            let record = decode(row)?;
            if records
                .iter()
                .any(|r| r.boot_id == record.boot_id && r.seq <= record.seq)
            {
                return Err(Error::Malformed("network sequence"));
            }
            records.push(record);
        }
        if records.is_empty() {
            return Ok(unavailable);
        }
        Ok(NetworkHistory {
            records: List::from_items(records),
            next_before,
            cursor_lost: false,
        })
    }

    /// Call at startup, on every scope change (including opt-out) and periodically
    /// on the store worker. Removes expired, future and revoked records. Pause
    /// hides retained history; disabling persistence or losing alert headroom
    /// clears it. Returns the number removed, at most [`NETWORK_ROWS_MAX`].
    pub fn prune_network(
        &mut self,
        scope: &NetworkCoverage,
        now: WallTime,
        max_bytes: u64,
    ) -> Result<usize> {
        self.maintain_network(scope, now, max_bytes)
            .map(|(removed, _)| removed)
    }

    /// Like [`Self::prune_network`], also reporting how many otherwise visible
    /// rows were sacrificed for alert space. Pause does not revoke those rows.
    pub fn maintain_network(
        &mut self,
        scope: &NetworkCoverage,
        now: WallTime,
        max_bytes: u64,
    ) -> Result<(usize, usize)> {
        let window = window(scope, now)?;
        // With persistence off, an empty store needs no write lock. In
        // particular an unrelated writer is not a failed opt-out purge.
        if window.is_none()
            && !self
                .conn
                .query_row("SELECT EXISTS (SELECT 1 FROM network_history)", [], |row| {
                    row.get::<_, bool>(0)
                })?
        {
            return Ok((0, 0));
        }
        let tx = begin(&self.conn)?;
        let result = match window {
            Some(window) if fits(&tx, max_bytes)? => (retain(&tx, &window)?, 0),
            Some(window) => {
                let visible: u16 = tx.query_row(
                    "SELECT count(*) FROM network_history WHERE wall_ns BETWEEN ?1 AND ?2 \
                     AND features & ?3 = 0",
                    [window.first, window.last, window.forbidden],
                    |row| row.get(0),
                )?;
                (
                    tx.execute("DELETE FROM network_history", [])?,
                    usize::from(visible),
                )
            }
            None => (tx.execute("DELETE FROM network_history", [])?, 0),
        };
        tx.commit()?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use syte_common::{
        Alert, BootId, ByteSource, Category, Confidence, Connection as Endpoints, Direction, Event,
        EventId, EventKey, EventPayload, Evidence, FileId, HostId, MonoTime, NameText, NetActor,
        NetPhase, NetworkFact, NetworkGaps, NetworkPage, PeerSource, ProcessKey, Severity,
        SocketKey, TitleText, Traffic, User,
    };

    use super::*;
    use crate::alerts::tests::plan;
    use crate::support::TempDir;

    const BOOT: BootId = BootId::from_bytes([1; 16]);
    const OTHER: BootId = BootId::from_bytes([2; 16]);
    const NOW: WallTime = WallTime::from_unix_nanos(10_000_000);
    const CAP: u64 = 16 << 20;

    fn scope() -> NetworkCoverage {
        NetworkCoverage {
            enabled: true,
            history_ms: 1,
            ..Default::default()
        }
    }

    fn record(seq: u64) -> NetworkRecord {
        NetworkRecord {
            boot_id: BOOT,
            seq,
            fact: NetworkFact {
                at: MonoTime::from_nanos(10),
                wall: NOW,
                phase: NetPhase::Attempt,
                socket: None,
                connection: Endpoints {
                    protocol: Protocol::Tcp,
                    direction: Some(Direction::Outbound),
                    local: None,
                    remote: Some("192.0.2.1:443".parse().unwrap()),
                },
                peer_source: None,
                process: None,
                actor: NetActor::Unknown,
                cgroup: None,
                ifindex: None,
                started: None,
                errno: None,
                traffic: None,
            },
            event: None,
            executable: None,
        }
    }

    fn large(seq: u64) -> NetworkRecord {
        let mut r = record(seq);
        r.fact.actor = NetActor::Caller;
        r.fact.process = Some(ProcessKey::new(7, 5));
        r.fact.socket = Some(SocketKey {
            netns: u64::MAX,
            lifetime: u64::MAX,
        });
        r.fact.phase = NetPhase::UdpSend;
        r.fact.connection.protocol = Protocol::Udp;
        r.fact.connection.local = Some("[2001:db8::1]:40000".parse().unwrap());
        r.fact.connection.remote = Some("[2001:db8::2]:53".parse().unwrap());
        r.fact.peer_source = Some(PeerSource::ConnectedSocket);
        r.fact.traffic = Some(Traffic {
            source: ByteSource::Syscall,
            sent: Some(u64::MAX),
            received: None,
            sent_packets: None,
            received_packets: None,
        });
        r.event = Some(EventKey {
            boot_id: BOOT,
            event_id: EventId::new(u64::MAX),
        });
        r.executable = Some(FileId::new(u64::MAX, u128::MAX));
        r
    }

    fn store(tmp: &TempDir) -> Store {
        Store::open(&tmp.path().join("state")).unwrap()
    }

    fn save(db: &mut Store, records: &[NetworkRecord]) {
        assert_eq!(
            db.append_network(records, &scope(), NOW, CAP).unwrap(),
            NetworkAppend::Stored { removed: 0 }
        );
    }

    fn list(db: &Store, scope: &NetworkCoverage, now: WallTime) -> NetworkHistory {
        db.list_network(&NetworkParams::default(), scope, now)
            .unwrap()
    }

    fn next(before: Option<u64>) -> NetworkParams {
        NetworkParams { before, limit: 1 }
    }

    #[test]
    fn stable_exclusive_pages_across_boots_and_new_inserts() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        let old = record(u64::MAX);
        save(&mut db, &[record(1), old.clone()]);
        drop(db);
        let mut db = store(&tmp);
        let first = NetworkRecord {
            boot_id: OTHER,
            ..record(1)
        };
        save(&mut db, std::slice::from_ref(&first));
        let page = |db: &Store, params: NetworkParams| {
            let history = db.list_network(&params, &scope(), NOW).unwrap();
            let page = NetworkPage {
                boot_id: OTHER,
                at: MonoTime::from_nanos(10),
                wall: NOW,
                generation: 1,
                next_before: history.next_before,
                records: history.records,
                traffic: List::new(),
                totals: None,
                packets: None,
                dns: List::new(),
                context: None,
                activity: None,
                coverage: scope(),
                gaps: NetworkGaps {
                    cursor_lost: history.cursor_lost,
                    ..Default::default()
                },
            };
            assert!(page.valid_for(&params));
            page
        };
        let one = page(&db, next(None));
        assert_eq!(one.records.items(), [first]);
        assert_eq!(one.next_before, Some(3));
        save(
            &mut db,
            &[NetworkRecord {
                boot_id: OTHER,
                ..record(2)
            }],
        );
        let two = page(&db, next(one.next_before));
        assert!(two.continues(&one, &next(one.next_before)));
        assert_eq!(two.records.items(), [old]);
        let three = page(&db, next(two.next_before));
        assert!(three.continues(&two, &next(two.next_before)));
        assert_eq!(three.records.items(), [record(1)]);
        assert_eq!(three.next_before, None);
        assert_eq!(db.last_change().unwrap().get(), 0);
    }

    #[test]
    fn expiry_holes_and_lost_continuations_are_distinct() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        let mut expires = record(2);
        expires.fact.wall = WallTime::from_unix_nanos(9_000_001);
        save(&mut db, &[record(1), expires, record(3)]);
        let promised = db
            .list_network(&next(None), &scope(), NOW)
            .unwrap()
            .next_before;
        assert_eq!(promised, Some(3));
        let later = WallTime::from_unix_nanos(10_000_001);
        let gap = db.list_network(&next(promised), &scope(), later).unwrap();
        assert!(gap.cursor_lost && gap.records.items().is_empty() && gap.next_before.is_none());
        let restart = db.list_network(&next(None), &scope(), later).unwrap();
        assert_eq!(restart.next_before, Some(2));
        assert_eq!(db.prune_network(&scope(), later, CAP).unwrap(), 1);
        let last = db
            .list_network(&next(restart.next_before), &scope(), later)
            .unwrap();
        assert_eq!(last.records.items(), [record(1)]);
        assert!(!last.cursor_lost && last.next_before.is_none());
        let backwards = WallTime::from_unix_nanos(9_999_999);
        assert!(list(&db, &scope(), backwards).records.items().is_empty());
        assert_eq!(db.prune_network(&scope(), backwards, CAP).unwrap(), 2);
        assert!(
            db.list_network(&next(restart.next_before), &scope(), NOW)
                .unwrap()
                .cursor_lost
        );
    }

    #[test]
    fn invalid_or_stale_input_rolls_back_the_whole_batch_and_cursor() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        save(&mut db, &[record(1)]);
        let mut expired = record(3);
        expired.fact.wall = WallTime::from_unix_nanos(9_000_000);
        let mut future = record(3);
        future.fact.wall = WallTime::from_unix_nanos(10_000_001);
        let mut bad = record(3);
        bad.event = Some(EventKey {
            boot_id: OTHER,
            event_id: EventId::new(3),
        });
        for rejected in [
            bad,
            expired,
            future,
            record(0),
            record(1),
            record(2),
            large(3),
        ] {
            assert!(matches!(
                db.append_network(&[record(2), rejected], &scope(), NOW, CAP),
                Err(Error::Encode)
            ));
        }
        let too_many: Vec<_> = (2..).map(record).take(NETWORK_PAGE_SIZE + 1).collect();
        assert!(db.append_network(&too_many, &scope(), NOW, CAP).is_err());
        save(&mut db, &[record(4)]);
        assert!(db.append_network(&[record(3)], &scope(), NOW, CAP).is_err());
        assert_eq!(
            db.list_network(&next(None), &scope(), NOW)
                .unwrap()
                .next_before,
            Some(2)
        );
        assert_eq!(
            list(&db, &scope(), NOW).records.items(),
            [record(4), record(1)]
        );
        for params in [
            next(Some(0)),
            NetworkParams {
                limit: 0,
                before: None,
            },
            NetworkParams {
                limit: 65,
                before: None,
            },
        ] {
            assert!(db.list_network(&params, &scope(), NOW).is_err());
        }
        assert!(
            db.list_network(&next(Some(u64::MAX)), &scope(), NOW)
                .unwrap()
                .cursor_lost
        );
    }

    #[test]
    fn scope_is_enforced_before_maintenance_and_opt_out_does_not_reuse_cursors() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        let mut full = NetworkCoverage {
            udp: true,
            accounting: true,
            ..scope()
        };
        let mut udp = large(2);
        udp.fact.traffic = None;
        let rows = [record(1), udp.clone(), large(3)];
        assert_eq!(
            db.append_network(&rows, &full, NOW, CAP).unwrap(),
            NetworkAppend::Stored { removed: 0 }
        );
        assert_eq!(list(&db, &full, NOW).records.items()[0], large(3));
        let cursor = db
            .list_network(&next(None), &full, NOW)
            .unwrap()
            .next_before;
        let paused = NetworkCoverage {
            paused: true,
            ..full.clone()
        };
        let memory = NetworkCoverage {
            history_ms: 0,
            ..full.clone()
        };
        for hidden in [&paused, &memory, &NetworkCoverage::default()] {
            assert_eq!(list(&db, hidden, NOW), NetworkHistory::default());
            assert!(
                db.list_network(&next(cursor), hidden, NOW)
                    .unwrap()
                    .cursor_lost
            );
            assert!(db.append_network(&[record(4)], hidden, NOW, CAP).is_err());
        }
        assert_eq!(db.prune_network(&paused, NOW, CAP).unwrap(), 0);
        full.accounting = false;
        assert_eq!(list(&db, &full, NOW).records.items(), [udp, record(1)]);
        assert!(db.append_network(&[large(4)], &full, NOW, CAP).is_err());
        assert_eq!(db.prune_network(&full, NOW, CAP).unwrap(), 1);
        assert_eq!(list(&db, &scope(), NOW).records.items(), [record(1)]);
        assert_eq!(db.prune_network(&scope(), NOW, CAP).unwrap(), 1);
        assert_eq!(db.prune_network(&memory, NOW, CAP).unwrap(), 1);
        drop(db);
        let mut db = store(&tmp);
        assert_eq!(list(&db, &full, NOW), NetworkHistory::default());
        save(&mut db, &[record(4), record(5)]);
        assert!(
            db.list_network(&next(cursor), &full, NOW)
                .unwrap()
                .cursor_lost
        );
        assert_eq!(
            db.list_network(&next(None), &full, NOW)
                .unwrap()
                .next_before,
            Some(5)
        );
        assert_eq!(
            db.prune_network(&NetworkCoverage::default(), NOW, CAP)
                .unwrap(),
            2
        );
    }

    #[test]
    fn binds_and_unknown_peers_round_trip_only_within_udp_scope() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        let full = NetworkCoverage {
            udp: true,
            accounting: true,
            ..scope()
        };
        let mut unknown = large(1);
        unknown.fact.connection.remote = None;
        unknown.fact.peer_source = None;
        let mut bind = large(2);
        bind.fact.phase = NetPhase::UdpBind;
        bind.fact.traffic = None;
        bind.fact.connection.remote = None;
        bind.fact.connection.direction = None;
        bind.fact.peer_source = None;
        let rows = [unknown, bind];
        assert!(rows.iter().all(NetworkRecord::valid));
        assert!(db.append_network(&rows, &scope(), NOW, CAP).is_err());
        assert_eq!(
            db.append_network(&rows, &full, NOW, CAP).unwrap(),
            NetworkAppend::Stored { removed: 0 }
        );
        let [unknown, bind] = rows;
        assert_eq!(list(&db, &full, NOW).records.items(), [bind, unknown]);
        assert!(list(&db, &scope(), NOW).records.items().is_empty());
    }

    #[test]
    fn caps_keep_the_newest_prefix_and_report_each_eviction() {
        for (make, byte_bound) in [(record as fn(u64) -> NetworkRecord, false), (large, true)] {
            let tmp = TempDir::new();
            let mut db = store(&tmp);
            let full = NetworkCoverage {
                udp: true,
                accounting: true,
                ..scope()
            };
            let all: Vec<_> = (1..=u64::from(NETWORK_ROWS_MAX) + 64).map(make).collect();
            let mut removed = 0;
            for batch in all.chunks(NETWORK_PAGE_SIZE) {
                let NetworkAppend::Stored { removed: n } =
                    db.append_network(batch, &full, NOW, CAP).unwrap()
                else {
                    panic!("unexpected live-page refusal");
                };
                removed += n;
            }
            let mut params = NetworkParams::default();
            let mut retained = Vec::new();
            loop {
                let page = db.list_network(&params, &full, NOW).unwrap();
                assert!(!page.cursor_lost && !page.records.is_truncated());
                retained.extend_from_slice(page.records.items());
                assert!(retained.len() <= all.len());
                params.before = page.next_before;
                if params.before.is_none() {
                    break;
                }
            }
            retained.reverse();
            assert_eq!(retained, all[removed..]);
            let bytes = |r: &NetworkRecord| serde_json::to_vec(r).unwrap().len();
            let used: usize = retained.iter().map(bytes).sum();
            let max = usize::try_from(NETWORK_BYTES_MAX).unwrap();
            assert!(used <= max);
            if byte_bound {
                assert!(removed > 64 && used + bytes(&all[removed - 1]) > max);
            } else {
                assert_eq!(removed, 64);
            }
        }
    }

    #[test]
    fn rotating_udp_operations_keep_a_page_of_transitions_and_expose_evicted_cursors() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        let full = NetworkCoverage {
            udp: true,
            accounting: true,
            ..scope()
        };
        let mut transitions: Vec<_> = (1..=64).map(record).collect();
        let mut bind = large(2);
        bind.fact.phase = NetPhase::UdpBind;
        bind.fact.connection.direction = None;
        bind.fact.connection.remote = None;
        bind.fact.peer_source = None;
        bind.fact.traffic = None;
        transitions[1] = bind;
        assert_eq!(
            db.append_network(&transitions, &full, NOW, CAP).unwrap(),
            NetworkAppend::Stored { removed: 0 }
        );
        let mut flood: Vec<_> = (65..=2048).map(large).collect();
        flood.extend((2049..=2112).map(|seq| {
            let mut row = large(seq);
            row.fact.phase = NetPhase::Transfer;
            row.fact.peer_source = None;
            row
        }));
        flood.extend((2113..=3136).map(large));
        let mut removed = 0;
        let mut cursor = None;
        for batch in flood.chunks(NETWORK_PAGE_SIZE) {
            let NetworkAppend::Stored { removed: n } =
                db.append_network(batch, &full, NOW, CAP).unwrap()
            else {
                panic!("unexpected live-page refusal");
            };
            removed += n;
            if cursor.is_none() {
                cursor = db
                    .list_network(&next(None), &full, NOW)
                    .unwrap()
                    .next_before;
            }
        }
        assert!(
            db.list_network(&next(cursor), &full, NOW)
                .unwrap()
                .cursor_lost
        );
        let mut params = NetworkParams::default();
        let mut retained = Vec::new();
        loop {
            let page = db.list_network(&params, &full, NOW).unwrap();
            assert!(!page.cursor_lost);
            retained.extend_from_slice(page.records.items());
            params.before = page.next_before;
            if params.before.is_none() {
                break;
            }
        }
        retained.reverse();
        assert_eq!(&retained[..64], &transitions);
        assert_eq!(&retained[64..], &flood[removed..]);
        assert!(retained.len() <= 1024);
        let bytes: usize = retained
            .iter()
            .map(|r| serde_json::to_vec(r).unwrap().len())
            .sum();
        assert!(bytes <= 512 * 1024);
        assert_eq!(db.last_change().unwrap().get(), 0);
    }

    #[test]
    fn pressure_counts_only_in_scope_unexpired_records() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        let full = NetworkCoverage {
            udp: true,
            accounting: true,
            ..scope()
        };
        let mut expires = record(2);
        expires.fact.wall = WallTime::from_unix_nanos(9_000_001);
        assert_eq!(
            db.append_network(&[record(1), expires, large(3)], &full, NOW, CAP)
                .unwrap(),
            NetworkAppend::Stored { removed: 0 }
        );
        let later = WallTime::from_unix_nanos(10_000_001);
        let paused = NetworkCoverage {
            paused: true,
            ..scope()
        };
        assert_eq!(db.maintain_network(&paused, later, 0).unwrap(), (3, 1));
        assert!(list(&db, &full, NOW).records.items().is_empty());
    }

    #[test]
    fn headroom_refusal_rolls_back_retention_and_never_reclaims_an_alert() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        let alert = Event {
            event_id: EventId::new(1),
            boot_id: BOOT,
            host_id: HostId::from_bytes([5; 16]),
            ts_mono_ns: MonoTime::from_nanos(10),
            ts_wall: NOW,
            proc: None,
            payload: EventPayload::AlertRaise(Alert {
                rule_id: NameText::from("LNX-TEST-0001"),
                title: TitleText::from("Test"),
                category: Category::Behavior,
                severity: Severity::Low,
                confidence: Confidence::Low,
                attack: List::new(),
                count: NonZeroU32::MIN,
                evidence: Evidence::default(),
            }),
        };
        let key = EventKey {
            boot_id: BOOT,
            event_id: alert.event_id,
        };
        db.store_alert_bounded(&alert, &[], CAP).unwrap();
        db.acknowledge_alert(
            key,
            &User {
                id: None,
                name: Some(NameText::from("admin")),
            },
            NOW,
        )
        .unwrap();
        let prior = db.get_alert(key).unwrap().unwrap();
        save(&mut db, &[record(1)]);
        let live: i64 = db.conn.query_row(
            "SELECT (page_count - freelist_count) * page_size FROM pragma_page_count, pragma_freelist_count, pragma_page_size",
            [], |row| row.get(0),
        ).unwrap();
        let cap = u64::try_from(live).unwrap() + NETWORK_HEADROOM_BYTES;
        // The existing store fits exactly. Only the pending inserts add pages.
        let growth: Vec<_> = (2..).map(record).take(NETWORK_PAGE_SIZE).collect();
        assert_eq!(
            db.append_network(&growth, &scope(), NOW, cap).unwrap(),
            NetworkAppend::Full
        );
        assert_eq!(list(&db, &scope(), NOW).records.items(), [record(1)]);
        let later = WallTime::from_unix_nanos(u64::MAX);
        let mut latest = record(2);
        latest.fact.wall = later;
        let batch = [latest.clone()];
        for budget in [0, ACK_HEADROOM_BYTES, cap - 1] {
            assert_eq!(
                db.append_network(&batch, &scope(), later, budget).unwrap(),
                NetworkAppend::Full
            );
            assert_eq!(list(&db, &scope(), NOW).records.items(), [record(1)]);
        }
        assert_eq!(
            db.append_network(&batch, &scope(), later, cap).unwrap(),
            NetworkAppend::Stored { removed: 1 }
        );
        assert_eq!(list(&db, &scope(), later).records.items(), [latest]);
        assert_eq!(db.prune_network(&scope(), later, cap - 1).unwrap(), 1);
        assert_eq!(db.get_alert(key).unwrap().unwrap(), prior);
        assert_eq!(db.last_change().unwrap().get(), 2);
    }

    #[test]
    fn malformed_metadata_fails_the_page_instead_of_skipping_a_row() {
        for sql in [
            "UPDATE network_history SET record = '{}' WHERE cursor = 1",
            "UPDATE network_history SET record = json_set(record, '$.extra', 1) WHERE cursor = 1",
            "UPDATE network_history SET record = json_set(record, '$.fact.actor', 'caller') WHERE cursor = 1",
            "UPDATE network_history SET record_seq = 0 WHERE cursor = 1",
            "UPDATE network_history SET boot_id = zeroblob(16) WHERE cursor = 1",
            "UPDATE network_history SET wall_ns = wall_ns - 1 WHERE cursor = 1",
        ] {
            let tmp = TempDir::new();
            let mut db = store(&tmp);
            save(&mut db, &[record(1), record(2)]);
            db.conn.execute(sql, []).unwrap();
            assert!(matches!(
                db.list_network(&NetworkParams::default(), &scope(), NOW),
                Err(Error::Malformed(_))
            ));
        }
    }

    #[test]
    fn oversized_columns_and_history_are_refused() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        save(&mut db, &[record(1)]);
        assert!(
            db.conn
                .execute(
                    "UPDATE network_history SET record = printf('%2049s','')",
                    []
                )
                .is_err()
        );
        db.conn.execute(
            "WITH RECURSIVE extra(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM extra WHERE n < ?1) \
             INSERT INTO network_history (boot_id, record_seq, wall_ns, features, record) \
             SELECT zeroblob(16), n, 0, 0, '{}' FROM extra",
            [NETWORK_ROWS_MAX],
        ).unwrap();
        assert!(matches!(
            db.list_network(&NetworkParams::default(), &scope(), NOW),
            Err(Error::Malformed("network history size"))
        ));
        assert!(db.append_network(&[record(2)], &scope(), NOW, CAP).is_err());
        assert!(db.prune_network(&scope(), NOW, CAP).is_err());
    }

    #[test]
    fn an_empty_opt_out_needs_no_lock_and_busy_writes_leave_the_alert_timeout_intact() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        let second = store(&tmp);
        let writer =
            Transaction::new_unchecked(&second.conn, TransactionBehavior::Immediate).unwrap();
        let start = std::time::Instant::now();
        assert_eq!(
            db.prune_network(&NetworkCoverage::default(), NOW, CAP)
                .unwrap(),
            0
        );
        assert!(db.append_network(&[record(1)], &scope(), NOW, CAP).is_err());
        let key = EventKey {
            boot_id: BOOT,
            event_id: EventId::new(1),
        };
        let update = |db: &mut Store| db.update_alert_bounded(key, NonZeroU32::MIN, NOW, CAP);
        assert!(matches!(update(&mut db), Err(Error::Database(e))
            if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)));
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "missed the alert retry window"
        );
        writer.rollback().unwrap();
        assert!(matches!(update(&mut db), Err(Error::NotFound(k)) if k == key));
        let restored: u32 = db
            .conn
            .pragma_query_value(None, "busy_timeout", |r| r.get(0))
            .unwrap();
        assert_eq!(
            Duration::from_millis(u64::from(restored)),
            crate::open::BUSY_TIMEOUT
        );
    }

    #[test]
    fn busy_and_exhausted_database_never_commit_partial_history() {
        let tmp = TempDir::new();
        let mut db = store(&tmp);
        save(&mut db, &[record(1)]);
        let second = store(&tmp);
        let writer =
            Transaction::new_unchecked(&second.conn, TransactionBehavior::Immediate).unwrap();
        db.conn.busy_timeout(Duration::from_millis(37)).unwrap();
        assert!(db.append_network(&[record(2)], &scope(), NOW, CAP).is_err());
        assert!(
            db.prune_network(&NetworkCoverage::default(), NOW, CAP)
                .is_err()
        );
        let restored: i64 = db
            .conn
            .pragma_query_value(None, "busy_timeout", |r| r.get(0))
            .unwrap();
        assert_eq!(restored, 37);
        writer.rollback().unwrap();
        db.conn
            .execute(
                "UPDATE sqlite_sequence SET seq = ?1 WHERE name = 'network_history'",
                [i64::MAX - 1],
            )
            .unwrap();
        assert!(
            db.append_network(&[record(2), record(3)], &scope(), NOW, CAP)
                .is_err()
        );
        assert_eq!(list(&db, &scope(), NOW).records.items(), [record(1)]);
        save(&mut db, &[record(2)]);
        assert_eq!(
            list(&db, &scope(), NOW).records.items(),
            [record(2), record(1)]
        );
    }

    #[test]
    fn paging_and_boot_order_use_index_seeks() {
        let tmp = TempDir::new();
        let db = store(&tmp);
        let page = plan(
            &db,
            PAGE,
            &[&9i64, &0i64, &100i64, &0i64, &RECORD_MAX, &65i64],
        );
        assert!(
            page.iter()
                .any(|p| p.contains("INTEGER PRIMARY KEY (rowid<?)")),
            "{page:?}"
        );
        assert!(!page.iter().any(|p| p.contains("TEMP B-TREE")));
        let boot = &BOOT.as_bytes()[..];
        let insert = plan(&db, INSERT, &[&boot, &1i64, &1i64, &0i64, &"{}"]);
        assert!(
            insert
                .iter()
                .any(|p| p.contains("boot_id=? AND record_seq>?")),
            "{insert:?}"
        );
    }
}
