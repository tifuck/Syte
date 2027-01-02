//! Optional caller-image learning. Only the store worker updates the minute
//! aggregates; a committed snapshot supports bounded, in-memory lookups.

use std::collections::HashMap;
use std::net::IpAddr;

use rusqlite::{Transaction, params};
use syte_common::{
    ByteSource, Direction, FileId, NetActor, NetPhase, NetworkCoverage, NetworkHistoryMs,
    NetworkRecord, PeerSource, Protocol, WallTime,
};

use crate::network::{begin_network, fits};
use crate::sql::{u64_from_sql, u64_to_sql};
use crate::{Error, Result, Store};

const MINUTE: u64 = 60_000_000_000;
const ROWS: usize = 512;
const PER_IMAGE: usize = 64;
const DISTINCT: usize = 32;
/// Maximum observations in one low-priority transaction.
pub const BASELINE_BATCH_MAX: usize = 256;

// Never mix namespaces, protocols, directions or UDP provenance.
type Lane = (u64, bool, Direction, Option<PeerSource>);

/// A projection of a verified live operation. Not a socket record, event,
/// process identifier, display label or DNS name.
#[derive(Debug, Clone, Copy)]
pub struct NetworkObservation {
    image: FileId,
    lane: Lane,
    at: u64,
    peer: IpAddr,
    service: u16,
    sent: Option<u64>,
    received: Option<u64>,
}

impl NetworkObservation {
    /// Only a verified caller at observation, never an originator, a holder,
    /// a connected-only UDP peer or cumulative counters spanning callers.
    pub fn from_live(record: &NetworkRecord) -> Option<Self> {
        let fact = &record.fact;
        let image = record.executable?;
        if !record.valid() || image.object() == 0 || fact.actor != NetActor::Caller {
            return None;
        }
        let peer = fact.peer_evidence()?;
        if peer.ip().to_canonical().is_loopback() {
            return None;
        }
        let udp = fact.connection.protocol == Protocol::Udp;
        let direction = fact.connection.direction?;
        match fact.phase {
            NetPhase::Attempt | NetPhase::Accept => {}
            NetPhase::UdpSend | NetPhase::UdpReceive
                if fact.peer_source == Some(PeerSource::Message) => {}
            NetPhase::Transfer if !udp => {}
            _ => return None,
        }
        if fact
            .traffic
            .is_some_and(|t| t.source != ByteSource::Syscall)
        {
            return None;
        }
        let service = match direction {
            Direction::Outbound => peer.port(),
            Direction::Inbound => fact.connection.local?.port(),
        };
        Some(Self {
            image,
            lane: (fact.socket?.netns, udp, direction, fact.peer_source),
            at: fact.wall.as_unix_nanos(),
            peer: peer.ip().to_canonical(),
            service,
            sent: fact.traffic.and_then(|t| t.sent),
            received: fact.traffic.and_then(|t| t.received),
        })
    }
}

/// Only earlier observations, restricted again at use time.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NetworkPrior {
    /// Number of complete prior active minutes in this lane.
    pub samples: u32,
    /// The same peer address occurred in this lane.
    pub peer_seen: bool,
    /// The same service port occurred in this lane.
    pub service_seen: bool,
    /// Peak of prior measured minutes; missing is not zero.
    pub typical_sent: Option<u64>,
    /// Peak of prior measured minutes; missing is not zero.
    pub typical_received: Option<u64>,
}

#[derive(Debug)]
struct Minute {
    lane: Lane,
    first: u64,
    last: u64,
    count: u32,
    peers: Vec<IpAddr>,
    services: Vec<u16>,
    sent: Option<u64>,
    received: Option<u64>,
    partial: bool,
    rotated: bool,
    open: bool,
    dirty: bool,
}

fn remember<T: Eq>(values: &mut Vec<T>, value: T) -> bool {
    if values.contains(&value) {
        return true;
    }
    if values.len() == DISTINCT {
        return false;
    }
    values.push(value);
    true
}

fn sum(total: &mut Option<u64>, delta: Option<u64>) -> bool {
    if let Some(delta) = delta {
        *total = total.unwrap_or(0).checked_add(delta);
        return total.is_some();
    }
    true
}

impl Minute {
    fn add(&mut self, op: &NetworkObservation) {
        self.first = self.first.min(op.at);
        self.last = self.last.max(op.at);
        self.count = self.count.saturating_add(1);
        self.dirty = true;
        self.rotated |=
            !remember(&mut self.peers, op.peer) || !remember(&mut self.services, op.service);
        self.partial |=
            self.rotated || !sum(&mut self.sent, op.sent) || !sum(&mut self.received, op.received);
    }

    fn merge(&mut self, other: &Self) {
        self.first = self.first.min(other.first);
        self.last = self.last.max(other.last);
        self.count = self.count.saturating_add(other.count);
        self.dirty = true;
        let truncated = other.rotated
            || !other
                .peers
                .iter()
                .all(|&peer| remember(&mut self.peers, peer))
            || !other
                .services
                .iter()
                .all(|&port| remember(&mut self.services, port));
        self.rotated |= truncated;
        self.partial |= other.partial
            || truncated
            || !sum(&mut self.sent, other.sent)
            || !sum(&mut self.received, other.received);
    }

    fn subject(&self, image: FileId) -> Result<Vec<u8>> {
        serde_json::to_vec(&(image, self.lane, self.first / MINUTE)).map_err(|_| Error::Encode)
    }

    fn object(&self) -> Result<Vec<u8>> {
        if self.rotated || self.open {
            return serde_json::to_vec(&(
                &self.peers,
                &self.services,
                self.sent,
                self.received,
                self.partial,
                self.rotated,
                self.open,
            ))
            .map_err(|_| Error::Encode);
        }
        serde_json::to_vec(&(
            &self.peers,
            &self.services,
            self.sent,
            self.received,
            self.partial,
        ))
        .map_err(|_| Error::Encode)
    }

    fn decode(row: &rusqlite::Row<'_>) -> Result<(FileId, Self)> {
        let bad = || Error::Malformed("network baseline");
        let subject: Vec<u8> = row.get(0)?;
        let object: Vec<u8> = row.get(1)?;
        let (image, lane, minute): (FileId, Lane, u64) =
            serde_json::from_slice(&subject).map_err(|_| bad())?;
        let (peers, services, sent, received, partial, rotated, open) =
            serde_json::from_slice(&object)
                .or_else(|_| {
                    serde_json::from_slice(&object)
                        .map(|(p, s, tx, rx, partial)| (p, s, tx, rx, partial, false, false))
                })
                .map_err(|_| bad())?;
        let entry = Self {
            lane,
            first: u64_from_sql(row.get(2)?),
            last: u64_from_sql(row.get(3)?),
            count: row.get(4)?,
            peers,
            services,
            sent,
            received,
            partial,
            rotated,
            open,
            dirty: false,
        };
        let (ns, udp, direction, source) = lane;
        if image.object() == 0
            || ns == 0
            || udp != source.is_some()
            || (udp && source != Some(PeerSource::Message))
            || (udp && direction == Direction::Inbound && sent.is_some())
            || (udp && direction == Direction::Outbound && received.is_some())
            || entry.first == 0
            || entry.first > entry.last
            || entry.first / MINUTE != minute
            || entry.last / MINUTE != minute
            || entry.count == 0
            || row.get::<_, i64>(5)? != 1
            || !(1..=DISTINCT).contains(&entry.peers.len())
            || !(1..=DISTINCT).contains(&entry.services.len())
            || entry.services.contains(&0)
            || entry.peers.iter().any(|ip| {
                ip.to_canonical() != *ip
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            })
            || entry.subject(image)? != subject
            || entry.object()? != object
        {
            return Err(bad());
        }
        Ok((image, entry))
    }
}

#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
enum Session {
    #[default]
    Snapshot,
    Recover,
    Live,
    Finish,
}

/// Bounded, committed network learning, independent of the history journal.
#[derive(Debug, Default)]
pub struct NetworkBaselines {
    images: HashMap<FileId, Vec<Minute>>,
    span: u64,
    staged: usize,
    scoped: Vec<(FileId, Lane, u64)>,
    session: Session,
    /// Rows removed for expiry, scope, pressure or rotation.
    pub removed: usize,
    /// Another opt-out transaction is needed before learning can resume.
    pub purge_pending: bool,
    /// Observations or aggregates lost to pressure or saturation.
    pub lost: usize,
}

fn fresh(at: u64, now: u64, span: u64) -> bool {
    at != 0 && now.checked_sub(at).is_some_and(|age| age < span)
}

impl NetworkBaselines {
    /// At least one minute is missing observations and cannot be compared.
    pub fn incomplete(&self) -> bool {
        self.images.values().flatten().any(|row| row.partial)
    }

    /// Compare only against strictly earlier observations of this image and
    /// lane. No current-minute volume, future, expired or truncated profile.
    pub fn prior(&self, op: &NetworkObservation, now: WallTime) -> Option<NetworkPrior> {
        let now = now.as_unix_nanos();
        if !fresh(op.at, now, self.span) {
            return None;
        }
        let mut prior = NetworkPrior::default();
        for row in self.images.get(&op.image)? {
            if row.lane != op.lane || !fresh(row.first, now, self.span) {
                continue;
            }
            if row.last / MINUTE > op.at / MINUTE {
                return None;
            }
            if row.last / MINUTE == op.at / MINUTE {
                continue;
            }
            // Rotation or truncation can hide a familiar peer or service.
            prior.peer_seen |= row.rotated || row.peers.contains(&op.peer);
            prior.service_seen |= row.rotated || row.services.contains(&op.service);
            if row.partial {
                continue;
            }
            prior.samples += 1;
            prior.typical_sent = prior.typical_sent.max(row.sent);
            prior.typical_received = prior.typical_received.max(row.received);
        }
        (prior.samples != 0).then_some(prior)
    }

    fn load(&mut self, tx: &Transaction<'_>, scope: &NetworkCoverage, now: u64) -> Result<()> {
        let mut stmt = tx.prepare_cached(
            "SELECT CASE WHEN octet_length(subject) <= 192 THEN subject ELSE x'' END, \
             CASE WHEN octet_length(object) <= 2048 THEN object ELSE x'' END, \
             first_seen_ns, last_seen_ns, count, learned FROM first_seen WHERE kind = 'process_dest'",
        )?;
        let mut rows = stmt.query([])?;
        let mut revoked = Vec::new();
        while let Some(row) = rows.next()? {
            let (image, m) = Minute::decode(row)?;
            if !fresh(m.first, now, self.span)
                || m.last > now
                || (m.lane.1 && !scope.udp)
                || (!scope.accounting && (m.sent.is_some() || m.received.is_some()))
            {
                revoked.push(m.subject(image)?);
                continue;
            }
            let app = self.images.entry(image).or_default();
            if app.len() >= PER_IMAGE
                || app
                    .iter()
                    .any(|r| r.lane == m.lane && r.first / MINUTE == m.first / MINUTE)
            {
                return Err(Error::Malformed("network baseline size"));
            }
            app.push(m);
        }
        for subject in revoked {
            self.removed += delete(tx, subject)?;
        }
        Ok(())
    }

    /// At worker startup, treat unsealed minutes left by a failed shutdown
    /// as partial. A successful final transaction seals them instead.
    pub fn recover() -> Self {
        Self {
            session: Session::Recover,
            ..Self::default()
        }
    }

    /// Live batches leave active minutes open on disk until a later minute
    /// or the final shutdown transaction confirms that no tail was lost.
    pub fn live(mut self, final_batch: bool) -> Self {
        self.session = if final_batch {
            Session::Finish
        } else {
            Session::Live
        };
        self
    }

    /// Stage one operation in a bounded batch. Returns false on saturation.
    pub fn stage(&mut self, op: &NetworkObservation) -> bool {
        if self.staged == BASELINE_BATCH_MAX && !self.images.contains_key(&op.image) {
            return false;
        }
        let app = self.images.entry(op.image).or_default();
        let index = app
            .iter()
            .position(|r| r.lane == op.lane && r.first / MINUTE == op.at / MINUTE);
        let m = match index {
            Some(i) => &mut app[i],
            None => {
                if self.staged == BASELINE_BATCH_MAX {
                    return false;
                }
                self.staged += 1;
                let index = app.len();
                app.push(Minute {
                    lane: op.lane,
                    first: op.at,
                    last: op.at,
                    count: 0,
                    peers: Vec::new(),
                    services: Vec::new(),
                    sent: None,
                    received: None,
                    partial: false,
                    rotated: false,
                    open: false,
                    dirty: false,
                });
                &mut app[index]
            }
        };
        m.add(op);
        true
    }

    /// Number of distinct image/lane/minute entries awaiting a write.
    pub fn staged(&self) -> usize {
        self.staged
    }

    fn mark(&mut self, key: (FileId, Lane, u64)) {
        if !self.scoped.contains(&key) {
            // Cover a full retained table plus an in-flight batch.
            if self.scoped.len() == ROWS + BASELINE_BATCH_MAX {
                self.scoped.remove(0);
            }
            self.scoped.push(key);
        }
    }

    /// Invalidate one lane-minute without recording the rejected operation.
    pub fn mark_partial_sample(&mut self, op: &NetworkObservation) {
        self.mark((op.image, op.lane, op.at / MINUTE));
    }

    /// Carry markers across flushes so a later chunk cannot start a clean row.
    pub fn markers_since(&self, minute: u64) -> Self {
        Self {
            scoped: self
                .scoped
                .iter()
                .copied()
                .filter(|key| key.2 >= minute)
                .collect(),
            ..Self::default()
        }
    }

    /// Invalidate only keys touched by a failed or abandoned batch.
    pub fn mark_dropped(&mut self, batch: &Self) {
        for &key in &batch.scoped {
            self.mark(key);
        }
        for (&image, rows) in &batch.images {
            for row in rows {
                self.mark((image, row.lane, row.first / MINUTE));
            }
        }
    }

    fn merge(&mut self, batch: Self, scope: &NetworkCoverage, now: u64) -> Result<()> {
        for (image, rows) in batch.images {
            for m in rows {
                if (m.lane.1 && !scope.udp)
                    || (!scope.accounting && (m.sent.is_some() || m.received.is_some()))
                {
                    return Err(Error::Encode);
                }
                if !fresh(m.first, now, self.span) || m.last > now {
                    self.lost += 1;
                    continue;
                }
                let app = self.images.entry(image).or_default();
                if let Some(row) = app
                    .iter_mut()
                    .find(|r| r.lane == m.lane && r.first / MINUTE == m.first / MINUTE)
                {
                    row.merge(&m);
                } else {
                    app.push(m);
                }
            }
        }
        for (image, lane, minute) in batch.scoped {
            if let Some(rows) = self.images.get_mut(&image)
                && let Some(row) = rows
                    .iter_mut()
                    .find(|r| r.lane == lane && r.first / MINUTE == minute)
                && !row.partial
            {
                row.partial = true;
                row.dirty = true;
            }
        }
        Ok(())
    }

    fn save(&mut self, tx: &Transaction<'_>, yield_room: bool) -> Result<()> {
        // At the host cap rotate the largest contributor first; a single
        // busy image cannot evict another image's last row.
        let mut count = self.images.values().map(Vec::len).sum::<usize>();
        // An alert that needs space gets one bounded batch, not a revocation.
        let limit = if yield_room { count / 2 } else { ROWS };
        for app in self.images.values_mut() {
            app.sort_unstable_by_key(|m| std::cmp::Reverse(m.last));
        }
        while let Some((&image, app)) = self
            .images
            .iter_mut()
            .max_by_key(|(_, app)| (app.len(), std::cmp::Reverse(app.last().map(|m| m.last))))
        {
            if count <= limit && app.len() <= PER_IMAGE {
                break;
            }
            let old = app.pop().ok_or(Error::Encode)?;
            self.removed += delete(tx, old.subject(image)?)?;
            if app.len() < PER_IMAGE
                || app
                    .first()
                    .is_some_and(|m| m.last / MINUTE == old.last / MINUTE)
            {
                self.lost += 1;
            }
            if let Some(retained) = app.iter_mut().rfind(|m| m.lane == old.lane) {
                retained.rotated = true;
                retained.dirty = true;
            }
            count -= 1;
        }
        let mut insert = tx.prepare_cached(
            "INSERT INTO first_seen (kind, subject, object, first_seen_ns, last_seen_ns, count, learned) \
             VALUES ('process_dest', ?1, ?2, ?3, ?4, ?5, 1)",
        )?;
        for (&image, app) in &self.images {
            for m in app.iter().filter(|m| m.dirty) {
                let subject = m.subject(image)?;
                delete(tx, &subject)?;
                insert.execute(params![
                    subject,
                    m.object()?,
                    u64_to_sql(m.first),
                    u64_to_sql(m.last),
                    m.count
                ])?;
            }
        }
        Ok(())
    }
}

fn delete(tx: &Transaction<'_>, subject: impl rusqlite::ToSql) -> Result<usize> {
    Ok(tx
        .prepare_cached("DELETE FROM first_seen WHERE kind = 'process_dest' AND subject = ?1")?
        .execute([subject])?)
}

impl Store {
    /// Apply up to [`BASELINE_BATCH_MAX`] verified projections and return the
    /// committed profile. `None` revokes this independent opt-in and erases
    /// one batch. Repeat while `purge_pending` is set. Never removes alerts.
    pub fn network_baselines(
        &mut self,
        batch: &[NetworkObservation],
        scope: Option<&NetworkCoverage>,
        now: WallTime,
        max_bytes: u64,
    ) -> Result<NetworkBaselines> {
        let mut staged = NetworkBaselines::default();
        if batch.len() > BASELINE_BATCH_MAX || !batch.iter().all(|op| staged.stage(op)) {
            return Err(Error::Encode);
        }
        self.commit_baselines(staged, &[], scope, now, max_bytes)
    }

    /// Commit a coalesced batch and invalidate affected UTC minutes, including
    /// rows already flushed before a loss was observed.
    pub fn commit_baselines(
        &mut self,
        batch: NetworkBaselines,
        partial: &[u64],
        scope: Option<&NetworkCoverage>,
        now: WallTime,
        max_bytes: u64,
    ) -> Result<NetworkBaselines> {
        if batch.span != 0
            || partial.len() > 2 * BASELINE_BATCH_MAX
            || (scope.is_none() && batch.staged != 0)
        {
            return Err(Error::Encode);
        }
        let mut profiles = NetworkBaselines::default();
        const HAS_PROFILES: &str =
            "SELECT EXISTS(SELECT 1 FROM first_seen WHERE kind = 'process_dest')";
        if scope.is_none()
            && !self
                .conn
                .query_row(HAS_PROFILES, [], |r| r.get::<_, bool>(0))?
        {
            return Ok(profiles);
        }
        let tx = begin_network(&self.conn)?;
        if let Some(scope) = scope {
            let extra: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM first_seen WHERE kind = 'process_dest' LIMIT 1 OFFSET ?1)",
                [i64::try_from(ROWS).map_err(|_| Error::Encode)?],
                |r| r.get(0),
            )?;
            if extra {
                return Err(Error::Malformed("network baseline size"));
            }
            if !scope.enabled
                || !scope.detection
                || scope.paused
                || !(1..=NetworkHistoryMs::MAX).contains(&scope.history_ms)
            {
                return Err(Error::Encode);
            }
            let now = now.as_unix_nanos();
            profiles.span = u64::from(scope.history_ms) * 1_000_000;
            profiles.load(&tx, scope, now)?;
            let adding = batch.staged != 0;
            let session = batch.session;
            profiles.merge(batch, scope, now)?;
            for row in profiles.images.values_mut().flatten() {
                let minute = row.first / MINUTE;
                let interrupted = session == Session::Recover && row.open;
                if !row.partial && (interrupted || partial.contains(&minute)) {
                    row.partial = true;
                    row.dirty = true;
                }
                let open = match session {
                    Session::Snapshot => row.open,
                    Session::Recover | Session::Finish => false,
                    Session::Live => {
                        !row.partial && (row.dirty || row.open) && minute == now / MINUTE
                    }
                };
                if row.open != open {
                    row.open = open;
                    row.dirty = true;
                }
            }
            if max_bytes == 0 || profiles.images.values().flatten().any(|r| r.dirty) {
                profiles.save(&tx, max_bytes == 0)?;
            }
            // Roll back a low-priority batch rather than evicting unrelated
            // history. A marker-only retry must still be allowed to commit.
            if adding && max_bytes != 0 && !fits(&tx, max_bytes)? {
                return Err(Error::Capacity);
            }
        } else {
            profiles.removed = tx.execute(
                "DELETE FROM first_seen WHERE rowid IN \
                 (SELECT rowid FROM first_seen WHERE kind = 'process_dest' LIMIT ?1)",
                [i64::try_from(BASELINE_BATCH_MAX).map_err(|_| Error::Encode)?],
            )?;
            profiles.purge_pending = tx.query_row(HAS_PROFILES, [], |r| r.get(0))?;
        }
        tx.commit()?;
        Ok(profiles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::TempDir;
    use syte_common::{BootId, Connection, MonoTime, NetworkFact, ProcessKey, SocketKey, Traffic};

    const NOW: u64 = 100 * MINUTE;
    const CAP: u64 = 16 << 20;

    fn scope() -> NetworkCoverage {
        NetworkCoverage {
            enabled: true,
            detection: true,
            accounting: true,
            udp: true,
            history_ms: 100 * 60_000,
            ..Default::default()
        }
    }

    fn sample(image: u128, minute: u64) -> NetworkObservation {
        NetworkObservation {
            image: FileId::new(1, image),
            lane: (7, false, Direction::Outbound, None),
            at: minute * MINUTE,
            peer: "192.0.2.1".parse().unwrap(),
            service: 443,
            sent: Some(6),
            received: None,
        }
    }

    fn write(store: &mut Store, ops: &[NetworkObservation]) -> NetworkBaselines {
        store
            .network_baselines(ops, Some(&scope()), WallTime::from_unix_nanos(NOW), CAP)
            .unwrap()
    }

    #[test]
    fn only_known_callers_and_proven_peers_enter_learning() {
        let mut r = NetworkRecord {
            boot_id: BootId::from_bytes([1; 16]),
            seq: 1,
            event: None,
            executable: None,
            fact: NetworkFact {
                at: MonoTime::from_nanos(10),
                wall: WallTime::from_unix_nanos(NOW),
                phase: NetPhase::UdpReceive,
                socket: Some(SocketKey {
                    netns: 7,
                    lifetime: 1,
                }),
                connection: Connection {
                    protocol: Protocol::Udp,
                    local: Some("192.0.2.2:30000".parse().unwrap()),
                    remote: Some("192.0.2.1:53".parse().unwrap()),
                    direction: Some(Direction::Inbound),
                },
                peer_source: Some(PeerSource::Message),
                process: Some(ProcessKey::new(1, 3)),
                actor: NetActor::Caller,
                cgroup: None,
                ifindex: None,
                started: None,
                errno: None,
                traffic: Some(Traffic {
                    source: ByteSource::Syscall,
                    sent: None,
                    received: Some(0),
                    sent_packets: None,
                    received_packets: None,
                }),
            },
        };
        assert!(NetworkObservation::from_live(&r).is_none());
        r.executable = Some(FileId::new(1, 9));
        let op = NetworkObservation::from_live(&r).unwrap();
        assert_eq!((op.sent, op.received), (None, Some(0)));
        let remote = r.fact.connection.remote;
        for addr in ["127.0.0.1:53", "[::1]:53", "[::ffff:127.0.0.1]:53"] {
            r.fact.connection.remote = Some(addr.parse().unwrap());
            assert!(NetworkObservation::from_live(&r).is_none());
        }
        r.fact.connection.remote = remote;
        r.fact.peer_source = Some(PeerSource::ConnectedSocket);
        assert!(NetworkObservation::from_live(&r).is_none());
        r.fact.phase = NetPhase::UdpSend;
        r.fact.connection.direction = Some(Direction::Outbound);
        let t = r.fact.traffic.as_mut().unwrap();
        t.sent = t.received.take();
        assert!(r.valid());
        assert!(NetworkObservation::from_live(&r).is_none());
        r.fact.peer_source = None;
        r.fact.connection.remote = None;
        assert!(NetworkObservation::from_live(&r).is_none());
        r.fact.connection.protocol = Protocol::Tcp;
        r.fact.connection.remote = Some("192.0.2.1:53".parse().unwrap());
        r.fact.phase = NetPhase::Transfer;
        r.fact.actor = NetActor::Originator;
        r.fact.traffic.as_mut().unwrap().source = ByteSource::SocketCounter;
        assert!(r.valid());
        assert!(NetworkObservation::from_live(&r).is_none());
    }

    #[test]
    fn restart_keeps_distinct_services_and_measured_prior_peaks_only_until_expiry() {
        let tmp = TempDir::new();
        let dir = tmp.path().join("state");
        let now = WallTime::from_unix_nanos(NOW);
        let mut first = Store::open(&dir).unwrap();
        let mut op = sample(1, 97);
        write(&mut first, &[op, op]);
        op.service = 8443;
        op.received = Some(0);
        write(&mut first, &[op, sample(1, 98), sample(2, 98)]);
        drop(first);
        let mut db = Store::open(&dir).unwrap();
        let profiles = write(&mut db, &[]);
        let mut next = sample(1, 100);
        let mut expected = NetworkPrior {
            samples: 2,
            peer_seen: true,
            service_seen: true,
            typical_sent: Some(18),
            typical_received: Some(0),
        };
        assert_eq!(profiles.prior(&next, now), Some(expected));
        next.peer = "2001:db8::1".parse().unwrap();
        next.service = 80;
        expected = NetworkPrior {
            samples: 2,
            peer_seen: false,
            service_seen: false,
            typical_sent: Some(18),
            typical_received: Some(0),
        };
        assert_eq!(profiles.prior(&next, now), Some(expected));
        assert_eq!(
            profiles
                .prior(&sample(2, 100), now)
                .unwrap()
                .typical_received,
            None
        );
        assert_eq!(profiles.prior(&sample(1, 98), now).unwrap().samples, 1);
        assert!(profiles.prior(&sample(3, 100), now).is_none());
        next.lane.0 += 1;
        assert!(profiles.prior(&next, now).is_none());
        let expired = WallTime::from_unix_nanos(198 * MINUTE);
        assert!(profiles.prior(&sample(1, 198), expired).is_none());
        let empty = db
            .network_baselines(&[], Some(&scope()), expired, CAP)
            .unwrap();
        assert_eq!(empty.removed, 3);
        assert!(empty.images.is_empty());
    }

    #[test]
    fn bounded_fair_rotation_does_not_turn_omissions_into_novelty() {
        let tmp = TempDir::new();
        let mut db = Store::open(&tmp.path().join("state")).unwrap();
        write(&mut db, &[sample(1, 1)]);
        for image in 2..=9 {
            let many: Vec<_> = (1..=90).map(|minute| sample(image, minute)).collect();
            let committed = write(&mut db, &many);
            assert!(committed.images[&FileId::new(1, image)].len() <= PER_IMAGE);
            assert_eq!(committed.lost, usize::from(image == 9));
            let mut unseen = sample(image, 100);
            unseen.peer = "192.0.2.99".parse().unwrap();
            unseen.service = 22;
            let prior = write(&mut db, &[])
                .prior(&unseen, WallTime::from_unix_nanos(NOW))
                .unwrap();
            assert!(prior.peer_seen && prior.service_seen);
        }
        let retained = write(&mut db, &[]);
        assert_eq!(retained.images.values().map(Vec::len).sum::<usize>(), ROWS);
        assert!(retained.images.contains_key(&FileId::new(1, 1)));
        let full: Vec<_> = (1..=33)
            .map(|service| NetworkObservation {
                service,
                ..sample(10, 99)
            })
            .collect();
        write(&mut db, &full);
        let next = sample(10, 100);
        let reloaded = write(&mut db, &[]);
        assert!(reloaded.incomplete());
        assert!(
            reloaded
                .prior(&next, WallTime::from_unix_nanos(NOW))
                .is_none()
        );
    }

    #[test]
    fn partial_bytes_do_not_poison_novelty_or_another_lane() {
        let tmp = TempDir::new();
        let mut db = Store::open(&tmp.path().join("state")).unwrap();
        let now = WallTime::from_unix_nanos(NOW);
        let mut bad = sample(1, 99);
        bad.sent = Some(100);
        bad.received = Some(200);
        bad.service = 80;
        let mut other_lane = bad;
        other_lane.lane.0 += 1;
        write(&mut db, &[sample(1, 98), bad, other_lane, sample(2, 99)]);
        let mut markers = NetworkBaselines::default();
        markers.mark_partial_sample(&bad);
        db.commit_baselines(markers, &[], Some(&scope()), now, CAP)
            .unwrap();
        let profiles = write(&mut db, &[]);
        let mut next = sample(1, 100);
        next.service = 8443;
        next.peer = "198.51.100.7".parse().unwrap();
        let prior = profiles.prior(&next, now).unwrap();
        assert_eq!(
            (prior.samples, prior.typical_sent, prior.typical_received),
            (1, Some(6), None)
        );
        assert!(!prior.peer_seen && !prior.service_seen);
        next.service = 80;
        assert!(profiles.prior(&next, now).unwrap().service_seen);
        next.lane = other_lane.lane;
        assert_eq!(
            profiles.prior(&next, now).unwrap().typical_received,
            Some(200)
        );
        assert_eq!(profiles.prior(&sample(2, 100), now).unwrap().samples, 1);
    }

    #[test]
    fn coalescing_preserves_totals_and_partial_marks_survive_reload() {
        let tmp = TempDir::new();
        let mut db = Store::open(&tmp.path().join("state")).unwrap();
        let now = WallTime::from_unix_nanos(NOW);
        let mut batch = NetworkBaselines::default();
        for _ in 0..4096 {
            assert!(batch.stage(&sample(1, 98)));
        }
        assert_eq!(batch.staged(), 1);
        write(&mut db, &[sample(1, 97), sample(1, 98), sample(2, 97)]);
        let snapshot = db
            .commit_baselines(batch, &[], Some(&scope()), now, CAP)
            .unwrap();
        assert_eq!(
            snapshot.prior(&sample(1, 100), now).unwrap().typical_sent,
            Some(4097 * 6)
        );
        db.commit_baselines(NetworkBaselines::default(), &[98], Some(&scope()), now, CAP)
            .unwrap();
        let snapshot = write(&mut db, &[]);
        assert!(snapshot.incomplete());
        let prior = snapshot.prior(&sample(1, 100), now).unwrap();
        assert_eq!((prior.samples, prior.typical_sent), (1, Some(6)));
        assert!(snapshot.prior(&sample(2, 100), now).is_some());
    }

    #[test]
    fn restart_does_not_trust_an_unsealed_minute_after_a_failed_shutdown() {
        for clean in [false, true] {
            let tmp = TempDir::new();
            let mut db = Store::open(&tmp.path().join("state")).unwrap();
            let now = WallTime::from_unix_nanos(NOW);
            write(&mut db, &[sample(1, 99)]);
            let mut batch = NetworkBaselines::default();
            assert!(batch.stage(&sample(1, 100)));
            db.commit_baselines(batch.live(false), &[], Some(&scope()), now, CAP)
                .unwrap();
            if clean {
                db.commit_baselines(
                    NetworkBaselines::default().live(true),
                    &[],
                    Some(&scope()),
                    now,
                    CAP,
                )
                .unwrap();
            }
            let recovered = db
                .commit_baselines(NetworkBaselines::recover(), &[], Some(&scope()), now, CAP)
                .unwrap();
            assert_eq!(recovered.incomplete(), !clean);
            assert_eq!(recovered.prior(&sample(1, 100), now).unwrap().samples, 1);
        }
    }

    #[test]
    fn oversized_profiles_block_learning_but_not_opt_out() {
        let tmp = TempDir::new();
        let mut db = Store::open(&tmp.path().join("state")).unwrap();
        db.conn
            .execute(
                "WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i < ?1) \
                 INSERT INTO first_seen SELECT 'process_dest', CAST(i AS BLOB), x'', 0, 0, 1, 1 FROM ids",
                [i64::try_from(ROWS + 1).unwrap()],
            )
            .unwrap();
        let now = WallTime::from_unix_nanos(NOW);
        assert!(matches!(
            db.network_baselines(&[], Some(&scope()), now, CAP),
            Err(Error::Malformed("network baseline size"))
        ));
        let mut remaining = ROWS + 1;
        loop {
            let cleared = db.network_baselines(&[], None, now, CAP).unwrap();
            assert_eq!(cleared.removed, remaining.min(BASELINE_BATCH_MAX));
            remaining -= cleared.removed;
            assert_eq!(cleared.purge_pending, remaining != 0);
            if !cleared.purge_pending {
                break;
            }
        }
        assert!(write(&mut db, &[]).images.is_empty());
    }

    #[test]
    fn an_invalid_minute_blocks_learning_but_not_opt_out() {
        let tmp = TempDir::new();
        let mut db = Store::open(&tmp.path().join("state")).unwrap();
        write(&mut db, &[sample(1, 99)]);
        db.conn
            .execute(
                "UPDATE first_seen SET object = zeroblob(2049) WHERE kind = 'process_dest'",
                [],
            )
            .unwrap();
        let now = WallTime::from_unix_nanos(NOW);
        let failed = db.network_baselines(&[sample(2, 99)], Some(&scope()), now, CAP);
        assert!(matches!(failed, Err(Error::Malformed(_))));
        let cleared = db.network_baselines(&[], None, now, CAP).unwrap();
        assert_eq!(cleared.removed, 1, "the incoming sample was rolled back");
        assert!(write(&mut db, &[]).images.is_empty());
    }

    #[test]
    fn revocation_and_pressure_leave_paths_and_alert_positions_alone() {
        let tmp = TempDir::new();
        let mut db = Store::open(&tmp.path().join("state")).unwrap();
        db.conn
            .execute(
                "INSERT INTO first_seen VALUES ('exe_path', ?1, x'', 0, 0, 1, 1)",
                [b"/bin/example"],
            )
            .unwrap();
        let now = WallTime::from_unix_nanos(NOW);
        let initial = db.last_change().unwrap();
        let op = sample(1, 99);
        for (allowed, cap) in [
            (None, CAP),
            (Some(scope()), 0),
            (
                Some(NetworkCoverage {
                    accounting: false,
                    ..scope()
                }),
                CAP,
            ),
        ] {
            write(&mut db, &[op]);
            let after = db
                .network_baselines(&[], allowed.as_ref(), now, cap)
                .unwrap();
            assert_eq!(after.removed, 1);
            assert!(write(&mut db, &[]).images.is_empty());
        }
        write(&mut db, &[op]);
        assert!(matches!(
            db.network_baselines(&[sample(2, 99)], Some(&scope()), now, 1),
            Err(Error::Capacity)
        ));
        assert!(write(&mut db, &[]).prior(&sample(1, 100), now).is_some());
        assert!(db.network_baselines(&[op], None, now, CAP).is_err());
        assert!(
            db.network_baselines(&[op; BASELINE_BATCH_MAX + 1], Some(&scope()), now, CAP)
                .is_err()
        );
        assert_eq!(db.last_change().unwrap(), initial);
        assert_eq!(db.load_exe_paths().unwrap().paths.len(), 1);
    }
}
