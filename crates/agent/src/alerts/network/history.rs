//! Retained socket records on the `alerts` thread. Every call is one bounded
//! store operation; the thread makes them only while no request waits, except
//! for a due removal.

use std::collections::HashMap;

use syte_common::{NETWORK_PAGE_SIZE, NetPhase, NetworkFact, NetworkParams, NetworkRecord};
use syte_store::NetworkAppend;

use super::*;
use crate::network::Retained;

/// Also the minimum time between appends, even under sustained load.
const POLL: Duration = Duration::from_millis(200);
/// Preserve isolated exchanges, not a packet log. Never add the bytes of
/// skipped operations to a real measurement or replay it with a later time.
const UDP_BURST: u8 = 4;
const UDP_WINDOW_NS: u64 = 1_000_000_000;
/// After a failed removal, and at most this long after an alert write.
const PRUNE_SOON: Duration = Duration::from_secs(1);
/// Of the shutdown deadline, left alone by the last batches.
const FINISH_MARGIN: Duration = Duration::from_millis(250);

type Clock = fn() -> (MonoTime, WallTime);

struct Burst {
    first: MonoTime,
    wall: WallTime,
    kept: u8,
}

impl Burst {
    fn current(&self, at: MonoTime, wall: WallTime, history_ms: u32) -> bool {
        at.as_nanos()
            .checked_sub(self.first.as_nanos())
            .is_some_and(|age| age < UDP_WINDOW_NS)
            && in_scope(self.wall, wall, history_ms)
    }
}

fn in_scope(observed: WallTime, now: WallTime, history_ms: u32) -> bool {
    now.as_unix_nanos()
        .checked_sub(observed.as_unix_nanos())
        .is_some_and(|age| age < u64::from(history_ms) * 1_000_000)
}

#[derive(Default)]
struct Samples {
    streams: HashMap<(BootId, Option<FileId>, NetworkFact), Burst>,
    omitted: u64,
}

impl Samples {
    fn keep(&mut self, row: &NetworkRecord, history_ms: u32) -> bool {
        let f = &row.fact;
        if !matches!(f.phase, NetPhase::UdpSend | NetPhase::UdpReceive)
            || f.socket.is_none()
            || row.event.is_some()
        {
            return true;
        }
        // Ignore only timestamps and count values. In particular, keep the
        // actual endpoints (including an absent peer), provenance, measured
        // fields, direction, caller and both namespace and socket lifetime.
        let mut key = f.clone();
        key.at = MonoTime::from_nanos(0);
        key.wall = WallTime::from_unix_nanos(0);
        if let Some(t) = &mut key.traffic {
            for n in [
                &mut t.sent,
                &mut t.received,
                &mut t.sent_packets,
                &mut t.received_packets,
            ]
            .into_iter()
            .flatten()
            {
                *n = 0;
            }
        }
        let key = (row.boot_id, row.executable, key);
        if let Some(burst) = self.streams.get_mut(&key)
            && burst.current(f.at, f.wall, history_ms)
        {
            if burst.kept == UDP_BURST {
                self.omitted = self.omitted.saturating_add(1);
                return false;
            }
            burst.kept += 1;
        } else if self.streams.len() < RECORDS_MAX {
            self.streams.insert(
                key,
                Burst {
                    first: f.at,
                    wall: f.wall,
                    kept: 1,
                },
            );
        }
        true
    }

    fn report(&mut self) {
        let omitted = std::mem::take(&mut self.omitted);
        if omitted != 0 {
            log::info!(
                "network history: omitted {omitted} repeated UDP operations from the durable sample; live accounting unchanged"
            );
        }
    }
}

pub(in crate::alerts) struct History {
    link: Arc<Link>,
    records: Receiver<Ticket<NetworkRecord>>,
    /// The first weak ticket if a new scope arrived mid-batch.
    next_scope: Option<Ticket<NetworkRecord>>,
    reads: Receiver<HistoryRead>,
    /// The generation at the last look. Another one means a removal is due.
    generation: u64,
    prune_at: Instant,
    read_at: Instant,
    write_at: Instant,
    report_at: Instant,
    samples: Samples,
    /// Whether the last write or removal failed (logging only).
    failing: bool,
    /// Alerts need the space, until a batch is stored again.
    pressed: bool,
}

impl History {
    pub(super) fn new(
        link: Arc<Link>,
        records: Receiver<Ticket<NetworkRecord>>,
        reads: Receiver<HistoryRead>,
    ) -> Self {
        let now = Instant::now();
        Self {
            link,
            records,
            next_scope: None,
            reads,
            generation: 0,
            prune_at: now,
            read_at: now,
            write_at: now,
            report_at: now,
            samples: Samples::default(),
            failing: false,
            pressed: false,
        }
    }

    pub(in crate::alerts) fn wake(&self) -> Instant {
        self.prune_at.min(self.read_at).min(self.write_at)
    }

    fn failed(&mut self, what: &str, error: &syte_store::Error) {
        if !self.failing {
            log::warn!("network history: {what} failed: {error}; records may be missing");
            self.failing = true;
        }
    }

    /// Removes expired and revoked records when due: at the start, after a
    /// scope change and periodically. Returns whether history is still on;
    /// once it is off and cleared there is nothing left to do in this run.
    pub(in crate::alerts) fn maintain(
        &mut self,
        store: &mut Store,
        now: WallTime,
        max_bytes: u64,
    ) -> bool {
        let (scope, generation) = self.link.scope();
        if generation != self.generation {
            self.samples.streams.clear();
            self.generation = generation;
            self.prune_at = Instant::now();
        }
        if self.prune_at > Instant::now() {
            return true;
        }
        match store.maintain_network(&scope, now, max_bytes) {
            Ok((_, sacrificed)) => {
                if sacrificed != 0 {
                    self.no_space(sacrificed);
                }
                if scope.history_ms == 0 {
                    self.samples.report();
                }
                self.failing = false;
                self.prune_at = Instant::now() + PRUNE_INTERVAL;
                scope.history_ms != 0
            }
            Err(e) => {
                self.failed("removing old records", &e);
                self.prune_at = Instant::now() + PRUNE_SOON;
                true
            }
        }
    }

    /// An alert took space: check soon that the headroom is still there.
    pub(in crate::alerts) fn alert_stored(&mut self) {
        self.prune_at = self.prune_at.min(Instant::now() + PRUNE_SOON);
    }

    /// Gives every record up for an alert the store has no room for. Returns
    /// whether that freed anything.
    pub(in crate::alerts) fn yield_room(&mut self, store: &mut Store, now: WallTime) -> bool {
        let (scope, _) = self.link.scope();
        let Ok((1.., sacrificed)) = store.maintain_network(&scope, now, 0) else {
            return false;
        };
        if sacrificed != 0 {
            self.no_space(sacrificed);
        }
        true
    }

    /// Reports `lost` records, and the episode once.
    fn no_space(&mut self, lost: usize) {
        self.samples.streams.clear();
        self.link.store_lost(lost);
        if !self.pressed {
            self.pressed = true;
            bump(&self.link.stats.cleared);
            log::warn!(
                "network history: no space left beside the alerts; {lost} records dropped or \
                 cleared, further losses are counted until records fit again"
            );
        }
    }

    /// One read or one batch. Recheck the alert queue between them; neither
    /// queued readers nor a full record channel may accelerate the writes.
    pub(in crate::alerts) fn turn(&mut self, store: &mut Store, clock: Clock, max_bytes: u64) {
        if self.write_at <= Instant::now() {
            self.append(store, clock, max_bytes);
            self.write_at = Instant::now() + POLL;
            if self.samples.omitted != 0 && self.report_at <= Instant::now() {
                self.samples.report();
                self.report_at = Instant::now() + PRUNE_INTERVAL;
            }
        } else if self.read_at <= Instant::now() {
            if let Ok(read) = self.reads.try_recv() {
                self.answer(store, read, clock().1);
            } else {
                self.read_at = Instant::now() + POLL;
            }
        }
    }

    /// The last batches, within what the alerts left of `deadline`. The rest
    /// is counted.
    pub(in crate::alerts) fn finish(
        &mut self,
        store: &mut Store,
        clock: Clock,
        max_bytes: u64,
        deadline: Option<Instant>,
    ) {
        let time = || {
            deadline.is_none_or(|end| end.saturating_duration_since(Instant::now()) > FINISH_MARGIN)
        };
        if time() && self.maintain(store, clock().1, max_bytes) {
            for _ in 0..RECORDS_MAX.div_ceil(NETWORK_PAGE_SIZE) {
                if !time() || !self.append(store, clock, max_bytes) {
                    break;
                }
            }
        }
        let left = self
            .next_scope
            .take()
            .into_iter()
            .chain(self.records.try_iter().take(RECORDS_MAX));
        let generation = self.link.scope().1;
        let lost = left.filter(|t| t.generation() == generation).count();
        self.link.store_lost(lost);
        self.samples.report();
    }

    /// Stores at most one batch. Returns whether more may be queued.
    fn append(&mut self, store: &mut Store, clock: Clock, max_bytes: u64) -> bool {
        let (scope, generation) = self.link.scope();
        if generation != self.generation {
            return false;
        }
        let (at, wall) = clock();
        self.samples
            .streams
            .retain(|_, burst| burst.current(at, wall, scope.history_ms));
        let mut batch = Vec::new();
        let mut lost = 0;
        // A page of distinct records, or one queue of repeated operations.
        let tickets = self
            .next_scope
            .take()
            .into_iter()
            .chain(self.records.try_iter());
        for ticket in tickets.take(RECORDS_MAX) {
            if ticket.generation() > generation {
                self.next_scope = Some(ticket);
                break;
            }
            // Withdrawn with its scope, not lost.
            if ticket.generation() != generation {
                continue;
            }
            let Some(record) = ticket.take() else {
                lost += 1;
                continue;
            };
            // A clock change or expiry in the queue must not use up the
            // allowance of the first fresh operation in the same stream.
            if !in_scope(record.fact.wall, clock().1, scope.history_ms) {
                lost += 1;
                continue;
            }
            if self.samples.keep(&record, scope.history_ms) {
                batch.push(record);
                if batch.len() == NETWORK_PAGE_SIZE {
                    break;
                }
            }
        }
        if self.link.scope().1 != generation {
            return false;
        }
        let more = batch.len() == NETWORK_PAGE_SIZE;
        let now = clock().1;
        let before = batch.len();
        batch.retain(|r| in_scope(r.fact.wall, now, scope.history_ms));
        lost += before - batch.len();
        if !batch.is_empty() {
            match store.append_network(&batch, &scope, now, max_bytes) {
                Ok(NetworkAppend::Stored { .. }) => {
                    add(&self.link.stats.stored, batch.len());
                    self.failing = false;
                    self.pressed = false;
                }
                Ok(NetworkAppend::Full) => {
                    self.no_space(batch.len());
                    self.prune_at = Instant::now();
                }
                Err(e) => {
                    self.samples.streams.clear();
                    lost += batch.len();
                    self.failed("storing records", &e);
                }
            }
        }
        self.link.store_lost(lost);
        more
    }

    fn answer(&mut self, store: &Store, read: HistoryRead, now: WallTime) {
        if !read.current() {
            return;
        }
        match retained(store, &read, now) {
            Ok(page) => read.finish(page),
            // Dropped unanswered: the client sees `unavailable`.
            Err(e) => self.failed("reading records", &e),
        }
    }
}

/// One page. After a revocation it ends before the first record from an
/// earlier scope: those are all older than the visible ones.
fn retained(store: &Store, read: &HistoryRead, now: WallTime) -> syte_store::Result<Retained> {
    let page = store.list_network(&read.params, &read.coverage, now)?;
    let visible = |record: &NetworkRecord| {
        read.since
            .is_none_or(|since| record.boot_id == read.boot_id && record.fact.at >= since)
    };
    let rows = page.records.items();
    let kept = rows.iter().take_while(|r| visible(r)).count();
    let mut next_before = page.next_before;
    if kept < rows.len() {
        next_before = None;
    } else if read.since.is_some() && next_before.is_some() {
        let next = NetworkParams {
            before: next_before,
            limit: 1,
        };
        let next = store.list_network(&next, &read.coverage, now)?;
        if !next.records.items().first().is_some_and(visible) {
            next_before = None;
        }
    }
    Ok(Retained {
        records: rows.iter().take(kept).cloned().collect(),
        next_before,
        cursor_lost: page.cursor_lost || (kept == 0 && read.params.before.is_some()),
    })
}
