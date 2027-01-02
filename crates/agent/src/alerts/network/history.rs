//! Retained socket records on the `alerts` thread. Every call is one bounded
//! store operation; the thread makes them only while no request waits, except
//! for a due removal.

use syte_common::{NETWORK_PAGE_SIZE, NetworkParams, NetworkRecord};
use syte_store::NetworkAppend;

use super::*;
use crate::network::Retained;

/// Also the minimum time between appends, even under sustained load.
pub(super) const POLL: Duration = Duration::from_millis(200);
/// After a failed removal, and at most this long after an alert write.
pub(super) const PRUNE_SOON: Duration = Duration::from_secs(1);
/// Of the shutdown deadline, left alone by the last batches.
const FINISH_MARGIN: Duration = Duration::from_millis(250);

type Clock = fn() -> (MonoTime, WallTime);

fn in_scope(observed: WallTime, now: WallTime, history_ms: u32) -> bool {
    now.as_unix_nanos()
        .checked_sub(observed.as_unix_nanos())
        .is_some_and(|age| age < u64::from(history_ms) * 1_000_000)
}

pub(in crate::alerts) struct History {
    link: Arc<Link>,
    baselines: baseline::Writer,
    records: Receiver<Ticket<NetworkRecord>>,
    /// The first weak ticket if a new scope arrived mid-batch.
    next_scope: Option<Ticket<NetworkRecord>>,
    reads: Receiver<HistoryRead>,
    /// The generation at the last look. Another one means a removal is due.
    generation: u64,
    prune_at: Instant,
    read_at: Instant,
    write_at: Instant,
    /// Whether the last write or removal failed (logging only).
    failing: bool,
    /// Alerts need the space, until a batch is stored again.
    pressed: bool,
}

impl History {
    pub(super) fn new(
        link: Arc<Link>,
        baselines: baseline::Writer,
        records: Receiver<Ticket<NetworkRecord>>,
        reads: Receiver<HistoryRead>,
    ) -> Self {
        let now = Instant::now();
        Self {
            link,
            baselines,
            records,
            next_scope: None,
            reads,
            generation: 0,
            prune_at: now,
            read_at: now,
            write_at: now,
            failing: false,
            pressed: false,
        }
    }

    pub(in crate::alerts) fn wake(&self) -> Instant {
        let next = self.prune_at.min(self.read_at).min(self.write_at);
        self.baselines.wake().map_or(next, |at| at.min(next))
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
            self.generation = generation;
            self.prune_at = Instant::now();
        }
        let due = self.prune_at <= Instant::now();
        let profiles_ok =
            self.baselines
                .maintain(&self.link, store, now, max_bytes, due, (&scope, generation));
        if !due {
            return true;
        }
        match store.maintain_network(&scope, now, max_bytes) {
            Ok((_, sacrificed)) => {
                self.link.stats.purge_failed.store(false, Ordering::Relaxed);
                if sacrificed != 0 {
                    self.no_space(sacrificed);
                }
                self.failing = false;
                self.prune_at = Instant::now()
                    + if profiles_ok {
                        PRUNE_INTERVAL
                    } else {
                        PRUNE_SOON
                    };
                scope.history_ms != 0 || !profiles_ok
            }
            Err(e) => {
                self.link.stats.purge_failed.store(true, Ordering::Relaxed);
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
        let freed = self.baselines.yield_room(&self.link, store, now);
        let (scope, _) = self.link.scope();
        let (removed, sacrificed) = match store.maintain_network(&scope, now, 0) {
            Ok(counts) => counts,
            Err(e) => {
                self.link.stats.purge_failed.store(true, Ordering::Relaxed);
                self.failed("making room for alerts", &e);
                self.alert_stored();
                return freed;
            }
        };
        self.link.stats.purge_failed.store(false, Ordering::Relaxed);
        if sacrificed != 0 {
            self.no_space(sacrificed);
        }
        removed != 0 || freed
    }

    /// Reports `lost` records, and the episode once.
    fn no_space(&mut self, lost: usize) {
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
        } else if self.baselines.wake().is_some_and(|at| at <= Instant::now()) {
            self.baselines
                .flush(&self.link, store, clock().1, max_bytes);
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
        if time() {
            self.baselines
                .flush(&self.link, store, clock().1, max_bytes);
        }
        self.baselines
            .abandon(&self.link, store, clock().1, max_bytes);
        let left = self
            .next_scope
            .take()
            .into_iter()
            .chain(self.records.try_iter().take(RECORDS_MAX));
        let generation = self.link.scope().1;
        let lost = left.filter(|t| t.generation() == generation).count();
        self.link.store_lost(lost);
    }

    /// Stores at most one batch. Returns whether more may be queued.
    fn append(&mut self, store: &mut Store, clock: Clock, max_bytes: u64) -> bool {
        let (scope, generation) = self.link.scope();
        if generation != self.generation {
            return false;
        }
        let mut batch = Vec::new();
        let mut lost = 0;
        // A page of records, or one queue of expired or withdrawn tickets.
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
            batch.push(record);
            if batch.len() == NETWORK_PAGE_SIZE {
                break;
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
