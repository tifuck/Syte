//! Retained socket records on the `alerts` thread. Every call is one bounded
//! store operation; the thread makes them only while no request waits, except
//! for a due removal.

use syte_common::{NETWORK_PAGE_SIZE, NetworkParams, NetworkRecord};
use syte_store::NetworkAppend;

use super::*;
use crate::network::Retained;

/// Until the next look at the queues. Their senders cannot wake the thread.
const POLL: Duration = Duration::from_millis(200);
/// After a failed removal, and at most this long after an alert write.
const PRUNE_SOON: Duration = Duration::from_secs(1);
/// Of the shutdown deadline, left alone by the last batches.
const FINISH_MARGIN: Duration = Duration::from_millis(250);

type Clock = fn() -> (MonoTime, WallTime);

pub(in crate::alerts) struct History {
    link: Arc<Link>,
    records: Receiver<Ticket<NetworkRecord>>,
    reads: Receiver<HistoryRead>,
    /// The generation at the last look. Another one means a removal is due.
    generation: u64,
    prune_at: Instant,
    poll_at: Instant,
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
            reads,
            generation: 0,
            prune_at: now,
            poll_at: now,
            failing: false,
            pressed: false,
        }
    }

    pub(in crate::alerts) fn wake(&self) -> Instant {
        self.prune_at.min(self.poll_at)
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
        if self.prune_at > Instant::now() {
            return true;
        }
        // Retention never takes the newest record in scope; missing space
        // takes them all. Look past a pause, which only hides them.
        let kept = NetworkCoverage {
            paused: false,
            ..scope.clone()
        };
        let newest = NetworkParams {
            before: None,
            limit: 1,
        };
        let any = |store: &Store| {
            store
                .list_network(&newest, &kept, now)
                .is_ok_and(|page| !page.records.items().is_empty())
        };
        let before = any(store);
        match store.prune_network(&scope, now, max_bytes) {
            Ok(removed) => {
                if before && !any(store) {
                    self.no_space(removed);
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
        let removed = store.prune_network(&NetworkCoverage::default(), now, 0);
        let Ok(removed @ 1..) = removed else {
            return false;
        };
        self.no_space(removed);
        true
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

    /// One read and one batch, if the poll is due. The caller looks for
    /// requests before the next one.
    pub(in crate::alerts) fn turn(&mut self, store: &mut Store, clock: Clock, max_bytes: u64) {
        if self.poll_at > Instant::now() {
            return;
        }
        let read = self.reads.try_recv().ok();
        let mut more = read.is_some();
        if let Some(read) = read {
            self.answer(store, read, clock().1);
        }
        more |= self.append(store, clock, max_bytes);
        self.poll_at = Instant::now() + if more { Duration::ZERO } else { POLL };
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
        let left = self.records.try_iter().take(RECORDS_MAX);
        let lost = left.filter(|t| t.generation() == self.generation).count();
        self.link.store_lost(lost);
    }

    /// Stores at most one batch. Returns whether more may be queued.
    fn append(&mut self, store: &mut Store, clock: Clock, max_bytes: u64) -> bool {
        let (scope, generation) = self.link.scope();
        let mut batch = Vec::new();
        let mut taken = 0;
        let mut lost = 0;
        for ticket in self.records.try_iter().take(NETWORK_PAGE_SIZE) {
            taken += 1;
            // Withdrawn with its scope, not lost.
            if ticket.generation() != generation {
                continue;
            }
            match ticket.take() {
                Some(record) => batch.push(record),
                None => lost += 1,
            }
        }
        if !batch.is_empty() {
            match store.append_network(&batch, &scope, clock().1, max_bytes) {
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
        taken == NETWORK_PAGE_SIZE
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
