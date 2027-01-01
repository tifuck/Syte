//! The `events.tail` tap: fans each stamped event out to the subscribers
//! without ever blocking the consumer thread.
//!
//! # Cost
//!
//! [`EventTap::observe`] runs on the consumer thread for every event.
//! With no subscriber it stores the event's position, reads one atomic and
//! returns: nothing is encoded (`control.events.encoded` stays 0).
//! Otherwise it takes the hub's lock, skips the event if no subscriber's
//! kind filter selects it, encodes it once and shares the bytes: every
//! subscriber's buffer holds the same [`SharedBody`], and the server
//! writes it after the subscriber's [`LineHead`] (`{"v":1,"id":"<id>",`),
//! which makes exactly the protocol's line (`syte-common` tests it).
//!
//! # Where a subscription starts
//!
//! The consumer thread hands events to the tap in id order. The hub keeps
//! the next event id to expect; [`Hub::subscribe`] reads it under the
//! subscriber lock as the subscription's [`Subscription::next_event_id`],
//! which the server sends in the `subscribed` line. Every event with that
//! id or a larger one that the filter selects reaches the subscriber's
//! buffer or its `lost` count; no event with a smaller id does.
//!
//! The consumer side with subscribers attached updates the position under
//! the lock, so it orders with `subscribe` by the lock. Without
//! subscribers it takes no lock: it stores the position, then checks for
//! subscribers, while `subscribe` announces itself, then reads the
//! position (both sequentially consistent). Either the consumer sees the
//! new subscriber, or `subscribe` sees the stored position, or both; in
//! the last case the consumer goes on under the lock and skips the
//! subscribers whose position already lies past the event.
//!
//! # Buffer policy
//!
//! See the `control` module docs: drop the newest event for a full
//! subscriber and count it, send one `lost` line when there is room
//! again, end with `too_slow` after a sustained overflow (the server
//! decides that from [`Hub::overflowing_since`]). The tap writes the
//! `eventfd` only when a subscriber goes from "nothing to send" to
//! "something to send", not per event.
//!
//! # Alert subscribers
//!
//! `alerts.tail` subscribers ([`Hub::subscribe_alerts`]) share the
//! buffers, limits, waker and policy, but the tap never feeds them: the
//! `alerts` thread hands each committed alert change to
//! [`Hub::publish_alert`] (`alerts` module docs). Their drops count in
//! [`TapCounters::alerts_lost`].

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

use rustix::event::{EventfdFlags, eventfd};
use syte_common::{
    BootId, Event, EventId, EventKind, KindFilter, LineHead, ProcessKey, ProcessList, RequestId,
    SharedBody,
};

use crate::stage::Observer;

/// The budget for one `lost` line in a subscriber's buffer: the longest
/// possible one (both numbers at `u64::MAX`) is 88 bytes with its newline.
pub const LOST_LINE_BYTES: usize = 96;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every change under these locks completes before anything can panic.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Wakes the control thread: an `eventfd`.
#[derive(Debug)]
pub struct Waker(OwnedFd);

impl Waker {
    /// A new, unsignalled `eventfd` (non-blocking, close-on-exec).
    pub fn new() -> io::Result<Self> {
        let fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
        Ok(Self(fd))
    }

    /// Signals the control thread. Never blocks; a counter that is
    /// already signalled stays signalled.
    pub fn wake(&self) {
        let _ = rustix::io::write(&self.0, &1u64.to_ne_bytes());
    }

    /// Clears the signal (control thread only).
    pub fn reset(&self) {
        let mut buf = [0u8; 8];
        let _ = rustix::io::read(&self.0, &mut buf);
    }
}

impl AsFd for Waker {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// One item in a subscriber's buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// An encoded event, without the subscriber's head (module docs).
    Event(SharedBody),
    /// Events dropped for this subscriber since the previous `lost`.
    Lost(u64),
}

/// The tap's counters, shared with the server's `status`.
#[derive(Debug, Default)]
pub struct TapCounters {
    /// Events encoded for subscribers.
    pub encoded: AtomicU64,
    /// Events dropped for a subscriber because its buffer was full.
    pub lost: AtomicU64,
    /// Alert changes dropped for an `alerts.tail` subscriber: its buffer
    /// was full, or the change could not be read back or encoded.
    pub alerts_lost: AtomicU64,
    /// The most bytes buffered for all subscribers at once.
    pub high_water: AtomicUsize,
}

#[derive(Debug, Default)]
struct State {
    items: VecDeque<Item>,
    bytes: usize,
    lost: u64,
    overflow_since: Option<Instant>,
    /// The control thread was woken for this subscriber and has not yet
    /// found its buffer empty.
    notified: bool,
    closed: bool,
}

/// One `events.tail` subscription.
#[derive(Debug)]
pub struct Subscription {
    head: LineHead,
    next: EventId,
    kinds: Option<KindFilter>,
    /// The most bytes its buffer holds: the hub's limit when it attached.
    limit: usize,
    state: Mutex<State>,
}

impl Subscription {
    /// The request id every line carries.
    pub fn id(&self) -> RequestId {
        self.head.id()
    }

    /// The head written before every shared event body.
    pub fn head(&self) -> &LineHead {
        &self.head
    }

    /// The id of the first event the subscription may receive (module
    /// docs).
    pub fn next_event_id(&self) -> EventId {
        self.next
    }

    fn wants(&self, kind: EventKind) -> bool {
        self.kinds.as_ref().is_none_or(|kinds| kinds.contains(kind))
    }

    fn cost(&self, body: &SharedBody) -> usize {
        body.line_len(&self.head)
    }
}

#[derive(Debug)]
struct ProcessPage {
    list: ProcessList,
    // Private to the sampler. Never encode keys beyond processes.list.
    overflow: Vec<ProcessKey>,
    identity_gap: bool,
    encoded: OnceLock<Option<SharedBody>>,
}

/// The subscribers and their buffers, shared by the tap (consumer thread)
/// and the server (control thread).
#[derive(Debug)]
pub struct Hub {
    processes: Mutex<Option<Arc<ProcessPage>>>,
    subs: Mutex<Vec<Arc<Subscription>>>,
    active: AtomicUsize,
    /// `alerts.tail` subscribers: fed by the `alerts` thread
    /// ([`Hub::publish_alert`]), never by the tap.
    alert_subs: Mutex<Vec<Arc<Subscription>>>,
    alert_active: AtomicUsize,
    total: AtomicUsize,
    /// For new subscribers: `control.client_buffer_bytes`, changed on
    /// reload ([`Hub::set_limit`]).
    limit: AtomicUsize,
    total_limit: usize,
    /// The id of the next event to expect: one past the last event seen.
    next_id: AtomicU64,
    waker: Waker,
    counters: TapCounters,
}

impl Hub {
    /// A hub whose subscribers buffer at most `limit` bytes each and
    /// `total_limit` together.
    pub fn new(limit: usize, total_limit: usize) -> io::Result<Self> {
        Ok(Self {
            processes: Mutex::new(None),
            subs: Mutex::new(Vec::new()),
            active: AtomicUsize::new(0),
            alert_subs: Mutex::new(Vec::new()),
            alert_active: AtomicUsize::new(0),
            total: AtomicUsize::new(0),
            limit: AtomicUsize::new(limit),
            total_limit,
            next_id: AtomicU64::new(0),
            waker: Waker::new()?,
            counters: TapCounters::default(),
        })
    }

    pub(crate) fn publish_processes(&self, list: ProcessList) -> bool {
        self.publish_process_view(list, Vec::new(), false)
    }

    // Swap only the pointer. The consumer never waits for a client or
    // encodes a page, and dropping the old page happens outside the lock.
    pub(crate) fn publish_process_view(
        &self,
        list: ProcessList,
        overflow: Vec<ProcessKey>,
        identity_gap: bool,
    ) -> bool {
        let page = Arc::new(ProcessPage {
            list,
            overflow,
            identity_gap,
            encoded: OnceLock::new(),
        });
        let Ok(mut slot) = self.processes.try_lock() else {
            return false;
        };
        let old = slot.replace(page);
        drop(slot);
        drop(old);
        true
    }

    pub(super) fn processes(&self) -> Option<SharedBody> {
        let page = lock(&self.processes).clone()?;
        page.encoded
            .get_or_init(|| SharedBody::processes(&page.list).ok())
            .clone()
    }

    /// Copy only keys, outside the lock, from one immutable generation.
    pub(super) fn observation_keys(&self) -> Option<(BootId, bool, Vec<ProcessKey>)> {
        let page = lock(&self.processes).clone()?;
        let list = &page.list;
        let partial =
            page.identity_gap || list.seeding || list.incomplete || list.processes.is_truncated();
        let keys = list
            .processes
            .items()
            .iter()
            .map(|p| p.key)
            .chain(page.overflow.iter().copied())
            .collect();
        Some((list.boot_id, partial, keys))
    }

    /// The `eventfd` the control thread polls.
    pub fn waker(&self) -> &Waker {
        &self.waker
    }

    /// The tap's counters.
    pub fn counters(&self) -> &TapCounters {
        &self.counters
    }

    /// Subscribers now, of events and of alerts.
    pub fn subscribers(&self) -> usize {
        self.active.load(Ordering::Relaxed) + self.alert_subscribers()
    }

    /// `alerts.tail` subscribers now.
    pub fn alert_subscribers(&self) -> usize {
        self.alert_active.load(Ordering::Acquire)
    }

    /// Bytes buffered for all subscribers now.
    pub fn buffered_bytes(&self) -> usize {
        self.total.load(Ordering::Relaxed)
    }

    /// The per-subscriber limit for subscribers that attach from now on;
    /// those attached keep theirs. The total limit stays.
    pub fn set_limit(&self, limit: usize) {
        self.limit.store(limit, Ordering::Relaxed);
    }

    /// Adds a subscriber for request `id`, selecting `kinds` (all when
    /// `None`), with the current per-subscriber limit. Its
    /// [`Subscription::next_event_id`] is where it starts (module docs).
    pub fn subscribe(&self, id: RequestId, kinds: Option<KindFilter>) -> Arc<Subscription> {
        let mut subs = lock(&self.subs);
        self.active.store(subs.len() + 1, Ordering::SeqCst);
        let next = self.next_id.load(Ordering::SeqCst);
        let sub = Arc::new(Subscription {
            head: LineHead::new(id),
            next: EventId::new(next),
            kinds,
            limit: self.limit.load(Ordering::Relaxed),
            state: Mutex::new(State::default()),
        });
        subs.push(Arc::clone(&sub));
        sub
    }

    /// Adds an `alerts.tail` subscriber for request `id` with the current
    /// per-subscriber limit. Only the `alerts` thread calls it, between
    /// two store writes, so every change it publishes from then on is
    /// after the subscriber's live boundary (`alerts` module docs).
    pub fn subscribe_alerts(&self, id: RequestId) -> Arc<Subscription> {
        let mut subs = lock(&self.alert_subs);
        let sub = Arc::new(Subscription {
            head: LineHead::new(id),
            next: EventId::new(0),
            kinds: None,
            limit: self.limit.load(Ordering::Relaxed),
            state: Mutex::new(State::default()),
        });
        subs.push(Arc::clone(&sub));
        self.alert_active.store(subs.len(), Ordering::Release);
        sub
    }

    /// Hands one committed alert change, encoded once (`None`: it could
    /// not be read back or encoded), to every `alerts.tail` subscriber,
    /// with the buffer policy of events: a full buffer drops it and counts
    /// it for `lost`. Never waits on a subscriber; wakes the control
    /// thread once.
    pub fn publish_alert(&self, body: Option<&SharedBody>) {
        let subs = lock(&self.alert_subs);
        let now = Instant::now();
        let mut wake = false;
        for sub in subs.iter() {
            wake |= self.push(sub, body, now, &self.counters.alerts_lost);
        }
        drop(subs);
        if wake {
            self.waker.wake();
        }
    }

    /// Removes a subscriber and frees its buffer.
    pub fn unsubscribe(&self, sub: &Arc<Subscription>) {
        drop(self.take_all(sub));
    }

    /// Removes a subscriber and returns what its buffer still holds, in
    /// order, with the `lost` count last if events were dropped.
    pub fn take_all(&self, sub: &Arc<Subscription>) -> Vec<Item> {
        let mut subs = lock(&self.subs);
        subs.retain(|s| !Arc::ptr_eq(s, sub));
        self.active.store(subs.len(), Ordering::SeqCst);
        drop(subs);
        let mut alert_subs = lock(&self.alert_subs);
        alert_subs.retain(|s| !Arc::ptr_eq(s, sub));
        self.alert_active.store(alert_subs.len(), Ordering::Release);
        drop(alert_subs);
        let mut state = lock(&sub.state);
        state.closed = true;
        let mut items: Vec<Item> = state.items.drain(..).collect();
        if state.lost > 0 {
            items.push(Item::Lost(std::mem::take(&mut state.lost)));
        }
        self.total.fetch_sub(state.bytes, Ordering::Relaxed);
        state.bytes = 0;
        items
    }

    /// Removes every subscriber (the control thread ended).
    pub fn close_all(&self) {
        let mut subs: Vec<_> = std::mem::take(&mut *lock(&self.subs));
        self.active.store(0, Ordering::SeqCst);
        subs.append(&mut lock(&self.alert_subs));
        self.alert_active.store(0, Ordering::Release);
        for sub in &subs {
            self.unsubscribe(sub);
        }
    }

    /// The next item for `sub`, oldest first. When the buffer is empty
    /// and events were dropped, the `lost` count; then `None`, after which
    /// the next event wakes the control thread again.
    pub fn pop(&self, sub: &Subscription) -> Option<Item> {
        let mut state = lock(&sub.state);
        match state.items.pop_front() {
            Some(item) => {
                let cost = match &item {
                    Item::Event(body) => sub.cost(body),
                    Item::Lost(_) => LOST_LINE_BYTES,
                };
                state.bytes -= cost;
                self.total.fetch_sub(cost, Ordering::Relaxed);
                Some(item)
            }
            None if state.lost > 0 => {
                state.overflow_since = None;
                Some(Item::Lost(std::mem::take(&mut state.lost)))
            }
            None => {
                state.notified = false;
                None
            }
        }
    }

    /// Since when `sub`'s buffer has been full without taking an event.
    pub fn overflowing_since(&self, sub: &Subscription) -> Option<Instant> {
        lock(&sub.state).overflow_since
    }

    /// Hands `event` to every subscriber that selects its kind and starts
    /// at or before it. Events come in id order (module docs).
    pub fn observe(&self, event: &Event) {
        self.observe_with(event, || {});
    }

    /// [`Hub::observe`], calling `between` after the lock-free check for
    /// subscribers (tests attach one there to force the race).
    fn observe_with(&self, event: &Event, between: impl FnOnce()) {
        // shortcut: the 2^64th event leaves the position at u64::MAX; the
        // stamper stops there (a new boot id is needed), so no later event
        // could be misplaced.
        let next = event.event_id.get().saturating_add(1);
        let mut raced = false;
        if self.active.load(Ordering::SeqCst) == 0 {
            between();
            self.next_id.store(next, Ordering::SeqCst);
            if self.active.load(Ordering::SeqCst) == 0 {
                return;
            }
            raced = true;
        }
        let subs = lock(&self.subs);
        if !raced {
            self.next_id.store(next, Ordering::SeqCst);
        }
        let wake = self.deliver(event, &subs, raced);
        drop(subs);
        if wake {
            self.waker.wake();
        }
    }

    /// The part of [`Hub::observe`] under the subscriber lock. `raced`: the
    /// position was stored before the lock, so a subscriber may already
    /// start after this event. Returns whether the control thread must be
    /// woken.
    fn deliver(&self, event: &Event, subs: &[Arc<Subscription>], raced: bool) -> bool {
        let kind = event.kind();
        let wants =
            |sub: &&Arc<Subscription>| sub.wants(kind) && (!raced || sub.next <= event.event_id);
        if !subs.iter().any(|sub| wants(&sub)) {
            return false;
        }
        let body = SharedBody::event(event).ok();
        if body.is_some() {
            self.counters.encoded.fetch_add(1, Ordering::Relaxed);
        }
        let now = Instant::now();
        let mut wake = false;
        for sub in subs.iter().filter(wants) {
            wake |= self.push(sub, body.as_ref(), now, &self.counters.lost);
        }
        wake
    }

    /// Buffers `body` for `sub`, or drops it and counts it in `lost`
    /// (`None`: the item could not be encoded within the line limit).
    /// Returns whether the control thread must be woken.
    fn push(
        &self,
        sub: &Subscription,
        body: Option<&SharedBody>,
        now: Instant,
        lost: &AtomicU64,
    ) -> bool {
        let mut state = lock(&sub.state);
        if state.closed {
            return false;
        }
        let fits = body.filter(|body| body.fits(&sub.head));
        if let Some(body) = fits {
            let lost = if state.lost > 0 { LOST_LINE_BYTES } else { 0 };
            let cost = sub.cost(body) + lost;
            if self.reserve(sub.limit, &mut state, cost) {
                if lost > 0 {
                    let count = std::mem::take(&mut state.lost);
                    state.items.push_back(Item::Lost(count));
                }
                state.items.push_back(Item::Event(body.clone()));
                state.overflow_since = None;
                return !std::mem::replace(&mut state.notified, true);
            }
        }
        state.lost += 1;
        lost.fetch_add(1, Ordering::Relaxed);
        state.overflow_since.get_or_insert(now);
        false
    }

    /// Takes `cost` bytes of `state`'s budget (`limit`) and the global
    /// budget, if both have room.
    fn reserve(&self, limit: usize, state: &mut State, cost: usize) -> bool {
        if state.bytes + cost > limit {
            return false;
        }
        let total = self
            .total
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |total| {
                (total + cost <= self.total_limit).then_some(total + cost)
            });
        let Ok(before) = total else {
            return false;
        };
        state.bytes += cost;
        self.counters
            .high_water
            .fetch_max(before + cost, Ordering::Relaxed);
        true
    }
}

/// The tap the pipeline's consumer stage calls ([`Observer`]).
#[derive(Debug, Clone)]
pub struct EventTap(Arc<Hub>);

impl EventTap {
    /// A tap feeding `hub`.
    pub fn new(hub: Arc<Hub>) -> Self {
        Self(hub)
    }
}

impl Observer for EventTap {
    fn observe(&mut self, event: &Event) {
        self.0.observe(event);
    }
}

#[cfg(test)]
mod tests;
