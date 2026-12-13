//! The `events.tail` tap: fans each stamped event out to the subscribers
//! without ever blocking the consumer thread.
//!
//! # Cost
//!
//! [`EventTap::observe`] runs on the consumer thread for every event.
//! With no subscriber it reads one atomic and returns: nothing is encoded
//! (`control.events.encoded` stays 0). Otherwise it takes the hub's lock,
//! skips the event if no subscriber's kind filter selects it, encodes it
//! once and shares the bytes: every subscriber's buffer holds an
//! `Arc<[u8]>` of the same encoded body.
//!
//! # Shared encoding
//!
//! Every line for a subscriber carries its request id, so the lines differ
//! between subscribers in the header only. The event is encoded once with
//! [`encode_event_line`] (`{"v":1,"type":"event","body":...}`); the part
//! after `{"v":1,` is shared, and each subscriber writes its own head
//! `{"v":1,"id":"<id>",` before it. The result is byte for byte the line
//! [`ResponseLine::encode`](antimalware_common::ResponseLine::encode) makes
//! (a test checks it).
//!
//! # Buffer policy
//!
//! See the `control` module docs: drop the newest event for a full
//! subscriber and count it, send one `lost` line when there is room
//! again, end with `too_slow` after a sustained overflow (the server
//! decides that from [`Hub::overflowing_since`]). The tap writes the
//! `eventfd` only when a subscriber goes from "nothing to send" to
//! "something to send", not per event.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use antimalware_common::limits::LINE_MAX_BYTES;
use antimalware_common::{
    Event, EventKind, KindFilter, RequestId, SCHEMA_VERSION, encode_event_line,
};
use rustix::event::{EventfdFlags, eventfd};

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
    Event(Arc<[u8]>),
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
    id: RequestId,
    head: Arc<[u8]>,
    kinds: Option<KindFilter>,
    /// The most bytes its buffer holds: the hub's limit when it attached.
    limit: usize,
    state: Mutex<State>,
}

impl Subscription {
    /// The request id every line carries.
    pub fn id(&self) -> RequestId {
        self.id
    }

    /// The head written before every shared event body:
    /// `{"v":1,"id":"<id>",`.
    pub fn head(&self) -> &Arc<[u8]> {
        &self.head
    }

    fn wants(&self, kind: EventKind) -> bool {
        self.kinds.as_ref().is_none_or(|kinds| kinds.contains(kind))
    }

    fn cost(&self, body: &[u8]) -> usize {
        self.head.len() + body.len()
    }
}

/// The subscribers and their buffers, shared by the tap (consumer thread)
/// and the server (control thread).
#[derive(Debug)]
pub struct Hub {
    subs: Mutex<Vec<Arc<Subscription>>>,
    active: AtomicUsize,
    total: AtomicUsize,
    /// For new subscribers: `control.client_buffer_bytes`, changed on
    /// reload ([`Hub::set_limit`]).
    limit: AtomicUsize,
    total_limit: usize,
    /// `{"v":1,`: what [`encode_event_line`] starts with.
    file_head: Box<[u8]>,
    waker: Waker,
    counters: TapCounters,
}

impl Hub {
    /// A hub whose subscribers buffer at most `limit` bytes each and
    /// `total_limit` together.
    pub fn new(limit: usize, total_limit: usize) -> io::Result<Self> {
        Ok(Self {
            subs: Mutex::new(Vec::new()),
            active: AtomicUsize::new(0),
            total: AtomicUsize::new(0),
            limit: AtomicUsize::new(limit),
            total_limit,
            file_head: format!("{{\"v\":{SCHEMA_VERSION},").into_bytes().into(),
            waker: Waker::new()?,
            counters: TapCounters::default(),
        })
    }

    /// The `eventfd` the control thread polls.
    pub fn waker(&self) -> &Waker {
        &self.waker
    }

    /// The tap's counters.
    pub fn counters(&self) -> &TapCounters {
        &self.counters
    }

    /// Subscribers now.
    pub fn subscribers(&self) -> usize {
        self.active.load(Ordering::Relaxed)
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
    /// `None`), with the current per-subscriber limit.
    pub fn subscribe(&self, id: RequestId, kinds: Option<KindFilter>) -> Arc<Subscription> {
        let sub = Arc::new(Subscription {
            id,
            head: format!("{{\"v\":{SCHEMA_VERSION},\"id\":\"{id}\",")
                .into_bytes()
                .into(),
            kinds,
            limit: self.limit.load(Ordering::Relaxed),
            state: Mutex::new(State::default()),
        });
        let mut subs = lock(&self.subs);
        subs.push(Arc::clone(&sub));
        self.active.store(subs.len(), Ordering::Relaxed);
        sub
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
        self.active.store(subs.len(), Ordering::Relaxed);
        drop(subs);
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
        let subs: Vec<_> = std::mem::take(&mut *lock(&self.subs));
        self.active.store(0, Ordering::Relaxed);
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

    /// Hands `event` to every subscriber that selects its kind.
    pub fn observe(&self, event: &Event) {
        if self.active.load(Ordering::Relaxed) == 0 {
            return;
        }
        let kind = event.kind();
        let subs = lock(&self.subs);
        if !subs.iter().any(|sub| sub.wants(kind)) {
            return;
        }
        let body = encode_body(event, &self.file_head);
        if body.is_some() {
            self.counters.encoded.fetch_add(1, Ordering::Relaxed);
        }
        let now = Instant::now();
        let mut wake = false;
        for sub in subs.iter().filter(|sub| sub.wants(kind)) {
            wake |= self.push(sub, body.as_ref(), now);
        }
        drop(subs);
        if wake {
            self.waker.wake();
        }
    }

    /// Buffers `body` for `sub`, or drops and counts it (`None`: the event
    /// could not be encoded within the line limit). Returns whether the
    /// control thread must be woken.
    fn push(&self, sub: &Subscription, body: Option<&Arc<[u8]>>, now: Instant) -> bool {
        let mut state = lock(&sub.state);
        if state.closed {
            return false;
        }
        let fits = body.filter(|body| sub.cost(body) <= LINE_MAX_BYTES + 1);
        if let Some(body) = fits {
            let lost = if state.lost > 0 { LOST_LINE_BYTES } else { 0 };
            let cost = sub.cost(body) + lost;
            if self.reserve(sub.limit, &mut state, cost) {
                if lost > 0 {
                    let count = std::mem::take(&mut state.lost);
                    state.items.push_back(Item::Lost(count));
                }
                state.items.push_back(Item::Event(Arc::clone(body)));
                state.overflow_since = None;
                return !std::mem::replace(&mut state.notified, true);
            }
        }
        state.lost += 1;
        self.counters.lost.fetch_add(1, Ordering::Relaxed);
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

/// The encoded event without its first `{"v":1,` (`file_head`), or
/// `None` if it does not encode within the line limit (the common limits
/// rule that out).
fn encode_body(event: &Event, file_head: &[u8]) -> Option<Arc<[u8]>> {
    let line = encode_event_line(event).ok()?;
    line.strip_prefix(file_head).map(Arc::from)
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
