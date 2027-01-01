//! One process tree per agent boot. Feed [`ProcessTree::observe`] in queue
//! order before evaluating each event. Interleave startup [`ProcessTree::seed`]
//! calls with live events, then call [`ProcessTree::finish_seeding`].
//! No I/O or clock: expiry uses the largest monotonic timestamp supplied.
//!
//! An exit remains visible through the maximum legal rule window, even
//! across a rule reload. Under pressure, evict the earliest exit first,
//! then the oldest live record. Seeds never evict live observations.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use syte_common::limits::ALERT_PROCESSES_MAX;
use syte_common::{
    Event, EventPayload, Exec, Exit, MonoTime, ProcessInfo, ProcessKey, ProcessRef,
    ProcessSnapshot, SensorEvent, Text, WallTime,
};

use crate::rules::limits::WINDOW_MAX;

const EXPIRY_BATCH: usize = 64;

/// Loss and expiry totals since construction.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TreeCounters {
    /// Records removed after their retention window.
    pub expired: u64,
    /// Records evicted before expiry for count or byte pressure.
    pub evicted: u64,
    /// Live updates too large to keep, including loss of any previous image.
    pub refused: u64,
    /// Startup records rejected for space, precedence or closed seeding.
    pub seeds_rejected: u64,
    /// The live-key guard filled and closed seeding early.
    pub guard_overflow: u64,
}

// The same key can be reused within one sensor clock tick. Bind a link
// to one lifetime, not to whatever process the key names at lookup time.
// There are only a few new ids per u64 event id, plus the startup walk.
type Id = u128;

// ProcessKey has no Ord. Order by both components, then by first sighting
// and lifetime id (a restart can share the preceding exit's timestamp).
type Lifetime = (u32, u64, MonoTime, Id);

// Keep the greatest guard: lifecycle or snapshot evidence always wins,
// even after eviction. A bare key only fences off that time and earlier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SeedGuard {
    KeyOnly(MonoTime),
    Live,
}

#[derive(Clone, Copy)]
struct Link {
    key: ProcessKey,
    id: Id,
}

// A saved fallback is a weak reference to the original lifetime. It
// cannot reserve another forward slot or resolve to a later reuse.
struct SavedSnapshot {
    snapshot: Arc<ProcessSnapshot>,
    at: Option<MonoTime>,
    parent: Option<Link>,
}

struct Slot {
    id: Id,
    // Also bounds forward references: a child may be seeded before its
    // parent. Drop an unresolved slot with its last referring child.
    children: usize,
    // The record might be temporarily detached for an update.
    occupied: bool,
}

/// The latest known facts of one lifetime. For lineage use
/// [`ProcessTree::ancestors`], not the raw snapshot's current parent.
pub struct Process {
    /// Full sensor identity, including start time.
    pub key: ProcessKey,
    /// Latest image's snapshot, if supplied.
    pub snapshot: Option<Arc<ProcessSnapshot>>,
    /// Latest exec-only facts, absent for a fork without an observed image.
    pub exec: Option<Exec>,
    /// Event time of the exit, or `None` while live.
    pub exited_at: Option<MonoTime>,
    id: Id,
    creator: Option<Id>,
    parent: Option<Link>,
    // Keep the first snapshot of the current image across a burst of
    // observations, plus the one immediately preceding the latest.
    image: Option<SavedSnapshot>,
    previous: Option<SavedSnapshot>,
    // Exec changes the image, not the lifetime. Another sensor can
    // supply a later snapshot before the exec arrives.
    lifetime_since: MonoTime,
    // A delayed update can predate the first sighting, but a lookup
    // cannot assume the key already named this record then. At a shared
    // timestamp the preceding exit and the restart are ambiguous.
    first_seen: MonoTime,
    previous_exit: Option<MonoTime>,
    shared_exit: bool,
    // Untimed facts (including saved snapshots) came from the startup walk.
    // Bound reads, not live update order: a queued exec or exit still wins.
    seed_at: MonoTime,
    exec_at: Option<MonoTime>,
    snapshot_at: Option<MonoTime>,
    bytes: usize,
}

impl Process {
    fn lifetime(&self) -> Lifetime {
        (
            self.key.pid(),
            self.key.start_ns(),
            self.first_seen,
            self.id,
        )
    }

    // A fork can prove the creator's identity before its first snapshot.
    // Read the snapshot and its original fallback link as a single fact.
    fn snapshot_by(
        &self,
        at: Option<MonoTime>,
    ) -> Option<(&ProcessSnapshot, Option<Link>, MonoTime)> {
        let observed = self.snapshot_at.unwrap_or(self.seed_at);
        if at.is_none_or(|t| observed <= t) {
            return Some((self.snapshot.as_deref()?, self.parent, observed));
        }
        let at = at?;
        [&self.previous, &self.image]
            .into_iter()
            .flatten()
            .find_map(|saved| {
                let observed = saved.at.unwrap_or(self.seed_at);
                (observed <= at).then_some((saved.snapshot.as_ref(), saved.parent, observed))
            })
    }

    pub(crate) fn snapshot_at(&self, at: MonoTime) -> Option<&ProcessSnapshot> {
        self.snapshot_by(Some(at)).map(|(snapshot, _, _)| snapshot)
    }

    pub(crate) fn exec_at(&self, at: MonoTime) -> Option<&Exec> {
        self.exec
            .as_ref()
            .filter(|_| self.exec_at.unwrap_or(self.seed_at) <= at)
    }

    fn known_by(&self, at: MonoTime) -> bool {
        // A bound full-key link can establish a seeded parent's identity
        // before handoff, never before its start tick or observed birth.
        // Actor and target lookups still index by first_seen.
        let linked_before_seed =
            at < self.seed_at && self.key.start_ns() <= at.as_nanos() && self.lifetime_since <= at;
        (self.first_seen <= at || linked_before_seed)
            && self.previous_exit.is_none_or(|exit| exit < at)
            && !(self.shared_exit && self.exited_at == Some(at))
    }

    fn forget_before(&mut self, at: MonoTime) {
        if self.image.as_ref().is_some_and(|s| s.at < Some(at)) {
            self.image = None;
        }
        if self.previous.as_ref().is_some_and(|s| s.at < Some(at)) {
            self.previous = None;
        }
    }

    // Reuse common's exhaustive heap estimate (including argv capacity
    // and shared snapshots). Move the exec through it without a deep copy.
    fn estimate(&mut self) -> usize {
        let mut proc = ProcessRef::new(self.key);
        proc.snapshot = self.snapshot.clone();
        let mut event = SensorEvent {
            proc: Some(proc),
            payload: match self.exec.take() {
                Some(exec) => EventPayload::ProcessExec(exec),
                None => EventPayload::ProcessExit(Exit::default()),
            },
            ts_mono_ns: MonoTime::from_nanos(0),
            ts_wall: WallTime::from_unix_nanos(0),
        };
        let mut heap = event.size_estimate() - size_of::<SensorEvent>();
        if let EventPayload::ProcessExec(exec) = event.payload {
            self.exec = Some(exec);
        }
        event.payload = EventPayload::ProcessExit(Exit::default());
        for saved in [&self.image, &self.previous].into_iter().flatten() {
            event.proc = Some(ProcessRef::with_snapshot(self.key, saved.snapshot.clone()));
            heap = heap.saturating_add(event.size_estimate() - size_of::<SensorEvent>());
        }
        // At most one slot each for this key and an unresolved parent.
        let inline = size_of::<(Id, Process)>()
            + 2 * size_of::<(ProcessKey, Slot)>()
            + size_of::<(MonoTime, Id)>().max(size_of::<(Id, ProcessKey)>())
            + size_of::<Lifetime>();
        inline.saturating_add(heap)
    }
}

/// Bounded process lifetimes, including retained exits and their images.
pub struct ProcessTree {
    max_processes: usize,
    max_bytes: usize,
    bytes: usize,
    slots: HashMap<ProcessKey, Slot>,
    records: BTreeMap<Id, Process>,
    lifetimes: BTreeSet<Lifetime>,
    // Live ids or exits, never both. A bounded read must not scan retained exits.
    live_ids: BTreeMap<Id, ProcessKey>,
    exits: BTreeSet<(MonoTime, Id)>,
    next_id: Id,
    now: MonoTime,
    seen: Option<HashMap<ProcessKey, SeedGuard>>,
    counters: TreeCounters,
}

impl ProcessTree {
    /// Bound both the record count and estimated bytes (records, their
    /// heap and index entries, not allocator or collection overhead).
    /// The temporary startup guard holds at most `max_processes` extra keys.
    pub fn new(max_processes: usize, max_bytes: usize) -> Self {
        Self {
            max_processes,
            max_bytes,
            bytes: 0,
            slots: HashMap::new(),
            records: BTreeMap::new(),
            lifetimes: BTreeSet::new(),
            live_ids: BTreeMap::new(),
            exits: BTreeSet::new(),
            next_id: 0,
            now: MonoTime::from_nanos(0),
            seen: Some(HashMap::new()),
            counters: TreeCounters::default(),
        }
    }

    /// Totals so far.
    pub fn counters(&self) -> TreeCounters {
        self.counters
    }

    /// Insert one startup image only without live facts for this key. A
    /// key-only non-lifecycle event can precede, but never see, this image.
    /// Return whether it was retained. The walk may supply parents later.
    /// `observed_at` is an upper bound on the read time, on the event clock.
    pub fn seed(
        &mut self,
        observed_at: MonoTime,
        key: ProcessKey,
        snapshot: ProcessSnapshot,
        exec: Exec,
    ) -> bool {
        if self.seen.as_ref().is_none_or(|seen| {
            seen.get(&key)
                .is_some_and(|&guard| guard >= SeedGuard::KeyOnly(observed_at))
        }) || self.get(key).is_some()
        {
            self.counters.seeds_rejected += 1;
            return false;
        }
        let mut process = self.take(key, observed_at, false, None);
        process.seed_at = observed_at;
        self.set_parent(&mut process, snapshot.parent);
        process.snapshot = Some(Arc::new(snapshot));
        process.exec = Some(exec);
        self.store(process, true)
    }

    /// Permanently close the startup walk and release its live-key guard.
    pub fn finish_seeding(&mut self) {
        self.seen = None;
    }

    fn guard(&mut self, key: ProcessKey, guard: SeedGuard) {
        if let Some(seen) = &mut self.seen {
            if seen.len() == self.max_processes && !seen.contains_key(&key) {
                self.counters.guard_overflow += 1;
                self.finish_seeding();
            } else {
                seen.entry(key)
                    .and_modify(|old| *old = (*old).max(guard))
                    .or_insert(guard);
            }
        }
    }

    // Earliest admissible update and the preceding exit. A refused restart
    // loses its slot, not the boundary on the retained lifetime. Capture it
    // before either end of a fork can evict the other.
    fn update_bounds(&self, key: ProcessKey) -> (MonoTime, Option<MonoTime>) {
        match self
            .indexed_id(key, MonoTime::from_nanos(u64::MAX))
            .and_then(|id| self.records.get(&id))
        {
            Some(p) => (
                p.exited_at.unwrap_or(p.lifetime_since),
                p.exited_at.or(p.previous_exit),
            ),
            None => (MonoTime::from_nanos(0), None),
        }
    }

    /// Apply a stamped event. A fork describes both the creator (actor)
    /// and the new child. A key-only exit preserves the last image; an
    /// exec replaces it wholesale, including fields now unknown.
    pub fn observe(&mut self, event: &Event) {
        let at = event.ts_mono_ns;
        self.expire(at);
        // A stale endpoint can reject the whole fork. Guard both keys first.
        if let Some(actor) = &event.proc {
            if actor.snapshot.is_none()
                && !matches!(
                    event.payload,
                    EventPayload::ProcessFork(_)
                        | EventPayload::ProcessExec(_)
                        | EventPayload::ProcessExit(_)
                )
            {
                self.guard(actor.key, SeedGuard::KeyOnly(at));
                return;
            }
            self.guard(actor.key, SeedGuard::Live);
        }
        let birth = if let EventPayload::ProcessFork(fork) = &event.payload {
            self.guard(fork.child, SeedGuard::Live);
            let (since, previous_exit) = self.update_bounds(fork.child);
            if at < since {
                return;
            }
            Some((fork.child, previous_exit))
        } else {
            None
        };
        let actor_id = if let Some(actor) = &event.proc {
            let (since, previous_exit) = self.update_bounds(actor.key);
            if at < since {
                return;
            }
            Some(self.observe_actor(actor, &event.payload, at, previous_exit))
        } else {
            None
        };
        if let Some((key, previous_exit)) = birth {
            let mut child = self.take(key, at, true, previous_exit);
            child.lifetime_since = at;
            child.first_seen = at;
            // Neither a seed nor a snapshot predating the fork describes
            // this child. A later snapshot can precede the fork in the queue.
            if child.snapshot_at < Some(at) {
                self.set_snapshot(&mut child, None);
                child.snapshot_at = None;
            }
            if child.exec_at < Some(at) {
                child.exec = None;
                child.exec_at = None;
            }
            child.forget_before(at);
            // The fork identifies the creator lifetime, even if the snapshot
            // reports the same key or the actor could not be retained.
            child.creator = child.creator.or(actor_id);
            self.store(child, false);
        }
    }

    fn observe_actor(
        &mut self,
        actor: &ProcessRef,
        payload: &EventPayload,
        at: MonoTime,
        previous_exit: Option<MonoTime>,
    ) -> Id {
        let restart = matches!(
            payload,
            EventPayload::ProcessFork(_) | EventPayload::ProcessExec(_)
        );
        let exit = matches!(payload, EventPayload::ProcessExit(_));
        let mut process = self.take(actor.key, at, restart, previous_exit);
        let id = process.id;
        // Fork and exec prove identity independently of the latest image.
        // Never move the image back or split it on a pre-exec exit.
        if restart || (process.snapshot_at.is_none() && at < process.seed_at) {
            process.first_seen = process.first_seen.min(at);
        }
        if process.exited_at.is_none() && process.exec_at <= Some(at) {
            if exit {
                process.first_seen = process.first_seen.min(at);
                process.exited_at = Some(at);
                // A later seed cannot prove a successor or describe this exit.
                if at < process.seed_at {
                    if process.exec_at.is_none() {
                        process.exec = None;
                    }
                    if process.snapshot_at.is_none() {
                        self.set_snapshot(&mut process, None);
                    }
                }
                if process.snapshot_at > Some(at) {
                    process = self.split_exit(process, actor, at);
                } else {
                    process.image = None;
                    process.previous = None;
                    if actor.snapshot.is_some() {
                        self.set_snapshot(&mut process, actor.snapshot.clone());
                        process.snapshot_at = Some(at);
                    }
                }
            } else if let EventPayload::ProcessExec(image) = payload {
                process.exec_at = Some(at);
                process.exec = Some(image.clone());
                process.image = process.image.take().filter(|s| s.at > Some(at));
                process.previous = process.previous.take().filter(|s| s.at > Some(at));
                if process.snapshot_at <= Some(at) {
                    self.set_snapshot(&mut process, actor.snapshot.clone());
                    process.snapshot_at = Some(at);
                } else if let Some(snapshot) = &actor.snapshot {
                    // The first observation after a delayed exec may also be
                    // the one immediately preceding the latest snapshot.
                    let displaced = process.image.replace(SavedSnapshot {
                        snapshot: snapshot.clone(),
                        at: Some(at),
                        parent: snapshot.parent.and_then(|key| {
                            self.slots.get(&key).map(|slot| Link { key, id: slot.id })
                        }),
                    });
                    if process.previous.is_none() {
                        process.previous = displaced;
                    }
                }
            } else if actor.snapshot.is_some() && process.snapshot_at <= Some(at) {
                if let Some(snapshot) = process.snapshot.take() {
                    let saved = SavedSnapshot {
                        snapshot,
                        at: process.snapshot_at,
                        parent: process.parent,
                    };
                    if process.image.is_none() && process.previous.is_none() {
                        process.image = Some(saved);
                    } else {
                        process.previous = Some(saved);
                    }
                }
                self.set_snapshot(&mut process, actor.snapshot.clone());
                process.snapshot_at = Some(at);
            }
        }
        self.store(process, false);
        id
    }

    // Keep the original id, creator and exec on the exited side. Transfer
    // the newer snapshot and its link intact, even if storing the exit
    // evicts the parent. Never resolve a historical link by key again.
    fn split_exit(&mut self, mut old: Process, actor: &ProcessRef, at: MonoTime) -> Process {
        let snapshot = old.snapshot.take();
        let snapshot_at = old.snapshot_at.take();
        let parent = old.parent.take();
        let saved = [old.previous.take(), old.image.take()]
            .into_iter()
            .flatten()
            .find(|s| s.at.unwrap_or(old.seed_at) <= at);
        if let Some(saved) = saved {
            old.snapshot = Some(saved.snapshot);
            old.snapshot_at = saved.at;
            old.parent = saved.parent;
            if let Some(link) = old.parent
                && let Some(slot) = self.slots.get_mut(&link.key)
                && slot.id == link.id
            {
                slot.children += 1;
            }
        }
        if actor.snapshot.is_some() {
            self.set_snapshot(&mut old, actor.snapshot.clone());
            old.snapshot_at = Some(at);
        }
        self.store(old, false);

        let mut next = self.take(actor.key, snapshot_at.unwrap_or(at), true, Some(at));
        next.lifetime_since = at;
        next.snapshot_at = snapshot_at;
        next.snapshot = snapshot;
        next.parent = parent;
        next
    }

    fn set_snapshot(&mut self, process: &mut Process, snapshot: Option<Arc<ProcessSnapshot>>) {
        self.set_parent(process, snapshot.as_ref().and_then(|s| s.parent));
        process.snapshot = snapshot;
    }

    /// Keys in the same order as [`Self::live_processes`], without projecting
    /// images or scanning retained exits. Bounded by the tree's record limit.
    pub fn live_keys(&self) -> impl ExactSizeIterator<Item = ProcessKey> {
        self.live_ids.values().rev().copied()
    }

    /// Active lifetimes in descending slot order, without scanning historical
    /// records or copying exec-only facts. Stop at the caller's list limit.
    pub fn live_processes(&self) -> impl Iterator<Item = ProcessInfo> {
        fn shorten<const N: usize, const M: usize>(value: &Text<N>) -> Text<M> {
            if value.is_truncated() {
                Text::from_partial_bytes(value.as_bytes())
            } else {
                Text::from_bytes(value.as_bytes())
            }
        }
        self.live_ids.keys().rev().filter_map(|id| {
            let process = self.records.get(id)?;
            let (snapshot, observed_ns) = match process.snapshot_by(None) {
                Some((snapshot, _, at)) => (Some(snapshot), at),
                None => (None, process.first_seen),
            };
            // A fallback slot may have filled after the snapshot that named it.
            let parent = self
                .walk(Some(process), Some(observed_ns))
                .next()
                .filter(|p| p.exited_at.is_none());
            Some(ProcessInfo {
                key: process.key,
                parent: parent.map(|p| p.key),
                name: snapshot.and_then(|s| s.name.as_ref()).map(shorten),
                exe: snapshot.and_then(|s| s.exe.as_ref()).map(shorten),
                uid: snapshot.and_then(ProcessSnapshot::effective_user),
                tty: snapshot.and_then(|s| s.tty.as_ref()).map(shorten),
                has_tty: snapshot.and_then(|s| s.has_tty),
                observed_ns,
            })
        })
    }

    /// Latest lifetime of this full key, including a retained exit.
    pub fn get(&self, key: ProcessKey) -> Option<&Process> {
        self.by_id(self.slots.get(&key)?.id)
    }

    // Insertion needs the boundary even when the event itself is ambiguous.
    fn indexed_id(&self, key: ProcessKey, at: MonoTime) -> Option<Id> {
        let bound = (key.pid(), key.start_ns(), at, Id::MAX);
        let &(pid, start, _, id) = self.lifetimes.range(..=bound).next_back()?;
        (pid == key.pid() && start == key.start_ns()).then_some(id)
    }

    // Only the last lifetime observed by this time can cover the event.
    // Never walk back through gaps, ambiguous restarts or expired records.
    pub(crate) fn get_at(&self, key: ProcessKey, at: MonoTime) -> Option<&Process> {
        self.by_id(self.indexed_id(key, at)?)
            .filter(|p| p.known_by(at) && p.exited_at.is_none_or(|exit| at <= exit))
    }

    fn by_id(&self, id: Id) -> Option<&Process> {
        let process = self.records.get(&id)?;
        if process.exited_at.is_some_and(|at| self.expired(at)) {
            None
        } else {
            Some(process)
        }
    }

    /// Creator first, or the snapshot parent only without a known creator.
    /// Stop before a missing record or cycle, after pid 1 or 16 ancestors.
    pub fn ancestors(&self, key: ProcessKey) -> impl Iterator<Item = &Process> {
        self.walk(self.get(key), None)
    }

    pub(crate) fn ancestors_at(
        &self,
        key: ProcessKey,
        at: MonoTime,
    ) -> impl Iterator<Item = &Process> {
        self.walk(self.get_at(key, at), Some(at))
    }

    fn walk<'a>(
        &'a self,
        mut current: Option<&'a Process>,
        mut at: Option<MonoTime>,
    ) -> impl Iterator<Item = &'a Process> {
        let event_at = at;
        let mut seen = [0; ALERT_PROCESSES_MAX];
        let mut depth = 0;
        std::iter::from_fn(move || {
            let process = current.take()?;
            if depth == seen.len() || process.key.pid() == 1 {
                return None;
            }
            seen[depth] = process.id;
            depth += 1;
            let parent = if let Some(creator) = process.creator {
                creator
            } else {
                // A fallback cannot have started after the snapshot naming it.
                let (_, link, snapshot) = process.snapshot_by(event_at)?;
                if let Some(bound) = at {
                    at = Some(bound.min(snapshot));
                }
                link?.id
            };
            if seen[..depth].contains(&parent) {
                return None;
            }
            // A bound ancestor may already have exited before the event.
            current = self.by_id(parent).filter(|p| {
                at.is_none_or(|t| p.known_by(t)) && event_at.is_none_or(|t| p.known_by(t))
            });
            current
        })
    }

    fn expired(&self, at: MonoTime) -> bool {
        Duration::from_nanos(self.now.as_nanos().saturating_sub(at.as_nanos())) > WINDOW_MAX
    }

    /// Advance time, reclaiming at most 64 exits per call. Lookups also
    /// reject expired records while a backlog is being reclaimed.
    pub fn expire(&mut self, now: MonoTime) {
        self.now = self.now.max(now);
        for _ in 0..EXPIRY_BATCH {
            let Some(&(at, id)) = self.exits.first() else {
                break;
            };
            if !self.expired(at) {
                break;
            }
            self.remove(id);
        }
    }

    fn slot(&mut self, key: ProcessKey) -> &mut Slot {
        self.slots.entry(key).or_insert_with(|| {
            self.next_id += 1;
            Slot {
                id: self.next_id,
                children: 0,
                occupied: false,
            }
        })
    }

    fn set_parent(&mut self, process: &mut Process, parent: Option<ProcessKey>) {
        if process.parent.map(|link| link.key) == parent {
            return;
        }
        if let Some(link) = process.parent.take()
            && let Some(slot) = self.slots.get_mut(&link.key)
            && slot.id == link.id
        {
            slot.children -= 1;
            if slot.children == 0 && !slot.occupied {
                self.slots.remove(&link.key);
            }
        }
        process.parent = parent.map(|key| {
            let slot = self.slot(key);
            slot.children += 1;
            Link { key, id: slot.id }
        });
    }

    // Take for update, keeping links intact. On reuse leave the exited
    // record and its indexes in place for descendants and late events.
    fn take(
        &mut self,
        key: ProcessKey,
        at: MonoTime,
        restart: bool,
        previous_exit: Option<MonoTime>,
    ) -> Process {
        let mut id = self.slot(key).id;
        if restart && self.records.get(&id).is_some_and(|p| p.exited_at.is_some()) {
            self.slots.remove(&key);
            id = self.slot(key).id;
        }
        if let Some(process) = self.detach(id) {
            return process;
        }
        self.slot(key).occupied = true;
        Process {
            key,
            snapshot: None,
            exec: None,
            exited_at: None,
            id,
            creator: None,
            parent: None,
            image: None,
            previous: None,
            lifetime_since: previous_exit.map_or(MonoTime::from_nanos(0), |exit| {
                if restart { at } else { exit }
            }),
            first_seen: at,
            previous_exit,
            shared_exit: false,
            seed_at: MonoTime::from_nanos(0),
            exec_at: None,
            snapshot_at: None,
            bytes: 0,
        }
    }

    fn detach(&mut self, id: Id) -> Option<Process> {
        let process = self.records.remove(&id)?;
        self.bytes -= process.bytes;
        self.lifetimes.remove(&process.lifetime());
        if let Some(at) = process.exited_at {
            self.exits.remove(&(at, id));
        } else {
            self.live_ids.remove(&id);
        }
        Some(process)
    }

    fn discard(&mut self, mut process: Process) {
        self.set_parent(&mut process, None);
        if self
            .slots
            .get(&process.key)
            .is_some_and(|s| s.id == process.id)
        {
            self.slots.remove(&process.key);
        }
    }

    fn remove(&mut self, id: Id) {
        if let Some(process) = self.detach(id) {
            if process.exited_at.is_some_and(|at| self.expired(at)) {
                self.counters.expired += 1;
            } else {
                self.counters.evicted += 1;
            }
            self.discard(process);
        }
    }

    fn store(&mut self, mut process: Process, seed: bool) -> bool {
        // An explicit restart can arrive after a split. Mark the old endpoint
        // before pressure can refuse the replacement and expose it again.
        if process.previous_exit == Some(process.first_seen)
            && let Some(id) = self.indexed_id(process.key, process.first_seen)
            && let Some(old) = self.records.get_mut(&id)
            && old.exited_at == process.previous_exit
        {
            old.shared_exit = true;
        }
        if process.exited_at.is_some_and(|at| self.expired(at)) {
            self.counters.expired += 1;
            self.discard(process);
            return false;
        }
        process.bytes = process.estimate();
        while self.records.len() >= self.max_processes
            || process.bytes > self.max_bytes - self.bytes
        {
            if seed || self.max_processes == 0 || process.bytes > self.max_bytes {
                if seed {
                    self.counters.seeds_rejected += 1;
                } else {
                    self.counters.refused += 1;
                }
                self.discard(process);
                return false;
            }
            let id = self
                .exits
                .first()
                .map(|&(_, id)| id)
                .or_else(|| self.records.keys().next().copied());
            if let Some(id) = id {
                self.remove(id);
            }
        }
        self.bytes += process.bytes;
        if let Some(at) = process.exited_at {
            self.exits.insert((at, process.id));
        } else {
            self.live_ids.insert(process.id, process.key);
        }
        self.lifetimes.insert(process.lifetime());
        self.records.insert(process.id, process);
        true
    }
}

#[cfg(test)]
mod tests;
