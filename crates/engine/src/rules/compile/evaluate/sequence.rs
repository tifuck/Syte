//! Consumer-local sequence partials (RULES.md 7.2–7.5, 7.7).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use syte_common::limits::NAME_MAX_BYTES;
use syte_common::{
    AuthService, BootId, Direction, Event, EventId, EventKind, FileId, Fileless, HostId, MonoTime,
    Outcome, ProcessKey, Protocol, SocketFamily, StdioKind,
};

use crate::rules::limits::{SEQUENCE_PARTIALS_MAX, SEQUENCE_PARTIALS_PER_RULE_MAX, WINDOW_MAX};
use crate::rules::{Entry, EnumValue, EventFields, Field, FieldValue, Op, Sequence};

const EVIDENCE_BYTES_MAX: usize = 16 << 20;
const BARRIERS_MAX: usize = SEQUENCE_PARTIALS_MAX;

// The parser checks the classes of both ends of a reference. Preserve the
// full values, including the domain of enums and the lifetime of processes.
#[derive(Debug, PartialEq, Eq, Hash)]
enum Value {
    Text(Box<[u8]>),
    Int(u64),
    Bool(bool),
    Ip(IpAddr),
    File(FileId),
    Process(ProcessKey),
    Kind(EventKind),
    Stdio(StdioKind),
    Fileless(Fileless),
    Protocol(Protocol),
    Direction(Direction),
    Family(SocketFamily),
    Service(AuthService),
    Outcome(Outcome),
}

fn value(fields: EventFields<'_>, field: Field) -> Option<Value> {
    use EnumValue as E;
    use FieldValue as V;

    // A grouping field must identify a single value. Never build an
    // unbounded product of candidates from several ancestor walks.
    let mut candidates = fields.values(field);
    let candidate = candidates.next()??;
    if candidates.next().is_some() {
        return None;
    }
    Some(match candidate {
        V::Text {
            bytes,
            truncated: false,
        } if bytes.len() <= NAME_MAX_BYTES => Value::Text(bytes.into_owned().into_boxed_slice()),
        V::Text { .. } | V::Args(_) => return None,
        V::Int(n) => Value::Int(n),
        V::Bool(b) => Value::Bool(b),
        V::Ip(ip) => Value::Ip(ip),
        V::FileId(id) => Value::File(id),
        V::ProcKey(key) => Value::Process(key),
        V::Enum(e) => match e {
            E::Kind(v) => Value::Kind(v),
            E::Stdio(v) => Value::Stdio(v),
            E::Fileless(v) => Value::Fileless(v),
            E::Protocol(v) => Value::Protocol(v),
            E::Direction(v) => Value::Direction(v),
            E::Family(v) => Value::Family(v),
            E::Service(v) => Value::Service(v),
            E::Outcome(v) => Value::Outcome(v),
        },
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Identity {
    rule: usize,
    matched: usize,
    values: Arc<[Value]>,
}

fn tuple(
    sequence: &Sequence,
    read: &mut impl FnMut(Field) -> Option<Value>,
    start: bool,
) -> Option<Arc<[Value]>> {
    let mut values = Vec::with_capacity(sequence.by().len());
    for &field in sequence.by() {
        values.push(read(field)?);
    }
    // Preflight permits only direct, conjunctive refs in a two-step rule.
    if let [_, last] = sequence.steps()
        && let Some(condition) = last.condition()
    {
        for entry in condition.entries() {
            if let Entry::Field(test) = entry {
                for op in test.ops() {
                    if let Op::Ref(reference) = op {
                        let field = if start {
                            reference.field()
                        } else {
                            test.field()
                        };
                        values.push(read(field)?);
                    }
                }
            }
        }
    }
    Some(values.into())
}

// One start per event per rule. A rule's fixed window makes its deadline
// order also its oldest-first order, even near the end of the u64 clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Deadline {
    nanos: u128,
    start: EventId,
    rule: usize,
}

#[derive(Debug)]
struct Partial {
    deadline: Deadline,
    image: Option<ProcessKey>,
    events: Vec<Arc<Event>>,
    bytes: usize,
}

#[derive(Debug, Default)]
struct RuleHistory {
    entries: BTreeSet<Deadline>,
    bytes: usize,
}

#[derive(Debug, Clone, Copy)]
struct Barrier {
    stamp: (MonoTime, EventId),
    exited: bool,
}

/// Bounded sequence history for one stamped stream and rule generation.
/// Call [`Self::clear`] when publishing a new generation.
#[derive(Debug, Default)]
pub struct SequenceState {
    stream: Option<(HostId, BootId, EventId)>,
    clock: u64,
    partials: HashMap<Identity, Partial>,
    deadlines: BTreeMap<Deadline, Identity>,
    history: HashMap<usize, RuleHistory>,
    sizes: BTreeSet<(usize, usize)>,
    byte_sizes: BTreeSet<(usize, usize)>,
    images: HashMap<(usize, ProcessKey), BTreeSet<Deadline>>,
    barriers: HashMap<ProcessKey, Barrier>,
    barrier_order: BTreeMap<(MonoTime, EventId), ProcessKey>,
    horizon: Duration,
    barrier_floor: u64,
    barrier_evictions: u64,
    bytes: usize,
    evictions: u64,
    rule_evictions: HashMap<usize, u64>,
}

impl SequenceState {
    pub(super) fn set_horizon(&mut self, window: Duration) {
        self.horizon = window.min(WINDOW_MAX);
    }

    /// Remove expired partials and lifetime barriers. Windows are inclusive.
    pub fn expire(&mut self, now: MonoTime) {
        self.clock = self.clock.max(now.as_nanos());
        while let Some((&deadline, _)) = self.deadlines.first_key_value() {
            if deadline.nanos >= u128::from(self.clock) {
                break;
            }
            self.remove_deadline(deadline);
        }
        while let Some((&(time, _), &actor)) = self.barrier_order.first_key_value() {
            if !self.outside_history(time) {
                break;
            }
            self.barrier_order.pop_first();
            self.barriers.remove(&actor);
        }
    }

    fn outside_history(&self, time: MonoTime) -> bool {
        self.horizon.is_zero()
            || u128::from(self.clock.saturating_sub(time.as_nanos())) > self.horizon.as_nanos()
    }

    /// Number of live partials across all rules.
    pub fn len(&self) -> usize {
        self.partials.len()
    }

    /// Whether there are no live partials.
    pub fn is_empty(&self) -> bool {
        self.partials.is_empty()
    }

    /// Cumulative partials lost to capacity limits, including earlier generations.
    pub fn evicted(&self) -> u64 {
        self.evictions
    }

    /// Lifetime barriers evicted under pressure, independent of lost partials.
    pub fn barrier_evicted(&self) -> u64 {
        self.barrier_evictions
    }

    /// Drop evidence, indexes and replay history, retaining both cumulative counts.
    pub fn clear(&mut self) {
        *self = Self {
            horizon: self.horizon,
            evictions: self.evictions,
            barrier_evictions: self.barrier_evictions,
            ..Self::default()
        };
    }

    pub(super) fn begin(&mut self, event: &Event) -> bool {
        // The agent stamps in consumer order, even when sensor timestamps
        // arrive out of order. One high-water mark covers the entire boot.
        if let Some((host, boot, id)) = self.stream {
            if host != event.host_id || boot != event.boot_id {
                self.clear();
            } else if event.event_id <= id {
                return false;
            }
        }
        self.stream = Some((event.host_id, event.boot_id, event.event_id));
        self.expire(event.ts_mono_ns);
        true
    }

    pub(super) fn advance<'a>(
        &mut self,
        index: usize,
        sequence: &Sequence,
        event: &Event,
        mut fields: impl FnMut(Field) -> EventFields<'a>,
        mask: u8,
    ) -> Option<Vec<Arc<Event>>> {
        let mut completed = None;
        let mut retained = None;
        let count = sequence.steps().len();
        let image = event
            .proc
            .as_ref()
            .filter(|_| sequence.by().contains(&Field::ProcessKey))
            .map(|p| p.key);
        if let Some(actor) = image
            && self.obsolete(actor, event)
        {
            return None;
        }
        // An evicted barrier could have belonged to any process. A late
        // lifecycle event can still invalidate an image, but cannot match.
        let mask = if image.is_some() && event.ts_mono_ns.as_nanos() < self.barrier_floor {
            0
        } else {
            mask
        };
        // A missing earlier key can stop the tuple before an IOC lookup.
        let mut read = |field| value(fields(field), field);
        // Higher steps see only the state before this event. A final hit
        // can also restart the rule, with a different reference tuple.
        if mask & !1 != 0
            && let Some(values) = tuple(sequence, &mut read, false)
        {
            for matched in (1..count).rev() {
                if mask & (1 << matched) == 0 {
                    continue;
                }
                let source = Identity {
                    rule: index,
                    matched,
                    values: Arc::clone(&values),
                };
                let destination = Identity {
                    matched: matched + 1,
                    ..source.clone()
                };
                if self.newer(&source, event)
                    || (destination.matched < count && self.newer(&destination, event))
                {
                    continue;
                }
                let Some(partial) = self.remove(&source) else {
                    continue;
                };
                if destination.matched == count {
                    completed = Some(partial.events);
                } else {
                    self.retain(destination, partial, event, &mut retained);
                }
            }
        }
        if matches!(
            event.kind(),
            EventKind::ProcessExec | EventKind::ProcessExit
        ) && let Some(actor) = image
        {
            self.invalidate(index, actor, event);
        }
        if mask & 1 != 0
            && !(image.is_some() && event.kind() == EventKind::ProcessExit)
            && let Some(values) = tuple(sequence, &mut read, true)
        {
            let deadline = Deadline {
                nanos: u128::from(event.ts_mono_ns.as_nanos()) + sequence.window().as_nanos(),
                start: event.event_id,
                rule: index,
            };
            if deadline.nanos >= u128::from(self.clock) {
                let key = Identity {
                    rule: index,
                    matched: 1,
                    values,
                };
                let partial = Partial {
                    deadline,
                    image,
                    events: Vec::new(),
                    bytes: 0,
                };
                self.retain(key, partial, event, &mut retained);
            }
        }
        completed
    }

    // Keep barriers even when this process has no partial. A late start
    // must not recreate the previous image. Only process.key rules consult
    // this index; all rules seeing the barrier event itself may match it.
    fn obsolete(&mut self, actor: ProcessKey, event: &Event) -> bool {
        let stamp = (event.ts_mono_ns, event.event_id);
        let previous = self.barriers.get(&actor).copied();
        if let Some(barrier) = previous {
            if stamp == barrier.stamp {
                return false;
            }
            if barrier.exited || stamp < barrier.stamp {
                return true;
            }
        }
        if self.outside_history(event.ts_mono_ns) {
            return true;
        }
        if !matches!(
            event.kind(),
            EventKind::ProcessExec | EventKind::ProcessExit
        ) {
            return false;
        }
        if let Some(barrier) = previous {
            self.barrier_order.remove(&barrier.stamp);
        } else if self.barriers.len() == BARRIERS_MAX
            && let Some(((time, _), oldest)) = self.barrier_order.pop_first()
        {
            self.barriers.remove(&oldest);
            self.barrier_floor = self.barrier_floor.max(time.as_nanos());
            self.barrier_evictions = self.barrier_evictions.saturating_add(1);
        }
        let exited = event.kind() == EventKind::ProcessExit;
        self.barriers.insert(actor, Barrier { stamp, exited });
        self.barrier_order.insert(stamp, actor);
        false
    }

    fn newer(&self, key: &Identity, event: &Event) -> bool {
        self.partials
            .get(key)
            .and_then(|p| p.events.last())
            .is_some_and(|last| last.ts_mono_ns > event.ts_mono_ns)
    }

    // Every process.key group belongs to the image in which it started.
    // Allow a matching exec to advance the chain into the new image.
    fn invalidate(&mut self, rule: usize, actor: ProcessKey, event: &Event) {
        let Some(images) = self.images.get(&(rule, actor)) else {
            return;
        };
        let stale: Vec<_> = images
            .iter()
            .filter_map(|deadline| {
                let key = self.deadlines.get(deadline)?;
                let events = &self.partials.get(key)?.events;
                (event.kind() == EventKind::ProcessExit
                    || (events.first()?.ts_mono_ns <= event.ts_mono_ns
                        && events.last()?.event_id != event.event_id))
                    .then_some(*deadline)
            })
            .collect();
        for deadline in stale {
            self.remove_deadline(deadline);
        }
    }

    fn remove_deadline(&mut self, deadline: Deadline) {
        if let Some(key) = self.deadlines.get(&deadline).cloned() {
            self.remove(&key);
        }
    }

    fn remove(&mut self, key: &Identity) -> Option<Partial> {
        let partial = self.partials.remove(key)?;
        self.bytes -= partial.bytes;
        self.deadlines.remove(&partial.deadline);
        if let Some(history) = self.history.get_mut(&key.rule) {
            self.sizes.remove(&(history.entries.len(), key.rule));
            self.byte_sizes.remove(&(history.bytes, key.rule));
            history.entries.remove(&partial.deadline);
            history.bytes -= partial.bytes;
            if history.entries.is_empty() {
                self.history.remove(&key.rule);
            } else {
                self.sizes.insert((history.entries.len(), key.rule));
                self.byte_sizes.insert((history.bytes, key.rule));
            }
        }
        if let Some(actor) = partial.image {
            let image = (key.rule, actor);
            if let Some(entries) = self.images.get_mut(&image) {
                entries.remove(&partial.deadline);
                if entries.is_empty() {
                    self.images.remove(&image);
                }
            }
        }
        Some(partial)
    }

    fn evict(&mut self, rule: usize) {
        if let Some(&oldest) = self.history.get(&rule).and_then(|h| h.entries.first()) {
            self.remove_deadline(oldest);
            self.evictions = self.evictions.saturating_add(1);
            let count = self.rule_evictions.entry(rule).or_default();
            *count = count.saturating_add(1);
        }
    }

    fn retain(
        &mut self,
        key: Identity,
        mut partial: Partial,
        event: &Event,
        retained: &mut Option<Arc<Event>>,
    ) {
        if self.newer(&key, event) {
            return;
        }
        self.remove(&key);
        let rule = key.rule;
        let saved = retained.get_or_insert_with(|| Arc::new(event.clone()));
        partial.bytes = partial.bytes.saturating_add(saved.size_estimate());
        partial.events.push(Arc::clone(saved));
        let history = self.history.entry(rule).or_default();
        self.sizes.remove(&(history.entries.len(), rule));
        self.byte_sizes.remove(&(history.bytes, rule));
        history.entries.insert(partial.deadline);
        history.bytes = history.bytes.saturating_add(partial.bytes);
        self.sizes.insert((history.entries.len(), rule));
        self.byte_sizes.insert((history.bytes, rule));
        if let Some(actor) = partial.image {
            self.images
                .entry((rule, actor))
                .or_default()
                .insert(partial.deadline);
        }
        self.bytes = self.bytes.saturating_add(partial.bytes);
        self.deadlines.insert(partial.deadline, key.clone());
        self.partials.insert(key, partial);
        if history.entries.len() > SEQUENCE_PARTIALS_PER_RULE_MAX {
            self.evict(rule);
        }
        if self.len() > SEQUENCE_PARTIALS_MAX
            && let Some(&(_, largest)) = self.sizes.last()
        {
            self.evict(largest);
        }
        while self.bytes > EVIDENCE_BYTES_MAX {
            let Some(&(_, largest)) = self.byte_sizes.last() else {
                break;
            };
            self.evict(largest);
        }
    }
}

#[cfg(test)]
mod tests;
