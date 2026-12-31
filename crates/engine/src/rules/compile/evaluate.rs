//! Single-event and sequence dispatch and condition evaluation (RULES.md 5–7, 12).

mod sequence;

pub use sequence::SequenceState;

use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use syte_common::{
    Event, EventKind, EventPayload, Mode, PathText, ProcessEvidence, ProcessSnapshot, Severity,
    WallTime,
};

use super::matcher::EVENT_SCAN_LIMIT;
use super::{
    CompilationPlan, CompileError, EventBudget, PlannedRule, TextHits, TextMatchers, WorkExhausted,
};
use crate::alert::{Cited, Context, Matched, RuleMatch};
use crate::ioc::network::{Gap, Lookup, NetworkIndicators};
use crate::ioc::{IocSet, ListInfo};
use crate::process_tree::ProcessTree;
use crate::rules::limits::{COMBINATOR_DEPTH_MAX, FIELD_CONDITIONS_MAX, SEQUENCE_STEPS_MAX};
use crate::rules::resolve::cmdline;
use crate::rules::{
    Cidr, Compare, Condition, Entry, EventFields, Field, FieldTest, FieldValue, Form, Op, Rule,
    RuleSet, Values,
};

// Ordinary work only. Neither this nor the regex scan weight is a deadline.
pub(super) const EVENT_WORK_LIMIT: usize = 64 << 20;

/// Immutable generation. Only indices and effective settings survive the
/// borrowed compilation plan; the canonical home inputs may be dropped.
#[derive(Debug)]
pub struct CompiledRules {
    set: Arc<RuleSet>,
    dispatch: Dispatch,
    ioc: Option<BoundIoc>,
}

#[derive(Debug)]
struct BoundIoc {
    set: Arc<IocSet>,
    has_networks: bool,
}

const LISTED_PEER: &str = "LNX-C2-0001";

#[derive(Clone, Copy)]
enum Signals {
    /// `net.remote.ioc` from the bound set and `process.first_seen.exe`.
    Ordinary(Option<bool>),
    /// `net.remote.ioc` is true: the peer is on an approved list.
    Approved,
}

/// The ordinary matches of a TCP start plus what an approved list adds. An
/// exhausted pass does not discard independent evidence from the others.
#[derive(Debug)]
pub struct NetworkMatches<'a> {
    /// The approved lookup, or why it could not tell. A gap is not a miss.
    pub lookup: Result<Lookup<'a, Cidr>, Gap>,
    /// Every match of [`CompiledRules::rule_matches`] and the added ones.
    pub single: Result<EventMatches<'a>, WorkExhausted>,
    /// Exactly the completions of [`CompiledRules::correlate`].
    pub sequences: Result<SequenceMatches<'a>, WorkExhausted>,
    /// On an approved match, the ordinary list that has the peer too. Its
    /// own match does not depend on the approval.
    pub ordinary: Option<&'a ListInfo>,
    /// The rules of `single` that matched only because of the approval.
    pub added: Vec<&'a Rule>,
    /// The approved pass ran out of work and added nothing.
    pub approved_exhausted: bool,
}

#[derive(Debug)]
pub(in crate::rules) struct Dispatch {
    settings: Vec<(Mode, Option<Severity>)>,
    listed_peer_off: bool,
    peer_exclusions: Vec<(usize, usize)>,
    buckets: [Vec<usize>; EventKind::ALL.len()],
    sequences: [Vec<usize>; EventKind::ALL.len()],
    barrier_horizon: Duration,
    text: TextMatchers,
}

/// Completed matches for one stamped event. The event and generation are
/// borrowed; the bounded evidence is shared by all matches, not by the tree.
#[derive(Debug)]
pub struct EventMatches<'a> {
    event: &'a Event,
    rules: Vec<PlannedRule<'a>>,
    lineage: Vec<ProcessEvidence>,
    target: Option<ProcessEvidence>,
    checks: Checks,
}

#[derive(Debug, Default)]
struct Checks {
    evaluated: bool,
    ip_checked: bool,
    /// A rule read `process.first_seen.exe`: another value can change the
    /// matches.
    first_seen_read: bool,
}

/// Completed sequences, retaining the events of all earlier steps independently
/// of the mutable state and borrowing the triggering event and generation.
#[derive(Debug)]
pub struct SequenceMatches<'a> {
    event: &'a Event,
    rules: Vec<(PlannedRule<'a>, Vec<Arc<Event>>)>,
    lineage: Vec<ProcessEvidence>,
    target: Option<ProcessEvidence>,
    checks: Checks,
}

impl SequenceMatches<'_> {
    /// An enabled step was evaluated, even on a miss. Lifecycle maintenance,
    /// ignored replays and passes that lost partials do not count.
    pub const fn evaluated(&self) -> bool {
        self.checks.evaluated
    }

    /// This pass checked a valid peer against a nonempty IP set, including
    /// lookups for sequence grouping. A miss counts too.
    pub const fn ip_checked(&self) -> bool {
        self.checks.ip_checked
    }

    // Only restore a missing snapshot when the tree still identifies the
    // cited exec's exact observation at the last step. A key can span execs.
    fn complete_actor(&mut self, tree: &ProcessTree) {
        let Some(actor) = self.lineage.last_mut() else {
            return;
        };
        if actor.snapshot.is_some() || self.event.kind() == EventKind::ProcessExec {
            return;
        }
        let at = self.event.ts_mono_ns;
        let Some(current) = tree.get_at(actor.key, at).and_then(|p| p.snapshot_at(at)) else {
            return;
        };
        for event in self.rules.iter().flat_map(|(_, events)| events) {
            if event.kind() == EventKind::ProcessExec
                && let Some(process) = &event.proc
                && process.key == actor.key
                && let Some(snapshot) = &process.snapshot
                && std::ptr::eq(snapshot.as_ref(), current)
            {
                actor.snapshot = Some(Arc::clone(snapshot));
                break;
            }
        }
    }

    /// Visit in load order. The cited events live through the callback.
    pub fn visit(&self, mut f: impl FnMut(Mode, RuleMatch<'_>)) {
        for (hit, events) in &self.rules {
            let earlier: Vec<_> = events.iter().map(|event| Cited::Event(event)).collect();
            let matched = RuleMatch {
                rule: hit.rule,
                severity_override: hit.severity_override,
                matched: Matched::Sequence {
                    earlier: &earlier,
                    last: self.event,
                },
                context: Context {
                    lineage: &self.lineage,
                    target: self.target.as_ref(),
                    ..Context::default()
                },
            };
            f(hit.mode, matched);
        }
    }
}

/// What a `process.exec` event matches in addition if its executable turns
/// out to be new on the host, evaluated while the tree still shows the time
/// of the event. Owned, so it can wait for the first-seen store
/// ([`CompiledRules::first_seen_matches`]).
#[derive(Debug)]
pub struct FirstSeenMatches {
    event: Event,
    rules: Vec<usize>,
    lineage: Vec<ProcessEvidence>,
    target: Option<ProcessEvidence>,
}

impl FirstSeenMatches {
    /// The event.
    pub const fn event(&self) -> &Event {
        &self.event
    }

    /// About the bytes this keeps alive.
    pub fn size_estimate(&self) -> usize {
        self.lineage
            .iter()
            .chain(&self.target)
            .map(|process| {
                let argv = process.argv.iter().flat_map(|argv| argv.args());
                let snapshot = process.snapshot.as_ref().map_or(0, |s| {
                    size_of::<ProcessSnapshot>() + s.exe.as_ref().map_or(0, PathText::len)
                });
                argv.map(|arg| size_of_val(arg) + arg.len()).sum::<usize>()
                    + size_of::<ProcessEvidence>()
                    + snapshot
            })
            .fold(self.event.size_estimate(), usize::saturating_add)
    }
}

impl<'a> EventMatches<'a> {
    /// Merges the rules only `more` has, in load order, and returns them.
    fn add(&mut self, more: Self) -> Vec<&'a Rule> {
        let known: Vec<_> = self.rules.iter().map(|hit| hit.index).collect();
        if known.is_empty() {
            self.lineage = more.lineage;
            self.target = more.target;
        }
        let new = more.rules.into_iter().filter(|h| !known.contains(&h.index));
        self.rules.extend(new);
        let added = self.rules.iter().skip(known.len());
        let added = added.map(|hit| hit.rule).collect();
        self.rules.sort_by_key(|hit| hit.index);
        added
    }
}

impl EventMatches<'_> {
    /// An enabled single-event rule was evaluated, even on a miss.
    /// Replaying held first-seen matches is not a fresh evaluation.
    pub const fn evaluated(&self) -> bool {
        self.checks.evaluated
    }

    /// This pass checked a valid peer against a nonempty IP set, hit or miss.
    pub const fn ip_checked(&self) -> bool {
        self.checks.ip_checked
    }

    /// Effective mode and alert input in load order. Pass the latter to
    /// [`crate::alert::Alerter::rule_match`] or [`crate::alert::build_rule_alert`].
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (Mode, RuleMatch<'_>)> {
        let context = Context {
            lineage: &self.lineage,
            target: self.target.as_ref(),
            ..Context::default()
        };
        self.rules.iter().map(move |hit| {
            let matched = RuleMatch {
                rule: hit.rule,
                severity_override: hit.severity_override,
                matched: Matched::Single(self.event),
                context,
            };
            (hit.mode, matched)
        })
    }
}

/// Reusable matcher buffers for one consumer. No event or generation
/// references survive a call, including a failed call.
#[derive(Debug)]
pub struct EvaluationScratch {
    budget: EventBudget,
}

impl Default for EvaluationScratch {
    fn default() -> Self {
        Self {
            budget: EventBudget::new(0),
        }
    }
}

#[cfg(test)]
impl EvaluationScratch {
    pub(super) fn balances(&self) -> Result<(usize, u64), WorkExhausted> {
        self.budget.balances()
    }
}

fn peer_exclusion(condition: &Condition) -> Option<usize> {
    for entry in condition.entries() {
        let Entry::None(group) = entry else { continue };
        for excluded in group {
            if let [Entry::Field(test)] = excluded.entries()
                && test.field() == Field::NetRemoteIoc
                && let [Op::Eq(Values::Bool(values))] = test.ops()
                && values.as_slice() == [true]
            {
                return Some(test.index());
            }
        }
    }
    None
}

impl Dispatch {
    pub(in crate::rules) fn new(plan: CompilationPlan<'_>, text: TextMatchers) -> Self {
        let settings = plan
            .rules()
            .iter()
            .map(|r| (r.mode, r.severity_override))
            .collect();
        let mut sequences = std::array::from_fn(|_| Vec::new());
        let mut barrier_horizon = Duration::ZERO;
        let mut listed_peer_off = false;
        let mut peer_exclusions = Vec::new();
        for planned in plan.rules() {
            if planned.rule.id().as_str() == LISTED_PEER {
                listed_peer_off = planned.mode == Mode::Off;
            }
            if planned.mode != Mode::Off
                && let Form::Sequence(sequence) = planned.rule.form()
            {
                // Only the pack's explicit final-step exclusion defers to
                // the direct rule, not ordinary IOC predicates or grouping.
                if matches!(planned.rule.id().as_str(), "LNX-C2-0002" | "LNX-C2-0003")
                    && let Some(step) = sequence.steps().last()
                    && step.kinds().contains(EventKind::NetConnect)
                    && let Some(index) = step.condition().and_then(peer_exclusion)
                {
                    peer_exclusions.push((planned.index, index));
                }
                let mut kinds = planned.rule.form().kinds();
                // Invalidate a prior image even when neither kind is a step.
                if sequence.by().contains(&Field::ProcessKey) {
                    barrier_horizon = barrier_horizon.max(sequence.window());
                    kinds = kinds
                        .with(EventKind::ProcessExec)
                        .with(EventKind::ProcessExit);
                }
                for kind in kinds.iter() {
                    sequences[kind as usize].push(planned.index);
                }
            }
        }
        let mut buckets = plan.buckets;
        for bucket in &mut buckets {
            bucket.retain(|&i| matches!(plan.rules[i].rule.form(), Form::Single(_)));
        }
        Self {
            buckets,
            sequences,
            barrier_horizon,
            listed_peer_off,
            peer_exclusions,
            settings,
            text,
        }
    }

    pub(in crate::rules) fn finish(self, set: Arc<RuleSet>) -> CompiledRules {
        CompiledRules {
            set,
            dispatch: self,
            ioc: None,
        }
    }
}

impl CompiledRules {
    /// Plan and build a generation together so a bucket can never be paired
    /// with matchers from another rule set, mode or home snapshot.
    pub fn new(set: Arc<RuleSet>, global: Mode, homes: &[&[u8]]) -> Result<Self, CompileError> {
        let plan = CompilationPlan::new(&set, global, homes)?;
        let text = TextMatchers::new(&plan)?;
        Ok(Dispatch::new(plan, text).finish(set))
    }

    /// Bind the IOC set of the same generation, read by `net.remote.ioc`.
    /// Without one the field is absent on every event.
    #[must_use]
    pub fn with_ioc(self, ioc: Arc<IocSet>) -> Self {
        Self {
            ioc: Some(BoundIoc {
                has_networks: ioc.ip_len() != 0,
                set: ioc,
            }),
            ..self
        }
    }

    /// For opt-in live TCP starts, call **instead of** `rule_matches` and
    /// `correlate` after observing the event. Pass the current publication
    /// and clock, never a replayed event time.
    ///
    /// Approved evidence only adds single-event matches, for audit. Both
    /// ordinary passes run unchanged with the set of [`Self::with_ioc`], so a
    /// missing, ambiguous or expired approval cannot take a match away, and
    /// an ordinary match never counts as approved. Sequences ignore the
    /// approval: their state needs no reset when it is replaced.
    pub fn network_matches<'a>(
        &'a self,
        event: &'a Event,
        tree: &ProcessTree,
        scratch: &mut EvaluationScratch,
        state: &mut SequenceState,
        indicators: &'a NetworkIndicators,
        now: Option<WallTime>,
    ) -> NetworkMatches<'a> {
        let lookup = indicators.lookup_event(event, now);
        let mut sequences = self.correlate(event, tree, scratch, state);
        if let Ok(matches) = &mut sequences {
            for (hit, _) in &mut matches.rules {
                hit.mode = Mode::Audit;
            }
        }
        let mut single = self.rule_matches(event, tree, scratch);
        let listed = matches!(&lookup, Ok(Lookup { hit: Some(_), .. }));
        let ordinary = self.ordinary_list(event).filter(|_| listed);
        let mut added = Vec::new();
        let mut approved_exhausted = false;
        if let Ok(matches) = &mut single {
            // With an ordinary match the field was already true.
            if listed && ordinary.is_none() {
                match self.match_signals(event, tree, scratch, Signals::Approved) {
                    Ok(more) => added = matches.add(more),
                    Err(WorkExhausted) => approved_exhausted = true,
                }
            }
            for hit in &mut matches.rules {
                hit.mode = Mode::Audit;
            }
        }
        NetworkMatches {
            lookup,
            single,
            sequences,
            ordinary,
            added,
            approved_exhausted,
        }
    }

    /// The list that makes `net.remote.ioc` true in the ordinary passes.
    fn ordinary_list(&self, event: &Event) -> Option<&ListInfo> {
        let (EventPayload::NetConnect(c) | EventPayload::NetAccept(c)) = &event.payload else {
            return None;
        };
        let ioc = self.ioc.as_ref()?;
        Some(ioc.set.lookup_ip(c.remote?.ip())?.list())
    }

    /// Validated sources, overrides and diagnostics for this generation.
    pub fn set(&self) -> &RuleSet {
        &self.set
    }

    /// Evaluate after `tree.observe(event)` and resolve alert evidence only
    /// after the whole event succeeds. No response action is taken.
    pub fn rule_matches<'a>(
        &'a self,
        event: &'a Event,
        tree: &ProcessTree,
        scratch: &mut EvaluationScratch,
    ) -> Result<EventMatches<'a>, WorkExhausted> {
        self.rule_matches_with(event, tree, scratch, None)
    }

    /// [`Self::rule_matches`] with `process.first_seen.exe` set to
    /// `first_seen_exe`; `None` when it is not known, which leaves the
    /// field absent.
    pub fn rule_matches_with<'a>(
        &'a self,
        event: &'a Event,
        tree: &ProcessTree,
        scratch: &mut EvaluationScratch,
        first_seen_exe: Option<bool>,
    ) -> Result<EventMatches<'a>, WorkExhausted> {
        self.match_signals(event, tree, scratch, Signals::Ordinary(first_seen_exe))
    }

    fn match_signals<'a>(
        &'a self,
        event: &'a Event,
        tree: &ProcessTree,
        scratch: &mut EvaluationScratch,
        signals: Signals,
    ) -> Result<EventMatches<'a>, WorkExhausted> {
        let (rules, checks) = self.run(
            event,
            tree,
            scratch,
            EVENT_WORK_LIMIT,
            EVENT_SCAN_LIMIT,
            signals,
        )?;
        let mut matches = EventMatches {
            event,
            rules,
            lineage: Vec::new(),
            target: None,
            checks,
        };
        if !matches.rules.is_empty()
            && let Some(fields) = EventFields::new(event, tree)
        {
            matches.lineage = fields.lineage();
            matches.target = fields.target_evidence();
        }
        Ok(matches)
    }

    /// The rules that match the event of `seen` with
    /// `process.first_seen.exe` true and did not match in `seen`, for which
    /// the field was absent. Call it with the same tree state. `None` if
    /// there are none; without a rule that read the field this costs
    /// nothing. Raise them with [`Self::confirmed`] once the path is known to
    /// be new.
    pub fn first_seen_matches(
        &self,
        seen: &EventMatches<'_>,
        tree: &ProcessTree,
        scratch: &mut EvaluationScratch,
    ) -> Result<Option<FirstSeenMatches>, WorkExhausted> {
        if !seen.checks.first_seen_read {
            return Ok(None);
        }
        let matches = self.rule_matches_with(seen.event, tree, scratch, Some(true))?;
        let rules: Vec<usize> = matches
            .rules
            .iter()
            .map(|hit| hit.index)
            .filter(|index| seen.rules.iter().all(|hit| hit.index != *index))
            .collect();
        Ok((!rules.is_empty()).then(|| FirstSeenMatches {
            event: seen.event.clone(),
            rules,
            lineage: matches.lineage,
            target: matches.target,
        }))
    }

    /// The matches held in `held`, which this same generation returned from
    /// [`Self::first_seen_matches`].
    pub fn confirmed<'a>(&'a self, held: &'a FirstSeenMatches) -> EventMatches<'a> {
        EventMatches {
            event: &held.event,
            rules: held
                .rules
                .iter()
                .filter_map(|&index| self.planned(index))
                .filter(|hit| matches!(hit.rule.form(), Form::Single(_)))
                .collect(),
            lineage: held.lineage.clone(),
            target: held.target.clone(),
            checks: Checks {
                first_seen_read: true,
                ..Checks::default()
            },
        }
    }

    fn planned(&self, index: usize) -> Option<PlannedRule<'_>> {
        let rule = self.set.rules().get(index)?;
        let &(mode, severity_override) = self.dispatch.settings.get(index)?;
        Some(PlannedRule {
            index,
            rule,
            mode,
            severity_override,
        })
    }

    /// Advance sequences once per observed event, not on first-seen retries.
    /// Exhaustion accepts no steps, but an exec or exit still invalidates the
    /// previous image and cannot be retried. Clear `state` on generation change.
    pub fn correlate<'a>(
        &'a self,
        event: &'a Event,
        tree: &ProcessTree,
        scratch: &mut EvaluationScratch,
        state: &mut SequenceState,
    ) -> Result<SequenceMatches<'a>, WorkExhausted> {
        scratch.budget.reset(EVENT_WORK_LIMIT, EVENT_SCAN_LIMIT);
        self.correlate_budgeted(event, tree, &mut scratch.budget, state)
    }

    pub(super) fn correlate_budgeted<'a>(
        &'a self,
        event: &'a Event,
        tree: &ProcessTree,
        budget: &mut EventBudget,
        state: &mut SequenceState,
    ) -> Result<SequenceMatches<'a>, WorkExhausted> {
        let mut matches = SequenceMatches {
            event,
            rules: Vec::new(),
            lineage: Vec::new(),
            target: None,
            checks: Checks::default(),
        };
        let Some(fields) = EventFields::new(event, tree) else {
            return Ok(matches);
        };
        let kind = event.kind();
        let mut evaluation = self.evaluation(
            fields,
            kind,
            MatchLane::Sequence,
            budget,
            Signals::Ordinary(None),
        );
        let lifecycle = matches!(kind, EventKind::ProcessExec | EventKind::ProcessExit);
        let bucket = &self.dispatch.sequences[kind as usize];
        let sequences = || {
            bucket.iter().filter_map(|&index| {
                let planned = self.planned(index)?;
                let Form::Sequence(sequence) = planned.rule.form() else {
                    return None;
                };
                Some((planned, sequence))
            })
        };
        // Stage every mask before accepting any steps.
        let mut staged = Vec::new();
        let result = sequences().try_for_each(|(planned, sequence)| {
            evaluation.budget.charge(1)?;
            let mut mask = 0;
            for (i, step) in sequence.steps().iter().enumerate() {
                evaluation.budget.charge(1)?;
                if step.kinds().contains(kind)
                    && evaluation.accepts(planned.index, step.condition())?
                {
                    mask |= 1 << i;
                }
            }
            if mask != 0 || lifecycle {
                staged.push((planned, sequence, mask));
            }
            Ok(())
        });
        let begin = |state: &mut SequenceState| {
            state.set_horizon(self.dispatch.barrier_horizon);
            state.begin(event)
        };
        if let Err(error) = result {
            // An image boundary applies even to rules not reached before
            // exhaustion. Visit the whole bounded bucket without predicates.
            if lifecycle && begin(state) {
                for (planned, sequence) in sequences() {
                    if sequence.by().contains(&Field::ProcessKey) {
                        let _ = state.advance(planned.index, sequence, event, |_| fields, 0);
                    }
                }
            }
            return Err(error);
        }
        if !begin(state) {
            return Ok(matches);
        }
        let evicted = state.evicted();
        for (planned, sequence, mask) in staged {
            if let Some(earlier) = state.advance(
                planned.index,
                sequence,
                event,
                |field| evaluation.fields_for(field),
                mask,
            ) {
                matches.rules.push((planned, earlier));
            }
        }
        if state.evicted() == evicted {
            matches.checks = evaluation.checks;
        }
        if !matches.rules.is_empty() {
            matches.lineage = fields.lineage();
            matches.target = fields.target_evidence();
            matches.complete_actor(tree);
        }
        Ok(matches)
    }

    fn evaluation<'event, 'scratch>(
        &self,
        fields: EventFields<'event>,
        kind: EventKind,
        lane: MatchLane,
        budget: &'scratch mut EventBudget,
        signals: Signals,
    ) -> Evaluation<'event, '_, 'scratch> {
        let (fields, ioc) = match signals {
            Signals::Ordinary(first_seen) => {
                (fields.with_first_seen_exe(first_seen), self.ioc.as_ref())
            }
            Signals::Approved => (fields.with_remote_ioc(Some(true)), None),
        };
        Evaluation {
            fields,
            checks: Checks::default(),
            ioc,
            skip_peer: if self.dispatch.listed_peer_off {
                &self.dispatch.peer_exclusions
            } else {
                &[]
            },
            kind,
            lane,
            text: &self.dispatch.text,
            hits: HashMap::new(),
            budget,
        }
    }

    /// Evaluate after `tree.observe(event)`. Return enabled single-event matches
    /// in load order or discard the whole event on exhaustion. Alerts never dispatch.
    pub fn evaluate(
        &self,
        event: &Event,
        tree: &ProcessTree,
        scratch: &mut EvaluationScratch,
    ) -> Result<Vec<PlannedRule<'_>>, WorkExhausted> {
        self.evaluate_with_limits(event, tree, scratch, EVENT_WORK_LIMIT, EVENT_SCAN_LIMIT)
    }

    pub(super) fn evaluate_with_limits(
        &self,
        event: &Event,
        tree: &ProcessTree,
        scratch: &mut EvaluationScratch,
        units: usize,
        scan: u64,
    ) -> Result<Vec<PlannedRule<'_>>, WorkExhausted> {
        self.run(event, tree, scratch, units, scan, Signals::Ordinary(None))
            .map(|(matches, _)| matches)
    }

    /// Only a complete pass returns its matches and checks.
    fn run(
        &self,
        event: &Event,
        tree: &ProcessTree,
        scratch: &mut EvaluationScratch,
        units: usize,
        scan: u64,
        signals: Signals,
    ) -> Result<(Vec<PlannedRule<'_>>, Checks), WorkExhausted> {
        scratch.budget.reset(units.min(EVENT_WORK_LIMIT), scan);
        let mut matches = Vec::new();
        let Some(fields) = EventFields::new(event, tree) else {
            return Ok((matches, Checks::default()));
        };
        let kind = event.kind();
        let mut state = self.evaluation(
            fields,
            kind,
            MatchLane::Single,
            &mut scratch.budget,
            signals,
        );
        for &index in &self.dispatch.buckets[kind as usize] {
            state.budget.charge(1)?;
            let Some(planned) = self.planned(index) else {
                continue;
            };
            if let Form::Single(single) = planned.rule.form()
                && state.accepts(index, single.condition())?
            {
                matches.push(planned);
            }
        }
        Ok((matches, state.checks))
    }
}

enum MatchLane {
    Single,
    Sequence,
}

struct Evaluation<'event, 'rules, 'scratch> {
    fields: EventFields<'event>,
    checks: Checks,
    // Taken by the first `net.remote.ioc` test or sequence grouping, once per pass.
    ioc: Option<&'rules BoundIoc>,
    skip_peer: &'rules [(usize, usize)],
    kind: EventKind,
    lane: MatchLane,
    text: &'rules TextMatchers,
    // One bitmap per field and depth, never per rule, occurrence or argument.
    // At most 16 copies of this kind's compiled predicate slots (RULES.md 6.3).
    hits: HashMap<(Field, usize), TextHits<'rules>>,
    budget: &'scratch mut EventBudget,
}

// Slots are rule-local across steps. One root map per step, then at most
// one group and one child map per depth on each field's path.
const DECISIONS_MAX: usize =
    SEQUENCE_STEPS_MAX + FIELD_CONDITIONS_MAX * (1 + 2 * COMBINATOR_DEPTH_MAX);

struct Pass {
    rule: usize,
    results: [Option<bool>; DECISIONS_MAX],
    allow_tree: bool,
}

// None means deferred until the tree pass, not a missing field. In particular
// `none` must not turn a deferred or exhausted predicate into a match.
type Decision = Result<Option<bool>, WorkExhausted>;

impl<'event, 'rules> Evaluation<'event, 'rules, '_> {
    fn accepts(
        &mut self,
        rule: usize,
        condition: Option<&Condition>,
    ) -> Result<bool, WorkExhausted> {
        // Dispatch already checked mode and kind. Omitted `match` means true.
        self.checks.evaluated = true;
        let Some(condition) = condition else {
            return Ok(true);
        };
        let mut pass = Pass {
            rule,
            results: [None; DECISIONS_MAX],
            allow_tree: false,
        };
        let mut result = self.condition(condition, &mut pass)?;
        if result.is_none() {
            pass.allow_tree = true;
            result = self.condition(condition, &mut pass)?;
        }
        Ok(result == Some(true))
    }

    fn condition(&mut self, condition: &Condition, pass: &mut Pass) -> Decision {
        if let Some(result) = pass.results[condition.slot] {
            return Ok(Some(result));
        }
        let entries = condition.entries().iter().enumerate();
        let result = combine(entries, true, |(index, entry)| {
            self.budget.charge(1)?;
            let slot = condition.slot + 1 + index;
            if let Some(result) = pass.results[slot] {
                return Ok(Some(result));
            }
            let result = match entry {
                Entry::Field(test) if !pass.allow_tree && needs_tree(test.field(), self.kind) => {
                    None
                }
                Entry::Field(test) => Some(self.field(pass.rule, test)?),
                Entry::All(group) => combine(group, true, |c| self.condition(c, pass))?,
                Entry::Any(group) => combine(group, false, |c| self.condition(c, pass))?,
                Entry::None(group) => {
                    let any = combine(group, false, |c| self.condition(c, pass))?;
                    any.map(|v| !v)
                }
            };
            pass.results[slot] = result;
            Ok(result)
        })?;
        pass.results[condition.slot] = result;
        Ok(result)
    }

    fn fields_for(&mut self, field: Field) -> EventFields<'event> {
        if field == Field::NetRemoteIoc
            && let Some(ioc) = self.ioc.take()
        {
            let (fields, valid_peer) = self.fields.with_ioc(&ioc.set);
            self.fields = fields;
            self.checks.ip_checked = valid_peer && ioc.has_networks;
        }
        self.fields
    }

    fn field(&mut self, rule: usize, test: &FieldTest) -> Result<bool, WorkExhausted> {
        let field = test.field();
        if field == Field::NetRemoteIoc && self.skip_peer.contains(&(rule, test.index())) {
            return Ok(false);
        }
        let fields = self.fields_for(field);
        self.checks.first_seen_read |= field == Field::ProcessFirstSeenExe;
        // Resolve joined fields as argv first. Existence and truncation need
        // no join, and the first actual scan prepays the join before copying.
        let source = match field {
            Field::ProcessCmdline => Field::ProcessArgs,
            Field::ParentCmdline => Field::ParentArgs,
            Field::AncestorsCmdline => Field::AncestorsArgs,
            Field::TargetCmdline => Field::TargetArgs,
            _ => field,
        };
        'candidate: for (depth, value) in fields.values(source).enumerate() {
            self.budget.charge(1)?;
            for (index, op) in test.indexed_ops() {
                self.budget.charge(1)?;
                let matched = match (op, value.as_ref()) {
                    (Op::Exists(want), value) => *want == value.is_some(),
                    (_, None) => false,
                    // Preflight permits only positive root references; the
                    // state's lookup compares the complete typed tuple.
                    (Op::Ref(_), Some(_)) => true,
                    (Op::Text(_) | Op::Regex(_) | Op::Glob(_), Some(value)) => self
                        .text_hits(field, depth, value, field != source)?
                        .contains(rule, test.index(), index),
                    (_, Some(value)) => scalar(op, value, self.budget)?,
                };
                if !matched {
                    continue 'candidate;
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn text_hits(
        &mut self,
        field: Field,
        depth: usize,
        value: &FieldValue<'_>,
        join: bool,
    ) -> Result<&TextHits<'rules>, WorkExhausted> {
        let slot = match self.hits.entry((field, depth)) {
            Slot::Occupied(slot) => return Ok(slot.into_mut()),
            Slot::Vacant(slot) => slot,
        };
        let joined;
        let input = if join && let FieldValue::Args(argv) = value {
            let args = argv.args();
            // The accounting walk, cmdline's length pass and its copy pass.
            self.budget.charge(3 * args.len())?;
            for arg in args {
                self.budget.charge(arg.len())?;
            }
            joined = cmdline(argv);
            &joined
        } else {
            value
        };
        let hits = match self.lane {
            MatchLane::Single => self.text.matches(self.kind, field, input, self.budget),
            MatchLane::Sequence => self
                .text
                .matches_sequence(self.kind, field, input, self.budget),
        }?;
        Ok(slot.insert(hits))
    }
}

// AND starts true, OR starts false. An opposite child decides either one,
// even if some earlier child needs the tree. Errors always propagate.
fn combine<T>(
    items: impl IntoIterator<Item = T>,
    all: bool,
    mut decide: impl FnMut(T) -> Decision,
) -> Decision {
    let mut result = Some(all);
    for item in items {
        match decide(item)? {
            Some(value) if value != all => return Ok(Some(value)),
            None => result = None,
            _ => {}
        }
    }
    Ok(result)
}

fn needs_tree(field: Field, kind: EventKind) -> bool {
    use Field::*;
    match field {
        ProcessArgs
        | ProcessCmdline
        | ProcessCwd
        | ProcessEnvLdPreload
        | ProcessEnvLdLibraryPath
        | ProcessEnvPath
        | ProcessStdin
        | ProcessStdout
        | ProcessStderr
        | ProcessFileless
        | ProcessCapsEffective
        | ProcessCapsPermitted
        | ProcessCapsInheritable
        | ProcessCapsAmbient => kind != syte_common::EventKind::ProcessExec,
        ProcessParentKey | ParentPid | ParentName | ParentExe | ParentExeId | ParentUid
        | ParentEuid | ParentTty | ParentArgs | ParentCmdline | AncestorsPid | AncestorsName
        | AncestorsExe | AncestorsExeId | AncestorsUid | AncestorsEuid | AncestorsTty
        | AncestorsArgs | AncestorsCmdline | TargetName | TargetExe | TargetExeId | TargetUid
        | TargetEuid | TargetTty | TargetArgs | TargetCmdline => true,
        _ => false,
    }
}

fn scalar(
    op: &Op,
    value: &FieldValue<'_>,
    budget: &mut EventBudget,
) -> Result<bool, WorkExhausted> {
    use FieldValue as V;
    Ok(match (op, value) {
        (Op::Truncated(want), V::Text { truncated, .. }) => want == truncated,
        (Op::Truncated(want), V::Args(argv)) => *want == argv.is_truncated(),
        (Op::Eq(Values::Int(list)), V::Int(n)) => any(list, budget, |v| v == n)?,
        (Op::Eq(Values::Bool(list)), V::Bool(b)) => any(list, budget, |v| v == b)?,
        (Op::Eq(Values::Enum(list)), V::Enum(e)) => any(list, budget, |v| v == e)?,
        (Op::Eq(Values::Ip(list)), V::Ip(ip)) => any(list, budget, |v| v == ip)?,
        (Op::Compare(cmp, list), V::Int(n)) => any(list, budget, |v| match cmp {
            Compare::Lt => n < v,
            Compare::Le => n <= v,
            Compare::Gt => n > v,
            Compare::Ge => n >= v,
        })?,
        (Op::AnyBits(mask), V::Int(n)) => n & mask != 0,
        (Op::AllBits(mask), V::Int(n)) => n & mask == *mask,
        (Op::Cidr(list), V::Ip(ip)) => any(list, budget, |net| in_network(*ip, *net))?,
        // The parser checks operand classes.
        _ => false,
    })
}

fn any<T>(
    list: &[T],
    budget: &mut EventBudget,
    matches: impl Fn(&T) -> bool,
) -> Result<bool, WorkExhausted> {
    for value in list {
        budget.charge(1)?;
        if matches(value) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn in_network(ip: IpAddr, net: Cidr) -> bool {
    let common = match (ip, net.addr()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
        _ => return false,
    };
    common >= u32::from(net.prefix())
}
