//! Single-event dispatch and condition evaluation (RULES.md 5, 6, 12).

use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::net::IpAddr;
use std::sync::Arc;

use syte_common::{Event, EventKind, Mode, PathText, ProcessEvidence, ProcessSnapshot, Severity};

use super::matcher::EVENT_SCAN_LIMIT;
use super::{
    CompilationPlan, CompileError, EventBudget, PlannedRule, TextHits, TextMatchers, WorkExhausted,
};
use crate::alert::{Context, Matched, RuleMatch};
use crate::ioc::IocSet;
use crate::process_tree::ProcessTree;
use crate::rules::limits::{COMBINATOR_DEPTH_MAX, FIELD_CONDITIONS_MAX};
use crate::rules::resolve::cmdline;
use crate::rules::{
    Cidr, Compare, Condition, Entry, EventFields, Field, FieldTest, FieldValue, Form, Op, RuleSet,
    Values,
};

// Ordinary work only. Neither this nor the regex scan weight is a deadline.
pub(super) const EVENT_WORK_LIMIT: usize = 64 << 20;

/// Immutable generation. Only indices and effective settings survive the
/// borrowed compilation plan; the canonical home inputs may be dropped.
#[derive(Debug)]
pub struct CompiledRules {
    set: Arc<RuleSet>,
    dispatch: Dispatch,
    ioc: Option<Arc<IocSet>>,
}

#[derive(Debug)]
pub(in crate::rules) struct Dispatch {
    settings: Vec<(Mode, Option<Severity>)>,
    buckets: [Vec<usize>; EventKind::ALL.len()],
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
    /// A rule read `process.first_seen.exe`: another value can change the
    /// matches.
    first_seen_read: bool,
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

impl EventMatches<'_> {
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

impl Dispatch {
    pub(in crate::rules) fn new(plan: CompilationPlan<'_>, text: TextMatchers) -> Self {
        let settings = plan
            .rules()
            .iter()
            .map(|r| (r.mode, r.severity_override))
            .collect();
        Self {
            buckets: plan.buckets,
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
            ioc: Some(ioc),
            ..self
        }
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
        let (rules, first_seen_read) = self.run(
            event,
            tree,
            scratch,
            EVENT_WORK_LIMIT,
            EVENT_SCAN_LIMIT,
            first_seen_exe,
        )?;
        let mut matches = EventMatches {
            event,
            rules,
            lineage: Vec::new(),
            target: None,
            first_seen_read,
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
        if !seen.first_seen_read {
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
                .collect(),
            lineage: held.lineage.clone(),
            target: held.target.clone(),
            first_seen_read: true,
        }
    }

    fn planned(&self, index: usize) -> Option<PlannedRule<'_>> {
        let rule = self.set.rules().get(index)?;
        // CompilationPlan rejects every other form before publication.
        let Form::Single(single) = rule.form() else {
            return None;
        };
        let &(mode, severity_override) = self.dispatch.settings.get(index)?;
        Some(PlannedRule {
            index,
            rule,
            single,
            mode,
            severity_override,
        })
    }

    /// Evaluate after `tree.observe(event)`. Return enabled matches in load
    /// order or discard the whole event on exhaustion. Alerts never dispatch.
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
        self.run(event, tree, scratch, units, scan, None)
            .map(|(matches, _)| matches)
    }

    /// The matches, and whether a rule read `process.first_seen.exe`.
    fn run(
        &self,
        event: &Event,
        tree: &ProcessTree,
        scratch: &mut EvaluationScratch,
        units: usize,
        scan: u64,
        first_seen_exe: Option<bool>,
    ) -> Result<(Vec<PlannedRule<'_>>, bool), WorkExhausted> {
        scratch.budget.reset(units.min(EVENT_WORK_LIMIT), scan);
        let mut matches = Vec::new();
        let Some(fields) = EventFields::new(event, tree) else {
            return Ok((matches, false));
        };
        let kind = event.kind();
        let mut state = Evaluation {
            fields: fields.with_first_seen_exe(first_seen_exe),
            first_seen_read: false,
            ioc: self.ioc.as_deref(),
            kind,
            text: &self.dispatch.text,
            hits: HashMap::new(),
            budget: &mut scratch.budget,
        };
        for &index in &self.dispatch.buckets[kind as usize] {
            state.budget.charge(1)?;
            let Some(planned) = self.planned(index) else {
                continue;
            };
            if let Some(condition) = planned.single.condition() {
                let mut pass = Pass {
                    rule: index,
                    results: [None; DECISIONS_MAX],
                    allow_tree: false,
                };
                let mut result = state.condition(condition, &mut pass)?;
                if result.is_none() {
                    pass.allow_tree = true;
                    result = state.condition(condition, &mut pass)?;
                }
                if result != Some(true) {
                    continue;
                }
            }
            matches.push(planned);
        }
        Ok((matches, state.first_seen_read))
    }
}

struct Evaluation<'event, 'rules, 'scratch> {
    fields: EventFields<'event>,
    first_seen_read: bool,
    // Taken by the first `net.remote.ioc` test: at most one lookup per event.
    ioc: Option<&'rules IocSet>,
    kind: EventKind,
    text: &'rules TextMatchers,
    // One bitmap per field and depth, never per rule, occurrence or argument.
    // At most 16 copies of this kind's compiled predicate slots (RULES.md 6.3).
    hits: HashMap<(Field, usize), TextHits<'rules>>,
    budget: &'scratch mut EventBudget,
}

// One root map, then at most one group and one child map per depth
// on each field's path. Every validated branch ends in a field.
const DECISIONS_MAX: usize = 1 + FIELD_CONDITIONS_MAX * (1 + 2 * COMBINATOR_DEPTH_MAX);

struct Pass {
    rule: usize,
    results: [Option<bool>; DECISIONS_MAX],
    allow_tree: bool,
}

// None means deferred until the tree pass, not a missing field. In particular
// `none` must not turn a deferred or exhausted predicate into a match.
type Decision = Result<Option<bool>, WorkExhausted>;

impl<'rules> Evaluation<'_, 'rules, '_> {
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

    fn field(&mut self, rule: usize, test: &FieldTest) -> Result<bool, WorkExhausted> {
        let field = test.field();
        if field == Field::NetRemoteIoc
            && let Some(ioc) = self.ioc.take()
        {
            self.fields = self.fields.with_ioc(ioc);
        }
        self.first_seen_read |= field == Field::ProcessFirstSeenExe;
        // Resolve joined fields as argv first. Existence and truncation need
        // no join, and the first actual scan prepays the join before copying.
        let source = match field {
            Field::ProcessCmdline => Field::ProcessArgs,
            Field::ParentCmdline => Field::ParentArgs,
            Field::AncestorsCmdline => Field::AncestorsArgs,
            Field::TargetCmdline => Field::TargetArgs,
            _ => field,
        };
        'candidate: for (depth, value) in self.fields.values(source).enumerate() {
            self.budget.charge(1)?;
            for (index, op) in test.indexed_ops() {
                self.budget.charge(1)?;
                let matched = match (op, value.as_ref()) {
                    (Op::Exists(want), value) => *want == value.is_some(),
                    (_, None) => false,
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
        Ok(slot.insert(self.text.matches(self.kind, field, input, self.budget)?))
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
        // The parser checks operand classes; the plan rejects step refs.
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
