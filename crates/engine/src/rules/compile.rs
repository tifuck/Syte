//! Preflight and dispatch for single-event and sequence rules (RULES.md 5.6, 7, 9.3, 10, 12).

use std::collections::BTreeSet;

use syte_common::limits::PATH_MAX_BYTES;
use syte_common::{EventKind, Mode, Severity};

use super::limits::{
    HOME_DIRS_MAX, HOME_INPUTS_MAX, LITERAL_BYTES_TOTAL_MAX, Limit, MATCHER_INPUTS_MAX,
};
use super::{
    Condition, Entry, Field, Form, Glob, GlobOp, KindSet, Op, Override, Rule, RuleId, RuleSet,
    TextOp,
};

/// Why a candidate set could not be planned. No partial plan is returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// More home inputs than the passwd line bound, before deduplication.
    HomeInputs,
    /// Not a canonical, non-root absolute path within the path byte limit.
    InvalidHome,
    /// A global limit (RULES.md 10), including rules that are off.
    Limit(Limit),
    /// The expanded literal exceeds the path field's width (R022).
    PathTooLong(RuleId),
    /// More than 1,048,576 pattern-to-kind links after expansion.
    MatcherInputs(RuleId),
    /// The shared matchers exceed the compilation memory budget.
    MatcherMemory,
    /// A field's automaton could not be built within its reservation.
    MatcherBuild(Field),
    /// Isolation ran out of attempts; refuse the entire load, not just the pack.
    IsolationExhausted,
    /// Threshold evaluation is not supported.
    UnsupportedForm(RuleId),
    /// No synchronous resolver for this field in this form.
    UnsupportedField(RuleId, Field),
    /// A sequence grouping field is not scalar.
    UnsupportedBy(RuleId, Field),
    /// Only direct scalar references from step two to one in a two-step sequence.
    UnsupportedRef(RuleId),
}

/// One rule in load order, with the candidate configuration applied.
#[derive(Debug, Clone, Copy)]
pub struct PlannedRule<'a> {
    /// Zero-based load index, independent of kind and effective mode.
    pub index: usize,
    /// The original validated rule, including alert metadata.
    pub rule: &'a Rule,
    /// Effective mode, including status and local overrides.
    pub mode: Mode,
    /// Severity replacement for the alert builder, if any.
    pub severity_override: Option<Severity>,
}

/// Immutable input for building shared matchers. Buckets hold indices,
/// never copies of rules, conditions or expanded patterns.
#[derive(Debug)]
pub struct CompilationPlan<'a> {
    rules: Vec<PlannedRule<'a>>,
    pub(super) buckets: [Vec<usize>; EventKind::ALL.len()],
    homes: Homes<'a>,
    budget: Budget,
}

impl<'a> CompilationPlan<'a> {
    /// Check the complete loaded set before allocating matcher storage.
    /// The caller resolves symlinks and handles passwd read failures. An
    /// empty list means no homes, not an implicit fallback to `/root`.
    pub fn new(set: &'a RuleSet, global: Mode, homes: &[&'a [u8]]) -> Result<Self, CompileError> {
        Self::from_rules(
            set.rules().iter(),
            |id| set.override_for(id),
            global,
            Homes::new(homes)?,
        )
    }

    pub(super) fn from_rules(
        input: impl Iterator<Item = &'a Rule>,
        override_for: impl Fn(&RuleId) -> Option<&'a Override>,
        global: Mode,
        homes: Homes<'a>,
    ) -> Result<Self, CompileError> {
        let mut budget = Budget::default();
        let mut rules = Vec::with_capacity(input.size_hint().0);
        for (index, rule) in input.enumerate() {
            budget.check_rule(rule, &homes)?;
            let item = override_for(rule.id());
            rules.push(PlannedRule {
                index,
                rule,
                mode: super::effective_mode(item.and_then(Override::mode), rule.status(), global),
                severity_override: item.and_then(Override::severity),
            });
        }
        let mut buckets = std::array::from_fn(|_| Vec::new());
        for planned in &rules {
            if planned.mode != Mode::Off {
                for kind in planned.rule.form().kinds().iter() {
                    buckets[kind as usize].push(planned.index);
                }
            }
        }
        Ok(Self {
            rules,
            buckets,
            homes,
            budget,
        })
    }

    /// All rules in load order, even those which are off.
    pub fn rules(&self) -> &[PlannedRule<'a>] {
        &self.rules
    }

    /// Only enabled rules for this kind, in load order.
    pub fn bucket(&self, kind: EventKind) -> impl ExactSizeIterator<Item = &PlannedRule<'a>> {
        self.buckets[kind as usize].iter().map(|&i| &self.rules[i])
    }

    /// Literal and glob bytes after expansion, counted once per rule,
    /// not once per kind. Regexes have their own budget in the loader.
    pub const fn literal_bytes(&self) -> usize {
        self.budget.bytes
    }

    /// Stream each literal as two consecutive byte slices without copying.
    pub fn literals(&self, op: &'a TextOp) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
        op.patterns().iter().flat_map(move |pattern| {
            self.homes
                .prefixes(pattern.is_home())
                .map(move |prefix| (prefix, pattern.rest().as_bytes()))
        })
    }

    /// Prepend the first slice as literal bytes to the glob's tokens. A
    /// metacharacter in a home directory is never part of the glob syntax.
    pub fn globs(&self, op: &'a GlobOp) -> impl Iterator<Item = (&'a [u8], &'a Glob)> {
        op.globs().iter().flat_map(move |glob| {
            self.homes
                .prefixes(glob.is_home())
                .map(move |prefix| (prefix, glob))
        })
    }
}

#[derive(Debug, Clone)]
pub(super) struct Homes<'a> {
    paths: Vec<&'a [u8]>,
    bytes: usize,
    longest: usize,
}

impl<'a> Homes<'a> {
    pub(super) fn new(inputs: &[&'a [u8]]) -> Result<Self, CompileError> {
        if inputs.len() > HOME_INPUTS_MAX {
            return Err(CompileError::HomeInputs);
        }
        let mut unique = BTreeSet::new();
        for &path in inputs {
            if path.len() > PATH_MAX_BYTES
                || !path.starts_with(b"/")
                || path.contains(&0)
                || path[1..]
                    .split(|&byte| byte == b'/')
                    .any(|part| matches!(part, b"" | b"." | b".."))
            {
                return Err(CompileError::InvalidHome);
            }
            unique.insert(path);
            if unique.len() > HOME_DIRS_MAX {
                return Err(CompileError::Limit(Limit::HomeDirs));
            }
        }
        Ok(Self {
            bytes: unique.iter().map(|p| p.len()).sum(),
            longest: unique.iter().map(|p| p.len()).max().unwrap_or(0),
            paths: unique.into_iter().collect(),
        })
    }

    fn prefixes(&self, home: bool) -> impl Iterator<Item = &'a [u8]> {
        let paths: &[&'a [u8]] = if home { &self.paths } else { &[b""] };
        paths.iter().copied()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Budget {
    bytes: usize,
    inputs: usize,
}

// The parser checks classes and kind coverage. Ancestor fields can still
// resolve to multiple candidates, even when each candidate is scalar.
fn scalar(field: Field) -> bool {
    !field.name().starts_with("process.ancestors.")
}

impl Budget {
    pub(super) fn check_rule(
        &mut self,
        rule: &Rule,
        homes: &Homes<'_>,
    ) -> Result<(), CompileError> {
        match rule.form() {
            Form::Single(single) => {
                if let Some(condition) = single.condition() {
                    self.check(condition, rule, single.kinds(), homes, false)?;
                }
            }
            Form::Sequence(sequence) => {
                for &field in sequence.by() {
                    if field == Field::ProcessFirstSeenExe {
                        return Err(CompileError::UnsupportedField(rule.id().clone(), field));
                    }
                    if !scalar(field) {
                        return Err(CompileError::UnsupportedBy(rule.id().clone(), field));
                    }
                }
                let steps = sequence.steps();
                for (index, step) in steps.iter().enumerate() {
                    if let Some(condition) = step.condition() {
                        let allow_refs = steps.len() == 2 && index == 1;
                        self.check(condition, rule, step.kinds(), homes, allow_refs)?;
                    }
                }
            }
            Form::Threshold(_) => return Err(CompileError::UnsupportedForm(rule.id().clone())),
        }
        Ok(())
    }

    // Depth and field count are bounded by the validated model. Charge a
    // home pattern in constant time, not by constructing its cross product.
    fn check(
        &mut self,
        condition: &Condition,
        rule: &Rule,
        kinds: KindSet,
        homes: &Homes<'_>,
        allow_refs: bool,
    ) -> Result<(), CompileError> {
        let id = rule.id();
        for entry in condition.entries() {
            let test = match entry {
                Entry::Field(test) => test,
                Entry::All(group) | Entry::Any(group) | Entry::None(group) => {
                    for child in group {
                        self.check(child, rule, kinds, homes, false)?;
                    }
                    continue;
                }
            };
            // W002: the field is genuinely absent on the remaining kinds.
            let width = kinds.intersection(test.field().kinds()).len();
            if width == 0
                || (test.field() == Field::ProcessFirstSeenExe
                    && matches!(rule.form(), Form::Sequence(_)))
            {
                return Err(CompileError::UnsupportedField(id.clone(), test.field()));
            }
            for op in test.ops() {
                match op {
                    Op::Text(text) => {
                        for pattern in text.patterns() {
                            let len = pattern.rest().len();
                            if pattern.is_home() && homes.longest + len > PATH_MAX_BYTES {
                                return Err(CompileError::PathTooLong(id.clone()));
                            }
                            self.charge(id, width, homes, pattern.is_home(), len)?;
                        }
                    }
                    Op::Glob(globs) => {
                        for glob in globs.globs() {
                            let len = glob.source().len() - usize::from(glob.is_home());
                            self.charge(id, width, homes, glob.is_home(), len)?;
                        }
                    }
                    Op::Regex(patterns) => self.fanout(id, width, patterns.len())?,
                    Op::Ref(reference)
                        if !allow_refs
                            || reference.step() != 0
                            || !scalar(test.field())
                            || !scalar(reference.field()) =>
                    {
                        return Err(CompileError::UnsupportedRef(id.clone()));
                    }
                    Op::Ref(_)
                    | Op::Eq(_)
                    | Op::Compare(..)
                    | Op::AnyBits(_)
                    | Op::AllBits(_)
                    | Op::Cidr(_)
                    | Op::Exists(_)
                    | Op::Truncated(_) => {}
                }
            }
        }
        Ok(())
    }

    fn charge(
        &mut self,
        id: &RuleId,
        width: usize,
        homes: &Homes<'_>,
        home: bool,
        len: usize,
    ) -> Result<(), CompileError> {
        let (count, prefix_bytes) = if home {
            (homes.paths.len(), homes.bytes)
        } else {
            (1, 0)
        };
        self.bytes = len
            .checked_mul(count)
            .and_then(|n| n.checked_add(prefix_bytes))
            .and_then(|n| self.bytes.checked_add(n))
            .filter(|&n| n <= LITERAL_BYTES_TOTAL_MAX)
            .ok_or(CompileError::Limit(Limit::LiteralBytesTotal))?;
        self.fanout(id, width, count)
    }

    fn fanout(&mut self, id: &RuleId, width: usize, count: usize) -> Result<(), CompileError> {
        self.inputs = width
            .checked_mul(count)
            .and_then(|n| self.inputs.checked_add(n))
            .filter(|&n| n <= MATCHER_INPUTS_MAX)
            .ok_or_else(|| CompileError::MatcherInputs(id.clone()))?;
        Ok(())
    }
}

mod evaluate;
pub(super) use evaluate::Dispatch;
mod matcher;
pub use evaluate::{
    CompiledRules, EvaluationScratch, EventMatches, FirstSeenMatches, NetworkMatches,
    SequenceMatches, SequenceState,
};
pub use matcher::{EventBudget, TextHits, TextMatchers, WorkExhausted};

#[cfg(test)]
mod evaluation_tests;
#[cfg(test)]
mod tests;
