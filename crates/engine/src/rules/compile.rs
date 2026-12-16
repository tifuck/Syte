//! Preflight and dispatch for single-event rules (RULES.md 5.6, 9.3, 10, 12).

use std::collections::BTreeSet;

use antimalware_common::limits::PATH_MAX_BYTES;
use antimalware_common::{EventKind, Mode, Severity};

use super::limits::{HOME_DIRS_MAX, LITERAL_BYTES_TOTAL_MAX, Limit};
use super::{
    Condition, Entry, Field, Form, Glob, GlobOp, KindSet, Op, Override, Rule, RuleId, RuleSet,
    Single, TextOp,
};

// Even repeated paths must come from a bounded input (RULES.md 5.6).
const HOME_INPUTS_MAX: usize = 65_536;
// Separate implementation guard: empty literals cost no bytes, and one
// pattern can require a matcher link in every kind. At most 16 MiB of
// two-word links on a 64-bit host, before building any automata.
const MATCHER_INPUTS_MAX: usize = 1 << 20;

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
    /// Sequence and threshold rules require a stateful evaluator.
    UnsupportedForm(RuleId),
    /// No resolver for this field on any of the rule's kinds.
    UnsupportedField(RuleId, Field),
    /// Step references have no meaning in a single-event condition.
    UnsupportedRef(RuleId),
}

/// One rule in load order, with the candidate configuration applied.
#[derive(Debug, Clone, Copy)]
pub struct PlannedRule<'a> {
    /// The original validated rule, including alert metadata.
    pub rule: &'a Rule,
    /// The supported form, without a second form check at dispatch.
    pub single: &'a Single,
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
    buckets: [Vec<usize>; EventKind::ALL.len()],
    homes: Homes<'a>,
    budget: Budget,
}

impl<'a> CompilationPlan<'a> {
    /// Check the complete loaded set before allocating matcher storage.
    /// The caller resolves symlinks and handles passwd read failures. An
    /// empty list means no homes, not an implicit fallback to `/root`.
    pub fn new(
        set: &'a RuleSet,
        global: Mode,
        homes: &[&'a [u8]],
    ) -> Result<Self, CompileError> {
        let homes = Homes::new(homes)?;
        let mut budget = Budget::default();
        let mut rules = Vec::with_capacity(set.rules().len());
        for rule in set.rules() {
            let Form::Single(single) = rule.form() else {
                return Err(CompileError::UnsupportedForm(rule.id().clone()));
            };
            if let Some(condition) = single.condition() {
                budget.check(condition, rule.id(), single.kinds(), &homes)?;
            }
            rules.push(PlannedRule {
                rule,
                single,
                mode: set.effective_mode(rule, global),
                severity_override: set.override_for(rule.id()).and_then(Override::severity),
            });
        }
        let mut buckets = std::array::from_fn(|_| Vec::new());
        for (index, planned) in rules.iter().enumerate() {
            if planned.mode != Mode::Off {
                for kind in planned.single.kinds().iter() {
                    buckets[kind as usize].push(index);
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

#[derive(Debug)]
struct Homes<'a> {
    paths: Vec<&'a [u8]>,
    bytes: usize,
    longest: usize,
}

impl<'a> Homes<'a> {
    fn new(inputs: &[&'a [u8]]) -> Result<Self, CompileError> {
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

#[derive(Debug, Default)]
struct Budget {
    bytes: usize,
    inputs: usize,
}

impl Budget {
    // Depth and field count are bounded by the validated model. Charge a
    // home pattern in constant time, not by constructing its cross product.
    fn check(
        &mut self,
        condition: &Condition,
        id: &RuleId,
        kinds: KindSet,
        homes: &Homes<'_>,
    ) -> Result<(), CompileError> {
        for entry in condition.entries() {
            let test = match entry {
                Entry::Field(test) => test,
                Entry::All(group) | Entry::Any(group) | Entry::None(group) => {
                    for child in group {
                        self.check(child, id, kinds, homes)?;
                    }
                    continue;
                }
            };
            // W002: the field is genuinely absent on the remaining kinds.
            let width = kinds.intersection(test.field().kinds()).len();
            if width == 0 {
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
                    Op::Ref(_) => return Err(CompileError::UnsupportedRef(id.clone())),
                    Op::Eq(_)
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

mod matcher;
pub use matcher::{TextHits, TextMatchers};

#[cfg(test)]
mod tests;
