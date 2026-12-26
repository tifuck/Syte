//! Shared byte matchers for one generation (RULES.md 5, 12).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use regex::bytes::RegexSet;
use syte_common::EventKind;
use syte_common::limits::{ARGV_MAX_ARGS, ARGV_MAX_BYTES};

use super::{CompilationPlan, CompileError};
use crate::rules::limits::{MATCHER_BYTES_MAX, MATCHER_REGEX_BYTES_MAX};
use crate::rules::pattern::regex_set;
use crate::rules::{
    Condition, Entry, Field, FieldTest, FieldValue, Form, Glob, GlobToken, Op, TextMatch,
};

type Predicate = (usize, usize, usize);

/// Discard the entire event's results, including earlier hits. Never treat
/// this as a missing field or a false predicate (notably under `none`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkExhausted;

// Scan weight (RULES.md 12): a 32 KiB reservation (16 regexes at
// 2 KiB each or four 40-byte argv globs) over a full argv. Each
// argument has an end position; joining replaces all but one with spaces.
// This also covers 128 ten-byte homes with ~/** (819,200) at 82 positions.
pub(super) const EVENT_SCAN_LIMIT: u64 = (32 << 10) * (ARGV_MAX_BYTES + ARGV_MAX_ARGS) as u64;

/// Shared work and regex scan allowances across all fields and ancestors.
/// Scratch storage is reused between candidates; either failure is sticky.
#[derive(Debug)]
pub struct EventBudget {
    remaining: Option<(usize, u64)>,
    seen: Vec<bool>,
    folded: Vec<u8>,
}

impl EventBudget {
    /// Units account for calls, scratch slots, literal scans, occurrences
    /// and target visits. Regexes and globs share a separate scan limit.
    pub fn new(units: usize) -> Self {
        Self {
            remaining: Some((units, EVENT_SCAN_LIMIT)),
            seen: Vec::new(),
            folded: Vec::new(),
        }
    }

    pub(super) fn reset(&mut self, units: usize, scan: u64) {
        self.remaining = Some((units, scan.min(EVENT_SCAN_LIMIT)));
    }

    pub(super) fn balances(&self) -> Result<(usize, u64), WorkExhausted> {
        self.remaining.ok_or(WorkExhausted)
    }

    /// Ordinary work remaining. An overrun invalidates both allowances.
    pub fn remaining(&self) -> Result<usize, WorkExhausted> {
        self.balances().map(|(work, _)| work)
    }

    /// Charge before doing work, propagating failure out of evaluation.
    pub fn charge(&mut self, units: usize) -> Result<(), WorkExhausted> {
        let (work, scan) = self.balances()?;
        self.remaining = work.checked_sub(units).map(|left| (left, scan));
        self.balances().map(|_| ())
    }

    fn charge_regex(&mut self, len: usize, reservation: usize) -> Result<(), WorkExhausted> {
        let (work, scan) = self.balances()?;
        self.remaining = (len as u64)
            .checked_add(1)
            .and_then(|n| n.checked_mul(reservation as u64))
            .and_then(|weight| scan.checked_sub(weight))
            .map(|left| (work, left));
        self.balances().map(|_| ())
    }

    // Include the end position: even empty strings cost work to search.
    fn charge_scan(&mut self, len: usize, width: usize) -> Result<(), WorkExhausted> {
        let Some(cost) = len.checked_add(1).and_then(|n| n.checked_mul(width)) else {
            self.remaining = None;
            return Err(WorkExhausted);
        };
        self.charge(cost)
    }
}

// Each pass pays only for its own scans. Both reserve from one Memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Pass {
    Single,
    Sequence,
}

type Group = (EventKind, Field, Pass);

/// Owned matchers. No references to the plan, rule set or passwd snapshot.
#[derive(Debug)]
pub struct TextMatchers {
    kinds: [HashMap<(Field, Pass), FieldMatcher>; EventKind::ALL.len()],
}

/// Results for one field candidate. Cache separately for each ancestor.
#[derive(Debug, Default)]
pub struct TextHits<'a> {
    predicates: &'a [Predicate],
    hits: Vec<bool>,
}

impl TextHits<'_> {
    /// Indices in `CompilationPlan::rules`, the rule's field tests in
    /// depth-first source order, and `FieldTest::ops`. Count even non-text
    /// tests and operators, and fields absent on this kind.
    pub fn contains(&self, rule: usize, test: usize, op: usize) -> bool {
        self.predicates
            .binary_search(&(rule, test, op))
            .is_ok_and(|i| self.hits[i])
    }
}

impl TextMatchers {
    /// Compile all enabled text operators or reject the entire candidate.
    pub fn new(plan: &CompilationPlan<'_>) -> Result<Self, CompileError> {
        let mut budget = Memory::new();
        // Construction order must be reproducible for failure attribution.
        let mut groups: Vec<_> = budget.group(plan)?.into_iter().collect();
        groups.sort_unstable_by_key(|&((k, f, pass), _)| (k as usize, f as usize, pass));
        let mut kinds = std::array::from_fn(|_| HashMap::new());
        for ((kind, field, pass), inputs) in groups {
            kinds[kind as usize].insert((field, pass), inputs.build(plan, field, &mut budget)?);
        }
        Ok(Self { kinds })
    }

    /// Test a present candidate once for every single-event rule sharing its field.
    /// Arguments contribute independently to the same operator hit flags.
    /// Pass the same budget to every call for the event and abort on error.
    pub fn matches(
        &self,
        kind: EventKind,
        field: Field,
        value: &FieldValue<'_>,
        budget: &mut EventBudget,
    ) -> Result<TextHits<'_>, WorkExhausted> {
        self.matches_for(Pass::Single, kind, field, value, budget)
    }

    pub(super) fn matches_sequence(
        &self,
        kind: EventKind,
        field: Field,
        value: &FieldValue<'_>,
        budget: &mut EventBudget,
    ) -> Result<TextHits<'_>, WorkExhausted> {
        self.matches_for(Pass::Sequence, kind, field, value, budget)
    }

    fn matches_for(
        &self,
        pass: Pass,
        kind: EventKind,
        field: Field,
        value: &FieldValue<'_>,
        budget: &mut EventBudget,
    ) -> Result<TextHits<'_>, WorkExhausted> {
        budget.charge(1)?;
        let Some(matcher) = self.kinds[kind as usize].get(&(field, pass)) else {
            return Ok(TextHits::default());
        };
        budget.charge(matcher.predicates.len())?;
        budget.charge(matcher.lanes)?;
        budget.seen.clear();
        budget.seen.resize(matcher.lanes, false);
        let mut hits = vec![false; matcher.predicates.len()];
        match value {
            FieldValue::Text { bytes, truncated } => {
                matcher.scan(bytes, *truncated, &mut hits, budget)?;
            }
            FieldValue::Args(argv) => {
                for arg in argv.args() {
                    matcher.scan(arg.as_bytes(), arg.is_truncated(), &mut hits, budget)?;
                }
            }
            _ => return Ok(TextHits::default()),
        }
        Ok(TextHits {
            predicates: &matcher.predicates,
            hits,
        })
    }
}

fn visit<'a>(
    condition: &'a Condition,
    f: &mut impl FnMut(&'a FieldTest) -> Result<(), CompileError>,
) -> Result<(), CompileError> {
    for entry in condition.entries() {
        match entry {
            Entry::Field(test) => f(test)?,
            Entry::All(children) | Entry::Any(children) | Entry::None(children) => {
                for child in children {
                    visit(child, f)?;
                }
            }
        }
    }
    Ok(())
}

struct Memory {
    remaining: usize,
    regex: usize,
}

impl Memory {
    fn new() -> Self {
        Self {
            remaining: MATCHER_BYTES_MAX,
            regex: MATCHER_REGEX_BYTES_MAX,
        }
    }

    fn group<'a>(
        &mut self,
        plan: &'a CompilationPlan<'a>,
    ) -> Result<HashMap<Group, Inputs<'a>>, CompileError> {
        // Preflight the fanout before copying any expanded patterns. Keep
        // just one reference per operator, not one per home or list item.
        let mut groups = HashMap::<Group, Inputs<'_>>::new();
        for kind in EventKind::ALL.iter().copied() {
            for planned in plan.bucket(kind) {
                let mut add = |pass, test: &'a FieldTest| {
                    let field = test.field();
                    if field.kinds().contains(kind) {
                        for (i, op) in test.indexed_ops() {
                            if let Some(limit) = self.reserve(plan, op)? {
                                let inputs = groups.entry((kind, field, pass)).or_default();
                                inputs.limit += limit;
                                inputs.ops.push(((planned.index, test.index(), i), op));
                            }
                        }
                    }
                    Ok(())
                };
                match planned.rule.form() {
                    Form::Single(single) => {
                        if let Some(condition) = single.condition() {
                            visit(condition, &mut |test| add(Pass::Single, test))?;
                        }
                    }
                    Form::Sequence(sequence) => {
                        for step in sequence.steps() {
                            if step.kinds().contains(kind)
                                && let Some(condition) = step.condition()
                            {
                                visit(condition, &mut |test| add(Pass::Sequence, test))?;
                            }
                        }
                    }
                    Form::Threshold(_) => {
                        return Err(CompileError::UnsupportedForm(planned.rule.id().clone()));
                    }
                }
            }
        }
        Ok(groups)
    }

    fn charge(&mut self, bytes: usize) -> Result<(), CompileError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or(CompileError::MatcherMemory)?;
        Ok(())
    }

    // The sum of all RegexSetBuilder size limits is bounded, not just
    // each individual set. Reserve for wrappers and generated glob NFAs
    // too; the builder enforces the reservation during construction.
    fn reserve<'a>(
        &mut self,
        plan: &CompilationPlan<'a>,
        op: &'a Op,
    ) -> Result<Option<usize>, CompileError> {
        let before = self.regex;
        match op {
            Op::Text(text) => {
                for (home, rest) in plan.literals(text) {
                    self.charge(192 + home.len() + rest.len())?;
                }
            }
            Op::Regex(patterns) => {
                for pattern in patterns {
                    self.charge(128 + pattern.source().len())?;
                    self.nfa(512 + pattern.compiled_bytes())?;
                }
            }
            Op::Glob(globs) => {
                for (home, glob) in plan.globs(globs) {
                    let copies = 1 + usize::from(glob.ends_with_any_below());
                    self.nfa(copies * (512 + 192 * (home.len() + glob.source().len())))?;
                }
            }
            _ => return Ok(None),
        }
        self.charge(96)?;
        Ok(Some(before - self.regex))
    }

    fn nfa(&mut self, bytes: usize) -> Result<(), CompileError> {
        self.regex = self
            .regex
            .checked_sub(bytes)
            .ok_or(CompileError::MatcherMemory)?;
        self.charge(bytes)
    }
}

#[derive(Default)]
struct Inputs<'a> {
    ops: Vec<(Predicate, &'a Op)>,
    limit: usize,
}

#[derive(Debug, Default)]
struct FieldMatcher {
    predicates: Vec<Predicate>,
    literals: [Literals; 2],
    lanes: usize,
    regex: Option<RegexSet>,
    regex_work: usize,
    targets: Vec<(When, Lane)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum When {
    Always,
    Complete,
    Truncated,
}

impl<'a> Inputs<'a> {
    fn build(
        self,
        plan: &CompilationPlan<'a>,
        field: Field,
        budget: &mut Memory,
    ) -> Result<FieldMatcher, CompileError> {
        let mut out = FieldMatcher::default();
        let mut needles: [BTreeMap<Vec<u8>, Targets>; 2] = std::array::from_fn(|_| BTreeMap::new());
        let mut regexes = BTreeMap::<(String, When), Lane>::new();
        for (slot, (predicate, op)) in self.ops.into_iter().enumerate() {
            out.predicates.push(predicate);
            match op {
                Op::Text(text) => {
                    let case = usize::from(text.nocase());
                    let literals = &mut out.literals[case];
                    for (home, rest) in plan.literals(text) {
                        let mut key = [home, rest].concat();
                        if text.nocase() {
                            key.make_ascii_lowercase();
                        }
                        if text.kind() == TextMatch::Eq {
                            literals.max_eq = literals.max_eq.max(key.len());
                            let lane = literals.eq.entry(key).or_default();
                            lane.push(slot, &mut out.lanes);
                            continue;
                        }
                        let targets = if key.is_empty() {
                            &mut literals.empty
                        } else {
                            needles[case].entry(key).or_default()
                        };
                        let lane = match text.kind() {
                            TextMatch::Contains => &mut targets.contains,
                            TextMatch::Prefix => &mut targets.prefix,
                            TextMatch::Suffix => &mut targets.suffix,
                            TextMatch::Eq => continue,
                        };
                        lane.push(slot, &mut out.lanes);
                    }
                }
                Op::Regex(patterns) => {
                    for pattern in patterns {
                        let when = if pattern.is_end_anchored() {
                            When::Complete
                        } else {
                            When::Always
                        };
                        regexes
                            .entry((pattern.source().to_owned(), when))
                            .or_default()
                            .push(slot, &mut out.lanes);
                    }
                }
                Op::Glob(globs) => {
                    for (home, glob) in plan.globs(globs) {
                        let mut source = glob_regex(home, glob, globs.nocase());
                        let when = if glob.ends_with_any_below() {
                            // P/ at the cut is enough; a complete path must
                            // have at least one byte after the slash.
                            regexes
                                .entry((format!(r"{source}\z"), When::Truncated))
                                .or_default()
                                .push(slot, &mut out.lanes);
                            source.push_str(".+");
                            When::Always
                        } else {
                            When::Complete
                        };
                        source.push_str(r"\z");
                        regexes
                            .entry((source, when))
                            .or_default()
                            .push(slot, &mut out.lanes);
                    }
                }
                _ => continue,
            }
        }
        for (case, patterns) in needles.into_iter().enumerate() {
            if !patterns.is_empty() {
                out.literals[case].search =
                    Some(Search::build(patterns, case == 1, field, budget)?);
            }
        }
        if !regexes.is_empty() {
            let mut sources = Vec::with_capacity(regexes.len());
            for ((source, when), lane) in regexes {
                sources.push(source);
                out.targets.push((when, lane));
            }
            out.regex_work = self.limit;
            out.regex = Some(
                regex_set(sources, self.limit).map_err(|_| CompileError::MatcherBuild(field))?,
            );
        }
        Ok(out)
    }
}

impl FieldMatcher {
    fn scan(
        &self,
        bytes: &[u8],
        truncated: bool,
        hits: &mut [bool],
        budget: &mut EventBudget,
    ) -> Result<(), WorkExhausted> {
        budget.charge(1)?;
        for (case, literals) in self.literals.iter().enumerate() {
            if !truncated && bytes.len() <= literals.max_eq && !literals.eq.is_empty() {
                // Hash and compare; nocase also copies and folds the key.
                budget.charge_scan(bytes.len(), 2 + 2 * case)?;
                let key = if case == 1 {
                    budget.folded.clear();
                    budget.folded.extend_from_slice(bytes);
                    budget.folded.make_ascii_lowercase();
                    &budget.folded[..]
                } else {
                    bytes
                };
                if let Some(lane) = literals.eq.get(key) {
                    lane.hit(hits, budget)?;
                }
            }
            literals.empty.hit(true, !truncated, hits, budget)?;
            if let Some(search) = &literals.search {
                search.scan(bytes, truncated, hits, budget)?;
            }
        }
        if let Some(set) = &self.regex {
            // Bound O(m * n) by the builder's NFA size limit, not source
            // length. Prepay the result bitmap and its entire iteration.
            budget.charge_regex(bytes.len(), self.regex_work)?;
            budget.charge(self.targets.len())?;
            for i in set.matches(bytes).iter() {
                let (when, lane) = &self.targets[i];
                let applies = match when {
                    When::Always => true,
                    When::Complete => !truncated,
                    When::Truncated => truncated,
                };
                if applies {
                    lane.hit(hits, budget)?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Literals {
    eq: HashMap<Vec<u8>, Lane>,
    max_eq: usize,
    empty: Targets,
    search: Option<Search>,
}

/// One distinct pattern and acceptance condition. Assign flags only to
/// populated lanes, shared by all arguments of a single candidate.
#[derive(Debug, Default)]
struct Lane {
    flag: usize,
    slots: Vec<usize>,
}

impl Lane {
    fn push(&mut self, slot: usize, lanes: &mut usize) {
        if self.slots.is_empty() {
            self.flag = *lanes;
            *lanes += 1;
        }
        // Inputs arrive in predicate order, even after folding/expansion.
        if self.slots.last() != Some(&slot) {
            self.slots.push(slot);
        }
    }

    fn hit(&self, hits: &mut [bool], budget: &mut EventBudget) -> Result<(), WorkExhausted> {
        if self.slots.is_empty() || budget.seen[self.flag] {
            return Ok(());
        }
        budget.charge(self.slots.len())?;
        budget.seen[self.flag] = true;
        for &slot in &self.slots {
            hits[slot] = true;
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Targets {
    contains: Lane,
    prefix: Lane,
    suffix: Lane,
}

impl Targets {
    fn hit(
        &self,
        prefix: bool,
        suffix: bool,
        hits: &mut [bool],
        budget: &mut EventBudget,
    ) -> Result<(), WorkExhausted> {
        self.contains.hit(hits, budget)?;
        if prefix {
            self.prefix.hit(hits, budget)?;
        }
        if suffix {
            self.suffix.hit(hits, budget)?;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Search {
    ac: AhoCorasick,
    targets: Vec<Targets>,
}

impl Search {
    fn build(
        patterns: BTreeMap<Vec<u8>, Targets>,
        nocase: bool,
        field: Field,
        budget: &mut Memory,
    ) -> Result<Self, CompileError> {
        // Deduplication bounds inherited suffix outputs to one per distinct
        // length per trie state. Reserve before AC builds its failure links.
        let lengths: BTreeSet<_> = patterns.keys().map(Vec::len).collect();
        let bytes: usize = patterns.keys().map(Vec::len).sum();
        let reservation = bytes
            .saturating_mul(64 + 8 * lengths.len())
            .saturating_add(4096);
        budget.charge(reservation)?;
        let (keys, targets): (Vec<_>, Vec<_>) = patterns.into_iter().unzip();
        let ac = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .dense_depth(0)
            .ascii_case_insensitive(nocase)
            .build(keys)
            .map_err(|_| CompileError::MatcherBuild(field))?;
        if ac.memory_usage() > reservation {
            return Err(CompileError::MatcherMemory);
        }
        Ok(Self { ac, targets })
    }

    fn scan(
        &self,
        bytes: &[u8],
        truncated: bool,
        hits: &mut [bool],
        budget: &mut EventBudget,
    ) -> Result<(), WorkExhausted> {
        budget.charge_scan(bytes.len(), 1)?;
        for found in self.ac.find_overlapping_iter(bytes) {
            // Overlapping occurrences cost work even with no new targets.
            budget.charge(1)?;
            let targets = &self.targets[found.pattern().as_usize()];
            let suffix = !truncated && found.end() == bytes.len();
            targets.hit(found.start() == 0, suffix, hits, budget)?;
        }
        Ok(())
    }
}

// Glob literals (including home bytes) are data, never regex syntax.
fn byte(out: &mut String, b: u8) {
    const HEX: &[u8] = b"0123456789ABCDEF";
    out.push_str(r"\x");
    out.push(char::from(HEX[usize::from(b >> 4)]));
    out.push(char::from(HEX[usize::from(b & 15)]));
}

fn glob_regex(home: &[u8], glob: &Glob, nocase: bool) -> String {
    let mut out = String::from(if nocase { r"(?is-u)\A" } else { r"(?s-u)\A" });
    for &b in home {
        byte(&mut out, b);
    }
    for token in glob.tokens() {
        match token {
            GlobToken::Literal(bytes) => {
                for &b in bytes.iter() {
                    byte(&mut out, b);
                }
            }
            GlobToken::Star => out.push_str("[^/]*"),
            GlobToken::Question => out.push_str("[^/]"),
            GlobToken::AnyDirs => out.push_str("/(?:[^/]+/)*"),
            GlobToken::AnyBelow => out.push('/'),
            GlobToken::Set { negated, ranges } => {
                out.push_str(if *negated { "[^/" } else { "[" });
                for &(lo, hi) in ranges.iter() {
                    byte(&mut out, lo);
                    if lo != hi {
                        out.push('-');
                        byte(&mut out, hi);
                    }
                }
                // Even a range straddling '/' cannot consume it.
                out.push_str(if *negated { "]" } else { "&&[^/]]" });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use syte_common::limits::PATH_MAX_BYTES;
    use syte_common::{Argv, Mode};

    use super::*;
    use crate::rules::compile::tests::{load, paths, rule};
    use crate::rules::limits::{LITERAL_BYTES_TOTAL_MAX, MATCHER_INPUTS_MAX};

    #[test]
    fn overflow_invalidates_even_an_otherwise_unused_budget() {
        for len in [usize::MAX, usize::MAX / 2] {
            let mut budget = EventBudget::new(usize::MAX);
            assert_eq!(budget.charge_scan(len, 2), Err(WorkExhausted));
            assert_eq!(budget.charge(0), Err(WorkExhausted));
            assert_eq!(budget.charge_regex(0, 0), Err(WorkExhausted));

            let mut budget = EventBudget::new(usize::MAX);
            assert_eq!(budget.charge_regex(len, 2), Err(WorkExhausted));
            assert_eq!(budget.charge(0), Err(WorkExhausted));
        }
    }

    #[test]
    fn empty_scan_costs_one_position_even_at_the_event_limit() {
        let mut budget = EventBudget::new(1);
        budget
            .charge_regex(ARGV_MAX_BYTES + ARGV_MAX_ARGS - 1, 32 << 10)
            .unwrap();
        assert_eq!(budget.balances(), Ok((1, 0)));
        assert_eq!(budget.charge_regex(0, 1), Err(WorkExhausted));
        assert_eq!(budget.charge(1), Err(WorkExhausted));
    }

    #[test]
    fn regex_work_scales_with_reservation_and_arguments_but_not_fanout() {
        let set = load(&rule(
            "A",
            "event: process.exec\nmatch:\n  process.args: {regex: [a, a], glob: [a, a]}",
        ));
        let plan = CompilationPlan::new(&set, Mode::Audit, &[]).unwrap();
        let m = TextMatchers::new(&plan).unwrap();
        let kind = EventKind::ProcessExec;
        let field = Field::ProcessArgs;
        let matcher = &m.kinds[kind as usize][&(field, Pass::Single)];
        assert_eq!(matcher.targets.len(), 2);
        assert!(matcher.regex_work >= set.rules()[0].regex_bytes());
        // Two scans of two positions, two result slots per scan, but only
        // two target visits. Duplicate sources still count at construction.
        let units = (1 + 2 + 2) + 2 * (1 + 2) + 2;
        let scan = 4 * matcher.regex_work as u64;
        let argv = Argv::from_args(["a", "a"]);
        let args = FieldValue::Args(&argv);
        let mut budget = EventBudget::new(units);
        for (work, weight) in [(units - 1, scan), (units, scan - 1)] {
            budget.reset(work, weight);
            let err = m.matches(kind, field, &args, &mut budget).unwrap_err();
            assert_eq!(err, WorkExhausted);
            assert_eq!(budget.charge(0), Err(WorkExhausted));
            assert_eq!(budget.charge_regex(0, 0), Err(WorkExhausted));
        }
        budget.reset(units, scan);
        let hits = m.matches(kind, field, &args, &mut budget).unwrap();
        assert!(hits.contains(0, 0, 0) && hits.contains(0, 0, 1));
        assert_eq!(budget.balances(), Ok((0, 0)));
    }

    #[test]
    fn accepted_regexes_build_alone_and_together_within_their_reservations() {
        // The first Bash pattern of the default pack v2 validated but
        // failed its build when reservations used the final forward NFA.
        let sources = [
            r"^(?:bash|/bin/bash|/usr/bin/bash) /dev/shm/[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*\.sh$",
            r"\w",
            r"\p{Greek}",
            r"(?i)\w+@\w+",
            "[a-z]{1000}",
            "a$",
            "^a",
        ];
        let quoted: Vec<_> = sources.iter().map(|s| format!("'{s}'")).collect();
        for regex in quoted.iter().cloned().chain([quoted.join(", ")]) {
            let set = load(&rule(
                "A",
                &format!("event: process.exec\nmatch:\n  process.cmdline: {{regex: [{regex}]}}"),
            ));
            let plan = CompilationPlan::new(&set, Mode::Audit, &[]).unwrap();
            assert!(TextMatchers::new(&plan).is_ok(), "{regex}");
        }
    }

    #[test]
    fn construction_and_regex_reservations_accept_exact_limits_only() {
        let mut budget = Memory::new();
        budget.nfa(MATCHER_REGEX_BYTES_MAX - 1).unwrap();
        budget.nfa(1).unwrap();
        assert_eq!(budget.nfa(1), Err(CompileError::MatcherMemory));
        budget
            .charge(MATCHER_BYTES_MAX - MATCHER_REGEX_BYTES_MAX)
            .unwrap();
        assert_eq!(budget.charge(1), Err(CompileError::MatcherMemory));
    }

    #[test]
    fn both_passes_share_one_construction_and_regex_limit() {
        let single = rule(
            "A",
            "event: process.exec\nmatch:\n  process.name: {regex: a}",
        );
        let sequence = rule(
            "B",
            "sequence:
  window: 1s
  by: []
  steps:
    - event: process.fork
    - event: process.exec
      match:
        process.name: {regex: a}",
        );
        let set = load(&format!("{single}---\n{sequence}"));
        let plan = CompilationPlan::new(&set, Mode::Audit, &[]).unwrap();
        let per_pass = 512 + set.rules()[0].regex_bytes();
        let regex = 2 * per_pass;
        let bytes = regex + 2 * (96 + 128 + 1);
        // Fill both absolute limits up to the reservations of these two operators.
        let reserved = |extra_bytes: usize, extra_regex: usize| {
            let mut budget = Memory::new();
            let nfa = MATCHER_REGEX_BYTES_MAX - regex + extra_regex;
            budget.nfa(nfa).unwrap();
            let other = MATCHER_BYTES_MAX - bytes - nfa;
            budget.charge(other + extra_bytes).unwrap();
            budget
        };
        let mut exact = reserved(0, 0);
        let groups = exact.group(&plan).unwrap();
        assert_eq!((exact.remaining, exact.regex), (0, 0));
        assert_eq!(groups.len(), 2);
        for pass in [Pass::Single, Pass::Sequence] {
            let inputs = &groups[&(EventKind::ProcessExec, Field::ProcessName, pass)];
            assert_eq!(inputs.limit, per_pass);
            assert_eq!(inputs.ops.len(), 1);
        }
        for mut short in [reserved(1, 0), reserved(0, 1)] {
            assert_eq!(short.group(&plan).err(), Some(CompileError::MatcherMemory));
        }
    }

    #[test]
    fn group_reserves_regex_and_both_glob_forms_per_home_and_kind() {
        let body = "event: [process.exec, process.fork]
match:
  process.exe: {regex: '^/x', glob: '~/**'}";
        let set = load(&format!(
            "{}---\n{}",
            rule("A", body),
            rule("B", &format!("status: disabled\n{body}"))
        ));
        let plan = CompilationPlan::new(&set, Mode::Audit, &[b"/a", b"/bb"]).unwrap();
        assert_eq!(plan.budget.inputs, 2 * 2 * (1 + 2));

        // Each home needs a complete and a truncated form of the glob.
        let glob = |home: &str| 2 * (512 + 192 * (home.len() + "~/**".len()));
        let per_kind = 512 + set.rules()[0].regex_bytes() + glob("/a") + glob("/bb");
        let regex = 2 * per_kind;
        let remaining = regex + 2 * (2 * 96 + 128 + "^/x".len());
        let mut exact = Memory { remaining, regex };
        let groups = exact.group(&plan).unwrap();
        assert_eq!((exact.remaining, exact.regex), (0, 0));
        assert_eq!(groups.len(), 2);
        for kind in [EventKind::ProcessExec, EventKind::ProcessFork] {
            let inputs = &groups[&(kind, Field::ProcessExe, Pass::Single)];
            assert_eq!(inputs.limit, per_kind);
        }
        for (remaining, regex) in [(remaining - 1, regex), (remaining, regex - 1)] {
            let mut short = Memory { remaining, regex };
            assert_eq!(short.group(&plan).err(), Some(CompileError::MatcherMemory));
        }
    }

    #[test]
    fn replicated_literals_fail_before_any_keys_are_copied() {
        let paths = paths();
        let homes: Vec<_> = paths.iter().map(String::as_bytes).collect();
        let tail = "x".repeat(PATH_MAX_BYTES - homes[0].len() - 1);
        let kinds = Field::ProcessExe
            .kinds()
            .iter()
            .map(EventKind::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let set = load(&rule(
            "A",
            &format!("event: [{kinds}]\nmatch:\n  process.exe: '~/{tail}'"),
        ));
        // The 16 MiB source total and link count both fit. Exercise only
        // the borrowing pass, never materialize the cross product.
        let plan = CompilationPlan::new(&set, Mode::Audit, &homes).unwrap();
        assert_eq!(plan.literal_bytes(), LITERAL_BYTES_TOTAL_MAX);
        assert!(plan.budget.inputs < MATCHER_INPUTS_MAX);
        assert_eq!(
            Memory::new().group(&plan).err(),
            Some(CompileError::MatcherMemory)
        );

        let off = CompilationPlan::new(&set, Mode::Off, &homes).unwrap();
        assert_eq!(off.budget.inputs, plan.budget.inputs);
        assert_eq!(off.literal_bytes(), plan.literal_bytes());
        let mut budget = Memory::new();
        assert!(budget.group(&off).unwrap().is_empty());
        assert_eq!(budget.remaining, MATCHER_BYTES_MAX);
    }
}
