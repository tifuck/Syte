//! Shared byte matchers for one generation (RULES.md 5, 12).

use std::collections::{BTreeSet, HashMap};

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use antimalware_common::EventKind;
use regex::bytes::{RegexSet, RegexSetBuilder};

use super::{CompilationPlan, CompileError};
use crate::rules::limits::{MATCHER_BYTES_MAX, MATCHER_REGEX_BYTES_MAX};
use crate::rules::{
    Condition, Entry, Field, FieldTest, FieldValue, Glob, GlobToken, Op, TextMatch,
};

type Predicate = (usize, usize, usize);

/// Owned matchers. No references to the plan, rule set or passwd snapshot.
#[derive(Debug)]
pub struct TextMatchers {
    kinds: [HashMap<Field, FieldMatcher>; EventKind::ALL.len()],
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
        let groups = budget.group(plan)?;
        let mut kinds = std::array::from_fn(|_| HashMap::new());
        for ((kind, field), inputs) in groups {
            kinds[kind as usize].insert(field, inputs.build(plan, field, &mut budget)?);
        }
        Ok(Self { kinds })
    }

    /// Test a present candidate once for every rule sharing its field.
    /// Arguments contribute independently to the same operator hit flags.
    pub fn matches(&self, kind: EventKind, field: Field, value: &FieldValue<'_>) -> TextHits<'_> {
        let Some(matcher) = self.kinds[kind as usize].get(&field) else {
            return TextHits::default();
        };
        let mut hits = vec![false; matcher.predicates.len()];
        match value {
            FieldValue::Text { bytes, truncated } => matcher.scan(bytes, *truncated, &mut hits),
            FieldValue::Args(argv) => {
                for arg in argv.args() {
                    matcher.scan(arg.as_bytes(), arg.is_truncated(), &mut hits);
                }
            }
            _ => return TextHits::default(),
        }
        TextHits {
            predicates: &matcher.predicates,
            hits,
        }
    }
}

fn visit<'a>(
    condition: &'a Condition,
    index: &mut usize,
    f: &mut impl FnMut(usize, &'a FieldTest) -> Result<(), CompileError>,
) -> Result<(), CompileError> {
    for entry in condition.entries() {
        match entry {
            Entry::Field(test) => {
                f(*index, test)?;
                *index += 1;
            }
            Entry::All(children) | Entry::Any(children) | Entry::None(children) => {
                for child in children {
                    visit(child, index, f)?;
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
    ) -> Result<HashMap<(EventKind, Field), Inputs<'a>>, CompileError> {
        // Preflight the fanout before copying any expanded patterns. Keep
        // just one reference per operator, not one per home or list item.
        let mut groups = HashMap::<(EventKind, Field), Inputs<'_>>::new();
        for kind in EventKind::ALL.iter().copied() {
            for &rule in &plan.buckets[kind as usize] {
                if let Some(condition) = plan.rules[rule].single.condition() {
                    visit(condition, &mut 0, &mut |index, test| {
                        let field = test.field();
                        if field.kinds().contains(kind) {
                            for (i, op) in test.ops().iter().enumerate() {
                                if let Some(limit) = self.reserve(plan, op)? {
                                    let inputs = groups.entry((kind, field)).or_default();
                                    inputs.limit += limit;
                                    inputs.ops.push(((rule, index, i), op));
                                }
                            }
                        }
                        Ok(())
                    })?;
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
    regex: Option<RegexSet>,
    targets: Vec<(usize, When)>,
}

#[derive(Debug, Clone, Copy)]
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
        let mut needles: [HashMap<Vec<u8>, Targets>; 2] = std::array::from_fn(|_| HashMap::new());
        let mut sources = Vec::new();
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
                            literals.eq.entry(key).or_default().push(slot);
                        } else if key.is_empty() {
                            literals.empty.push((slot, text.kind()));
                        } else {
                            needles[case]
                                .entry(key)
                                .or_default()
                                .push((slot, text.kind()));
                        }
                    }
                }
                Op::Regex(patterns) => {
                    for pattern in patterns {
                        sources.push(pattern.source().to_owned());
                        let when = if pattern.is_end_anchored() {
                            When::Complete
                        } else {
                            When::Always
                        };
                        out.targets.push((slot, when));
                    }
                }
                Op::Glob(globs) => {
                    for (home, glob) in plan.globs(globs) {
                        let mut source = glob_regex(home, glob, globs.nocase());
                        if glob.ends_with_any_below() {
                            // P/ at the cut is enough; a complete path must
                            // have at least one byte after the slash.
                            sources.push(format!(r"{source}\z"));
                            out.targets.push((slot, When::Truncated));
                            source.push_str(".+");
                            out.targets.push((slot, When::Always));
                        } else {
                            out.targets.push((slot, When::Complete));
                        }
                        source.push_str(r"\z");
                        sources.push(source);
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
        if !sources.is_empty() {
            out.regex = Some(
                RegexSetBuilder::new(sources)
                    .size_limit(self.limit)
                    .dfa_size_limit(0)
                    .build()
                    .map_err(|_| CompileError::MatcherBuild(field))?,
            );
        }
        Ok(out)
    }
}

impl FieldMatcher {
    fn scan(&self, bytes: &[u8], truncated: bool, hits: &mut [bool]) {
        for (case, literals) in self.literals.iter().enumerate() {
            if !truncated && bytes.len() <= literals.max_eq && !literals.eq.is_empty() {
                let folded;
                let key = if case == 1 {
                    folded = bytes.to_ascii_lowercase();
                    &folded[..]
                } else {
                    bytes
                };
                if let Some(slots) = literals.eq.get(key) {
                    for &slot in slots {
                        hits[slot] = true;
                    }
                }
            }
            for &(slot, kind) in &literals.empty {
                hits[slot] |= !truncated || kind != TextMatch::Suffix;
            }
            if let Some(search) = &literals.search {
                search.scan(bytes, truncated, hits);
            }
        }
        if let Some(set) = &self.regex {
            for i in set.matches(bytes).iter() {
                let (slot, when) = self.targets[i];
                hits[slot] |= match when {
                    When::Always => true,
                    When::Complete => !truncated,
                    When::Truncated => truncated,
                };
            }
        }
    }
}

#[derive(Debug, Default)]
struct Literals {
    eq: HashMap<Vec<u8>, Vec<usize>>,
    max_eq: usize,
    empty: Vec<(usize, TextMatch)>,
    search: Option<Search>,
}

type Targets = Vec<(usize, TextMatch)>;

#[derive(Debug)]
struct Search {
    ac: AhoCorasick,
    targets: Vec<Targets>,
}

impl Search {
    fn build(
        patterns: HashMap<Vec<u8>, Targets>,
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

    fn scan(&self, bytes: &[u8], truncated: bool, hits: &mut [bool]) {
        // Never collect occurrences. Fan out a repeated needle only on
        // its first hit and at the suffix boundary.
        let mut seen = vec![false; self.targets.len()];
        for found in self.ac.find_overlapping_iter(bytes) {
            let i = found.pattern().as_usize();
            let suffix = !truncated && found.end() == bytes.len();
            if seen[i] && !suffix {
                continue;
            }
            seen[i] = true;
            for &(slot, kind) in &self.targets[i] {
                hits[slot] |= match kind {
                    TextMatch::Prefix => found.start() == 0,
                    TextMatch::Suffix => suffix,
                    TextMatch::Contains => true,
                    TextMatch::Eq => false,
                };
            }
        }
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
    use antimalware_common::Mode;
    use antimalware_common::limits::PATH_MAX_BYTES;

    use super::*;
    use crate::rules::compile::tests::{load, paths, rule};
    use crate::rules::limits::{LITERAL_BYTES_TOTAL_MAX, MATCHER_INPUTS_MAX};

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
