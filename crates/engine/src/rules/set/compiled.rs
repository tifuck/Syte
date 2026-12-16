//! Source-aware generation assembly. Only a complete, unfiltered pass can
//! supply the published dispatch tables and rule metadata.

use std::collections::HashMap;
use std::sync::Arc;

use antimalware_common::Mode;

use super::{Outcome, PackStatus, RuleFile, Totals, effective_mode, finish, prepare};
use crate::rules::compile::{Dispatch, Homes};
use crate::rules::diag::{Code, Diagnostics, excerpt};
use crate::rules::{
    CompilationPlan, CompileError, CompiledRules, Document, Override, Rule, TextMatchers,
};

// One failed build, an effective pack baseline, at most 13 bisections
// (8192 rules), and a fresh build. All retries share this same allowance.
const BUILD_ATTEMPTS: usize = 16;

/// Compile captured bytes under the same source policy as [`super::load_rule_set`].
/// The caller verifies the pack and supplies one canonical home snapshot.
/// Inspect [`CompiledRules::set`] for diagnostics, skipped files and pack
/// status. A failed pack leaves only local rules. An `Err` refuses the whole
/// candidate, including local fallback (bad homes or exhausted isolation).
pub fn load_compiled_rules(
    files: &[RuleFile<'_>],
    global: Mode,
    homes: &[&[u8]],
) -> Result<CompiledRules, CompileError> {
    let mut remaining = BUILD_ATTEMPTS;
    compile(files, global, Homes::new(homes)?, &mut remaining)
}

fn compile(
    files: &[RuleFile<'_>],
    global: Mode,
    homes: Homes<'_>,
    remaining: &mut usize,
) -> Result<CompiledRules, CompileError> {
    let mut assembly = prepare(files, Some(&homes));
    loop {
        let outcomes = assembly.resolve(Some(&homes));
        // Borrow exactly the documents finish() will move, in the same order.
        // A failed build leaves the parse cache intact for the next pass.
        let mut rules: Vec<_> = assembly.pack_rules.iter().collect();
        let mut overrides = HashMap::new();
        for (slot, outcome) in assembly.parsed.iter().zip(&outcomes) {
            if let (Some(parsed), Outcome::Loaded) = (slot, outcome) {
                for document in &parsed.documents {
                    match document {
                        Document::Rule(rule) => rules.push(rule),
                        Document::Override(item) => {
                            overrides.insert(item.rule_id().as_str(), item);
                        }
                    }
                }
            }
        }
        let plan = CompilationPlan::from_rules(
            rules.into_iter(),
            |id| overrides.get(id.as_str()).copied(),
            global,
            homes.clone(),
        )?;
        charge(remaining)?;
        let error = match TextMatchers::new(&plan) {
            Ok(text) => {
                let dispatch = Dispatch::new(plan, text);
                return Ok(dispatch.finish(Arc::new(finish(assembly, outcomes))));
            }
            Err(error) => error,
        };
        let (owner, error) = isolate(plan, global, &overrides, error, remaining)?;
        let mut diags = Diagnostics::new(owner.path());
        diagnose(&mut diags, owner.rule, owner.enabling, &error);
        if owner.is_pack() {
            assembly.diagnostics.extend(diags.into_parts().0);
            assembly.pack = PackStatus::Failed;
            assembly.pack_rules.clear();
            assembly.totals = Totals::default();
            // Local decisions against a refused pack no longer apply.
            assembly.rejected.fill_with(|| None);
        } else {
            let index = assembly
                .local_files
                .iter()
                .zip(&outcomes)
                .position(|(file, outcome)| {
                    matches!(outcome, Outcome::Loaded) && file.path == owner.path()
                })
                .ok_or(error)?;
            assembly.rejected[index] = Some(diags);
        }
    }
}

fn charge(remaining: &mut usize) -> Result<(), CompileError> {
    *remaining = remaining
        .checked_sub(1)
        .ok_or(CompileError::IsolationExhausted)?;
    Ok(())
}

struct Activation<'a> {
    index: usize,
    rule: &'a Rule,
    enabling: Option<&'a Override>,
}

impl Activation<'_> {
    fn path(&self) -> &str {
        self.enabling
            .map_or_else(|| self.rule.path(), Override::path)
    }

    fn key(&self) -> (bool, &str, crate::rules::Position) {
        let position = self
            .enabling
            .map_or(self.rule.position(), Override::position);
        (!self.is_pack(), self.path(), position)
    }

    fn is_pack(&self) -> bool {
        self.enabling.is_none() && self.rule.source().is_pack()
    }
}

// Bisect enabled contributions, not file subsets: a disable always remains
// applied and an early override may enable a later definition. Keep a passing
// lower prefix and failing upper prefix; no assumption about which field or
// automaton reported the error. Probe matchers never leave this function.
fn isolate<'a>(
    mut plan: CompilationPlan<'a>,
    global: Mode,
    overrides: &HashMap<&str, &'a Override>,
    mut error: CompileError,
    remaining: &mut usize,
) -> Result<(Activation<'a>, CompileError), CompileError> {
    let mut active = Vec::new();
    for planned in plan.rules().iter().filter(|p| p.mode != Mode::Off) {
        let rule = planned.rule;
        let enabling = if effective_mode(None, rule.status(), global) == Mode::Off {
            overrides.get(rule.id().as_str()).copied()
        } else {
            None
        };
        active.push(Activation {
            index: planned.index,
            rule,
            enabling,
        });
    }
    active.sort_by(|a, b| a.key().cmp(&b.key()));
    let mut ranks = vec![0; plan.rules().len()];
    for (rank, owner) in active.iter().enumerate() {
        ranks[owner.index] = rank;
    }
    let buckets = plan.buckets.clone();
    let pack = active.partition_point(Activation::is_pack);
    let (mut low, mut high) = (0, active.len());
    while low + 1 < high {
        // Prove a pack failure with no local activations. Never re-enable
        // pack rules switched off by this candidate's local overrides.
        let mid = if low < pack && pack < high {
            pack
        } else {
            (low + high) / 2
        };
        plan.buckets.clone_from(&buckets);
        for bucket in &mut plan.buckets {
            bucket.retain(|&index| ranks[index] < mid);
        }
        charge(remaining)?;
        match TextMatchers::new(&plan) {
            Ok(_) => low = mid,
            Err(e) => {
                high = mid;
                error = e;
            }
        }
    }
    let Some(owner) = active.into_iter().nth(low) else {
        return Err(error);
    };
    Ok((owner, error))
}

pub(super) fn diagnose(
    diags: &mut Diagnostics,
    rule: &Rule,
    enabling: Option<&Override>,
    error: &CompileError,
) {
    let (code, message) = match error {
        CompileError::PathTooLong(_) => (Code::R022, "expanded literal exceeds the path limit"),
        CompileError::UnsupportedForm(_) => (
            Code::R012,
            "sequence and threshold rules are not supported by this evaluator",
        ),
        CompileError::UnsupportedField(..) => (Code::R019, "field has no evaluator"),
        CompileError::UnsupportedRef(_) => (Code::R021, "step reference in a single-event rule"),
        CompileError::MatcherInputs(_) => (Code::R037, "expanded matcher link limit exceeded"),
        CompileError::Limit(_) => (Code::R037, "expanded literal byte limit exceeded"),
        _ => (
            Code::R037,
            "shared matcher construction failed or exceeded its budget",
        ),
    };
    let (position, key, message) = if let Some(item) = enabling {
        (
            item.position(),
            "mode",
            format!(
                "{message} enabling rule defined in {}:{}",
                excerpt(rule.path()),
                rule.position()
            ),
        )
    } else {
        (rule.position(), "", message.to_owned())
    };
    diags.push(code, Some(position), Some(rule.id().as_str()), key, message);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Source;

    const PACK: &str = "format: 1
id: LNX-EXEC-0001
title: Example
description: Example rule.
false_positives: [none known]
severity: low
confidence: low
event: process.exec
match:
  process.name: example
";

    #[test]
    fn one_build_when_healthy_and_no_fallback_when_isolation_exhausted() {
        let local = PACK.replace("LNX-EXEC-0001", "LOCAL-A");
        let pack = RuleFile {
            path: "execution/LNX-EXEC-0001.yaml",
            source: Source::PackagedPack,
            bytes: PACK.as_bytes(),
        };
        let mut file = RuleFile {
            path: "a.rules.yaml",
            source: Source::Local,
            bytes: local.as_bytes(),
        };
        let mut attempts = 1;
        let loaded = compile(
            &[file, pack],
            Mode::Audit,
            Homes::new(&[]).unwrap(),
            &mut attempts,
        )
        .unwrap();
        assert_eq!(attempts, 0);
        assert_eq!(loaded.set().rules().len(), 2);
        assert!(loaded.set().diagnostics().is_empty());

        let patterns = vec!["'~/**'"; 24].join(", ");
        let bad = local.replace(
            "process.name: example",
            &format!("process.exe: {{glob: [{patterns}]}}"),
        );
        file.bytes = bad.as_bytes();
        let home = format!("/{}", "h".repeat(3900));
        // One failed full build, then a passing pack probe. Neither is a
        // publishable generation; only a new complete pass could be one.
        for mut remaining in [1, 2] {
            let result = compile(
                &[file, pack],
                Mode::Audit,
                Homes::new(&[home.as_bytes()]).unwrap(),
                &mut remaining,
            );
            assert_eq!(result.unwrap_err(), CompileError::IsolationExhausted);
            assert_eq!(remaining, 0);
        }
    }
}
