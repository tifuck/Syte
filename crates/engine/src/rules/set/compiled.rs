//! Source-aware generation assembly. Only a complete, unfiltered pass can
//! supply the published dispatch tables and rule metadata.

use std::collections::HashMap;
use std::sync::Arc;

use syte_common::Mode;

use super::{Assembly, Outcome, PackStatus, RuleFile, Totals, effective_mode, finish, prepare};
use crate::rules::compile::{Dispatch, Homes};
use crate::rules::diag::{Code, Diagnostic, Diagnostics, excerpt};
use crate::rules::{
    CompilationPlan, CompileError, CompiledRules, Document, Field, Override, Rule, TextMatchers,
};

// One failed build, an effective pack baseline, at most 13 bisections
// (8192 rules), and a fresh build. All retries share this same allowance.
const BUILD_ATTEMPTS: usize = 16;

/// Refusal of the whole candidate. A pack that failed before the error
/// keeps its findings: the local fallback's error does not replace them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileFailure {
    /// The generation-wide error.
    pub error: CompileError,
    /// The findings of a pack that had already failed
    /// ([`PackStatus::Failed`]), as [`super::RuleSet::diagnostics`] would
    /// list them; `None` if the pack had not failed.
    pub failed_pack: Option<Vec<Diagnostic>>,
}

fn failure(assembly: &Assembly<'_>, error: CompileError) -> CompileFailure {
    CompileFailure {
        error,
        failed_pack: (assembly.pack == PackStatus::Failed).then(|| assembly.diagnostics.clone()),
    }
}

/// Compile captured bytes under the same source policy as [`super::load_rule_set`].
/// The caller verifies the pack and supplies one canonical home snapshot.
/// Inspect [`CompiledRules::set`] for diagnostics, skipped files and pack
/// status. A failed pack leaves only local rules. An `Err` refuses the whole
/// candidate, including local fallback (bad homes or exhausted isolation).
pub fn load_compiled_rules(
    files: &[RuleFile<'_>],
    global: Mode,
    homes: &[&[u8]],
) -> Result<CompiledRules, CompileFailure> {
    let mut remaining = BUILD_ATTEMPTS;
    let homes = Homes::new(homes).map_err(|error| CompileFailure {
        error,
        failed_pack: None,
    })?;
    compile(files, global, homes, &mut remaining)
}

fn compile(
    files: &[RuleFile<'_>],
    global: Mode,
    homes: Homes<'_>,
    remaining: &mut usize,
) -> Result<CompiledRules, CompileFailure> {
    let assembly = prepare(files, Some(&homes));
    compile_prepared(assembly, global, homes, remaining)
}

fn compile_prepared(
    mut assembly: Assembly<'_>,
    global: Mode,
    homes: Homes<'_>,
    remaining: &mut usize,
) -> Result<CompiledRules, CompileFailure> {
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
        )
        .map_err(|error| failure(&assembly, error))?;
        charge(remaining).map_err(|error| failure(&assembly, error))?;
        let error = match TextMatchers::new(&plan) {
            Ok(text) => {
                let dispatch = Dispatch::new(plan, text);
                return Ok(dispatch.finish(Arc::new(finish(assembly, outcomes))));
            }
            Err(error) => error,
        };
        let (owner, error) = isolate(plan, global, &overrides, error, remaining)
            .map_err(|error| failure(&assembly, error))?;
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
                .ok_or_else(|| failure(&assembly, error))?;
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
    let build_error;
    let (code, message) = match error {
        CompileError::PathTooLong(_) => (Code::R022, "expanded literal exceeds the path limit"),
        CompileError::UnsupportedForm(_) => (
            Code::R012,
            "threshold rules are not supported by this evaluator",
        ),
        CompileError::UnsupportedField(_, Field::ProcessFirstSeenExe) => (
            Code::R019,
            "asynchronous `process.first_seen.exe` is not supported in sequences",
        ),
        CompileError::UnsupportedField(..) => (Code::R019, "field has no evaluator"),
        CompileError::UnsupportedBy(_, field) => {
            build_error = format!("sequence `by` requires a scalar, not `{}`", field.name());
            (Code::R030, build_error.as_str())
        }
        CompileError::UnsupportedRef(_) => (
            Code::R029,
            "`ref` requires a top-level scalar comparison in step 2 of a two-step sequence",
        ),
        CompileError::MatcherInputs(_) => (Code::R037, "expanded matcher link limit exceeded"),
        CompileError::Limit(_) => (Code::R037, "expanded literal byte limit exceeded"),
        CompileError::MatcherMemory => (Code::R037, "shared matcher memory budget exceeded"),
        CompileError::MatcherBuild(field) => {
            build_error = format!("shared matcher build failed for field `{}`", field.name());
            (Code::R037, build_error.as_str())
        }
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
    use crate::rules::{Entry, Form, Op, Source};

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
    fn builder_failure_names_the_field_and_rejects_only_the_enabling_override() {
        let disabled = PACK.replace("example", "{regex: example}") + "status: disabled\n";
        let files = [
            RuleFile {
                path: "execution/LNX-EXEC-0001.yaml",
                source: Source::PackagedPack,
                bytes: disabled.as_bytes(),
            },
            RuleFile {
                path: "enable.rules.yaml",
                source: Source::Local,
                bytes: b"format: 1\noverride: LNX-EXEC-0001\nmode: audit\n",
            },
        ];
        let homes = Homes::new(&[]).unwrap();
        let mut assembly = prepare(&files, Some(&homes));
        // Inject a syntax error after validation to fail the real RegexSet
        // builder independently of memory limits and regex crate sizing.
        let Form::Single(single) = &mut assembly.pack_rules[0].form else {
            panic!()
        };
        let Entry::Field(test) = &mut single.condition.as_mut().unwrap().entries[0] else {
            panic!()
        };
        let Op::Regex(patterns) = &mut test.ops[0] else {
            panic!()
        };
        patterns[0].source = "(".into();

        let mut attempts = 2;
        let compiled = compile_prepared(assembly, Mode::Audit, homes, &mut attempts).unwrap();
        assert_eq!(attempts, 0);
        let set = compiled.set();
        assert_eq!(set.pack(), PackStatus::Loaded);
        assert_eq!(set.rules().len(), 1);
        assert!(set.overrides().is_empty());
        assert_eq!(set.skipped_files(), [Box::from(files[1].path)]);
        let [diag] = set.diagnostics() else { panic!() };
        assert_eq!(diag.code(), Code::R037);
        assert_eq!(diag.path(), files[1].path);
        assert_eq!(diag.rule_id(), Some("LNX-EXEC-0001"));
        assert_eq!(diag.key_path(), "mode");
        assert!(diag.message().contains("build failed"));
        assert!(diag.message().contains("`process.name`"));
        assert!(diag.message().contains(files[0].path));
    }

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
            let failure = result.unwrap_err();
            assert_eq!(failure.error, CompileError::IsolationExhausted);
            assert_eq!(failure.failed_pack, None);
            assert_eq!(remaining, 0);
        }
    }

    #[test]
    fn exhausted_local_fallback_keeps_the_failed_pack_findings() {
        let pack = PACK.replace("process.name", "process.nope");
        let patterns = vec!["'~/**'"; 24].join(", ");
        let local = PACK.replace("LNX-EXEC-0001", "LOCAL-A").replace(
            "process.name: example",
            &format!("process.exe: {{glob: [{patterns}]}}"),
        );
        let files = [
            RuleFile {
                path: "execution/LNX-EXEC-0001.yaml",
                source: Source::PackagedPack,
                bytes: pack.as_bytes(),
            },
            RuleFile {
                path: "a.rules.yaml",
                source: Source::Local,
                bytes: local.as_bytes(),
            },
        ];
        let home = format!("/{}", "h".repeat(3900));
        // The pack fails to parse; the local-only build fails and its
        // isolation probe has no attempt left.
        let mut remaining = 1;
        let failure = compile(
            &files,
            Mode::Audit,
            Homes::new(&[home.as_bytes()]).unwrap(),
            &mut remaining,
        )
        .unwrap_err();
        assert_eq!(failure.error, CompileError::IsolationExhausted);
        let diags = failure.failed_pack.unwrap();
        assert!(!diags.is_empty());
        assert!(
            diags
                .iter()
                .all(|d| d.path() == files[0].path && d.rule_id() == Some("LNX-EXEC-0001"))
        );
        assert!(
            diags
                .iter()
                .any(|d| d.level() == crate::rules::Level::Error)
        );

        // Without the local file, the fallback publishes the same findings.
        let mut remaining = 1;
        let set = compile(
            &files[..1],
            Mode::Audit,
            Homes::new(&[]).unwrap(),
            &mut remaining,
        )
        .unwrap();
        assert_eq!(set.set().pack(), PackStatus::Failed);
        assert_eq!(set.set().diagnostics(), diags);
    }
}
