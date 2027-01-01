//! Behavior rule parsing, typed event fields and evaluation (RULES.md).
//!
//! [`EventFields`] reads validated [`Field`]s against a stamped event and
//! its process tree without matching operators or doing I/O.
//!
//! Rule files are hostile input (THREAT-MODEL.md, malicious rule content).
//! [`parse_file`] reads one file into validated documents and findings;
//! [`load_rule_set`] checks the files of the active pack and of `rules.d`
//! together under the failure policy of RULES.md 11.3. [`load_compiled_rules`]
//! also checks expansion and constructs an immutable generation. All three
//! are pure: the caller reads the files.
//!
//! What the evaluator receives is fully validated: every field exists on
//! its rule's or step's kinds (or W002 says where it is absent), every
//! operator fits its field's class, literals are typed, globs are tokens
//! of the dialect, regexes compile within their size limit, `ref`s point
//! at earlier steps with matching classes, actions fit their targets, and
//! the pre-expansion limits hold. [`CompilationPlan`] checks single-event and
//! sequence rules against supplied homes and indexes enabled rules by kind
//! before matcher construction. [`CompiledRules`] owns the resulting
//! generation and evaluates one event with consumer-local [`EvaluationScratch`].
//! [`CompiledRules::rule_matches`] gives the alert consumer [`EventMatches`]
//! with shared evidence and the effective mode for each match.
//! [`CompiledRules::correlate`] separately advances [`SequenceState`] and
//! returns [`SequenceMatches`]. Clear that state on generation changes.
//!
//! ```
//! use syte_engine::rules::{Document, Form, Source, parse_file};
//!
//! let text = "format: 1
//! id: LOCAL-DEMO
//! title: Demo
//! description: Demo rule.
//! false_positives: [none known]
//! severity: low
//! confidence: low
//! event: process.exec
//! match:
//!   process.name: [nc, ncat]
//! ";
//! let parsed = parse_file(Source::Local, "demo.rules.yaml", text.as_bytes());
//! assert!(!parsed.has_errors(), "{:?}", parsed.diagnostics());
//! let Some(Document::Rule(rule)) = parsed.documents().first() else { panic!() };
//! assert_eq!(rule.id().as_str(), "LOCAL-DEMO");
//! assert!(matches!(rule.form(), Form::Single(_)));
//! ```

mod compile;
pub(crate) mod diag;
mod fields;
mod glob;
pub mod limits;
mod literal;
mod model;
mod parse;
mod pattern;
mod resolve;
mod set;
mod yaml;

pub use compile::{
    CompilationPlan, CompileError, CompiledRules, EvaluationScratch, EventBudget, EventMatches,
    FirstSeenMatches, NetworkMatches, PlannedRule, SequenceMatches, SequenceState, TextHits,
    TextMatchers, WorkExhausted,
};
pub use diag::{Code, Diagnostic, Level, Position};
pub use fields::{EnumDomain, Field, IntWidth, RESERVED_FIELDS, ValueClass};
pub use model::{
    Action, Alias, Cidr, Compare, Condition, Document, Entry, EnumValue, FieldTest, Form, Glob,
    GlobOp, GlobToken, KindSet, Op, Override, RegexPattern, Rule, RuleClass, RuleId, Sequence,
    Single, Source, Status, Step, StepRef, Target, TextMatch, TextOp, TextPattern, Threshold,
    Values,
};
pub use resolve::{EventFields, FieldValue};
pub use set::{
    CompileFailure, PackStatus, RuleFile, RuleSet, effective_mode, load_compiled_rules,
    load_rule_set,
};

/// The result of [`parse_file`]: the file's valid documents and every
/// finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFile {
    documents: Vec<Document>,
    diagnostics: Vec<Diagnostic>,
    errors: usize,
    dropped: usize,
}

impl ParsedFile {
    /// The documents without errors, in file order. A document with an
    /// error is left out; under 11.3 the caller then skips the file (local)
    /// or fails the pack.
    pub fn documents(&self) -> &[Document] {
        &self.documents
    }

    /// The findings, at most [`FINDINGS_PER_FILE_MAX`](limits::FINDINGS_PER_FILE_MAX).
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Whether the file has any error, including findings past the cap.
    pub const fn has_errors(&self) -> bool {
        self.errors > 0
    }

    /// Findings past the cap, counted but not kept.
    pub const fn dropped_findings(&self) -> usize {
        self.dropped
    }
}

/// Parses one rule file from `source`. `path` is relative to the source's
/// rules root (`<tactic-dir>/<ID>.yaml` in a pack, checked against the
/// id) and is quoted in findings as given.
///
/// Checks of one file only: ids that repeat across files, override
/// conflicts and the totals are [`load_rule_set`]'s.
pub fn parse_file(source: Source, path: &str, bytes: &[u8]) -> ParsedFile {
    let mut diags = diag::Diagnostics::new(path);
    let documents = parse::parse_documents(
        source,
        path,
        bytes,
        limits::REGEX_COMPILED_TOTAL_MAX_BYTES,
        &mut diags,
    );
    let errors = diags.errors();
    let (diagnostics, dropped) = diags.into_parts();
    ParsedFile {
        documents,
        diagnostics,
        errors,
        dropped,
    }
}
