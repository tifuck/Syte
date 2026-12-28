//! Rule compilation (YARA.md sections 2 and 3): rule files into one
//! bounded, immutable rule set.

use std::collections::HashSet;
use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};

use syte_common::limits::NAME_MAX_BYTES;
use yara_x::{Compiler, SourceCode};

use crate::alert::YARA_RULE_PREFIX;
use crate::rules::Position;
use crate::rules::diag::escape;
use crate::yara::diag::{Code, Diagnostics, YaraError};
use crate::yara::limits::{
    COMPILED_MAX_BYTES, FINDINGS_MAX, MESSAGE_MAX_BYTES, NAMESPACE_MAX_BYTES, PATTERNS_MAX,
    RULE_FILE_MAX_BYTES, RULE_FILES_MAX, RULE_SOURCES_MAX_BYTES, RULES_MAX,
};

/// The next rule set generation: unique and increasing in the process.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// The suffix of a rule file name.
const SUFFIX: &str = ".yar";

/// One rule file: its name relative to the pack's `yara/` directory
/// (`<namespace>.yar`) and its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleSource<'a> {
    /// The file name, `<namespace>.yar`.
    pub name: &'a str,
    /// The file's content, hostile.
    pub bytes: &'a [u8],
}

/// A compiled rule set (YARA.md section 3): immutable, shared between
/// scanners, with a process-unique generation.
pub struct YaraRules {
    rules: yara_x::Rules,
    generation: u64,
    rule_count: usize,
    public_rule_count: usize,
    pattern_count: usize,
    compiled_bytes: usize,
}

impl YaraRules {
    /// The compiled rules.
    pub(crate) const fn rules(&self) -> &yara_x::Rules {
        &self.rules
    }

    /// The set's generation: unique and increasing within the process. A
    /// cached verdict names it, so a new set never reuses an old verdict.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Rules in the set, private rules included.
    pub const fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Rules that can report a match, excluding private helpers.
    pub const fn public_rule_count(&self) -> usize {
        self.public_rule_count
    }

    /// Patterns in the set, over all rules.
    pub const fn pattern_count(&self) -> usize {
        self.pattern_count
    }

    /// The size of the set's serialized form, in bytes.
    pub const fn compiled_bytes(&self) -> usize {
        self.compiled_bytes
    }
}

impl fmt::Debug for YaraRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YaraRules")
            .field("generation", &self.generation)
            .field("rule_count", &self.rule_count)
            .field("public_rule_count", &self.public_rule_count)
            .field("pattern_count", &self.pattern_count)
            .field("compiled_bytes", &self.compiled_bytes)
            .finish_non_exhaustive()
    }
}

/// Runs `f`, turning a panic into `None`: YARA-X runs on hostile input
/// and a panic in it must not reach the caller.
pub(crate) fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    panic::catch_unwind(AssertUnwindSafe(f)).ok()
}

/// The namespace of a rule file name: `<namespace>.yar`, the namespace 1
/// to [`NAMESPACE_MAX_BYTES`] bytes of `A-Z`, `a-z`, `0-9`, `_`, `-`.
fn namespace(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(SUFFIX)?;
    let valid = !stem.is_empty()
        && stem.len() <= NAMESPACE_MAX_BYTES
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    valid.then_some(stem)
}

/// The 1-based line and column (in characters) of byte `offset`.
fn position(bytes: &[u8], offset: usize) -> Position {
    let before = bytes.get(..offset).unwrap_or(bytes);
    let line_start = before
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
    let current = before.get(line_start..).unwrap_or_default();
    let column = String::from_utf8_lossy(current).chars().count() + 1;
    Position::new(line, column)
}

/// At most `max` bytes of `text`, cut on a character boundary.
fn cut(text: &str, max: usize) -> &str {
    &text[..text.floor_char_boundary(max)]
}

/// The alert rule id of a rule, `yara:<namespace>:<rule>` (YARA.md 8),
/// must fit [`NAME_MAX_BYTES`] whole: a cut id would merge distinct rules
/// in dedupe and allowlists. Return the number of public rules checked;
/// private rules raise no alert.
fn check_ids(rules: &yara_x::Rules, diags: &mut Diagnostics) -> usize {
    let mut public = 0;
    for rule in rules.iter().filter(|r| !r.is_private()) {
        public += 1;
        let (ns, name) = (rule.namespace(), rule.identifier());
        let len = YARA_RULE_PREFIX.len() + ns.len() + 1 + name.len();
        if len > NAME_MAX_BYTES {
            diags.push(
                Code::Y011,
                Some(&format!("{ns}.yar")),
                None,
                format!(
                    "rule `{}`: its alert id `{YARA_RULE_PREFIX}{ns}:<rule>` is {len} bytes; \
                     at most {NAME_MAX_BYTES} are allowed",
                    escape(name, 64)
                ),
            );
        }
    }
    public
}

/// The checks before anything is parsed: counts, sizes and names.
fn check_sources(files: &[RuleSource<'_>], diags: &mut Diagnostics) {
    if files.len() > RULE_FILES_MAX {
        diags.push(
            Code::Y002,
            None,
            None,
            format!(
                "{} rule files; at most {RULE_FILES_MAX} are allowed",
                files.len()
            ),
        );
    }
    let total: usize = files.iter().map(|f| f.bytes.len()).sum();
    if total > RULE_SOURCES_MAX_BYTES {
        diags.push(
            Code::Y003,
            None,
            None,
            format!("{total} bytes of rule files; at most {RULE_SOURCES_MAX_BYTES} are allowed"),
        );
    }
    let mut seen = HashSet::new();
    for file in files {
        let name = Some(file.name);
        if file.bytes.len() > RULE_FILE_MAX_BYTES {
            diags.push(
                Code::Y001,
                name,
                None,
                format!(
                    "{} bytes; at most {RULE_FILE_MAX_BYTES} are allowed",
                    file.bytes.len()
                ),
            );
        }
        match namespace(file.name) {
            None => diags.push(
                Code::Y004,
                name,
                None,
                format!(
                    "the name must be `<namespace>.yar`, the namespace 1 to \
                     {NAMESPACE_MAX_BYTES} letters, digits, `_` or `-`"
                ),
            ),
            Some(ns) if !seen.insert(ns) => diags.push(
                Code::Y005,
                name,
                None,
                format!("namespace `{ns}` given twice"),
            ),
            Some(_) => {}
        }
    }
}

/// One compile error, by file name and byte offset.
struct Failure {
    file: Option<String>,
    offset: Option<usize>,
    message: String,
}

/// Compiles the files with the content format 1 restrictions (YARA.md
/// 2.1): each file in its own namespace, includes off, slow patterns and
/// loops are errors, warnings off. Runs inside [`guarded`]. On errors:
/// the first [`FINDINGS_MAX`], each label cut at [`MESSAGE_MAX_BYTES`],
/// and the count of all.
fn compile_sources(files: &[RuleSource<'_>]) -> Result<yara_x::Rules, (Vec<Failure>, usize)> {
    let mut compiler = Compiler::new();
    compiler
        .enable_includes(false)
        .error_on_slow_pattern(true)
        .error_on_slow_loop(true)
        .switch_all_warnings(false);
    for file in files {
        compiler.new_namespace(namespace(file.name).unwrap_or(file.name));
        // Every error is in `errors()` too; collect them all there.
        let _ = compiler.add_source(SourceCode::from(file.bytes).with_origin(file.name));
    }
    let errors = compiler.errors();
    let failures: Vec<Failure> = errors
        .iter()
        .take(FINDINGS_MAX)
        .map(|error| {
            let label = error.labels().next();
            let detail = cut(label.as_ref().map_or("", |l| l.text()), MESSAGE_MAX_BYTES);
            Failure {
                file: label.as_ref().and_then(|l| l.origin()).map(str::to_owned),
                offset: label.as_ref().map(|l| l.span().0.start as usize),
                message: format!("{} {}: {detail}", error.code(), error.title()),
            }
        })
        .collect();
    if failures.is_empty() {
        Ok(compiler.build())
    } else {
        Err((failures, errors.len()))
    }
}

/// The checks after compilation: rule and pattern counts and the compiled
/// size.
fn check_totals(rules: usize, patterns: usize, compiled: usize, diags: &mut Diagnostics) {
    if rules > RULES_MAX {
        diags.push(
            Code::Y007,
            None,
            None,
            format!("{rules} rules; at most {RULES_MAX} are allowed"),
        );
    }
    if patterns > PATTERNS_MAX {
        diags.push(
            Code::Y008,
            None,
            None,
            format!("{patterns} patterns; at most {PATTERNS_MAX} are allowed"),
        );
    }
    if compiled > COMPILED_MAX_BYTES {
        diags.push(
            Code::Y009,
            None,
            None,
            format!("{compiled} bytes compiled; at most {COMPILED_MAX_BYTES} are allowed"),
        );
    }
}

/// Compiles rule files into one set (YARA.md section 2), all or nothing.
///
/// The files are hostile: counts, sizes and names are checked before any
/// byte is parsed, rule and pattern counts and the compiled size after.
/// A panic inside YARA-X is caught (Y010). Every finding is in the error;
/// the caller keeps the set it had.
pub fn compile(files: &[RuleSource<'_>]) -> Result<YaraRules, YaraError> {
    let mut diags = Diagnostics::default();
    check_sources(files, &mut diags);
    if !diags.is_empty() {
        return Err(YaraError::new(diags));
    }
    let rules = match guarded(|| compile_sources(files)) {
        Some(Ok(rules)) => rules,
        Some(Err((failures, total))) => {
            let kept = failures.len();
            for failure in failures {
                let source = files
                    .iter()
                    .find(|f| failure.file.as_deref() == Some(f.name));
                let position = source
                    .zip(failure.offset)
                    .map(|(f, offset)| position(f.bytes, offset));
                diags.push(
                    Code::Y006,
                    source.map(|f| f.name),
                    position,
                    escape(&failure.message, MESSAGE_MAX_BYTES),
                );
            }
            diags.count_dropped(total - kept);
            return Err(YaraError::new(diags));
        }
        None => {
            diags.push(
                Code::Y010,
                None,
                None,
                "YARA-X panicked while compiling".to_owned(),
            );
            return Err(YaraError::new(diags));
        }
    };
    let rule_count = rules.iter().count();
    let pattern_count = rules
        .iter()
        .map(|rule| rule.patterns().include_private(true).count())
        .sum();
    let Some(Ok(serialized)) = guarded(|| rules.serialize()) else {
        diags.push(
            Code::Y010,
            None,
            None,
            "the compiled rule set could not be serialized".to_owned(),
        );
        return Err(YaraError::new(diags));
    };
    let compiled_bytes = serialized.len();
    drop(serialized);
    check_totals(rule_count, pattern_count, compiled_bytes, &mut diags);
    let public_rule_count = check_ids(&rules, &mut diags);
    if !diags.is_empty() {
        return Err(YaraError::new(diags));
    }
    Ok(YaraRules {
        rules,
        generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
        rule_count,
        public_rule_count,
        pattern_count,
        compiled_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yara::diag::Diagnostic;

    fn codes(diags: Diagnostics) -> Vec<Code> {
        YaraError::new(diags)
            .diagnostics()
            .iter()
            .map(Diagnostic::code)
            .collect()
    }

    #[test]
    fn namespaces_are_checked_names() {
        assert_eq!(namespace("a.yar"), Some("a"));
        assert_eq!(namespace("A-z_09.yar"), Some("A-z_09"));
        let longest = format!("{}.yar", "n".repeat(NAMESPACE_MAX_BYTES));
        assert_eq!(namespace(&longest).map(str::len), Some(NAMESPACE_MAX_BYTES));
        let too_long = format!("{}.yar", "n".repeat(NAMESPACE_MAX_BYTES + 1));
        for bad in [
            ".yar", "a.yara", "a", "a.b.yar", "a b.yar", "ä.yar", &too_long,
        ] {
            assert_eq!(namespace(bad), None, "{bad}");
        }
    }

    #[test]
    fn compiler_labels_end_at_the_last_complete_character() {
        for (max, expected) in [(0, ""), (2, "a"), (3, "aé"), (9, "aéb")] {
            assert_eq!(cut("aéb", max), expected);
        }
    }

    #[test]
    fn public_count_excludes_private_helpers_but_total_counts_every_definition() {
        let empty = compile(&[]).unwrap();
        assert_eq!((empty.rule_count(), empty.public_rule_count()), (0, 0));
        let helper = RuleSource {
            name: "helper.yar",
            bytes: b"private rule helper { condition: true }",
        };
        let private = compile(&[helper]).unwrap();
        assert_eq!((private.rule_count(), private.public_rule_count()), (1, 0));
        let visible = RuleSource {
            name: "visible.yar",
            bytes: b"// private rule in a comment\nrule visible { condition: true }",
        };
        let mixed = compile(&[helper, visible]).unwrap();
        assert_eq!((mixed.rule_count(), mixed.public_rule_count()), (2, 1));
        assert_eq!(compile(&[visible]).unwrap().public_rule_count(), 1);
    }

    #[test]
    fn compiled_byte_count_matches_the_measured_rules() {
        let rules = compile(&[RuleSource {
            name: "small.yar",
            bytes: b"rule small { condition: true }",
        }])
        .unwrap();
        assert_eq!(
            rules.compiled_bytes(),
            rules.rules.serialize().unwrap().len()
        );
    }

    #[test]
    fn positions_count_lines_and_characters() {
        let text = "ab\nçd\nxyz".as_bytes();
        assert_eq!(position(text, 0), Position::new(1, 1));
        assert_eq!(position(text, 2), Position::new(1, 3));
        assert_eq!(position(text, 3), Position::new(2, 1));
        // `ç` is two bytes and one character.
        assert_eq!(position(text, 5), Position::new(2, 2));
        assert_eq!(position(text, 7), Position::new(3, 1));
        // Past the end: the end.
        assert_eq!(position(text, 99), Position::new(3, 4));
    }

    #[test]
    fn totals_are_checked_at_their_bounds() {
        let mut ok = Diagnostics::default();
        check_totals(RULES_MAX, PATTERNS_MAX, COMPILED_MAX_BYTES, &mut ok);
        assert!(ok.is_empty());
        let mut over = Diagnostics::default();
        check_totals(
            RULES_MAX + 1,
            PATTERNS_MAX + 1,
            COMPILED_MAX_BYTES + 1,
            &mut over,
        );
        assert_eq!(codes(over), [Code::Y007, Code::Y008, Code::Y009]);
    }

    #[test]
    fn source_counts_and_sizes_are_checked_at_their_bounds() {
        let big = vec![b' '; RULE_FILE_MAX_BYTES];
        let names: Vec<String> = (0..=RULE_FILES_MAX).map(|i| format!("r{i}.yar")).collect();
        let at_limit: Vec<RuleSource<'_>> = names
            .iter()
            .take(RULE_FILES_MAX)
            .enumerate()
            .map(|(i, name)| RuleSource {
                name,
                bytes: if i < RULE_SOURCES_MAX_BYTES / RULE_FILE_MAX_BYTES {
                    &big
                } else {
                    b""
                },
            })
            .collect();
        let mut ok = Diagnostics::default();
        check_sources(&at_limit, &mut ok);
        assert!(ok.is_empty());

        let mut over = at_limit.clone();
        over.push(RuleSource {
            name: &names[RULE_FILES_MAX],
            bytes: b" ",
        });
        let mut diags = Diagnostics::default();
        check_sources(&over, &mut diags);
        assert_eq!(codes(diags), [Code::Y002, Code::Y003]);

        let one_more = vec![b' '; RULE_FILE_MAX_BYTES + 1];
        let mut diags = Diagnostics::default();
        check_sources(
            &[RuleSource {
                name: "a.yar",
                bytes: &one_more,
            }],
            &mut diags,
        );
        assert_eq!(codes(diags), [Code::Y001]);
    }

    #[test]
    fn a_panic_is_contained() {
        assert_eq!(guarded(|| 7), Some(7));
        assert_eq!(guarded(|| -> u8 { panic!("inside YARA-X") }), None);
    }
}
