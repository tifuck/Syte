//! Findings: the validation codes of RULES.md 11.2 and the diagnostics that
//! carry them.

use std::fmt;

use crate::rules::limits::{EXCERPT_MAX_BYTES, FINDINGS_PER_FILE_MAX};

/// Whether a finding makes its document invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    /// The document is invalid (11.3 decides what that skips).
    Error,
    /// The document still loads.
    Warning,
}

impl Level {
    /// `error` or `warning`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

/// Defines [`Code`] from one table of codes, levels and conditions, so the
/// enum, [`Code::ALL`], the names and the texts cannot drift. The condition
/// is the specification's text, word for word; a test compares the table
/// with RULES.md 11.2.
macro_rules! codes {
    ($($variant:ident => $level:ident, $condition:literal,)+) => {
        /// A validation code of RULES.md 11.2: `R...` codes are errors,
        /// `W...` codes warnings.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Code {
            $(
                #[doc = $condition]
                $variant,
            )+
        }

        impl Code {
            /// Every code, in the order of the specification.
            pub const ALL: &'static [Code] = &[$(Code::$variant,)+];

            /// The code, for example `R001`.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Code::$variant => stringify!($variant),)+
                }
            }

            /// Whether the code is an error or a warning.
            pub const fn level(self) -> Level {
                match self {
                    $(Code::$variant => Level::$level,)+
                }
            }

            /// The condition the code reports, as the specification words
            /// it. Messages start from it.
            pub const fn condition(self) -> &'static str {
                match self {
                    $(Code::$variant => $condition,)+
                }
            }
        }
    };
}

codes! {
    R001 => Error, "file unreadable, over the size limit, not UTF-8, has a BOM or a control character",
    R002 => Error, "YAML syntax error",
    R003 => Error, "forbidden YAML feature: anchor, alias, tag, merge key, directive, complex key, null value",
    R004 => Error, "duplicate key",
    R005 => Error, "nesting, scalar length or documents per file over the limit",
    R006 => Error, "empty document; a document with neither or both of `id` and `override`; an override in a pack",
    R007 => Error, "`format` missing or not an integer",
    R008 => Error, "`format` not supported (newer than this parser, or not `1`)",
    R009 => Error, "unknown key in a rule, sequence, step, threshold, action, override or operator map",
    R010 => Error, "required key missing",
    R011 => Error, "wrong YAML type for a key",
    R012 => Error, "value not allowed: enum name, length, count, empty list",
    R013 => Error, "malformed id; `LNX-` id outside a pack or `LOCAL-` id in a pack; pack file stem or directory does not match the id",
    R014 => Error, "duplicate id across the loaded sources",
    R015 => Error, "malformed or duplicate ATT&CK id",
    R016 => Error, "not exactly one of `event`, `sequence`, `threshold`; top-level `match` beside `sequence` or `threshold`",
    R017 => Error, "unknown event kind, `alert.raise`, or a kind listed twice",
    R018 => Error, "unknown field name",
    R019 => Error, "reserved field not available in this agent build (4.13)",
    R020 => Error, "field defined for none of the kinds of its rule or step",
    R021 => Error, "operator not valid for the field's class; `nocase` alone or with `regex`; `ref` outside a sequence",
    R022 => Error, "bad literal: integer form or width, address, CIDR with host bits, pattern longer than the field limit",
    R023 => Error, "bad glob: `**` placement, set, brace, escape, `path` glob not starting with `/` or `~`",
    R024 => Error, "`~user` in a path pattern",
    R025 => Error, "bad regex: syntax (including look-around and backreferences), length, compiled size",
    R026 => Error, "combinator with an empty list or map, or nested deeper than 4",
    R027 => Error, "per-rule limit exceeded (10)",
    R028 => Error, "sequence step count; alias syntax, reserved alias, duplicate alias",
    R029 => Error, "`ref`: unknown or later alias, field not on that step's kinds, class mismatch or not allowed, more than 4",
    R030 => Error, "`by`: field not on every kind, class not allowed, more than 4",
    R031 => Error, "duration syntax or range",
    R032 => Error, "threshold `count` range; `distinct` field class or not on the kinds",
    R033 => Error, "`response`: unknown or repeated action, bad parameter, target not on the kinds, `isolate` before P6.7.4",
    R034 => Error, "`kill` in a rule from a pack source",
    R035 => Error, "`mode` key in a rule document",
    R036 => Error, "override without a change key, or a second override for one id",
    R037 => Error, "global limit exceeded: rules per pack, loaded rules, compiled regex size, literal pattern bytes",
    W001 => Warning, "symlink or unexpected file skipped (2.3)",
    W002 => Warning, "field defined for some but not all kinds of its rule or step (absent on the others)",
    W003 => Warning, "override names an unknown rule id",
    W004 => Warning, "override names a `deprecated` rule (it stays off)",
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A place in a rule file: 1-based line and column, the column counted in
/// characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Position {
    line: u32,
    column: u32,
}

impl Position {
    pub(crate) fn new(line: usize, column: usize) -> Self {
        Self {
            line: u32::try_from(line).unwrap_or(u32::MAX),
            column: u32::try_from(column).unwrap_or(u32::MAX),
        }
    }

    /// The line, from 1.
    pub const fn line(self) -> u32 {
        self.line
    }

    /// The column, from 1, in characters.
    pub const fn column(self) -> u32 {
        self.column
    }
}

impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.column)
    }
}

/// One finding about a rule file (RULES.md 11.1).
///
/// Every text in it is bounded: the message quotes at most
/// [`EXCERPT_MAX_BYTES`] of the offending value, escaped, so a diagnostic
/// is safe to print and log. The path is the caller's, as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    code: Code,
    path: Box<str>,
    position: Option<Position>,
    rule_id: Option<Box<str>>,
    key_path: Box<str>,
    message: Box<str>,
}

impl Diagnostic {
    /// The validation code.
    pub const fn code(&self) -> Code {
        self.code
    }

    /// Error or warning, from the code.
    pub const fn level(&self) -> Level {
        self.code.level()
    }

    /// The file's path, as given to the parser.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Where in the file: the offending key or value. `None` for findings
    /// about the whole file (its size, a skipped file).
    pub const fn position(&self) -> Option<Position> {
        self.position
    }

    /// The id of the rule or override the finding is about, when known.
    pub fn rule_id(&self) -> Option<&str> {
        self.rule_id.as_deref()
    }

    /// The key path within the document, for example
    /// `sequence.steps[1].match.process.exe_id`; empty at the top.
    pub fn key_path(&self) -> &str {
        &self.key_path
    }

    /// What is wrong, in a sentence.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Diagnostic {
    /// `<path>:<line>:<column>: <level> <code>: <message>`, followed by
    /// ` (rule <id>, at <key path>)` when known.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&escape(&self.path, usize::MAX))?;
        if let Some(position) = self.position {
            write!(f, ":{position}")?;
        }
        write!(
            f,
            ": {} {}: {}",
            self.code.level().as_str(),
            self.code,
            self.message
        )?;
        match (&self.rule_id, self.key_path.is_empty()) {
            (Some(id), false) => write!(f, " (rule {id}, at {})", self.key_path),
            (Some(id), true) => write!(f, " (rule {id})"),
            (None, false) => write!(f, " (at {})", self.key_path),
            (None, true) => Ok(()),
        }
    }
}

/// At most `max` bytes of `text` (cut on a character boundary), with
/// control characters, quotes, backslashes and non-ASCII characters escaped
/// so the result is one printable ASCII line. Marks a cut with `...`.
pub(crate) fn escape(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let kept = text.get(..end).unwrap_or_default();
    let mut out = String::with_capacity(kept.len() + 2);
    for c in kept.chars() {
        match c {
            ' '..='~' if c != '\\' && c != '"' => out.push(c),
            _ => out.extend(c.escape_default()),
        }
    }
    if end < text.len() {
        out.push_str("...");
    }
    out
}

/// A short, escaped, quoted excerpt of an offending value for a message.
pub(crate) fn excerpt(text: &str) -> String {
    format!("\"{}\"", escape(text, EXCERPT_MAX_BYTES))
}

/// The findings of one file, capped at [`FINDINGS_PER_FILE_MAX`].
#[derive(Debug)]
pub(crate) struct Diagnostics {
    path: Box<str>,
    list: Vec<Diagnostic>,
    errors: usize,
    dropped: usize,
}

impl Diagnostics {
    pub(crate) fn new(path: &str) -> Self {
        Self {
            path: path.into(),
            list: Vec::new(),
            errors: 0,
            dropped: 0,
        }
    }

    /// Records a finding. Errors are counted even past the cap, so a
    /// document with a dropped error is still invalid.
    pub(crate) fn push(
        &mut self,
        code: Code,
        position: Option<Position>,
        rule_id: Option<&str>,
        key_path: &str,
        message: String,
    ) {
        let is_error = code.level() == Level::Error;
        if is_error {
            self.errors += 1;
        }
        if self.list.len() >= FINDINGS_PER_FILE_MAX {
            self.dropped += 1;
            if !is_error || self.errors > 1 {
                return;
            }
            // Displace only the last warning to keep the first rejection reason.
            self.list.pop();
        }
        self.list.push(Diagnostic {
            code,
            path: self.path.clone(),
            position,
            rule_id: rule_id.map(Into::into),
            key_path: key_path.into(),
            message: message.into(),
        });
    }

    /// Errors recorded so far, including dropped ones.
    pub(crate) const fn errors(&self) -> usize {
        self.errors
    }

    pub(crate) fn into_parts(self) -> (Vec<Diagnostic>, usize) {
        (self.list, self.dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_bounds_and_escapes() {
        assert_eq!(escape("ab", 64), "ab");
        assert_eq!(escape("it's", 64), "it's");
        assert_eq!(escape("a\u{1b}[31m\"\\", 64), "a\\u{1b}[31m\\\"\\\\");
        assert_eq!(
            escape(&"x".repeat(100), 64),
            format!("{}...", "x".repeat(64))
        );
        // Cut on a character boundary.
        assert_eq!(escape("\u{e9}\u{e9}", 3), "\\u{e9}...");
        assert_eq!(excerpt("a\nb"), "\"a\\nb\"");
    }

    #[test]
    fn findings_are_capped_but_errors_counted() {
        let mut diags = Diagnostics::new("x.rules.yaml");
        for _ in 0..FINDINGS_PER_FILE_MAX + 5 {
            diags.push(Code::R009, None, None, "", String::new());
        }
        assert_eq!(diags.errors(), FINDINGS_PER_FILE_MAX + 5);
        let (list, dropped) = diags.into_parts();
        assert_eq!(list.len(), FINDINGS_PER_FILE_MAX);
        assert_eq!(dropped, 5);
    }

    #[test]
    fn codes_are_named_by_level() {
        for code in Code::ALL {
            let expected = if code.as_str().starts_with('R') {
                Level::Error
            } else {
                Level::Warning
            };
            assert_eq!(code.level(), expected, "{code}");
        }
    }
}
