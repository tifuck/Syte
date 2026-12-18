//! Findings: the codes of YARA.md 2.2 and the diagnostics that carry
//! them.

use std::fmt;

use crate::rules::Position;
use crate::rules::diag::escape;
use crate::yara::limits::FINDINGS_MAX;

/// Defines [`Code`] from one table of codes and conditions, so the enum,
/// [`Code::ALL`], the names and the texts cannot drift. The condition is
/// the specification's text, word for word; a test compares the table
/// with YARA.md 2.2.
macro_rules! codes {
    ($($variant:ident => $condition:literal,)+) => {
        /// A finding code of YARA.md 2.2. Every code is an error: any
        /// finding refuses the rule set.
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

            /// The code, for example `Y001`.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Code::$variant => stringify!($variant),)+
                }
            }

            /// The condition the code reports, as the specification words
            /// it.
            pub const fn condition(self) -> &'static str {
                match self {
                    $(Code::$variant => $condition,)+
                }
            }
        }
    };
}

codes! {
    Y001 => "rule file over the size limit",
    Y002 => "more rule files than the limit",
    Y003 => "rule files over the total size limit",
    Y004 => "file name is not `<namespace>.yar` with a valid namespace",
    Y005 => "namespace given twice",
    Y006 => "YARA-X compile error (its code, title and label in the message)",
    Y007 => "more rules than the limit",
    Y008 => "more patterns than the limit",
    Y009 => "compiled rule set over the size limit",
    Y010 => "internal error: YARA-X panicked or could not serialize the set",
    Y011 => "alert rule id `yara:<namespace>:<rule>` over the name length limit",
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One finding about a rule set (YARA.md 2.2). The message is escaped
/// to printable ASCII and bounded, so a diagnostic is safe to print and
/// log. The file name is the caller's, as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    code: Code,
    file: Option<Box<str>>,
    position: Option<Position>,
    message: Box<str>,
}

impl Diagnostic {
    /// The finding code.
    pub const fn code(&self) -> Code {
        self.code
    }

    /// The rule file the finding is about; `None` for the whole set.
    pub fn file(&self) -> Option<&str> {
        self.file.as_deref()
    }

    /// Where in the file, when YARA-X gives a place.
    pub const fn position(&self) -> Option<Position> {
        self.position
    }

    /// What is wrong, in a sentence.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Diagnostic {
    /// `<file>:<line>:<column>: error <code>: <message>`, without the
    /// parts the finding does not have.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.file {
            f.write_str(&escape(file, usize::MAX))?;
            if let Some(position) = self.position {
                write!(f, ":{position}")?;
            }
            f.write_str(": ")?;
        }
        write!(f, "error {}: {}", self.code, self.message)
    }
}

/// The findings of one set, capped at [`FINDINGS_MAX`].
#[derive(Debug, Default)]
pub(crate) struct Diagnostics {
    list: Vec<Diagnostic>,
    errors: usize,
}

impl Diagnostics {
    /// Records a finding. Findings past the cap are counted, not kept.
    pub(crate) fn push(
        &mut self,
        code: Code,
        file: Option<&str>,
        position: Option<Position>,
        message: String,
    ) {
        self.errors += 1;
        if self.list.len() < FINDINGS_MAX {
            self.list.push(Diagnostic {
                code,
                file: file.map(Into::into),
                position,
                message: message.into(),
            });
        }
    }

    /// Counts `n` findings that were never recorded (past the cap).
    pub(crate) const fn count_dropped(&mut self, n: usize) {
        self.errors += n;
    }

    /// Whether any finding was recorded.
    pub(crate) const fn is_empty(&self) -> bool {
        self.errors == 0
    }
}

/// Why a rule set was refused: every finding, never part of a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraError {
    diagnostics: Vec<Diagnostic>,
    dropped: usize,
}

impl YaraError {
    pub(crate) fn new(diags: Diagnostics) -> Self {
        let dropped = diags.errors - diags.list.len();
        Self {
            diagnostics: diags.list,
            dropped,
        }
    }

    /// The findings, at most [`FINDINGS_MAX`], in the order found. Never
    /// empty.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Findings past the cap, counted but not kept.
    pub const fn dropped_findings(&self) -> usize {
        self.dropped
    }
}

impl fmt::Display for YaraError {
    /// The first finding, and how many more there are.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("YARA rules refused")?;
        if let Some(first) = self.diagnostics.first() {
            write!(f, ": {first}")?;
        }
        let more = self.diagnostics.len().saturating_sub(1) + self.dropped;
        if more > 0 {
            write!(f, " (and {more} more)")?;
        }
        Ok(())
    }
}

impl std::error::Error for YaraError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_are_capped_but_counted() {
        let mut diags = Diagnostics::default();
        assert!(diags.is_empty());
        for _ in 0..FINDINGS_MAX + 5 {
            diags.push(Code::Y006, Some("a.yar"), None, String::new());
        }
        assert!(!diags.is_empty());
        let error = YaraError::new(diags);
        assert_eq!(error.diagnostics().len(), FINDINGS_MAX);
        assert_eq!(error.dropped_findings(), 5);
        assert!(error.to_string().ends_with(" (and 104 more)"), "{error}");
    }

    #[test]
    fn display_names_file_position_and_code() {
        let mut diags = Diagnostics::default();
        diags.push(
            Code::Y006,
            Some("a.yar"),
            Some(Position::new(3, 7)),
            "E001 syntax error".to_owned(),
        );
        diags.push(Code::Y001, Some("b\n.yar"), None, "big".to_owned());
        diags.push(Code::Y002, None, None, "many".to_owned());
        let error = YaraError::new(diags);
        let shown: Vec<String> = error.diagnostics().iter().map(|d| d.to_string()).collect();
        assert_eq!(
            shown,
            [
                "a.yar:3:7: error Y006: E001 syntax error",
                "b\\n.yar: error Y001: big",
                "error Y002: many",
            ]
        );
        assert_eq!(
            error.to_string(),
            "YARA rules refused: a.yar:3:7: error Y006: E001 syntax error (and 2 more)"
        );
        let mut one = Diagnostics::default();
        one.push(Code::Y010, None, None, "x".to_owned());
        assert_eq!(
            YaraError::new(one).to_string(),
            "YARA rules refused: error Y010: x"
        );
    }
}
