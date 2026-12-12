//! Findings: the codes of IOC-LISTS.md 7.2 and the diagnostics that carry
//! them.

use std::fmt;

use crate::ioc::limits::FINDINGS_PER_FILE_MAX;
use crate::rules::Level;
use crate::rules::Position;
use crate::rules::diag::escape;

/// Defines [`Code`] from one table of codes, levels and conditions, so the
/// enum, [`Code::ALL`], the names and the texts cannot drift. The condition
/// is the specification's text, word for word; a test compares the table
/// with IOC-LISTS.md 7.2.
macro_rules! codes {
    ($($variant:ident => $level:ident, $condition:literal,)+) => {
        /// A validation code of IOC-LISTS.md 7.2: `I0..` codes are errors,
        /// `I1..` codes warnings.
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

            /// The code, for example `I001`.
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
    I001 => Error, "file over the size limit, not UTF-8, has a BOM, a NUL, a lone CR or another control character",
    I002 => Error, "line longer than the limit",
    I003 => Error, "first line is not the magic line `#ioc-list <version>`",
    I004 => Error, "format version not supported (not `1`)",
    I005 => Error, "malformed header line, unknown or duplicate header key, or a header line after the header",
    I006 => Error, "required header key missing: `type`, `id`, `source` or `license`",
    I007 => Error, "bad header value: id syntax or length, `local-` id in a pack or another id in a local file, pack file not named `<id>.ioc.txt`, `source`, `description`, `date`, `severity`, `confidence`",
    I008 => Error, "unknown list type",
    I009 => Error, "list type reserved but not supported yet (`domain`)",
    I010 => Error, "bad licence: unsupported SPDX syntax, not on the ADR-0009 content allowlist in a pack, in-house pack list not `MIT OR Apache-2.0`",
    I011 => Error, "bad SHA-256 entry: not 64 hex digits",
    I012 => Error, "bad IP entry: address, prefix length, zone id, host bits set",
    I013 => Error, "bad label: too long, a character outside printable ASCII, or `#`",
    I014 => Error, "duplicate list id across the loaded sources",
    I015 => Error, "limit exceeded: entries or distinct labels per list, lists, entries or labels loaded in total",
    I101 => Warning, "symlink or unexpected file skipped (2.2)",
    I102 => Warning, "indicator listed twice in one list; the first entry is kept",
    I103 => Warning, "list without entries",
    I104 => Warning, "very broad network: IPv4 prefix under 8 or IPv6 prefix under 16",
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One finding about an IOC list file (IOC-LISTS.md 7.1).
///
/// Every text in it is bounded: the message quotes at most
/// [`EXCERPT_MAX_BYTES`](crate::ioc::limits::EXCERPT_MAX_BYTES) of the
/// offending text, escaped, so a diagnostic is safe to print and log. The
/// path is the caller's, as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    code: Code,
    path: Box<str>,
    position: Option<Position>,
    list_id: Option<Box<str>>,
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

    /// Where in the file. `None` for findings about the whole file (its
    /// size, a skipped file, a total over its limit).
    pub const fn position(&self) -> Option<Position> {
        self.position
    }

    /// The id of the list, when the header named a valid one.
    pub fn list_id(&self) -> Option<&str> {
        self.list_id.as_deref()
    }

    /// What is wrong, in a sentence.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl Diagnostic {
    /// A finding about a whole file, outside a parse.
    pub(crate) fn whole_file(
        code: Code,
        path: &str,
        list_id: Option<&str>,
        message: String,
    ) -> Self {
        Self {
            code,
            path: path.into(),
            position: None,
            list_id: list_id.map(Into::into),
            message: message.into(),
        }
    }
}

impl fmt::Display for Diagnostic {
    /// `<path>:<line>:<column>: <level> <code>: <message>`, followed by
    /// ` (list <id>)` when known.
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
        if let Some(id) = &self.list_id {
            write!(f, " (list {id})")?;
        }
        Ok(())
    }
}

/// The findings of one file, capped at [`FINDINGS_PER_FILE_MAX`].
#[derive(Debug)]
pub(crate) struct Diagnostics {
    path: Box<str>,
    list_id: Option<Box<str>>,
    list: Vec<Diagnostic>,
    errors: usize,
    dropped: usize,
}

impl Diagnostics {
    pub(crate) fn new(path: &str) -> Self {
        Self {
            path: path.into(),
            list_id: None,
            list: Vec::new(),
            errors: 0,
            dropped: 0,
        }
    }

    /// Names the list in this and every later finding.
    pub(crate) fn set_list_id(&mut self, id: &str) {
        self.list_id = Some(id.into());
    }

    /// Records a finding. Errors are counted even past the cap, so a file
    /// with a dropped error is still invalid.
    pub(crate) fn push(&mut self, code: Code, position: Option<Position>, message: String) {
        if code.level() == Level::Error {
            self.errors += 1;
        }
        if self.list.len() >= FINDINGS_PER_FILE_MAX {
            self.dropped += 1;
            return;
        }
        self.list.push(Diagnostic {
            code,
            path: self.path.clone(),
            position,
            list_id: self.list_id.clone(),
            message: message.into(),
        });
    }

    /// Records a finding at a line and column.
    pub(crate) fn at(&mut self, code: Code, line: usize, column: usize, message: String) {
        self.push(code, Some(Position::new(line, column)), message);
    }

    /// Errors recorded so far, including dropped ones.
    pub(crate) const fn errors(&self) -> usize {
        self.errors
    }

    pub(crate) fn into_parts(self) -> (Vec<Diagnostic>, usize, usize) {
        (self.list, self.errors, self.dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_are_capped_but_errors_counted() {
        let mut diags = Diagnostics::new("x.ioc.txt");
        for _ in 0..FINDINGS_PER_FILE_MAX + 5 {
            diags.push(Code::I011, None, String::new());
        }
        let (list, errors, dropped) = diags.into_parts();
        assert_eq!(errors, FINDINGS_PER_FILE_MAX + 5);
        assert_eq!(list.len(), FINDINGS_PER_FILE_MAX);
        assert_eq!(dropped, 5);
    }

    #[test]
    fn codes_are_named_by_level() {
        for code in Code::ALL {
            let expected = if code.as_str().starts_with("I0") {
                Level::Error
            } else {
                Level::Warning
            };
            assert_eq!(code.level(), expected, "{code}");
        }
    }

    #[test]
    fn display_names_the_list() {
        let mut diags = Diagnostics::new("a.ioc.txt");
        diags.set_list_id("local-x");
        diags.at(Code::I011, 3, 1, "bad".to_owned());
        let (list, _, _) = diags.into_parts();
        assert_eq!(
            list[0].to_string(),
            "a.ioc.txt:3:1: error I011: bad (list local-x)"
        );
    }
}
