//! Findings: the codes of PACKS.md 7.3 and the diagnostics that carry
//! them.

use std::fmt;

use crate::pack::limits::{EXCERPT_MAX_BYTES, FINDINGS_MAX};
use crate::rules::Position;
use crate::rules::diag::escape;

/// Defines [`Code`] from one table of codes and conditions, so the enum,
/// [`Code::ALL`], the names and the texts cannot drift. The condition is
/// the specification's text, word for word; a test compares the table
/// with PACKS.md 7.3.
macro_rules! codes {
    ($($variant:ident => $condition:literal,)+) => {
        /// A validation code of PACKS.md 7.3. Every code is an error: any
        /// finding refuses the pack.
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

            /// The code, for example `P001`.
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
    P001 => "manifest missing, over the size limit, a byte that is not printable ASCII or LF, or a line over the length limit",
    P002 => "first line is not the magic line `#pack-manifest <version>`",
    P003 => "manifest format version not supported (not `1`)",
    P004 => "malformed header line, unknown or duplicate header key, or a header line after the header",
    P005 => "required header key missing: `pack`, `version`, `min_agent` or `created`",
    P006 => "bad header value: `pack`, `channel`, `version`, `min_agent`, `created` or a content format version",
    P007 => "content format version missing for a kind the inventory lists, or given for a kind it does not list",
    P008 => "content format version not supported by this agent",
    P009 => "`min_agent` is newer than this agent",
    P010 => "malformed inventory line: digest, size or separators; no inventory line",
    P011 => "bad inventory path: form, character, length, kind directory, depth or suffix",
    P012 => "path listed twice in the inventory",
    P013 => "inventory not sorted by path in byte order",
    P014 => "file in the inventory missing from the pack",
    P015 => "entry in the pack that the inventory does not list and that is not a documentation file, an entry that is not a regular file, or an entry given twice",
    P016 => "file size differs from the inventory",
    P017 => "file SHA-256 differs from the inventory",
    P018 => "limit exceeded: files in the inventory, content file size, pack size",
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One finding about a pack (PACKS.md 7.2).
///
/// Every text in it is bounded: the message quotes at most
/// [`EXCERPT_MAX_BYTES`] of the offending text, escaped, so a diagnostic
/// is safe to print and log. The path is the caller's, as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    code: Code,
    path: Box<str>,
    position: Option<Position>,
    message: Box<str>,
}

impl Diagnostic {
    /// The validation code.
    pub const fn code(&self) -> Code {
        self.code
    }

    /// The path the finding is about: the manifest, or for P015 the
    /// entry.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Where in the manifest. `None` for findings about an entry or the
    /// whole manifest.
    pub const fn position(&self) -> Option<Position> {
        self.position
    }

    /// What is wrong, in a sentence.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Diagnostic {
    /// `<path>:<line>:<column>: error <code>: <message>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&escape(&self.path, usize::MAX))?;
        if let Some(position) = self.position {
            write!(f, ":{position}")?;
        }
        write!(f, ": error {}: {}", self.code, self.message)
    }
}

/// A short, escaped, quoted excerpt of an offending text for a message.
pub(crate) fn excerpt(text: &str) -> String {
    format!("\"{}\"", escape(text, EXCERPT_MAX_BYTES))
}

/// The findings of one pack, capped at [`FINDINGS_MAX`].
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
        path: &str,
        position: Option<Position>,
        message: String,
    ) {
        self.errors += 1;
        if self.list.len() < FINDINGS_MAX {
            self.list.push(Diagnostic {
                code,
                path: path.into(),
                position,
                message: message.into(),
            });
        }
    }

    /// Findings recorded so far, including dropped ones.
    pub(crate) const fn errors(&self) -> usize {
        self.errors
    }

    /// The kept findings and the number dropped past the cap.
    pub(crate) fn into_parts(self) -> (Vec<Diagnostic>, usize) {
        let dropped = self.errors - self.list.len();
        (self.list, dropped)
    }
}

/// Why a pack was refused: every finding, never part of a pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackError {
    diagnostics: Vec<Diagnostic>,
    dropped: usize,
}

impl PackError {
    pub(crate) fn new(diags: Diagnostics) -> Self {
        let (diagnostics, dropped) = diags.into_parts();
        Self {
            diagnostics,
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

impl fmt::Display for PackError {
    /// The first finding, and how many more there are.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("pack refused")?;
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

impl std::error::Error for PackError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_are_capped_but_counted() {
        let mut diags = Diagnostics::default();
        for _ in 0..FINDINGS_MAX + 5 {
            diags.push(Code::P010, "pack.manifest", None, String::new());
        }
        assert_eq!(diags.errors(), FINDINGS_MAX + 5);
        let error = PackError::new(diags);
        assert_eq!(error.diagnostics().len(), FINDINGS_MAX);
        assert_eq!(error.dropped_findings(), 5);
        assert!(error.to_string().ends_with(" (and 104 more)"), "{error}");
    }

    #[test]
    fn display_names_path_position_and_code() {
        let mut diags = Diagnostics::default();
        diags.push(
            Code::P017,
            "pack.manifest",
            Some(Position::new(9, 1)),
            "bad".to_owned(),
        );
        diags.push(Code::P015, "x\n", None, "extra".to_owned());
        let error = PackError::new(diags);
        assert_eq!(
            error.diagnostics()[0].to_string(),
            "pack.manifest:9:1: error P017: bad"
        );
        assert_eq!(
            error.diagnostics()[1].to_string(),
            "x\\n: error P015: extra"
        );
        assert_eq!(
            error.to_string(),
            "pack refused: pack.manifest:9:1: error P017: bad (and 1 more)"
        );
        assert_eq!(
            excerpt(&"a".repeat(70)),
            format!("\"{}...\"", "a".repeat(64))
        );

        let mut one = Diagnostics::default();
        one.push(Code::P014, "pack.manifest", None, "gone".to_owned());
        assert_eq!(
            PackError::new(one).to_string(),
            "pack refused: pack.manifest: error P014: gone"
        );
    }
}
