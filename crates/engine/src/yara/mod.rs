//! YARA-X scanning (YARA.md, P3.3.2): rule files compiled into one
//! bounded rule set, and bounded scans of open files with it.
//!
//! Rule files and scanned files are hostile input (THREAT-MODEL.md).
//! [`compile`] checks the files' counts, sizes and names before it parses
//! anything, compiles them with the content format 1 restrictions
//! (YARA.md 2.1) and checks the rule count, pattern count and compiled
//! size after; any finding refuses the whole set ([`YaraError`]). A
//! panic inside YARA-X never reaches the caller.
//!
//! [`YaraScanner`] scans one open file (YARA.md section 6): one per
//! worker thread, borrowing the shared [`YaraRules`]. It selects the
//! target by content type and size, hashes the file with
//! [`FileHasher`](crate::ioc::FileHasher), reads it by descriptor and
//! matches it within [`ScanLimits`]; a [`YaraVerdict`] names the matched
//! rules. No threads, events, alerts or caching: the caller (P3.3.3,
//! P3.3.5, P3.3.8) does those.
//!
//! ```
//! use syte_engine::yara::{RuleSource, compile};
//!
//! let rule = b"rule demo { strings: $a = \"demo\" condition: $a }";
//! let rules = compile(&[RuleSource { name: "demo.yar", bytes: rule }]).unwrap();
//! assert_eq!(rules.rule_count(), 1);
//!
//! let broken = b"rule demo {\n  condition: nothing\n}";
//! let error = compile(&[RuleSource { name: "demo.yar", bytes: broken }]).unwrap_err();
//! let first = &error.diagnostics()[0];
//! assert_eq!((first.file(), first.position().unwrap().line()), (Some("demo.yar"), 2));
//! ```

mod compile;
mod diag;
pub mod limits;
mod scan;
mod target;

pub use compile::{RuleSource, YaraRules, compile};
pub use diag::{Code, Diagnostic, YaraError};
pub use scan::{MetaValue, RuleHit, ScanLimits, Skip, YaraScanner, YaraVerdict};
pub use target::{ContentType, content_type};
