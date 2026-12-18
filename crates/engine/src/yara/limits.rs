//! Every limit of YARA-X scanning (YARA.md section 5), in one place. The
//! scan limits are defaults a caller may change per scanner
//! ([`ScanLimits`](crate::yara::ScanLimits)).

use std::time::Duration;

/// Largest rule file, in bytes.
pub const RULE_FILE_MAX_BYTES: usize = 1 << 20;

/// Most rule files in one set.
pub const RULE_FILES_MAX: usize = 1024;

/// Largest total of all rule files of one set, in bytes.
pub const RULE_SOURCES_MAX_BYTES: usize = 16 << 20;

/// Most rules in one set, private rules included.
pub const RULES_MAX: usize = 16384;

/// Most patterns in one set, over all rules.
pub const PATTERNS_MAX: usize = 16384;

/// Largest compiled set, in bytes of its serialized form.
pub const COMPILED_MAX_BYTES: usize = 64 << 20;

/// Default largest scanned file, in bytes.
pub const SCAN_MAX_BYTES: u64 = 32 << 20;

/// Default time for one scan: hashing, reading and matching.
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(5);

/// Matches YARA-X keeps per pattern in one scan.
pub const MATCHES_PER_PATTERN_MAX: usize = 64;

/// Matched rules a verdict names; further matches are counted.
pub const HITS_MAX: usize = 16;

/// Metadata entries kept per matched rule; further entries are dropped.
pub const META_PER_RULE_MAX: usize = 16;

/// Most bytes of a metadata text kept, before escaping.
pub const META_TEXT_MAX_BYTES: usize = 128;

/// Longest namespace (a rule file name without `.yar`), in bytes.
pub const NAMESPACE_MAX_BYTES: usize = 64;

/// Findings kept for one set; further findings are counted.
pub const FINDINGS_MAX: usize = 100;

/// Most bytes of YARA-X's text a finding quotes, before escaping.
pub const MESSAGE_MAX_BYTES: usize = 256;

/// Bytes of a file read to select the target (YARA.md section 4).
pub const HEAD_BYTES: usize = 16;
