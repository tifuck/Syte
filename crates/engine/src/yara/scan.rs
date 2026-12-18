//! Scanning one open file (YARA.md section 6): target selection, the
//! size and time limits, hashing, reading and matching, and the verdict.

use std::fmt;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{Duration, Instant};

use syte_common::Sha256;
use yara_x::{MetaValue as YaraMeta, ScanError, Scanner};

use crate::ioc::{FileHasher, FileIdentity, HashLimits, NotChecked, OpenError};
use crate::rules::diag::escape;
use crate::yara::compile::{YaraRules, guarded};
use crate::yara::limits::{
    HEAD_BYTES, HITS_MAX, MATCHES_PER_PATTERN_MAX, MESSAGE_MAX_BYTES, META_PER_RULE_MAX,
    META_TEXT_MAX_BYTES, SCAN_MAX_BYTES, SCAN_TIMEOUT,
};
use crate::yara::target::{ContentType, content_type};

/// The limits of one scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    /// Larger files are skipped ([`Skip::TooLarge`]).
    pub max_bytes: u64,
    /// Time for one scan, from its start: hashing, reading and matching.
    pub timeout: Duration,
}

impl Default for ScanLimits {
    /// [`SCAN_MAX_BYTES`] and [`SCAN_TIMEOUT`].
    fn default() -> Self {
        Self {
            max_bytes: SCAN_MAX_BYTES,
            timeout: SCAN_TIMEOUT,
        }
    }
}

/// A metadata value of a matched rule.
#[derive(Debug, Clone, PartialEq)]
pub enum MetaValue {
    /// An integer.
    Integer(i64),
    /// A float.
    Float(f64),
    /// A boolean.
    Bool(bool),
    /// A text: at most [`META_TEXT_MAX_BYTES`] of the rule's text (bytes
    /// that are not UTF-8 replaced), escaped to printable ASCII.
    Text(Box<str>),
}

/// A matched rule: namespace, name and metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleHit {
    namespace: Box<str>,
    rule: Box<str>,
    metadata: Vec<(Box<str>, MetaValue)>,
}

impl RuleHit {
    /// A hit without metadata (alert tests).
    #[cfg(test)]
    pub(crate) fn new(namespace: &str, rule: &str) -> Self {
        Self {
            namespace: namespace.into(),
            rule: rule.into(),
            metadata: Vec::new(),
        }
    }

    /// The rule's namespace: its file name without `.yar`.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The rule's name.
    pub fn rule(&self) -> &str {
        &self.rule
    }

    /// The rule's metadata in rule order, at most [`META_PER_RULE_MAX`]
    /// entries.
    pub fn metadata(&self) -> &[(Box<str>, MetaValue)] {
        &self.metadata
    }

    fn of(rule: &yara_x::Rule<'_, '_>) -> Self {
        let text = |s: &str| MetaValue::Text(escape(s, META_TEXT_MAX_BYTES).into());
        let metadata = rule
            .metadata()
            .take(META_PER_RULE_MAX)
            .map(|(key, value)| {
                let value = match value {
                    YaraMeta::Integer(n) => MetaValue::Integer(n),
                    YaraMeta::Float(n) => MetaValue::Float(n),
                    YaraMeta::Bool(b) => MetaValue::Bool(b),
                    YaraMeta::String(s) => text(s),
                    YaraMeta::Bytes(b) => text(&String::from_utf8_lossy(b)),
                };
                (key.into(), value)
            })
            .collect();
        Self {
            namespace: rule.namespace().into(),
            rule: rule.identifier().into(),
            metadata,
        }
    }
}

/// Why a file was not scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// The file is not a target (YARA.md section 4).
    NotTarget(ContentType),
    /// The file is larger than the size limit; nothing was read but the
    /// head.
    TooLarge {
        /// The file's size.
        size: u64,
        /// The limit.
        max: u64,
    },
}

/// The verdict on one file (YARA.md section 6). Only [`Clean`] says that
/// nothing matched.
///
/// [`Clean`]: YaraVerdict::Clean
#[derive(Debug, Clone, PartialEq)]
pub enum YaraVerdict {
    /// Rules matched.
    Matched {
        /// The digest of the scanned bytes.
        digest: Sha256,
        /// The file's identity while it was read.
        identity: FileIdentity,
        /// The generation of the rule set.
        generation: u64,
        /// The matched rules, at most [`HITS_MAX`], private rules never.
        hits: Vec<RuleHit>,
        /// Further matched rules, counted.
        more: usize,
    },
    /// No rule matched.
    Clean {
        /// The digest of the scanned bytes.
        digest: Sha256,
        /// The file's identity while it was read.
        identity: FileIdentity,
        /// The generation of the rule set.
        generation: u64,
    },
    /// The time limit passed while hashing, reading or matching.
    TimedOut {
        /// The digest, if hashing finished.
        digest: Option<Sha256>,
        /// The generation of the rule set.
        generation: u64,
    },
    /// The file was not scanned: not a target, or too large.
    Skipped(Skip),
    /// The file changed while it was read, is not a regular file, or an
    /// I/O error.
    NotChecked(NotChecked),
    /// YARA-X returned an error other than a timeout, or panicked: a
    /// short, escaped message.
    Failed(Box<str>),
}

impl fmt::Display for YaraVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Matched { hits, more, .. } => {
                write!(f, "matched {} rules", hits.len() + more)
            }
            Self::Clean { .. } => f.write_str("clean"),
            Self::TimedOut { .. } => f.write_str("timed out"),
            Self::Skipped(Skip::NotTarget(kind)) => write!(f, "skipped: not a target ({kind:?})"),
            Self::Skipped(Skip::TooLarge { size, max }) => {
                write!(f, "skipped: too large ({size} bytes, limit {max})")
            }
            Self::NotChecked(reason) => write!(f, "not checked: {reason}"),
            Self::Failed(message) => write!(f, "failed: {message}"),
        }
    }
}

/// Scans files with one rule set. One per worker thread: it holds the
/// YARA-X scanner, a [`FileHasher`] and the read buffer, reused between
/// scans.
pub struct YaraScanner<'r> {
    rules: &'r YaraRules,
    scanner: Scanner<'r>,
    hasher: FileHasher,
    buf: Vec<u8>,
    limits: ScanLimits,
}

impl fmt::Debug for YaraScanner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YaraScanner")
            .field("rules", self.rules)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl<'r> YaraScanner<'r> {
    /// A scanner of `rules` within `limits`. `None` if YARA-X panicked
    /// while setting up its scan context.
    pub fn new(rules: &'r YaraRules, limits: ScanLimits) -> Option<Self> {
        let scanner = guarded(|| {
            let mut scanner = Scanner::new(rules.rules());
            scanner
                .max_matches_per_pattern(MATCHES_PER_PATTERN_MAX)
                .fast_scan(true);
            scanner
        })?;
        Some(Self {
            rules,
            scanner,
            hasher: FileHasher::new(),
            buf: Vec::new(),
            limits,
        })
    }

    /// Scans `file`, opened by [`open_regular`](crate::ioc::open_regular)
    /// or from fanotify; `path` is its name, used only to select the
    /// target. The clock starts now.
    pub fn scan(&mut self, path: &Path, file: &File) -> YaraVerdict {
        self.scan_with(path, file, Instant::now(), |_| {}, Instant::now)
    }

    /// [`scan`](Self::scan) from `start`, with a hook called after each
    /// hashed chunk (tests change the file there) and the clock `now` for
    /// the time left after hashing (tests move it).
    pub(crate) fn scan_with(
        &mut self,
        path: &Path,
        file: &File,
        start: Instant,
        after_chunk: impl FnMut(u64),
        now: impl Fn() -> Instant,
    ) -> YaraVerdict {
        let generation = self.rules.generation();
        // An unrepresentable deadline is one already passed.
        let deadline = start.checked_add(self.limits.timeout).unwrap_or(start);
        let identity = match FileIdentity::of(file) {
            Ok(identity) => identity,
            Err(OpenError::NotRegular(kind)) => {
                return YaraVerdict::NotChecked(NotChecked::NotRegular(kind));
            }
            Err(OpenError::Io(err)) => return YaraVerdict::NotChecked(NotChecked::Io(err.kind())),
        };
        let mut head = [0u8; HEAD_BYTES];
        let read = match read_head(file, identity.size(), &mut head) {
            Ok(read) => read,
            Err(err) => return YaraVerdict::NotChecked(NotChecked::Io(err.kind())),
        };
        let kind = content_type(path, &head[..read]);
        if !kind.is_target() {
            return YaraVerdict::Skipped(Skip::NotTarget(kind));
        }
        let max = self.limits.max_bytes;
        if identity.size() > max {
            return YaraVerdict::Skipped(Skip::TooLarge {
                size: identity.size(),
                max,
            });
        }
        let limits = HashLimits {
            max_bytes: max,
            deadline: Some(deadline),
        };
        // The scanned bytes are the hashed chunks, kept as they are read:
        // one read, and the digest is exactly that of the scanned bytes.
        self.buf.clear();
        self.buf
            .reserve_exact(usize::try_from(identity.size()).unwrap_or(0));
        let buf = &mut self.buf;
        let sink = |chunk: &[u8]| buf.extend_from_slice(chunk);
        let hashed = match self.hasher.hash_into(file, &limits, sink, after_chunk) {
            Ok(hashed) => hashed,
            Err(NotChecked::BudgetExceeded { .. }) => {
                return YaraVerdict::TimedOut {
                    digest: None,
                    generation,
                };
            }
            Err(other) => return YaraVerdict::NotChecked(other),
        };
        let digest = hashed.digest;
        let timed_out = YaraVerdict::TimedOut {
            digest: Some(digest),
            generation,
        };
        let left = deadline.saturating_duration_since(now());
        if left.is_zero() {
            return timed_out;
        }
        self.scanner.set_timeout(left);
        let (scanner, data) = (&mut self.scanner, &self.buf);
        let outcome = guarded(|| {
            scanner.scan(data).map(|results| {
                let mut hits = Vec::new();
                let mut more = 0;
                for rule in results.matching_rules() {
                    if hits.len() < HITS_MAX {
                        hits.push(RuleHit::of(&rule));
                    } else {
                        more += 1;
                    }
                }
                (hits, more)
            })
        });
        match outcome {
            // A clean match that ended past the deadline (YARA-X checks
            // its timeout once per second) is not clean.
            Some(Ok((hits, _))) if hits.is_empty() && now() >= deadline => timed_out,
            Some(Ok((hits, _))) if hits.is_empty() => YaraVerdict::Clean {
                digest,
                identity: hashed.identity,
                generation,
            },
            Some(Ok((hits, more))) => YaraVerdict::Matched {
                digest,
                identity: hashed.identity,
                generation,
                hits,
                more,
            },
            Some(Err(ScanError::Timeout)) => timed_out,
            Some(Err(err)) => {
                YaraVerdict::Failed(escape(&err.to_string(), MESSAGE_MAX_BYTES).into())
            }
            None => YaraVerdict::Failed("YARA-X panicked while scanning".into()),
        }
    }
}

fn read_head(file: &File, size: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    let n = usize::try_from(size).unwrap_or(usize::MAX).min(buf.len());
    file.read_exact_at(&mut buf[..n], 0)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::PathBuf;

    use sha2::Digest;

    use super::*;
    use crate::yara::{RuleSource, compile};

    /// A temp file removed on drop.
    struct Temp(PathBuf);

    impl Temp {
        fn new(name: &str, content: &[u8]) -> Self {
            let path =
                std::env::temp_dir().join(format!("syte-yara-unit-{}-{name}", std::process::id()));
            std::fs::write(&path, content).unwrap();
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn rules() -> YaraRules {
        let text = b"rule echo { strings: $x = \"echo\" condition: $x }";
        compile(&[RuleSource {
            name: "t.yar",
            bytes: text,
        }])
        .unwrap()
    }

    /// A script of three 4096-byte chunks, `echo` only in the last.
    fn three_chunks() -> Vec<u8> {
        let mut content = b"#!/bin/sh\n".to_vec();
        content.resize(3 * 4096 - 5, b'#');
        content.extend_from_slice(b"echo\n");
        content
    }

    fn chunked(rules: &YaraRules, limits: ScanLimits) -> YaraScanner<'_> {
        let mut scanner = YaraScanner::new(rules, limits).unwrap();
        scanner.hasher = FileHasher::with_chunk(4096);
        scanner
    }

    #[test]
    fn short_header_reads_distinguish_scripts_from_io_errors() {
        let rules = rules();
        let mut scanner = chunked(&rules, ScanLimits::default());
        let temp = Temp::new("short", b"#!\necho\n");
        let file = File::open(&temp.0).unwrap();
        assert!(matches!(
            scanner.scan(&temp.0, &file),
            YaraVerdict::Matched { .. }
        ));
        let write_only = OpenOptions::new().write(true).open(&temp.0).unwrap();
        assert!(matches!(
            scanner.scan(&temp.0, &write_only),
            YaraVerdict::NotChecked(NotChecked::Io(_))
        ));
    }

    #[test]
    fn a_change_while_hashing_is_not_scanned() {
        let rules = rules();
        let mut scanner = chunked(&rules, ScanLimits::default());
        let temp = Temp::new("change.sh", &three_chunks());
        let file = File::open(&temp.0).unwrap();
        let mut appender = OpenOptions::new().append(true).open(&temp.0).unwrap();
        let grow = |done: u64| {
            if done == 4096 {
                appender.write_all(b"more\n").unwrap();
            }
        };
        let verdict = scanner.scan_with(&temp.0, &file, Instant::now(), grow, Instant::now);
        assert_eq!(verdict, YaraVerdict::NotChecked(NotChecked::Changed));
    }

    #[test]
    fn the_scanned_bytes_are_the_hashed_chunks() {
        let rules = rules();
        let mut scanner = chunked(&rules, ScanLimits::default());
        let content = three_chunks();
        let temp = Temp::new("chunks.sh", &content);
        let file = File::open(&temp.0).unwrap();
        let verdict = scanner.scan_with(&temp.0, &file, Instant::now(), |_| {}, Instant::now);
        let YaraVerdict::Matched { digest, .. } = verdict else {
            panic!("{verdict:?}");
        };
        let expected = Sha256::from_bytes(sha2::Sha256::digest(&content).into());
        assert_eq!(digest, expected);
        assert_eq!(scanner.buf, content);
    }

    #[test]
    fn a_clean_match_past_the_deadline_is_a_timeout() {
        let rules = rules();
        let limits = ScanLimits::default();
        let mut scanner = chunked(&rules, limits);
        let start = Instant::now();
        // The clock: real for the time left, past the deadline after.
        let calls = std::cell::Cell::new(0);
        let clock = || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Instant::now()
            } else {
                start + limits.timeout
            }
        };
        let temp = Temp::new("late.sh", b"#!/bin/sh\nls\n");
        let file = File::open(&temp.0).unwrap();
        let verdict = scanner.scan_with(&temp.0, &file, start, |_| {}, clock);
        assert!(
            matches!(
                verdict,
                YaraVerdict::TimedOut {
                    digest: Some(_),
                    ..
                }
            ),
            "{verdict:?}"
        );
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn the_head_is_read_as_far_as_the_file_goes() {
        let temp = Temp::new("head", b"#!");
        let file = File::open(&temp.0).unwrap();
        let mut head = [0u8; HEAD_BYTES];
        assert_eq!(
            read_head(&file, file.metadata().unwrap().len(), &mut head).unwrap(),
            2
        );
        assert_eq!(&head[..2], b"#!");
        assert_eq!(
            read_head(&file, 3, &mut head).unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        let long = Temp::new("head-long", &[7u8; 40]);
        let file = File::open(&long.0).unwrap();
        assert_eq!(
            read_head(&file, file.metadata().unwrap().len(), &mut head).unwrap(),
            HEAD_BYTES
        );
        assert_eq!(head, [7u8; HEAD_BYTES]);
    }
}
