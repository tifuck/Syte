//! Regex validation (RULES.md 5.9): every pattern is built with the
//! shared matcher's byte `RegexSet` builder under the per-regex size
//! limit. A pattern the parser accepts builds alone within its compiled
//! size, which is what the shared matcher reserves for it.

use regex::bytes::{RegexSet, RegexSetBuilder};
use regex_syntax::hir::Look;

use crate::rules::diag::excerpt;
use crate::rules::limits::{Limit, REGEX_COMPILED_MAX_BYTES, REGEX_PATTERN_MAX_BYTES};
use crate::rules::model::RegexPattern;

/// A rejected regex: the message (quoting at most a short excerpt of the
/// pattern), and whether it failed on the compiled size limit.
#[derive(Debug)]
pub(crate) struct RegexError {
    pub(crate) message: String,
    pub(crate) too_big: bool,
}

fn error(message: String) -> RegexError {
    RegexError {
        message,
        too_big: false,
    }
}

/// The byte `RegexSet` of the shared matcher. `limit` bounds the forward
/// NFA and, separately, the reverse NFA built for the lazy DFA, which
/// stays configured with an empty cache. Each is checked while states are
/// added, so it can exceed the final NFA's memory several times over.
pub(crate) fn regex_set<I, S>(sources: I, limit: usize) -> Result<RegexSet, regex::Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    RegexSetBuilder::new(sources)
        .size_limit(limit)
        .dfa_size_limit(0)
        .build()
}

/// Validates a regex: length, syntax (look-around and backreferences are
/// syntax errors in this dialect) and compiled size.
///
/// The compiled size counted against the totals is the smallest
/// [`regex_set`] limit under which the pattern alone builds.
pub(crate) fn compile_regex(source: &str) -> Result<RegexPattern, RegexError> {
    if source.len() > REGEX_PATTERN_MAX_BYTES {
        return Err(error(format!(
            "regex of {} bytes, over the limit `{}` ({})",
            source.len(),
            Limit::RegexLength.name(),
            Limit::RegexLength.value()
        )));
    }
    let hir = regex_syntax::ParserBuilder::new()
        .utf8(false)
        .build()
        .parse(source)
        .map_err(|err| {
            let kind = match &err {
                regex_syntax::Error::Parse(err) => err.kind().to_string(),
                regex_syntax::Error::Translate(err) => err.kind().to_string(),
                _ => "invalid pattern".to_owned(),
            };
            error(format!("bad regex {}: {kind}", excerpt(source)))
        })?;
    let too_big = || RegexError {
        message: format!(
            "regex {} compiles to more than the limit `{}` ({})",
            excerpt(source),
            Limit::RegexCompiledSize.name(),
            Limit::RegexCompiledSize.value()
        ),
        too_big: true,
    };
    regex_set([source], REGEX_COMPILED_MAX_BYTES).map_err(|err| match err {
        regex::Error::CompiledTooBig(_) => too_big(),
        _ => error(format!("bad regex {}", excerpt(source))),
    })?;
    // Builder memory only grows, so success is monotonic in the limit.
    // Settle within 1/64 above the smallest one; a failed build stops as
    // soon as it passes its limit.
    let (mut low, mut high) = (0, REGEX_COMPILED_MAX_BYTES);
    while high - low > high >> 6 {
        let mid = low + (high - low) / 2;
        if regex_set([source], mid).is_ok() {
            high = mid;
        } else {
            low = mid + 1;
        }
    }
    Ok(RegexPattern {
        source: source.into(),
        end_anchored: hir.properties().look_set().contains(Look::End),
        compiled_bytes: high,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_dialect() {
        for source in [
            "a",
            "^/tmp/",
            r"(?i)base64\s+-d",
            r"(?-u:\xFF)",
            r"(?-u:.)",
            r"\p{Greek}",
            r"[A-Za-z0-9+/]{40,}={0,2}",
            r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+",
        ] {
            let regex = compile_regex(source).unwrap();
            assert!(regex.compiled_bytes() > 0, "{source}");
            assert!(
                regex.compiled_bytes() <= REGEX_COMPILED_MAX_BYTES,
                "{source}"
            );
        }
    }

    #[test]
    fn rejects_constructs_outside_the_dialect() {
        for source in [
            r"(?=a)",
            r"(?!a)",
            r"(?<=a)b",
            r"(?<!a)b",
            r"(a)\1",
            "(",
            "[z-a]",
            r"\",
            "a{2,1}",
            "(?P<x>a)(?P<x>b)",
        ] {
            let err = compile_regex(source).unwrap_err().message;
            assert!(err.starts_with("bad regex"), "{source}: {err}");
        }
    }

    #[test]
    fn end_anchors_follow_5_9() {
        for (source, anchored) in [
            ("a$", true),
            (r"a\z", true),
            ("a$|b", true),
            ("(?m)a$", false),
            ("^a", false),
            ("a", false),
            (r"a\b", false),
            (r"\$", false),
            ("[$]", false),
        ] {
            assert_eq!(
                compile_regex(source).unwrap().is_end_anchored(),
                anchored,
                "{source}"
            );
        }
    }

    #[test]
    fn length_limit() {
        let at = "a".repeat(REGEX_PATTERN_MAX_BYTES);
        assert!(compile_regex(&at).is_ok());
        let over = "a".repeat(REGEX_PATTERN_MAX_BYTES + 1);
        assert!(
            compile_regex(&over)
                .unwrap_err()
                .message
                .contains("Regex pattern length")
        );
    }

    #[test]
    fn compiled_size_limit() {
        // One Unicode word class fits; many repetitions do not.
        assert!(compile_regex(r"\w").is_ok());
        let err = compile_regex(r"\w{100}").unwrap_err();
        assert!(err.too_big);
        assert!(
            err.message.contains("Compiled size per regex"),
            "{}",
            err.message
        );
        // A huge automaton from a short pattern.
        assert!(compile_regex(r"(?:a{1000}){1000}").is_err());
    }

    #[test]
    fn agrees_with_the_shared_builder() {
        for source in [
            r"\w{30}",
            r"\w{40}",
            r"\w{60}",
            r"[a-z]{1000}",
            r"\d{500}",
            r"(?-u:\w){2000}",
        ] {
            let ours = compile_regex(source).is_ok();
            let theirs = regex_set([source], REGEX_COMPILED_MAX_BYTES).is_ok();
            assert_eq!(ours, theirs, "{source}");
        }
    }

    #[test]
    fn compiled_size_is_the_shared_builder_limit_within_a_64th() {
        // The final forward NFA is smaller than either builder peak here:
        // reverse Unicode classes, dropped empty states, an alternation.
        for source in [
            "a",
            r"\w",
            r"\p{Greek}",
            r"(?i)\w+@\w+",
            "[a-z]{1000}",
            r"(?-u:\w){2000}",
            r"^(?:bash|/bin/bash|/usr/bin/bash) /dev/shm/[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*\.sh$",
        ] {
            let bytes = compile_regex(source).unwrap().compiled_bytes();
            assert!(regex_set([source], bytes).is_ok(), "{source}");
            let below = bytes - (bytes >> 6) - 1;
            assert!(regex_set([source], below).is_err(), "{source}");
        }
    }
}
