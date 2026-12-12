//! Regex validation (RULES.md 5.9): every pattern is compiled with the
//! `regex` crate's byte API under the per-regex size limit, so a
//! pattern the parser accepts cannot fail when the evaluator compiles it.

use regex_automata::nfa::thompson;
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

/// Validates a regex: length, syntax (look-around and backreferences are
/// syntax errors in this dialect) and compiled size.
///
/// The compiled size counted against the totals is the memory of the
/// pattern's Thompson NFA, the quantity `RegexBuilder::size_limit` bounds.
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
    regex::bytes::RegexBuilder::new(source)
        .size_limit(REGEX_COMPILED_MAX_BYTES)
        .build()
        .map_err(|err| match err {
            regex::Error::CompiledTooBig(_) => too_big(),
            _ => error(format!("bad regex {}", excerpt(source))),
        })?;
    let nfa = thompson::Compiler::new()
        .configure(
            thompson::Config::new()
                .utf8(false)
                .nfa_size_limit(Some(REGEX_COMPILED_MAX_BYTES)),
        )
        .build_from_hir(&hir)
        .map_err(|_| too_big())?;
    Ok(RegexPattern {
        source: source.into(),
        end_anchored: hir.properties().look_set().contains(Look::End),
        compiled_bytes: nfa.memory_usage(),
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
    fn agrees_with_the_regex_crate() {
        for source in [
            r"\w{30}",
            r"\w{40}",
            r"\w{60}",
            r"[a-z]{1000}",
            r"\d{500}",
            r"(?-u:\w){2000}",
        ] {
            let ours = compile_regex(source).is_ok();
            let theirs = regex::bytes::RegexBuilder::new(source)
                .size_limit(REGEX_COMPILED_MAX_BYTES)
                .build()
                .is_ok();
            assert_eq!(ours, theirs, "{source}");
        }
    }
}
