//! The glob dialect of RULES.md 5.5 and the `~` rule of 5.6: validation
//! into tokens. Compiling tokens into matchers is the evaluator's job
//! (P3.1.3).

use crate::rules::diag::{Code, excerpt};
use crate::rules::fields::ValueClass;
use crate::rules::model::{Glob, GlobToken};

/// A glob that is not in the dialect: the code (R023 or R024) and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GlobError {
    pub(crate) code: Code,
    pub(crate) message: String,
}

fn bad(message: &str, glob: &str) -> GlobError {
    GlobError {
        code: Code::R023,
        message: format!("{message} in glob {}", excerpt(glob)),
    }
}

/// Splits a `path` pattern into its home part (5.6): `~` alone or `~/...`
/// is a home pattern and returns the rest; `~user...` is R024; anything
/// else is not a home pattern.
pub(crate) fn split_home(pattern: &str) -> Result<Option<&str>, GlobError> {
    match pattern.strip_prefix('~') {
        None => Ok(None),
        Some(rest) if rest.is_empty() || rest.starts_with('/') => Ok(Some(rest)),
        Some(_) => Err(GlobError {
            code: Code::R024,
            message: format!(
                "`~user` is not supported in a path pattern: {}; write `~` or `~/...`",
                excerpt(pattern)
            ),
        }),
    }
}

/// Parses a glob for a field of `class` (`text`, `path` or `args`).
pub(crate) fn parse_glob(source: &str, class: ValueClass) -> Result<Glob, GlobError> {
    let is_path = class == ValueClass::Path;
    let (home, body) = if is_path {
        match split_home(source)? {
            Some(rest) => (true, rest),
            None if source.starts_with('/') => (false, source),
            None => return Err(bad("a `path` glob must start with `/` or `~`", source)),
        }
    } else {
        (false, source)
    };
    let bytes = body.as_bytes();
    let mut tokens = Vec::new();
    let mut literal = Vec::new();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let token = match b {
            b'*' if bytes.get(i + 1) == Some(&b'*') => {
                if !is_path {
                    return Err(bad("`**` is only valid in `path` globs", source));
                }
                // `**` must be a whole component: after `/` (already in the
                // literal) and before `/` or the end.
                if literal.last() != Some(&b'/') || bytes.get(i + 2).is_some_and(|&n| n != b'/') {
                    return Err(bad(
                        "`**` must be a whole path component (`/**/` or a final `/**`)",
                        source,
                    ));
                }
                literal.pop();
                i += 2;
                if bytes.get(i).is_some() {
                    // Consume the `/` after `**`: `/**/` is one token.
                    i += 1;
                    GlobToken::AnyDirs
                } else {
                    GlobToken::AnyBelow
                }
            }
            b'*' => {
                i += 1;
                GlobToken::Star
            }
            b'?' => {
                i += 1;
                GlobToken::Question
            }
            b'[' => {
                let (set, next) = parse_set(bytes, i + 1, source)?;
                i = next;
                set
            }
            b'{' | b'}' => {
                return Err(bad(
                    "`{` and `}` are not allowed (no brace alternation; use a list)",
                    source,
                ));
            }
            b'\\' => {
                match bytes.get(i + 1) {
                    Some(&c @ (b'*' | b'?' | b'[' | b']' | b'\\')) => literal.push(c),
                    _ => {
                        return Err(bad(
                            "only `\\*`, `\\?`, `\\[`, `\\]` and `\\\\` are escapes",
                            source,
                        ));
                    }
                }
                i += 2;
                continue;
            }
            _ => {
                literal.push(b);
                i += 1;
                continue;
            }
        };
        if !literal.is_empty() {
            tokens.push(GlobToken::Literal(
                std::mem::take(&mut literal).into_boxed_slice(),
            ));
        }
        tokens.push(token);
    }
    if !literal.is_empty() {
        tokens.push(GlobToken::Literal(literal.into_boxed_slice()));
    }
    Ok(Glob {
        source: source.into(),
        home,
        tokens,
    })
}

/// Parses a set starting after its `[`; returns the token and the index
/// after its `]`.
fn parse_set(bytes: &[u8], start: usize, source: &str) -> Result<(GlobToken, usize), GlobError> {
    let mut i = start;
    let negated = bytes.get(i) == Some(&b'!');
    if negated {
        i += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let Some(&b) = bytes.get(i) else {
            return Err(bad("unterminated set `[`", source));
        };
        if b == b']' && !first {
            i += 1;
            break;
        }
        first = false;
        let (lo, next) = set_char(bytes, i, source)?;
        i = next;
        if bytes.get(i) == Some(&b'-') && bytes.get(i + 1).is_some_and(|&n| n != b']') {
            let (hi, next) = set_char(bytes, i + 1, source)?;
            if hi < lo {
                return Err(bad("set range with its ends reversed", source));
            }
            ranges.push((lo, hi));
            i = next;
        } else {
            ranges.push((lo, lo));
        }
    }
    Ok((
        GlobToken::Set {
            negated,
            ranges: ranges.into_boxed_slice(),
        },
        i,
    ))
}

/// One character of a set: ASCII, not `/`, `{` or `}`, escapes as outside.
fn set_char(bytes: &[u8], i: usize, source: &str) -> Result<(u8, usize), GlobError> {
    match bytes.get(i) {
        Some(b'\\') => match bytes.get(i + 1) {
            Some(&c @ (b'*' | b'?' | b'[' | b']' | b'\\')) => Ok((c, i + 2)),
            _ => Err(bad(
                "only `\\*`, `\\?`, `\\[`, `\\]` and `\\\\` are escapes",
                source,
            )),
        },
        Some(b'/') => Err(bad("`/` in a set never matches", source)),
        Some(b'{' | b'}') => Err(bad(
            "`{` and `}` are not allowed (no brace alternation; use a list)",
            source,
        )),
        Some(&c) if c.is_ascii() => Ok((c, i + 1)),
        Some(_) => Err(bad("sets hold ASCII characters only", source)),
        None => Err(bad("unterminated set `[`", source)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: ValueClass = ValueClass::Text(256);

    fn lit(s: &str) -> GlobToken {
        GlobToken::Literal(s.as_bytes().into())
    }

    #[test]
    fn accepts_the_dialect() {
        let glob = parse_glob("/tmp/**", ValueClass::Path).unwrap();
        assert_eq!(glob.tokens(), [lit("/tmp"), GlobToken::AnyBelow]);
        assert!(glob.ends_with_any_below());
        let glob = parse_glob("/home/**/.ssh/*", ValueClass::Path).unwrap();
        assert_eq!(
            glob.tokens(),
            [
                lit("/home"),
                GlobToken::AnyDirs,
                lit(".ssh/"),
                GlobToken::Star
            ]
        );
        let glob = parse_glob("~/.ssh/authorized_keys*", ValueClass::Path).unwrap();
        assert!(glob.is_home());
        assert_eq!(
            glob.tokens(),
            [lit("/.ssh/authorized_keys"), GlobToken::Star]
        );
        assert!(
            parse_glob("~", ValueClass::Path)
                .unwrap()
                .tokens()
                .is_empty()
        );
        let glob = parse_glob("a?[!b-d]\\*\\?\\[\\]\\\\]", TEXT).unwrap();
        assert_eq!(
            glob.tokens(),
            [
                lit("a"),
                GlobToken::Question,
                GlobToken::Set {
                    negated: true,
                    ranges: [(b'b', b'd')].into()
                },
                lit("*?[]\\]"),
            ]
        );
        let glob = parse_glob("[]a-]", TEXT).unwrap();
        assert_eq!(
            glob.tokens(),
            [GlobToken::Set {
                negated: false,
                ranges: [(b']', b']'), (b'a', b'a'), (b'-', b'-')].into()
            }]
        );
        // Escapes inside a set, and a range of one byte.
        assert_eq!(
            parse_glob("[\\*\\]\\\\a-ax]", TEXT).unwrap().tokens(),
            [GlobToken::Set {
                negated: false,
                ranges: [
                    (b'*', b'*'),
                    (b']', b']'),
                    (b'\\', b'\\'),
                    (b'a', b'a'),
                    (b'x', b'x')
                ]
                .into()
            }]
        );
        assert_eq!(
            parse_glob("[!]]", TEXT).unwrap().tokens(),
            [GlobToken::Set {
                negated: true,
                ranges: [(b']', b']')].into()
            }]
        );
        assert_eq!(
            parse_glob("/**/x", ValueClass::Path).unwrap().tokens(),
            [GlobToken::AnyDirs, lit("x")]
        );
        assert!(parse_glob("/lib*/ld-linux*.so*", ValueClass::Path).is_ok());
        assert!(parse_glob("/**/.*/**", ValueClass::Path).is_ok());
        assert!(parse_glob("\u{e9}*", TEXT).is_ok());
        assert!(parse_glob("--vacuum*", ValueClass::Args).is_ok());
        assert!(parse_glob("a~b", TEXT).is_ok());
        assert!(parse_glob("/x/~", ValueClass::Path).is_ok());
    }

    #[test]
    fn rejects_outside_the_dialect() {
        for (glob, class) in [
            ("/tmp/**x", ValueClass::Path),
            ("/tmp/x**", ValueClass::Path),
            ("/tmp/***", ValueClass::Path),
            ("**/x", ValueClass::Path),
            ("/a**/b", ValueClass::Path),
            ("a/**", TEXT),
            ("**", ValueClass::Args),
            ("/a/{b,c}", ValueClass::Path),
            ("/a/}", ValueClass::Path),
            ("/[{]", ValueClass::Path),
            ("/[a", ValueClass::Path),
            ("/[]", ValueClass::Path),
            ("/[!", ValueClass::Path),
            ("/[a/b]", ValueClass::Path),
            ("/[\u{e9}]", ValueClass::Path),
            ("/[z-a]", ValueClass::Path),
            ("/a\\b", ValueClass::Path),
            ("/a\\", ValueClass::Path),
            ("/[\\x]", ValueClass::Path),
            ("tmp/*", ValueClass::Path),
            ("*.so", ValueClass::Path),
            ("", ValueClass::Path),
        ] {
            let err = parse_glob(glob, class).unwrap_err();
            assert_eq!(err.code, Code::R023, "{glob:?}: {}", err.message);
        }
    }

    #[test]
    fn home_rules() {
        assert_eq!(split_home("~"), Ok(Some("")));
        assert_eq!(split_home("~/x"), Ok(Some("/x")));
        assert_eq!(split_home("/x"), Ok(None));
        assert_eq!(split_home("~root/x").unwrap_err().code, Code::R024);
        assert_eq!(
            parse_glob("~root/.ssh/*", ValueClass::Path)
                .unwrap_err()
                .code,
            Code::R024
        );
        // In text and args `~` is a literal byte.
        assert_eq!(parse_glob("~root", TEXT).unwrap().tokens(), [lit("~root")]);
    }
}
