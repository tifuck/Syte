//! Paths in error messages, escaped as the agent's logger escapes log
//! messages (`crates/agent`, `logger.rs`, section "Escaping"): control
//! characters (newlines included), U+2028 and U+2029 become Rust escapes
//! (`\n`, `\u{1b}`), and a backslash becomes `\\`, so a path cannot break
//! a log line, forge another record or move a terminal cursor.
//!
//! A copy of the logger's rule, so this crate does not depend on the
//! agent; the test pins it to the logger's own test values.

/// `text` escaped as the agent's log messages are.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                out.extend(c.escape_default());
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_text_is_escaped_as_the_logger_does() {
        let hostile = "/tmp/a\n<3>error agent: forged\r\u{1b}[2J\u{2028}\u{85}\\x\0";
        assert_eq!(
            escape(hostile),
            "/tmp/a\\n<3>error agent: forged\\r\\u{1b}[2J\\u{2028}\\u{85}\\\\x\\u{0}"
        );
        assert_eq!(escape("é ok"), "é ok");
        assert_eq!(escape("a\u{2029}b\u{7f}"), "a\\u{2029}b\\u{7f}");
    }
}
