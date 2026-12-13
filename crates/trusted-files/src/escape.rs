//! The escape rule for text in log lines and error messages: control
//! characters (newlines included), U+2028 and U+2029 become Rust escapes
//! (`\n`, `\u{1b}`), and a backslash becomes `\\`, so text from the
//! monitored system (paths, names) cannot break a log line, forge another
//! record or move a terminal cursor.
//!
//! The one implementation of the rule: the agent's logger (`crates/agent`,
//! `logger.rs`) escapes every log message with it, and this crate the
//! paths in its error messages. `ctl` escapes what it prints to a terminal
//! with a rule of its own for another purpose (`crates/ctl`, `output.rs`:
//! also bidirectional controls, bytes as `\xNN`).

/// `text` escaped (module docs).
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    escape_into(&mut out, text);
    out
}

/// Appends `text` to `out`, escaped (module docs).
pub fn escape_into(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                out.extend(c.escape_default());
            }
            c => out.push(c),
        }
    }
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
        let mut out = "kept ".to_owned();
        escape_into(&mut out, "a\nb");
        assert_eq!(out, "kept a\\nb");
    }
}
