//! Log records to stderr, one line each, with the priority prefix systemd
//! reads.
//!
//! # Form
//!
//! `<N>level target: message`, for example
//! `<6>info antimalware_agent::daemon: agent ready`. `<N>` is the syslog
//! priority of sd-daemon(3)
//! (<https://www.freedesktop.org/software/systemd/man/latest/sd-daemon.html>):
//! when stderr goes to the journal (the systemd default for services),
//! journald strips the prefix and stores the line at that level; a line
//! without it is stored as `info`. Levels: error `<3>`, warn `<4>`, info
//! `<6>`, debug and trace `<7>`. journald adds the timestamp, so the line
//! carries none.
//!
//! # Escaping
//!
//! The message is escaped as it is written: control characters (newlines
//! included), U+2028 and U+2029 become Rust escapes (`\n`, `\u{1b}`), and a
//! backslash becomes `\\`, so text from the monitored system (paths,
//! names) cannot break the line, forge another record or move a terminal
//! cursor. Never log secrets or raw event payloads at info level or above.
//!
//! # Why the `log` facade
//!
//! Records go through the `log` crate's macros, implemented here by a
//! small logger: other crates of the agent (engine, store, sensors) log
//! with the same macros and no dependency on this crate. `log` is tiny,
//! has no dependencies with default features off, and is `MIT OR
//! Apache-2.0`.
//!
//! Each record is formatted into one buffer and written with one
//! `write_all` on locked stderr, so lines from different threads do not
//! mix. Write errors are ignored: logging must not stop the agent.

use std::fmt::{self, Write as _};
use std::io::Write as _;

use antimalware_common::LogLevel;
use log::{Level, LevelFilter, Log, Metadata, Record};

/// The logger the agent installs.
struct StderrLogger;

static LOGGER: StderrLogger = StderrLogger;

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            let line = format_line(record.level(), record.target(), record.args());
            let _ = std::io::stderr().lock().write_all(line.as_bytes());
        }
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
    }
}

/// Installs the logger at `level`. Later calls only change the level.
pub fn init(level: LogLevel) {
    let _ = log::set_logger(&LOGGER);
    set_level(level);
}

/// Changes the least severe level written.
pub fn set_level(level: LogLevel) {
    log::set_max_level(filter(level));
}

/// The `log` filter for a configured level.
pub fn filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::Error,
        LogLevel::Warn => LevelFilter::Warn,
        LogLevel::Info => LevelFilter::Info,
        LogLevel::Debug => LevelFilter::Debug,
        LogLevel::Trace => LevelFilter::Trace,
    }
}

/// The sd-daemon(3) priority of a level.
const fn priority(level: Level) -> u8 {
    match level {
        Level::Error => 3,
        Level::Warn => 4,
        Level::Info => 6,
        Level::Debug | Level::Trace => 7,
    }
}

/// One record as written, newline included.
pub fn format_line(level: Level, target: &str, args: &fmt::Arguments<'_>) -> String {
    let mut line = format!("<{}>{} ", priority(level), level.as_str().to_lowercase());
    let mut out = Escaper(&mut line);
    let _ = write!(out, "{target}: {args}");
    line.push('\n');
    line
}

/// `text` escaped as log messages are.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let _ = Escaper(&mut out).write_str(text);
    out
}

/// Escapes what it writes into the string.
struct Escaper<'a>(&'a mut String);

impl fmt::Write for Escaper<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            match c {
                '\\' => self.0.push_str("\\\\"),
                c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                    self.0.extend(c.escape_default());
                }
                c => self.0.push(c),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(level: Level, args: fmt::Arguments<'_>) -> String {
        format_line(level, "agent", &args)
    }

    #[test]
    fn lines_carry_the_sd_daemon_priority_and_level() {
        assert_eq!(line(Level::Error, format_args!("x")), "<3>error agent: x\n");
        assert_eq!(line(Level::Warn, format_args!("x")), "<4>warn agent: x\n");
        assert_eq!(line(Level::Info, format_args!("x")), "<6>info agent: x\n");
        assert_eq!(line(Level::Debug, format_args!("x")), "<7>debug agent: x\n");
        assert_eq!(line(Level::Trace, format_args!("x")), "<7>trace agent: x\n");
    }

    #[test]
    fn hostile_text_stays_on_one_line() {
        let hostile = "/tmp/a\n<3>error agent: forged\r\u{1b}[2J\u{2028}\u{85}\\x\0";
        let got = line(Level::Info, format_args!("opened {hostile}"));
        assert_eq!(
            got,
            "<6>info agent: opened /tmp/a\\n<3>error agent: forged\\r\\u{1b}[2J\\u{2028}\
             \\u{85}\\\\x\\u{0}\n"
        );
        assert_eq!(got.matches('\n').count(), 1);
        assert!(!got.trim_end().chars().any(char::is_control));
        assert_eq!(escape("é ok"), "é ok");
        assert_eq!(escape("a\u{2029}b\u{7f}"), "a\\u{2029}b\\u{7f}");
    }

    #[test]
    fn configured_levels_map_to_filters() {
        assert_eq!(filter(LogLevel::Error), LevelFilter::Error);
        assert_eq!(filter(LogLevel::Warn), LevelFilter::Warn);
        assert_eq!(filter(LogLevel::Info), LevelFilter::Info);
        assert_eq!(filter(LogLevel::Debug), LevelFilter::Debug);
        assert_eq!(filter(LogLevel::Trace), LevelFilter::Trace);
    }
}
