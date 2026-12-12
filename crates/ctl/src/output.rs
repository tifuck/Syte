//! What `ctl` prints: escaping and the human-readable forms.
//!
//! # Escaping
//!
//! Every string that came from the agent, and through it from the
//! monitored system (process names, paths, arguments, user names), goes
//! through [`escape`] or [`text`] before it reaches a terminal:
//!
//! - ASCII control characters, DEL and `\` become `\n`, `\r`, `\t`,
//!   `\\` or `\xNN` (ESC is `\x1b`), so no escape sequence, cursor
//!   movement or forged line can reach the terminal;
//! - the C1 controls (U+0080 to U+009F), the line and paragraph separators
//!   (U+2028, U+2029) and the bidirectional controls a terminal or editor
//!   can be fooled with (U+061C, U+200E, U+200F, U+202A to U+202E,
//!   U+2066 to U+2069) become `\u{NNNN}`;
//! - bytes that are not UTF-8 (a [`Text`] kept as hex) become `\xNN`,
//!   with the valid parts around them shown as text.
//!
//! `--json` output is the agent's JSON as it arrived, already escaped
//! JSON; it is not escaped further.
//!
//! # Human-readable forms
//!
//! `status` prints aligned `name  value` lines; `events tail` one line per
//! event: wall time (UTC, milliseconds), kind, pid, process name and the
//! most useful payload fields. These are for people and may change;
//! `--json` is the stable form for scripts.

use std::fmt::Write as _;

use antimalware_common::{Argv, Event, EventPayload, ProcessKey, Status, Text, WallTime};

/// Whether `c` must be escaped (module docs).
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}'
                | '\u{2029}'
                | '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn push_escaped(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if is_unsafe(c) => {
                let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
}

/// `text` escaped for a terminal (module docs).
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    push_escaped(&mut out, text);
    out
}

/// Bytes escaped for a terminal: valid UTF-8 as [`escape`], every other
/// byte as `\xNN`.
pub fn escape_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        push_escaped(&mut out, chunk.valid());
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

/// A [`Text`] escaped, with `…` when it was truncated.
pub fn text<const MAX: usize>(value: &Text<MAX>) -> String {
    let mut out = escape_bytes(value.as_bytes());
    if value.is_truncated() {
        out.push('…');
    }
    out
}

fn argv(args: &Argv) -> String {
    let mut out: Vec<String> = args.args().iter().map(text).collect();
    if args.is_truncated() {
        out.push("…".to_owned());
    }
    out.join(" ")
}

/// Wall time as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn wall(time: WallTime) -> String {
    let full = time.to_string();
    match full.get(..23) {
        Some(head) => format!("{head}Z"),
        None => full,
    }
}

/// Nanoseconds as `[Nd ]HH:MM:SS`.
pub fn uptime(nanos: u64) -> String {
    let secs = nanos / 1_000_000_000;
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let clock = format!("{:02}:{:02}:{:02}", rest / 3600, rest / 60 % 60, rest % 60);
    if days > 0 {
        format!("{days}d {clock}")
    } else {
        clock
    }
}

/// The human-readable `status`.
pub fn status(status: &Status) -> String {
    let mut out = String::new();
    let rows = [
        ("agent version", text(&status.agent_version)),
        ("schema version", status.schema_version.to_string()),
        ("host id", status.host_id.to_string()),
        ("boot id", status.boot_id.to_string()),
        ("uptime", uptime(status.uptime_ns)),
    ];
    for (name, value) in rows {
        let _ = writeln!(out, "{name:<16}{value}");
    }

    let sensors = status.sensors.items();
    out.push_str("\nsensors\n");
    if sensors.is_empty() {
        out.push_str("  (none)\n");
    } else {
        let width = sensors
            .iter()
            .map(|s| s.name.as_str().len())
            .max()
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "  {:<width$}  {:>12}  {:>12}  {:>12}  {:>12}",
            "name", "seen", "filtered", "sent", "dropped"
        );
        for s in sensors {
            let _ = writeln!(
                out,
                "  {:<width$}  {:>12}  {:>12}  {:>12}  {:>12}",
                s.name.as_str(),
                s.seen,
                s.filtered,
                s.sent,
                s.dropped
            );
        }
    }

    let counters = status.pipeline.items();
    out.push_str("\ncounters\n");
    let width = counters
        .iter()
        .map(|c| c.name.as_str().len())
        .max()
        .unwrap_or(0);
    for c in counters {
        let _ = writeln!(out, "  {:<width$}  {:>12}", c.name.as_str(), c.value);
    }
    if counters.is_empty() {
        out.push_str("  (none)\n");
    }

    let capabilities = status.capabilities.items();
    out.push_str("\ncapabilities\n");
    if capabilities.is_empty() {
        out.push_str("  (not probed)\n");
    }
    let width = capabilities
        .iter()
        .map(|c| c.name.as_str().len())
        .max()
        .unwrap_or(0);
    for c in capabilities {
        let state = if c.available { "available" } else { "missing" };
        let _ = writeln!(out, "  {:<width$}  {state}", c.name.as_str());
    }
    for (list, truncated) in [
        ("sensors", status.sensors.is_truncated()),
        ("counters", status.pipeline.is_truncated()),
        ("capabilities", status.capabilities.is_truncated()),
    ] {
        if truncated {
            let _ = writeln!(out, "({list} list cut at its limit)");
        }
    }
    out
}

fn pid(key: ProcessKey) -> u32 {
    key.pid()
}

/// One event on one line (module docs).
pub fn event(event: &Event) -> String {
    let (pid, name) = match &event.proc {
        Some(proc) => {
            let name = proc
                .snapshot
                .as_ref()
                .and_then(|s| s.name.as_ref().map(text))
                .unwrap_or_else(|| "-".to_owned());
            (proc.key.pid().to_string(), name)
        }
        None => ("-".to_owned(), "-".to_owned()),
    };
    let mut line = format!("{} {} pid={pid} {name}", wall(event.ts_wall), event.kind());
    let detail = payload(&event.payload);
    if !detail.is_empty() {
        line.push(' ');
        line.push_str(&detail);
    }
    line
}

fn opt<T: ToString>(label: &str, value: Option<T>) -> Option<String> {
    value.map(|v| format!("{label}={}", v.to_string()))
}

fn join(parts: impl IntoIterator<Item = Option<String>>) -> String {
    parts.into_iter().flatten().collect::<Vec<_>>().join(" ")
}

/// The most useful payload fields of each kind.
fn payload(payload: &EventPayload) -> String {
    match payload {
        EventPayload::ProcessExec(exec) => join([
            Some(format!("argv: {}", argv(&exec.argv))),
            opt("cwd", exec.cwd.as_ref().map(text)),
            exec.fileless
                .map(|f| format!("fileless={f:?}").to_lowercase()),
        ]),
        EventPayload::ProcessFork(fork) => format!("child={}", pid(fork.child)),
        EventPayload::ProcessExit(exit) => {
            join([opt("code", exit.code), opt("signal", exit.signal)])
        }
        EventPayload::ProcessCredChange(change) => format!(
            "uid {}->{} euid {}->{}",
            change.old.uid, change.new.uid, change.old.euid, change.new.euid
        ),
        EventPayload::ProcessRename(rename) => format!(
            "name {} -> {}",
            rename
                .old
                .as_ref()
                .map(text)
                .unwrap_or_else(|| "?".to_owned()),
            text(&rename.new)
        ),
        EventPayload::ProcessPtrace(access) | EventPayload::ProcessVmWrite(access) => {
            format!("target={}", pid(access.target))
        }
        EventPayload::ProcessMemfdCreate(memfd) => format!("name={}", text(&memfd.name)),
        EventPayload::FileCreate(file)
        | EventPayload::FileWriteClose(file)
        | EventPayload::FileDelete(file)
        | EventPayload::FileAttrChange(file) => format!("path={}", text(&file.path)),
        EventPayload::FileRenameTo(rename) => {
            format!("path={} from={}", text(&rename.path), text(&rename.from))
        }
        EventPayload::FileSensitiveRead(read) => join([
            Some(format!("path={}", text(&read.path))),
            opt("target", read.target.map(pid)),
        ]),
        EventPayload::NetConnect(conn)
        | EventPayload::NetAccept(conn)
        | EventPayload::NetListen(conn)
        | EventPayload::NetClose(conn) => join([
            Some(escape(conn.protocol.as_str())),
            opt("local", conn.local),
            opt("remote", conn.remote),
        ]),
        EventPayload::NetRawSocket(raw) => {
            format!("family={:?} protocol={}", raw.family, raw.protocol).to_lowercase()
        }
        EventPayload::NetPromisc(promisc) => format!(
            "interface={} {}",
            text(&promisc.interface),
            if promisc.enabled { "on" } else { "off" }
        ),
        EventPayload::AuthLogin(auth)
        | EventPayload::AuthSudo(auth)
        | EventPayload::AuthSu(auth) => {
            let user = |u: &antimalware_common::User| {
                u.name
                    .as_ref()
                    .map(text)
                    .or_else(|| u.id.map(|id| id.to_string()))
                    .unwrap_or_else(|| "?".to_owned())
            };
            join([
                Some(escape(auth.service.as_str())),
                Some(format!("{:?}", auth.outcome).to_lowercase()),
                opt("user", auth.user.as_ref().map(user)),
                opt("target", auth.target_user.as_ref().map(user)),
                opt("from", auth.source),
            ])
        }
        EventPayload::KernelModuleLoad(module) | EventPayload::KernelModuleUnload(module) => {
            join([
                Some(format!("module={}", text(&module.name))),
                opt("path", module.path.as_ref().map(text)),
            ])
        }
        EventPayload::KernelBpfLoad(bpf) => join([
            opt("name", bpf.name.as_ref().map(text)),
            opt("type", bpf.prog_type.as_ref().map(text)),
            opt("id", bpf.prog_id),
        ]),
        EventPayload::KernelKexecLoad(kexec) => join([opt("path", kexec.path.as_ref().map(text))]),
        EventPayload::KernelMount(mount) => join([
            Some(format!("target={}", text(&mount.target))),
            opt("source", mount.source.as_ref().map(text)),
            opt("type", mount.fs_type.as_ref().map(text)),
        ]),
        EventPayload::AlertRaise(alert) => format!(
            "[{}] {} {}",
            alert.severity,
            text(&alert.rule_id),
            text(&alert.title)
        ),
    }
}

#[cfg(test)]
mod tests;
