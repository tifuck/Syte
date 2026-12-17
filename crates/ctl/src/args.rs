//! The command line: global options, then a command and its options.
//!
//! No argument-parsing crate: the surface is small. A command is one
//! variant of [`Command`] with a parser for its own options in
//! [`parse_command`]; a new command (P5.1.x) adds a variant, a match arm
//! there, its help lines in `USAGE` and its handler in `main.rs`.

use std::ffi::OsString;
use std::path::PathBuf;

use antimalware_common::limits::{KIND_FILTER_MAX, PAGE_MAX_ITEMS};
use antimalware_common::{
    AlertsListParams, AlertsTailParams, BootId, Cursor, EventId, EventKey, EventKind,
    INCIDENTS_PAGE_SIZE, IncidentsListParams, PageSize, RecordsParams, RulesListParams,
    SOCKET_PATH,
};

/// What to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `status [--json]`.
    Status {
        /// Print the response body as JSON.
        json: bool,
    },
    /// `processes [--json]`: observed live tree or machine-readable list.
    Processes { json: bool },
    /// `observations [--json]`: one sample of the live process list.
    Observations { json: bool },
    /// `rules list [--offset <n>] [--json]`.
    RulesList { params: RulesListParams, json: bool },
    /// `allowlist list [--before <id>] [--json]`.
    AllowlistList { params: RecordsParams, json: bool },
    /// `actions list [--before <seq>] [--json]`.
    ActionsList { params: RecordsParams, json: bool },
    /// `config show [--json]`.
    ConfigShow { json: bool },
    /// `events tail [--kind <name>]... [--json] [--reconnect]`.
    EventsTail {
        /// Only these kinds; every kind when empty.
        kinds: Vec<EventKind>,
        /// Print each event line as received.
        json: bool,
        /// Subscribe again after the agent went away (`follow.rs`).
        reconnect: bool,
    },
    /// `alerts list [--since <cursor>] [--limit <n>] [--unacked] [--json]`.
    AlertsList {
        /// The request: where to start, the page size, the state filter.
        params: AlertsListParams,
        /// Print each alert line as received.
        json: bool,
    },
    /// `alerts show <alert id> [--json]`.
    AlertsShow {
        /// The alert's key, given as `<boot id>/<event id>`.
        alert: EventKey,
        /// Print the alert line and the event lines as received.
        json: bool,
    },
    /// `alerts tail [--since <cursor>] [--json] [--reconnect]`.
    AlertsTail {
        /// The request: replay the changes after a cursor first, or not.
        params: AlertsTailParams,
        /// Print each alert line as received.
        json: bool,
        /// Subscribe again from the checkpoint after the agent went away.
        reconnect: bool,
    },
    /// `alerts ack <alert id> [--json]`.
    AlertsAck {
        /// The alert's key, given as `<boot id>/<event id>`.
        alert: EventKey,
        /// Print the alert line as received.
        json: bool,
    },
    /// `incidents list [--since <cursor>] [--limit <n>] [--json]`.
    IncidentsList {
        /// The request: where to start, the page size.
        params: IncidentsListParams,
        /// Print the page as JSON.
        json: bool,
    },
    /// `incidents show <incident id> [--json]`.
    IncidentsShow {
        /// The incident's id, given as `<boot id>/<event id>`.
        incident: EventKey,
        /// Print the incident as JSON.
        json: bool,
    },
    /// `config check [--file <path>]`.
    ConfigCheck {
        /// The file; the agent's default path when `None`.
        file: Option<PathBuf>,
    },
    /// `help`, `--help`, `-h`.
    Help,
    /// `--version`.
    Version,
}

/// The parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The control socket.
    pub socket: PathBuf,
    /// The command.
    pub command: Command,
}

/// The agent's default socket path: `ctl` does not read `agent.toml`,
/// which is root-only (`0600`); a socket elsewhere is given with
/// `--socket`.
pub fn default_socket() -> PathBuf {
    PathBuf::from(SOCKET_PATH)
}

fn text(arg: &OsString) -> Result<&str, String> {
    arg.to_str().ok_or_else(|| {
        format!(
            "argument {} is not UTF-8",
            crate::output::escape(&arg.to_string_lossy())
        )
    })
}

/// Parses the arguments after the program name.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Options, String> {
    let mut args = args.into_iter().peekable();
    let mut socket = None;
    while let Some(arg) = args.peek() {
        match text(arg)? {
            "--socket" => {
                args.next();
                if socket.is_some() {
                    return Err("--socket given twice".to_owned());
                }
                let path = args.next().ok_or("--socket needs a path")?;
                if path.is_empty() {
                    return Err("--socket needs a path".to_owned());
                }
                socket = Some(PathBuf::from(path));
            }
            "--help" | "-h" => {
                args.next();
                return finish(socket, Command::Help, args);
            }
            "--version" => {
                args.next();
                return finish(socket, Command::Version, args);
            }
            _ => break,
        }
    }
    let command = parse_command(&mut args)?;
    finish(socket, command, args)
}

fn finish(
    socket: Option<PathBuf>,
    command: Command,
    mut rest: impl Iterator<Item = OsString>,
) -> Result<Options, String> {
    if let Some(extra) = rest.next() {
        return Err(format!(
            "unexpected argument {}",
            crate::output::escape(&extra.to_string_lossy())
        ));
    }
    Ok(Options {
        socket: socket.unwrap_or_else(default_socket),
        command,
    })
}

/// The command and its options; consumes what it understands.
fn parse_command(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let Some(first) = args.next() else {
        return Err("no command given".to_owned());
    };
    match text(&first)? {
        name @ ("status" | "processes" | "observations") => {
            let json = parse_json(args, name)?;
            Ok(match name {
                "status" => Command::Status { json },
                "processes" => Command::Processes { json },
                _ => Command::Observations { json },
            })
        }
        "events" => {
            let sub = args.next().ok_or("`events` needs a subcommand: tail")?;
            match text(&sub)? {
                "tail" => parse_tail(args),
                other => Err(format!(
                    "unknown subcommand `events {}`; known: tail",
                    crate::output::escape(other)
                )),
            }
        }
        "alerts" => {
            let sub = args
                .next()
                .ok_or("`alerts` needs a subcommand: list, show, ack, tail")?;
            match text(&sub)? {
                "list" => parse_alerts_list(args),
                "tail" => parse_alerts_tail(args),
                "show" => {
                    let (alert, json) = parse_alert_id(args, "alerts show")?;
                    Ok(Command::AlertsShow { alert, json })
                }
                "ack" => {
                    let (alert, json) = parse_alert_id(args, "alerts ack")?;
                    Ok(Command::AlertsAck { alert, json })
                }
                other => Err(format!(
                    "unknown subcommand `alerts {}`; known: list, show, ack, tail",
                    crate::output::escape(other)
                )),
            }
        }
        "incidents" => {
            let sub = args
                .next()
                .ok_or("`incidents` needs a subcommand: list, show")?;
            match text(&sub)? {
                "list" => parse_incidents_list(args),
                "show" => {
                    let (incident, json) =
                        parse_key(args, "incidents show", "an incident", "incidents list")?;
                    Ok(Command::IncidentsShow { incident, json })
                }
                other => Err(format!(
                    "unknown subcommand `incidents {}`; known: list, show",
                    crate::output::escape(other)
                )),
            }
        }
        name @ ("allowlist" | "actions") => parse_records_list(args, name),
        "rules" => {
            let sub = args.next().ok_or("`rules` needs a subcommand: list")?;
            match text(&sub)? {
                "list" => parse_rules_list(args),
                other => Err(format!(
                    "unknown subcommand `rules {}`; known: list",
                    crate::output::escape(other)
                )),
            }
        }
        "config" => {
            let sub = args
                .next()
                .ok_or("`config` needs a subcommand: check, show")?;
            match text(&sub)? {
                "check" => parse_config_check(args),
                "show" => Ok(Command::ConfigShow {
                    json: parse_json(args, "config show")?,
                }),
                other => Err(format!(
                    "unknown subcommand `config {}`; known: check, show",
                    crate::output::escape(other)
                )),
            }
        }
        "help" => Ok(Command::Help),
        other => Err(format!(
            "unknown command `{}`",
            crate::output::escape(other)
        )),
    }
}

fn parse_json(args: &mut impl Iterator<Item = OsString>, name: &str) -> Result<bool, String> {
    let mut json = false;
    for arg in args {
        match text(&arg)? {
            "--json" => json = true,
            other => return Err(unknown(name, other)),
        }
    }
    Ok(json)
}

fn parse_records_list(
    args: &mut impl Iterator<Item = OsString>,
    name: &str,
) -> Result<Command, String> {
    let sub = args
        .next()
        .ok_or_else(|| format!("`{name}` needs a subcommand: list"))?;
    let sub = text(&sub)?;
    if sub != "list" {
        return Err(format!(
            "unknown subcommand `{name} {}`; known: list",
            crate::output::escape(sub)
        ));
    }
    let mut params = RecordsParams::default();
    let mut json = false;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--json" => json = true,
            "--before" => {
                if params.before.is_some() {
                    return Err("--before given twice".to_owned());
                }
                let value = args.next().ok_or("--before needs a number")?;
                let value = text(&value)?;
                let before = decimal(value)
                    .filter(|n| n.to_string() == value)
                    .ok_or("--before takes a decimal cursor")?;
                params.before = Some(before);
            }
            other => return Err(unknown(&format!("{name} list"), other)),
        }
    }
    Ok(if name == "allowlist" {
        Command::AllowlistList { params, json }
    } else {
        Command::ActionsList { params, json }
    })
}

fn parse_rules_list(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut params = RulesListParams::default();
    let mut json = false;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--json" => json = true,
            "--offset" => {
                if params.offset.is_some() {
                    return Err("--offset given twice".to_owned());
                }
                let value = args.next().ok_or("--offset needs a number")?;
                let offset = decimal(text(&value)?)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or("--offset takes 0 to 4294967295")?;
                params.offset = Some(offset);
            }
            other => return Err(unknown("rules list", other)),
        }
    }
    Ok(Command::RulesList { params, json })
}

fn parse_tail(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut kinds = Vec::new();
    let mut json = false;
    let mut reconnect = false;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--json" => json = true,
            "--reconnect" => reconnect = true,
            "--kind" => {
                let name = args.next().ok_or("--kind needs an event kind")?;
                let name = text(&name)?;
                let kind: EventKind = name.parse().map_err(|_| {
                    format!(
                        "unknown event kind `{}`; kinds look like process.exec, file.create, \
                         net.connect",
                        crate::output::escape(name)
                    )
                })?;
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
                if kinds.len() > KIND_FILTER_MAX {
                    return Err(format!("at most {KIND_FILTER_MAX} --kind options"));
                }
            }
            other => return Err(unknown("events tail", other)),
        }
    }
    Ok(Command::EventsTail {
        kinds,
        json,
        reconnect,
    })
}

fn parse_alerts_list(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut params = AlertsListParams::default();
    let mut json = false;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--json" => json = true,
            "--unacked" => params.acknowledged = Some(false),
            "--since" => {
                if params.since.is_some() {
                    return Err("--since given twice".to_owned());
                }
                params.since = Some(since(args)?);
            }
            "--limit" => {
                if params.limit.is_some() {
                    return Err("--limit given twice".to_owned());
                }
                let value = args.next().ok_or("--limit needs a number")?;
                let value = text(&value)?;
                let limit = decimal(value)
                    .and_then(|n| u32::try_from(n).ok())
                    .and_then(PageSize::new)
                    .ok_or_else(|| {
                        format!(
                            "--limit takes 1 to {PAGE_MAX_ITEMS}, not `{}`",
                            crate::output::escape(value)
                        )
                    })?;
                params.limit = Some(limit);
            }
            other => return Err(unknown("alerts list", other)),
        }
    }
    Ok(Command::AlertsList { params, json })
}

fn parse_incidents_list(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut params = IncidentsListParams::default();
    let mut json = false;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--json" => json = true,
            "--since" => {
                if params.since.is_some() {
                    return Err("--since given twice".to_owned());
                }
                params.since = Some(since(args)?);
            }
            "--limit" => {
                if params.limit.is_some() {
                    return Err("--limit given twice".to_owned());
                }
                let value = args.next().ok_or("--limit needs a number")?;
                let value = text(&value)?;
                let limit = decimal(value)
                    .filter(|&n| n <= INCIDENTS_PAGE_SIZE as u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .and_then(PageSize::new)
                    .ok_or_else(|| {
                        format!(
                            "--limit takes 1 to {INCIDENTS_PAGE_SIZE}, not `{}`",
                            crate::output::escape(value)
                        )
                    })?;
                params.limit = Some(limit);
            }
            other => return Err(unknown("incidents list", other)),
        }
    }
    Ok(Command::IncidentsList { params, json })
}

fn parse_alerts_tail(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut params = AlertsTailParams::default();
    let mut json = false;
    let mut reconnect = false;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--json" => json = true,
            "--reconnect" => reconnect = true,
            "--since" => {
                if params.since.is_some() {
                    return Err("--since given twice".to_owned());
                }
                params.since = Some(since(args)?);
            }
            other => return Err(unknown("alerts tail", other)),
        }
    }
    Ok(Command::AlertsTail {
        params,
        json,
        reconnect,
    })
}

/// The value of `--since`: a cursor as ctl printed it.
fn since(args: &mut impl Iterator<Item = OsString>) -> Result<Cursor, String> {
    let value = args.next().ok_or("--since needs a cursor")?;
    let value = text(&value)?;
    Cursor::new(value).map_err(|_| {
        format!(
            "invalid cursor `{}`: pass a cursor ctl printed, unchanged",
            crate::output::escape(value)
        )
    })
}

/// `alerts show` or `alerts ack` (`command`): one alert id and `--json`.
fn parse_alert_id(
    args: &mut impl Iterator<Item = OsString>,
    command: &str,
) -> Result<(EventKey, bool), String> {
    parse_key(args, command, "an alert", "alerts list")
}

/// One id (`<boot id>/<event id>`) of `what` (`an alert`), as
/// `lister` prints it, and `--json`.
fn parse_key(
    args: &mut impl Iterator<Item = OsString>,
    command: &str,
    what: &str,
    lister: &str,
) -> Result<(EventKey, bool), String> {
    let mut alert = None;
    let mut json = false;
    for arg in args {
        match text(&arg)? {
            "--json" => json = true,
            other if other.starts_with('-') => return Err(unknown(command, other)),
            other => {
                if alert.is_some() {
                    return Err(format!(
                        "unexpected argument {}",
                        crate::output::escape(other)
                    ));
                }
                alert = Some(event_key(other, what, lister)?);
            }
        }
    }
    let alert =
        alert.ok_or_else(|| format!("`{command}` needs {what} id: <boot id>/<event id>"))?;
    Ok((alert, json))
}

/// Digits only, as `alerts list` prints them: no sign, no spaces.
fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// An id of `what` (`an alert`) as `lister` prints it:
/// `<boot id>/<event id>`, the text form of an [`EventKey`].
fn event_key(value: &str, what: &str, lister: &str) -> Result<EventKey, String> {
    let noun = what.split_once(' ').map_or(what, |(_, noun)| noun);
    let invalid = || {
        format!(
            "invalid {noun} id `{}`: expected <boot id>/<event id>, as `{lister}` prints it",
            crate::output::escape(value)
        )
    };
    let (boot, id) = value.split_once('/').ok_or_else(invalid)?;
    let boot_id: BootId = boot.parse().map_err(|_| invalid())?;
    let event_id = decimal(id).ok_or_else(invalid)?;
    Ok(EventKey {
        boot_id,
        event_id: EventId::new(event_id),
    })
}

fn parse_config_check(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut file = None;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--file" => {
                if file.is_some() {
                    return Err("--file given twice".to_owned());
                }
                let path = args.next().filter(|p| !p.is_empty());
                file = Some(PathBuf::from(path.ok_or("--file needs a path")?));
            }
            other => return Err(unknown("config check", other)),
        }
    }
    Ok(Command::ConfigCheck { file })
}

fn unknown(command: &str, arg: &str) -> String {
    format!(
        "unknown option {} for `{command}`",
        crate::output::escape(arg)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(args: &[&str]) -> Result<Options, String> {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn commands_and_options_parse() {
        let status = parse_str(&["status"]).unwrap();
        assert_eq!(status.command, Command::Status { json: false });
        assert_eq!(status.socket, PathBuf::from("/run/antimalware/ctl.sock"));
        let json = parse_str(&["--socket", "/tmp/x.sock", "status", "--json"]).unwrap();
        assert_eq!(json.command, Command::Status { json: true });
        assert_eq!(json.socket, PathBuf::from("/tmp/x.sock"));
        let tail = parse_str(&[
            "events",
            "tail",
            "--kind",
            "process.exec",
            "--json",
            "--kind",
            "net.connect",
            "--kind",
            "process.exec",
        ])
        .unwrap();
        assert_eq!(
            tail.command,
            Command::EventsTail {
                kinds: vec![EventKind::ProcessExec, EventKind::NetConnect],
                json: true,
                reconnect: false,
            }
        );
        assert_eq!(
            parse_str(&["events", "tail", "--reconnect"])
                .unwrap()
                .command,
            Command::EventsTail {
                kinds: Vec::new(),
                json: false,
                reconnect: true,
            }
        );
        assert_eq!(
            parse_str(&["config", "check"]).unwrap().command,
            Command::ConfigCheck { file: None }
        );
        assert_eq!(
            parse_str(&["config", "check", "--file", "/root/a.toml"])
                .unwrap()
                .command,
            Command::ConfigCheck {
                file: Some(PathBuf::from("/root/a.toml"))
            }
        );
        assert_eq!(
            parse_str(&["alerts", "list"]).unwrap().command,
            Command::AlertsList {
                params: AlertsListParams::default(),
                json: false
            }
        );
        assert_eq!(
            parse_str(&[
                "alerts",
                "list",
                "--unacked",
                "--since",
                "c-41",
                "--limit",
                "1000",
                "--json",
            ])
            .unwrap()
            .command,
            Command::AlertsList {
                params: AlertsListParams {
                    since: Some(Cursor::new("c-41").unwrap()),
                    limit: PageSize::new(1000),
                    acknowledged: Some(false),
                },
                json: true
            }
        );
        assert_eq!(
            parse_str(&["alerts", "tail"]).unwrap().command,
            Command::AlertsTail {
                params: AlertsTailParams::default(),
                json: false,
                reconnect: false,
            }
        );
        assert_eq!(
            parse_str(&["alerts", "tail", "--json", "--since", "c-41"])
                .unwrap()
                .command,
            Command::AlertsTail {
                params: AlertsTailParams {
                    since: Some(Cursor::new("c-41").unwrap()),
                },
                json: true,
                reconnect: false,
            }
        );
        assert_eq!(
            parse_str(&["alerts", "tail", "--reconnect", "--since", "c-41"])
                .unwrap()
                .command,
            Command::AlertsTail {
                params: AlertsTailParams {
                    since: Some(Cursor::new("c-41").unwrap()),
                },
                json: false,
                reconnect: true,
            }
        );
        let key = EventKey {
            boot_id: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".parse().unwrap(),
            event_id: EventId::new(42),
        };
        let shown = key.to_string();
        assert_eq!(
            parse_str(&["alerts", "show", shown.as_str()])
                .unwrap()
                .command,
            Command::AlertsShow {
                alert: key,
                json: false
            }
        );
        assert_eq!(
            parse_str(&["alerts", "show", "--json", shown.as_str()])
                .unwrap()
                .command,
            Command::AlertsShow {
                alert: key,
                json: true
            }
        );
        assert_eq!(
            parse_str(&["alerts", "ack", shown.as_str(), "--json"])
                .unwrap()
                .command,
            Command::AlertsAck {
                alert: key,
                json: true
            }
        );
        assert_eq!(
            parse_str(&["incidents", "list"]).unwrap().command,
            Command::IncidentsList {
                params: IncidentsListParams::default(),
                json: false
            }
        );
        assert_eq!(
            parse_str(&[
                "incidents",
                "list",
                "--since",
                "c7",
                "--limit",
                "100",
                "--json"
            ])
            .unwrap()
            .command,
            Command::IncidentsList {
                params: IncidentsListParams {
                    since: Some(Cursor::new("c7").unwrap()),
                    limit: PageSize::new(100),
                },
                json: true
            }
        );
        assert_eq!(
            parse_str(&["incidents", "show", shown.as_str(), "--json"])
                .unwrap()
                .command,
            Command::IncidentsShow {
                incident: key,
                json: true
            }
        );
        assert_eq!(parse_str(&["--help"]).unwrap().command, Command::Help);
        assert_eq!(parse_str(&["help"]).unwrap().command, Command::Help);
        assert_eq!(parse_str(&["-h"]).unwrap().command, Command::Help);
        assert_eq!(parse_str(&["--version"]).unwrap().command, Command::Version);
    }

    #[test]
    fn the_default_socket_is_the_agents_default() {
        use antimalware_common::limits::SOCKET_PATH_MAX_BYTES;
        use antimalware_common::{ControlConfig, SocketPath};

        let agent = ControlConfig::default().socket_path;
        assert_eq!(agent.path().as_str(), SOCKET_PATH);
        assert_eq!(default_socket(), PathBuf::from(agent.path().as_str()));
        assert!(SOCKET_PATH.len() <= SOCKET_PATH_MAX_BYTES);
        assert_eq!(SocketPath::new(SOCKET_PATH).as_ref(), Ok(&agent));
    }

    #[test]
    fn bad_command_lines_are_errors() {
        for (args, message) in [
            (&[][..], "no command given"),
            (&["frob"][..], "unknown command `frob`"),
            (
                &["status", "--verbose"][..],
                "unknown option --verbose for `status`",
            ),
            (&["events"][..], "`events` needs a subcommand: tail"),
            (
                &["events", "list"][..],
                "unknown subcommand `events list`; known: tail",
            ),
            (
                &["events", "tail", "--kind"][..],
                "--kind needs an event kind",
            ),
            (
                &["alerts"][..],
                "`alerts` needs a subcommand: list, show, ack, tail",
            ),
            (
                &["alerts", "ack"][..],
                "`alerts ack` needs an alert id: <boot id>/<event id>",
            ),
            (
                &["alerts", "ack", "--force", "x"][..],
                "unknown option --force for `alerts ack`",
            ),
            (
                &["alerts", "frob"][..],
                "unknown subcommand `alerts frob`; known: list, show, ack, tail",
            ),
            (
                &["alerts", "list", "--all"][..],
                "unknown option --all for `alerts list`",
            ),
            (&["alerts", "list", "--since"][..], "--since needs a cursor"),
            (&["alerts", "tail", "--since"][..], "--since needs a cursor"),
            (
                &["alerts", "tail", "--since", "a b"][..],
                "invalid cursor `a b`: pass a cursor ctl printed, unchanged",
            ),
            (
                &["alerts", "tail", "--since", "a", "--since", "b"][..],
                "--since given twice",
            ),
            (
                &["alerts", "tail", "--unacked"][..],
                "unknown option --unacked for `alerts tail`",
            ),
            (
                &["alerts", "list", "--reconnect"][..],
                "unknown option --reconnect for `alerts list`",
            ),
            (
                &["status", "--reconnect"][..],
                "unknown option --reconnect for `status`",
            ),
            (
                &["alerts", "list", "--since", "a b"][..],
                "invalid cursor `a b`: pass a cursor ctl printed, unchanged",
            ),
            (
                &["alerts", "list", "--since", "a", "--since", "b"][..],
                "--since given twice",
            ),
            (&["alerts", "list", "--limit"][..], "--limit needs a number"),
            (
                &["alerts", "list", "--limit", "0"][..],
                "--limit takes 1 to 1000, not `0`",
            ),
            (
                &["alerts", "list", "--limit", "1001"][..],
                "--limit takes 1 to 1000, not `1001`",
            ),
            (
                &["alerts", "list", "--limit", "+5"][..],
                "--limit takes 1 to 1000, not `+5`",
            ),
            (
                &["alerts", "list", "--limit", "99999999999"][..],
                "--limit takes 1 to 1000, not `99999999999`",
            ),
            (
                &["alerts", "list", "--limit", "5", "--limit", "6"][..],
                "--limit given twice",
            ),
            (
                &["alerts", "show"][..],
                "`alerts show` needs an alert id: <boot id>/<event id>",
            ),
            (
                &["alerts", "show", "--unacked"][..],
                "unknown option --unacked for `alerts show`",
            ),
            (
                &["alerts", "show", "42"][..],
                "invalid alert id `42`: expected <boot id>/<event id>, as `alerts list` prints it",
            ),
            (
                &["alerts", "show", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/-1"][..],
                "invalid alert id `0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/-1`: expected <boot id>/<event id>, as `alerts list` prints it",
            ),
            (
                &[
                    "alerts",
                    "show",
                    "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/x\u{1b}",
                ][..],
                "invalid alert id `0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/x\\x1b`: expected <boot id>/<event id>, as `alerts list` prints it",
            ),
            (
                &[
                    "alerts",
                    "show",
                    "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/1",
                    "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/2",
                ][..],
                "unexpected argument 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/2",
            ),
            (
                &["incidents"][..],
                "`incidents` needs a subcommand: list, show",
            ),
            (
                &["incidents", "ack"][..],
                "unknown subcommand `incidents ack`; known: list, show",
            ),
            (
                &["incidents", "list", "--limit", "101"][..],
                "--limit takes 1 to 100, not `101`",
            ),
            (
                &["incidents", "list", "--limit", "0"][..],
                "--limit takes 1 to 100, not `0`",
            ),
            (
                &["incidents", "list", "--unacked"][..],
                "unknown option --unacked for `incidents list`",
            ),
            (
                &["incidents", "list", "--since", "a b"][..],
                "invalid cursor `a b`: pass a cursor ctl printed, unchanged",
            ),
            (
                &["incidents", "show"][..],
                "`incidents show` needs an incident id: <boot id>/<event id>",
            ),
            (
                &["incidents", "show", "42"][..],
                "invalid incident id `42`: expected <boot id>/<event id>, as `incidents list` prints it",
            ),
            (&["actions"][..], "`actions` needs a subcommand: list"),
            (
                &["allowlist", "add"][..],
                "unknown subcommand `allowlist add`; known: list",
            ),
            (
                &["actions", "list", "--before"][..],
                "--before needs a number",
            ),
            (
                &["actions", "list", "--before", "18446744073709551616"][..],
                "--before takes a decimal cursor",
            ),
            (
                &["allowlist", "list", "--before", "01"][..],
                "--before takes a decimal cursor",
            ),
            (
                &["allowlist", "list", "--before", "1", "--before", "2"][..],
                "--before given twice",
            ),
            (&["rules"][..], "`rules` needs a subcommand: list"),
            (
                &["rules", "list", "--offset"][..],
                "--offset needs a number",
            ),
            (
                &["rules", "list", "--offset", "4294967296"][..],
                "--offset takes 0 to 4294967295",
            ),
            (
                &["rules", "list", "--offset", "0", "--offset", "1"][..],
                "--offset given twice",
            ),
            (&["config"][..], "`config` needs a subcommand: check, show"),
            (
                &["config", "show", "--file"][..],
                "unknown option --file for `config show`",
            ),
            (
                &["config", "reload"][..],
                "unknown subcommand `config reload`; known: check, show",
            ),
            (&["config", "check", "--file"][..], "--file needs a path"),
            (
                &["config", "check", "--file", ""][..],
                "--file needs a path",
            ),
            (
                &["config", "check", "--file", "/a", "--file", "/b"][..],
                "--file given twice",
            ),
            (
                &["config", "check", "--json"][..],
                "unknown option --json for `config check`",
            ),
            (&["--socket"][..], "--socket needs a path"),
            (&["--socket", ""][..], "--socket needs a path"),
            (
                &["--socket", "/a", "--socket", "/b", "status"][..],
                "--socket given twice",
            ),
            (&["--help", "status"][..], "unexpected argument status"),
            (&["status\u{1b}[2J"][..], "unknown command `status\\x1b[2J`"),
        ] {
            assert_eq!(parse_str(args).unwrap_err(), message, "{args:?}");
        }
        let err = parse_str(&["events", "tail", "--kind", "usb.attach"]).unwrap_err();
        assert!(err.starts_with("unknown event kind `usb.attach`"), "{err}");
    }

    #[test]
    fn non_utf8_arguments_are_errors_but_socket_paths_may_be_any_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(b"st\xffatus".to_vec());
        assert!(parse(vec![bad]).unwrap_err().contains("not UTF-8"));
        let path = OsString::from_vec(b"/tmp/\xff.sock".to_vec());
        let options = parse(vec!["--socket".into(), path.clone(), "status".into()]).unwrap();
        assert_eq!(options.socket, PathBuf::from(path));
    }
}
