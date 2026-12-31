//! The command line: global options, then a command and its options.
//!
//! No argument-parsing crate: the surface is small. A command is one
//! variant of [`Command`] with a parser for its own options in
//! [`parse_command`]; a new command (P5.1.x) adds a variant, a match arm
//! there, its help lines in `USAGE` and its handler in `main.rs`.

use std::ffi::OsString;
use std::path::PathBuf;

use syte_common::limits::{KIND_FILTER_MAX, PAGE_MAX_ITEMS};
use syte_common::{
    AlertsListParams, AlertsTailParams, AllowlistAddParams, BootId, Cursor, Direction, EventId,
    EventKey, EventKind, INCIDENTS_PAGE_SIZE, Ident, IncidentsListParams, ManualAction,
    MessageText, Mode, NETWORK_PAGE_SIZE, NameText, NetworkParams, PageSize, ProcessKey, Protocol,
    RecordsParams, RespondParams, RulesListParams, RulesSetParams, SOCKET_PATH, Severity, Text,
    WallTime,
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
    /// `network`: one page of independent network evidence.
    Network {
        params: NetworkParams,
        filter: NetworkFilter,
        json: bool,
    },
    /// `rules list [--offset <n>] [--json]`.
    RulesList { params: RulesListParams, json: bool },
    /// `allowlist list [--before <id>] [--json]`.
    AllowlistList { params: RecordsParams, json: bool },
    /// `actions list [--before <seq>] [--json]`.
    ActionsList { params: RecordsParams, json: bool },
    /// `respond <action> <alert-id>`: preview unless given a confirmation token.
    Respond { params: RespondParams, json: bool },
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
    /// `allowlist add --scope <s> --value <v>... [--rule <id>] [--expires
    /// <when>] --reason <text> [--json]`.
    AllowlistAdd {
        /// The request; `expires` already resolved against the clock.
        params: AllowlistAddParams,
        /// Print the answer as JSON.
        json: bool,
    },
    /// `allowlist remove <id> [--json]`.
    AllowlistRemove {
        /// The entry id.
        id: u64,
        /// Print the answer as JSON.
        json: bool,
    },
    /// `rules set <id> [--mode <m>] [--severity <s>] [--json]`.
    RulesSet {
        /// The request.
        params: RulesSetParams,
        /// Print the answer as JSON.
        json: bool,
    },
    /// `rules reset <id> [--json]`.
    RulesReset {
        /// The rule id.
        rule: NameText,
        /// Print the answer as JSON.
        json: bool,
    },
    /// `mode <off|audit|protect> [--config <path>]`.
    Mode {
        /// The global response mode to write.
        mode: Mode,
        /// The file; the agent's default path when `None`.
        config: Option<PathBuf>,
    },
    /// `config check [--file <path>]`.
    ConfigCheck {
        /// The file; the agent's default path when `None`.
        file: Option<PathBuf>,
    },
    /// `update check [--config <path>] [--root <dir>] [--status-file <path>] [--json]`.
    UpdateCheck {
        /// The configuration, staged root and status file.
        paths: crate::update::Paths,
        /// Print the status as JSON.
        json: bool,
    },
    /// `update status [--root <dir>] [--status-file <path>] [--json]`.
    UpdateStatus {
        /// The staged root and status file.
        paths: crate::update::Paths,
        /// Print the status as JSON.
        json: bool,
    },
    /// `update apply [--auto] [--config <path>] [--root <dir>] [--status-file <path>] [--json]`.
    UpdateApply {
        /// The configuration, staged root and status file.
        paths: crate::update::Paths,
        /// Run as the timer: only what `[updates]` allows, quietly.
        auto: bool,
        /// Print the status as JSON.
        json: bool,
    },
    /// `scan <path> [--json]`.
    Scan {
        /// The file or directory, as given (`main.rs` makes it absolute).
        path: PathBuf,
        /// Print each answer line as received.
        json: bool,
    },
    /// `help`, `--help`, `-h`.
    Help,
    /// `--version`.
    Version,
}

/// Local display filters. Never change the page, cursor or scope sent over IPC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkFilter {
    pub protocol: Option<Protocol>,
    pub direction: Option<Direction>,
    pub process: Option<(BootId, ProcessKey)>,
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
        "network" => parse_network(args),
        "scan" => parse_scan(args),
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
        "allowlist" => {
            let sub = args
                .next()
                .ok_or("`allowlist` needs a subcommand: list, add, remove")?;
            match text(&sub)? {
                "list" => parse_records(args, "allowlist"),
                "add" => parse_allowlist_add(args, now()),
                "remove" => {
                    let (id, json) = parse_one(args, "allowlist remove", "an entry id")?;
                    let id = decimal(&id).filter(|n| n.to_string() == id).ok_or(
                        "`allowlist remove` takes a decimal entry id, as allowlist list shows it",
                    )?;
                    Ok(Command::AllowlistRemove { id, json })
                }
                other => Err(format!(
                    "unknown subcommand `allowlist {}`; known: list, add, remove",
                    crate::output::escape(other)
                )),
            }
        }
        name @ "actions" => parse_records_list(args, name),
        "respond" => parse_respond(args),
        "rules" => {
            let sub = args
                .next()
                .ok_or("`rules` needs a subcommand: list, set, reset")?;
            match text(&sub)? {
                "list" => parse_rules_list(args),
                "set" => parse_rules_set(args),
                "reset" => {
                    let (rule, json) = parse_one(args, "rules reset", "a rule id")?;
                    Ok(Command::RulesReset {
                        rule: NameText::from(rule.as_str()),
                        json,
                    })
                }
                other => Err(format!(
                    "unknown subcommand `rules {}`; known: list, set, reset",
                    crate::output::escape(other)
                )),
            }
        }
        "mode" => parse_mode(args),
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
        "update" => {
            let sub = args
                .next()
                .ok_or("`update` needs a subcommand: check, status, apply")?;
            match text(&sub)? {
                name @ ("check" | "status" | "apply") => parse_update(args, name),
                other => Err(format!(
                    "unknown subcommand `update {}`; known: check, status, apply",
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

/// `scan <path> [--json]`: the path may be any bytes; an argument
/// starting with `--` is an option.
fn parse_scan(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut path = None;
    let mut json = false;
    for arg in args {
        if arg.as_encoded_bytes().starts_with(b"--") {
            match text(&arg)? {
                "--json" => json = true,
                other => return Err(unknown("scan", other)),
            }
        } else if path.is_none() && !arg.is_empty() {
            path = Some(PathBuf::from(arg));
        } else {
            return Err(format!(
                "unexpected argument {}",
                crate::output::escape(&arg.to_string_lossy())
            ));
        }
    }
    let path = path.ok_or("`scan` needs a file or directory")?;
    Ok(Command::Scan { path, json })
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
    parse_records(args, name)
}

fn parse_network(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let (mut before, mut limit, mut protocol, mut direction, mut process) =
        (None, None, None, None, None);
    let mut json = false;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--json" => json = true,
            "--before" => once(&mut before, args, "--before", "a cursor")?,
            "--limit" => once(&mut limit, args, "--limit", "a number")?,
            "--protocol" => once(&mut protocol, args, "--protocol", "tcp or udp")?,
            "--direction" => once(&mut direction, args, "--direction", "inbound or outbound")?,
            "--process" => once(&mut process, args, "--process", "<boot>/<pid>@<start_ns>")?,
            other => return Err(unknown("network", other)),
        }
    }
    let mut params = NetworkParams::default();
    if let Some(value) = before {
        params.before = Some(
            decimal(&value)
                .filter(|n| *n != 0 && n.to_string() == value)
                .ok_or("--before takes a positive decimal cursor")?,
        );
    }
    if let Some(value) = limit {
        params.limit = decimal(&value)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| (1..=NETWORK_PAGE_SIZE).contains(&usize::from(*n)))
            .ok_or_else(|| format!("--limit takes 1 to {NETWORK_PAGE_SIZE}"))?;
    }
    if json && (protocol.is_some() || direction.is_some() || process.is_some()) {
        return Err(
            "network --json returns the whole page; display filters require text output".into(),
        );
    }
    let protocol = match protocol.as_deref() {
        None => None,
        Some("tcp") => Some(Protocol::Tcp),
        Some("udp") => Some(Protocol::Udp),
        _ => return Err("--protocol takes tcp or udp".into()),
    };
    let direction = direction
        .map(|s| Direction::from_name(&s).map_err(|_| "--direction takes inbound or outbound"))
        .transpose()?;
    let process = process
        .map(|s| network_process(&s).ok_or("--process takes <boot>/<pid>@<start_ns>"))
        .transpose()?;
    Ok(Command::Network {
        params,
        filter: NetworkFilter {
            protocol,
            direction,
            process,
        },
        json,
    })
}

fn network_process(value: &str) -> Option<(BootId, ProcessKey)> {
    let (boot, key) = value.split_once('/')?;
    let boot = boot.parse::<BootId>().ok()?;
    let (pid, start) = key.split_once('@')?;
    let pid = u32::try_from(decimal(pid)?).ok()?;
    let key = ProcessKey::new(pid, decimal(start)?);
    (pid != 0 && format!("{boot}/{key}") == value).then_some((boot, key))
}

/// The options of `allowlist list` and `actions list` (`name`).
fn parse_records(args: &mut impl Iterator<Item = OsString>, name: &str) -> Result<Command, String> {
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

/// Require the exact printed spelling, including the decimal sequence.
fn response_key(value: &str, what: &str, source: &str) -> Result<EventKey, String> {
    let key = event_key(value, what, source)?;
    if key.boot_id == BootId::from_bytes([0; 16])
        || key.event_id.get() == 0
        || key.to_string() != value
    {
        return Err(format!(
            "pass {what} id unchanged from `{source}` (nonzero)"
        ));
    }
    Ok(key)
}

fn parse_respond(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let action = args.next().ok_or("`respond` needs an action")?;
    let action = match text(&action)? {
        "kill" => ManualAction::Kill,
        "kill-tree" => ManualAction::KillTree,
        "suspend" => ManualAction::Suspend,
        "suspend-tree" => ManualAction::SuspendTree,
        "resume" => ManualAction::Resume,
        "quarantine" => ManualAction::Quarantine,
        "restore" => ManualAction::Restore,
        "block-ip" => ManualAction::BlockIp,
        "unblock" => ManualAction::Unblock,
        _ => return Err("unknown action for `respond`".to_owned()),
    };
    let alert = args.next().ok_or("`respond` needs an alert id")?;
    let alert = response_key(text(&alert)?, "an alert", "alerts list")?;
    let mut apply = None;
    let mut receipt = None;
    let mut force = false;
    let mut json = false;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--json" if !json => json = true,
            "--force" if !force && action == ManualAction::Quarantine => force = true,
            "--apply" => once(&mut apply, args, "--apply", "<agent-boot>/<preview-seq>")?,
            "--receipt" => once(&mut receipt, args, "--receipt", "an effect sequence")?,
            "--json" => return Err("--json given twice".to_owned()),
            "--force" => return Err("--force is allowed once for quarantine only".to_owned()),
            other => return Err(unknown("respond", other)),
        }
    }
    if action.is_recovery() != receipt.is_some() {
        return Err("--receipt is required only for resume, restore and unblock".to_owned());
    }
    let receipt = receipt
        .map(|value| {
            decimal(&value)
                .filter(|n| *n != 0 && n.to_string() == value)
                .ok_or("--receipt takes a positive decimal audit sequence")
        })
        .transpose()?;
    let apply = apply
        .map(|value| response_key(&value, "a preview", "respond"))
        .transpose()?;
    if let (Some(token), Some(seq)) = (apply, receipt)
        && token.event_id.get() <= seq
    {
        return Err("--apply needs a preview newer than the effect receipt".to_owned());
    }
    Ok(Command::Respond {
        params: RespondParams {
            alert,
            action,
            apply,
            receipt,
            force,
        },
        json,
    })
}

/// The wall clock now.
fn now() -> WallTime {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    WallTime::from_unix_nanos(nanos)
}

/// One positional argument (`what`, for the message) and `--json`.
fn parse_one(
    args: &mut impl Iterator<Item = OsString>,
    command: &str,
    what: &str,
) -> Result<(String, bool), String> {
    let mut value = None;
    let mut json = false;
    for arg in args {
        match text(&arg)? {
            "--json" => json = true,
            other if other.starts_with('-') => return Err(unknown(command, other)),
            other => {
                if value.is_some() {
                    return Err(format!(
                        "unexpected argument {}",
                        crate::output::escape(other)
                    ));
                }
                value = Some(other.to_owned());
            }
        }
    }
    let value = value.ok_or_else(|| format!("`{command}` needs {what}"))?;
    Ok((value, json))
}

/// The value of an option given once.
fn once(
    slot: &mut Option<String>,
    args: &mut impl Iterator<Item = OsString>,
    name: &str,
    what: &str,
) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{name} given twice"));
    }
    let value = args.next().ok_or_else(|| format!("{name} needs {what}"))?;
    *slot = Some(text(&value)?.to_owned());
    Ok(())
}

fn parse_allowlist_add(
    args: &mut impl Iterator<Item = OsString>,
    now: WallTime,
) -> Result<Command, String> {
    let (mut scope, mut rule, mut expires, mut reason) = (None, None, None, None);
    let mut values: Vec<String> = Vec::new();
    let mut json = false;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--json" => json = true,
            "--scope" => once(&mut scope, args, "--scope", "a scope")?,
            "--rule" => once(&mut rule, args, "--rule", "a rule id")?,
            "--expires" => once(&mut expires, args, "--expires", "a duration or a time")?,
            "--reason" => once(&mut reason, args, "--reason", "a text")?,
            "--value" => {
                let value = args.next().ok_or("--value needs a value")?;
                values.push(text(&value)?.to_owned());
            }
            other => return Err(unknown("allowlist add", other)),
        }
    }
    let scope = scope.ok_or("`allowlist add` needs --scope: path, hash, lineage, user or rule")?;
    let scope = Ident::new(&scope)
        .ok()
        .filter(|s| ["path", "hash", "lineage", "user", "rule"].contains(&s.as_str()))
        .ok_or_else(|| {
            format!(
                "unknown scope `{}`; known: path, hash, lineage, user, rule",
                crate::output::escape(&scope)
            )
        })?;
    let value = match (scope.as_str(), values.as_slice()) {
        (_, []) => return Err("`allowlist add` needs --value".to_owned()),
        // A lineage is 2 to 4 paths, oldest first, joined by NUL.
        ("lineage", paths) => paths.join("\0"),
        (_, [one]) => one.clone(),
        _ => return Err("--value given twice (only a lineage takes 2 to 4)".to_owned()),
    };
    let reason = reason.ok_or("`allowlist add` needs --reason: why the exemption is safe")?;
    if reason.trim().is_empty() || reason.len() > 512 || reason.chars().any(char::is_control) {
        return Err("--reason takes 1 to 512 bytes of text without control characters".to_owned());
    }
    let value = Text::from_bytes(value.as_bytes());
    if value.is_truncated() {
        return Err("--value is longer than 16387 bytes".to_owned());
    }
    let expires = expires.map(|e| expiry(&e, now)).transpose()?;
    Ok(Command::AllowlistAdd {
        params: AllowlistAddParams {
            scope,
            value,
            rule: rule.map(|r| NameText::from(r.as_str())),
            expires,
            reason: MessageText::from(reason.as_str()),
        },
        json,
    })
}

/// `--expires`: a duration from `now` (`90s`, `30m`, `12h`, `7d`) or a
/// UTC time `YYYY-MM-DDTHH:MM:SSZ`.
fn expiry(value: &str, now: WallTime) -> Result<WallTime, String> {
    let invalid = || {
        format!(
            "invalid --expires `{}`: a duration such as 30m, 12h or 7d, or a UTC time such as \
             2027-01-31T00:00:00Z",
            crate::output::escape(value)
        )
    };
    let unit = match value.as_bytes().last() {
        Some(b's') => Some(1),
        Some(b'm') => Some(60),
        Some(b'h') => Some(3600),
        Some(b'd') => Some(86_400),
        _ => None,
    };
    if let (Some(unit), Some(n)) = (unit, value.get(..value.len() - 1).and_then(decimal)) {
        let nanos = n
            .checked_mul(unit)
            .and_then(|s| s.checked_mul(1_000_000_000))
            .filter(|&n| n > 0)
            .and_then(|n| now.as_unix_nanos().checked_add(n))
            .ok_or_else(invalid)?;
        return Ok(WallTime::from_unix_nanos(nanos));
    }
    rfc3339_utc(value).ok_or_else(invalid)
}

/// `YYYY-MM-DDTHH:MM:SSZ` as a wall time; `None` for any other text.
fn rfc3339_utc(value: &str) -> Option<WallTime> {
    let b = value.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |range: std::ops::Range<usize>| decimal(value.get(range)?);
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, s) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days_in = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if y < 1970
        || !(1..=12).contains(&mo)
        || d == 0
        || d > days_in[usize::try_from(mo - 1).ok()?]
        || h > 23
        || mi > 59
        || s > 59
    {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y, m) = if mo <= 2 {
        (y - 1, mo + 9)
    } else {
        (y, mo - 3)
    };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + h * 3600 + mi * 60 + s;
    secs.checked_mul(1_000_000_000)
        .map(WallTime::from_unix_nanos)
}

fn parse_rules_set(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let (mut rule, mut mode, mut severity) = (None, None, None);
    let mut json = false;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--json" => json = true,
            "--mode" => once(&mut mode, args, "--mode", "off, audit or protect")?,
            "--severity" => once(&mut severity, args, "--severity", "a severity")?,
            other if other.starts_with('-') => return Err(unknown("rules set", other)),
            other => {
                if rule.is_some() {
                    return Err(format!(
                        "unexpected argument {}",
                        crate::output::escape(other)
                    ));
                }
                rule = Some(other.to_owned());
            }
        }
    }
    let rule = rule.ok_or("`rules set` needs a rule id")?;
    if mode.is_none() && severity.is_none() {
        return Err("`rules set` needs --mode or --severity".to_owned());
    }
    let mode = mode.map(|m| mode_name(&m)).transpose()?;
    let severity = severity
        .map(|s| {
            Severity::from_name(&s).map_err(|_| {
                format!(
                    "unknown severity `{}`; known: info, low, medium, high, critical",
                    crate::output::escape(&s)
                )
            })
        })
        .transpose()?;
    Ok(Command::RulesSet {
        params: RulesSetParams {
            rule: NameText::from(rule.as_str()),
            mode,
            severity,
        },
        json,
    })
}

fn mode_name(name: &str) -> Result<Mode, String> {
    Mode::from_name(name).map_err(|_| {
        format!(
            "unknown mode `{}`; known: off, audit, protect",
            crate::output::escape(name)
        )
    })
}

fn parse_mode(args: &mut impl Iterator<Item = OsString>) -> Result<Command, String> {
    let mut mode = None;
    let mut config = None;
    while let Some(arg) = args.next() {
        match text(&arg)? {
            "--config" => {
                if config.is_some() {
                    return Err("--config given twice".to_owned());
                }
                let path = args.next().filter(|p| !p.is_empty());
                config = Some(PathBuf::from(path.ok_or("--config needs a path")?));
            }
            other if other.starts_with('-') => return Err(unknown("mode", other)),
            other => {
                if mode.is_some() {
                    return Err(format!(
                        "unexpected argument {}",
                        crate::output::escape(other)
                    ));
                }
                mode = Some(mode_name(other)?);
            }
        }
    }
    let mode = mode.ok_or("`mode` needs a mode: off, audit or protect")?;
    Ok(Command::Mode { mode, config })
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

/// The options of `update check`, `status` and `apply` (`name`).
fn parse_update(args: &mut impl Iterator<Item = OsString>, name: &str) -> Result<Command, String> {
    let mut paths = crate::update::Paths::default();
    let (mut json, mut auto) = (false, false);
    while let Some(arg) = args.next() {
        let arg = text(&arg)?;
        let slot = match arg {
            "--json" => {
                json = true;
                continue;
            }
            "--auto" if name == "apply" => {
                auto = true;
                continue;
            }
            "--config" if name != "status" => &mut paths.config,
            "--root" => &mut paths.root,
            "--status-file" => &mut paths.status_file,
            other => return Err(unknown(&format!("update {name}"), other)),
        };
        if slot.is_some() {
            return Err(format!("{arg} given twice"));
        }
        let path = args.next().filter(|p| !p.is_empty());
        *slot = Some(PathBuf::from(
            path.ok_or_else(|| format!("{arg} needs a path"))?,
        ));
    }
    if paths.root.as_deref().is_some_and(|r| !r.is_absolute()) {
        return Err("--root needs an absolute path".to_owned());
    }
    Ok(match name {
        "check" => Command::UpdateCheck { paths, json },
        "status" => Command::UpdateStatus { paths, json },
        _ => Command::UpdateApply { paths, auto, json },
    })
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
    fn network_limits_and_lifetime_filters() {
        let boot = BootId::from_bytes([8; 16]);
        let process = format!("{boot}/42@70");
        assert_eq!(
            parse_str(&["network", "--json"]).unwrap().command,
            Command::Network {
                params: NetworkParams::default(),
                filter: NetworkFilter::default(),
                json: true,
            }
        );
        assert_eq!(
            parse_str(&[
                "network",
                "--limit",
                "1",
                "--before",
                "18446744073709551615",
                "--protocol",
                "tcp",
                "--direction",
                "inbound",
                "--process",
                &process,
            ])
            .unwrap()
            .command,
            Command::Network {
                params: NetworkParams {
                    before: Some(u64::MAX),
                    limit: 1
                },
                filter: NetworkFilter {
                    protocol: Some(Protocol::Tcp),
                    direction: Some(Direction::Inbound),
                    process: Some((boot, ProcessKey::new(42, 70))),
                },
                json: false,
            }
        );
        for args in [
            &["network", "--limit", "0"][..],
            &["network", "--limit", "65"],
            &["network", "--before", "0"],
            &["network", "--before", "01"],
            &["network", "--limit", "1", "--limit", "64"],
            &["network", "--protocol", "udp", "--json"],
            &["network", "--direction", "either"],
            &["network", "--protocol", "raw"],
            &["network", "--process", "42"],
            &["network", "--process", "42@70"],
            &["network", "--process", &format!("{boot}/0@70")],
            &["network", "--process", &format!("{boot}/4294967296@70")],
        ] {
            assert!(parse_str(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn respond_previews_by_default_and_requires_a_receipt_only_for_recovery() {
        let alert = EventKey {
            boot_id: BootId::from_bytes([1; 16]),
            event_id: EventId::new(7),
        };
        let id = alert.to_string();
        for &action in ManualAction::ALL {
            let name = action.as_str().replace('_', "-");
            let mut args = vec!["respond", &name, &id];
            let recovery = matches!(
                action,
                ManualAction::Resume | ManualAction::Restore | ManualAction::Unblock
            );
            if recovery {
                assert!(parse_str(&args).is_err());
                args.extend(["--receipt", "3"]);
            }
            assert_eq!(
                parse_str(&args).unwrap().command,
                Command::Respond {
                    params: RespondParams {
                        alert,
                        action,
                        apply: None,
                        receipt: recovery.then_some(3),
                        force: false,
                    },
                    json: false,
                }
            );
            args.extend(["--receipt", "4"]);
            assert!(parse_str(&args).is_err());
        }
    }

    #[test]
    fn respond_rejects_ambiguous_selectors_and_overrides() {
        let boot = BootId::from_bytes([0xab; 16]);
        let id = format!("{boot}/7");
        for bad in [
            "42".to_owned(),
            format!("{boot}/0"),
            format!("{boot}/01"),
            format!("{boot}/+1"),
            format!("{boot}/1/2"),
            format!("{boot}/18446744073709551616"),
            format!("{}/7", BootId::from_bytes([0; 16])),
            id.to_uppercase(),
        ] {
            assert!(parse_str(&["respond", "kill", &bad]).is_err());
            assert!(parse_str(&["respond", "kill", &id, "--apply", &bad]).is_err());
        }
        for args in [
            &["kill_tree", &id][..],
            &["kill", &id, "--pid", "42"],
            &["kill", &id, "--force"],
            &["quarantine", &id, "--force", "--force"],
            &["suspend", &id, "--json", "--json"],
            &["block-ip", &id, "--apply"],
            &["block-ip", &id, "--apply", &id, "--apply", &id],
            &["resume", &id, "--receipt", "0"],
            &["resume", &id, "--receipt", "+1"],
            &["restore", &id, "--receipt", "05"],
            &["restore", &id, "--receipt", "1", "--force"],
            &["unblock", &id, "--receipt", "7", "--apply", &id],
        ] {
            let mut command = vec!["respond"];
            command.extend_from_slice(args);
            assert!(parse_str(&command).is_err(), "{command:?}");
        }
    }

    #[test]
    fn scan_takes_one_path_and_json() {
        assert_eq!(
            parse_str(&["scan", "tmp/x", "--json"]).unwrap().command,
            Command::Scan {
                path: PathBuf::from("tmp/x"),
                json: true,
            }
        );
        for (args, message) in [
            (&["scan"][..], "`scan` needs a file or directory"),
            (&["scan", "--json"][..], "`scan` needs a file or directory"),
            (&["scan", "a", "b"][..], "unexpected argument b"),
            (
                &["scan", "a", "--deep"][..],
                "unknown option --deep for `scan`",
            ),
        ] {
            assert_eq!(parse_str(args).unwrap_err(), message, "{args:?}");
        }
    }

    #[test]
    fn commands_and_options_parse() {
        let status = parse_str(&["status"]).unwrap();
        assert_eq!(status.command, Command::Status { json: false });
        assert_eq!(status.socket, PathBuf::from("/run/syte/ctl.sock"));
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
        use syte_common::limits::SOCKET_PATH_MAX_BYTES;
        use syte_common::{ControlConfig, SocketPath};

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
                &["allowlist", "frob"][..],
                "unknown subcommand `allowlist frob`; known: list, add, remove",
            ),
            (
                &["allowlist", "add", "--value", "/opt/a", "--reason", "r"][..],
                "`allowlist add` needs --scope: path, hash, lineage, user or rule",
            ),
            (
                &[
                    "allowlist",
                    "add",
                    "--scope",
                    "file",
                    "--value",
                    "/a",
                    "--reason",
                    "r",
                ][..],
                "unknown scope `file`; known: path, hash, lineage, user, rule",
            ),
            (
                &["allowlist", "add", "--scope", "path", "--value", "/opt/a"][..],
                "`allowlist add` needs --reason: why the exemption is safe",
            ),
            (
                &[
                    "allowlist",
                    "add",
                    "--scope",
                    "path",
                    "--value",
                    "/a",
                    "--reason",
                    " ",
                ][..],
                "--reason takes 1 to 512 bytes of text without control characters",
            ),
            (
                &[
                    "allowlist",
                    "add",
                    "--scope",
                    "path",
                    "--value",
                    "/a",
                    "--value",
                    "/b",
                    "--reason",
                    "r",
                ][..],
                "--value given twice (only a lineage takes 2 to 4)",
            ),
            (
                &[
                    "allowlist",
                    "add",
                    "--scope",
                    "path",
                    "--value",
                    "/a",
                    "--reason",
                    "r",
                    "--expires",
                    "5y",
                ][..],
                "invalid --expires `5y`: a duration such as 30m, 12h or 7d, or a UTC time such as 2027-01-31T00:00:00Z",
            ),
            (
                &["allowlist", "remove"][..],
                "`allowlist remove` needs an entry id",
            ),
            (
                &["allowlist", "remove", "07"][..],
                "`allowlist remove` takes a decimal entry id, as allowlist list shows it",
            ),
            (
                &["rules", "set", "X"][..],
                "`rules set` needs --mode or --severity",
            ),
            (
                &["rules", "set", "X", "--mode", "enforce"][..],
                "unknown mode `enforce`; known: off, audit, protect",
            ),
            (
                &["rules", "set", "X", "--severity", "huge"][..],
                "unknown severity `huge`; known: info, low, medium, high, critical",
            ),
            (&["rules", "reset"][..], "`rules reset` needs a rule id"),
            (&["mode"][..], "`mode` needs a mode: off, audit or protect"),
            (
                &["mode", "on"][..],
                "unknown mode `on`; known: off, audit, protect",
            ),
            (&["mode", "off", "--config"][..], "--config needs a path"),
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
            (
                &["rules"][..],
                "`rules` needs a subcommand: list, set, reset",
            ),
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
    fn changes_parse_with_lineages_and_expiries() {
        let now = WallTime::from_unix_nanos(1_000_000_000);
        let args = |list: &[&str]| list.iter().map(OsString::from).collect::<Vec<_>>();
        let lineage = parse_allowlist_add(
            &mut args(&[
                "--scope",
                "lineage",
                "--value",
                "/usr/bin/a",
                "--value",
                "/usr/bin/b",
                "--rule",
                "LOCAL-X",
                "--expires",
                "2h",
                "--reason",
                "ticket 7",
                "--json",
            ])
            .into_iter(),
            now,
        )
        .unwrap();
        let Command::AllowlistAdd { params, json } = lineage else {
            panic!("{lineage:?}");
        };
        assert!(json);
        assert_eq!(params.value.as_bytes(), b"/usr/bin/a\0/usr/bin/b");
        assert_eq!(params.rule.unwrap().as_str(), Some("LOCAL-X"));
        assert_eq!(
            params.expires,
            Some(WallTime::from_unix_nanos(1_000_000_000 + 7_200_000_000_000))
        );
        for (text, secs) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T12:34:56Z", 951_827_696),
            ("2027-01-31T00:00:00Z", 1_801_353_600),
        ] {
            let at = rfc3339_utc(text).unwrap();
            assert_eq!(at.as_unix_nanos(), secs * 1_000_000_000, "{text}");
            assert_eq!(&at.to_string()[..19], &text[..19]);
        }
        for bad in [
            "2027-02-29T00:00:00Z",
            "2027-01-31 00:00:00Z",
            "2027-01-31T24:00:00Z",
            "0s",
            "-5m",
        ] {
            assert!(expiry(bad, now).is_err(), "{bad}");
        }
        assert_eq!(
            parse_str(&["allowlist", "remove", "18446744073709551615", "--json"])
                .unwrap()
                .command,
            Command::AllowlistRemove {
                id: u64::MAX,
                json: true
            }
        );
        assert_eq!(
            parse_str(&[
                "rules",
                "set",
                "LOCAL-X",
                "--mode",
                "off",
                "--severity",
                "high"
            ])
            .unwrap()
            .command,
            Command::RulesSet {
                params: RulesSetParams {
                    rule: NameText::from("LOCAL-X"),
                    mode: Some(Mode::Off),
                    severity: Some(Severity::High),
                },
                json: false
            }
        );
        assert_eq!(
            parse_str(&["rules", "reset", "LOCAL-X"]).unwrap().command,
            Command::RulesReset {
                rule: NameText::from("LOCAL-X"),
                json: false
            }
        );
        assert_eq!(
            parse_str(&["mode", "protect", "--config", "/root/a.toml"])
                .unwrap()
                .command,
            Command::Mode {
                mode: Mode::Protect,
                config: Some(PathBuf::from("/root/a.toml"))
            }
        );
    }

    #[test]
    fn update_commands_parse() {
        use crate::update::Paths;
        assert_eq!(
            parse_str(&["update", "check"]).unwrap().command,
            Command::UpdateCheck {
                paths: Paths::default(),
                json: false
            }
        );
        assert_eq!(
            parse_str(&[
                "update",
                "apply",
                "--auto",
                "--config",
                "/etc/a.toml",
                "--root",
                "/tmp/stage",
                "--status-file",
                "/tmp/s.json",
                "--json"
            ])
            .unwrap()
            .command,
            Command::UpdateApply {
                paths: Paths {
                    config: Some(PathBuf::from("/etc/a.toml")),
                    root: Some(PathBuf::from("/tmp/stage")),
                    status_file: Some(PathBuf::from("/tmp/s.json")),
                },
                auto: true,
                json: true
            }
        );
        assert_eq!(
            parse_str(&["update", "status", "--json"]).unwrap().command,
            Command::UpdateStatus {
                paths: Paths::default(),
                json: true
            }
        );
        for (args, message) in [
            (
                &["update"][..],
                "`update` needs a subcommand: check, status, apply",
            ),
            (
                &["update", "install"][..],
                "unknown subcommand `update install`; known: check, status, apply",
            ),
            (
                &["update", "check", "--auto"][..],
                "unknown option --auto for `update check`",
            ),
            (
                &["update", "status", "--config", "/a"][..],
                "unknown option --config for `update status`",
            ),
            (
                &["update", "apply", "--config"][..],
                "--config needs a path",
            ),
            (
                &["update", "apply", "--root", "a", "--root", "b"][..],
                "--root given twice",
            ),
            (
                &["update", "apply", "--root", "stage"][..],
                "--root needs an absolute path",
            ),
        ] {
            assert_eq!(parse_str(args).unwrap_err(), message, "{args:?}");
        }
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
