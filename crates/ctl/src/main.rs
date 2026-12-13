//! Admin CLI: talks to the local agent over its unix control socket.
//!
//! A small synchronous client: one connection per run, one request, the
//! answer read with a timeout (a stream without one). `config check`
//! needs no connection: it runs the agent binary's `--check-config`. `USAGE` lists the
//! commands and the exit codes; `crates/ctl/README.md` repeats them.
//!
//! Signals: Rust ignores SIGPIPE, so a closed stdout (`ctl events tail |
//! head`) shows up as a write error, on which `ctl` exits 0 without a
//! message. SIGINT keeps its default action: the process ends at once,
//! silently.

mod args;
mod conn;
mod output;

use std::ffi::OsString;
use std::io::{self, ErrorKind, Write};
use std::process::ExitCode;
use std::time::Duration;

use antimalware_common::{
    EndReason, EventsTailParams, KindFilter, NAME, Request, Response, SCHEMA_VERSION, StatusParams,
};

use args::{Command, Options};
use conn::{Conn, Failure};

/// Success, including a stream the agent ended with `complete` or
/// `shutdown`.
pub const EXIT_OK: u8 = 0;
/// The agent answered with an error, or output could not be written.
pub const EXIT_ERROR: u8 = 1;
/// Bad arguments.
pub const EXIT_USAGE: u8 = 2;
/// The agent is not running: no socket, or nothing listens on it.
pub const EXIT_UNREACHABLE: u8 = 3;
/// The socket exists but this user may not connect to it.
pub const EXIT_PERMISSION: u8 = 4;
/// The agent's answer broke the protocol: another schema version, a
/// malformed or unexpected line, or the connection closed early.
pub const EXIT_PROTOCOL: u8 = 5;
/// No answer within the timeout.
pub const EXIT_TIMEOUT: u8 = 6;
/// The agent ended the stream because this client read too slowly (or
/// for a reason this `ctl` does not know).
pub const EXIT_STREAM_ENDED: u8 = 7;
/// `config check`: the agent would refuse the file (invalid or unsafe).
pub const EXIT_CONFIG_INVALID: u8 = 8;
/// `config check`: the file could not be read (missing, permission
/// denied), so it could not be judged.
pub const EXIT_CONFIG_UNREADABLE: u8 = 9;

/// The agent binary `config check` runs: the one installed next to `ctl`.
pub const AGENT_BIN: &str = "antimalware-agent";

/// Exit codes of the agent's `--check-config` (its `daemon` module):
/// valid, refused, unreadable.
const AGENT_CHECK_OK: i32 = 0;
const AGENT_CHECK_REFUSED: i32 = 3;
const AGENT_CHECK_UNREADABLE: i32 = 5;

/// How long `status` waits for its answer.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(10);

/// Debug builds only: replaces [`STATUS_TIMEOUT`] (milliseconds), so the
/// integration tests can check the timeout without waiting for it.
/// Release builds never read it.
pub const TEST_TIMEOUT_VAR: &str = "ANTIMALWARE_CTL_TEST_TIMEOUT_MS";

fn status_timeout() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var(TEST_TIMEOUT_VAR)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        return Duration::from_millis(ms);
    }
    STATUS_TIMEOUT
}

const USAGE: &str = "\
usage: antimalware-ctl [--socket <path>] <command> [options]

commands:
  status [--json]                 the agent's identity, uptime and counters;
                                  --json prints the response body as JSON
  events tail [--kind <kind>]... [--json]
                                  live events, one line each, until the agent
                                  stops or ctl is interrupted; --kind selects
                                  kinds (process.exec, file.create, ...);
                                  --json prints each event line as received
  config check [--file <path>]    check agent.toml as the agent reads it at
                                  start and on reload (default
                                  /etc/antimalware/agent.toml); works with
                                  the agent stopped; run as root
  help                            this text

options:
  --socket <path>   the agent's control socket (default /run/antimalware/ctl.sock;
                    ctl does not read agent.toml)
  --version         print the version

exit codes:
  0  success (a stream ended by the agent's shutdown included)
  1  the agent answered with an error, or output failed
  2  usage error
  3  the agent is not running (no socket, or nothing listens on it)
  4  permission denied on the socket (root or the admin group only)
  5  protocol error (version mismatch, malformed or unexpected answer)
  6  no answer from the agent in time
  7  the agent ended the stream: this client read too slowly
  8  config check: the agent would refuse the file
  9  config check: the file could not be read (missing, permission denied)

Text from the agent is printed with control characters escaped.
";

fn main() -> ExitCode {
    ExitCode::from(run(std::env::args_os().skip(1)))
}

fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    let options = match args::parse(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("antimalware-ctl: {message}\n\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    let result = match &options.command {
        Command::Help => print(USAGE),
        Command::Version => print(&format!(
            "antimalware-ctl {} (protocol v{SCHEMA_VERSION})\n",
            env!("CARGO_PKG_VERSION")
        )),
        Command::Status { json } => status(&options, *json),
        Command::EventsTail { kinds, json } => tail(&options, kinds, *json),
        Command::ConfigCheck { file } => config_check(file.as_deref()),
    };
    match result {
        Ok(code) => code,
        Err(failure) => {
            if !failure.message.is_empty() {
                eprintln!("antimalware-ctl: {}", failure.message);
            }
            failure.code
        }
    }
}

/// Writes to stdout; a closed stdout ends `ctl` quietly with 0.
fn write_out(out: &mut impl Write, bytes: &[u8]) -> Result<(), Failure> {
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Err(Failure::quiet(EXIT_OK)),
        Err(e) => Err(Failure::new(
            EXIT_ERROR,
            format!("cannot write output: {e}"),
        )),
    }
}

fn print(text: &str) -> Result<u8, Failure> {
    write_out(&mut io::stdout().lock(), text.as_bytes()).map(|()| EXIT_OK)
}

fn status(options: &Options, json: bool) -> Result<u8, Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout()))?;
    conn.send(Request::Status(StatusParams {}))?;
    let (_, line) = conn.next()?.ok_or_else(Failure::closed)?;
    match line.response {
        Response::Status(status) => {
            let text = if json {
                let mut text = serde_json::to_string(&status).map_err(|e| {
                    Failure::new(EXIT_ERROR, format!("cannot encode the status: {e}"))
                })?;
                text.push('\n');
                text
            } else {
                output::status(&status)
            };
            print(&text)
        }
        other => Err(Failure::unexpected(&other)),
    }
}

fn tail(
    options: &Options,
    kinds: &[antimalware_common::EventKind],
    json: bool,
) -> Result<u8, Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout()))?;
    let params = EventsTailParams {
        kinds: KindFilter::new(kinds.iter().copied()),
    };
    conn.send(Request::EventsTail(params))?;
    // A stream may stay quiet for as long as nothing happens.
    conn.set_timeout(None)?;
    let mut out = io::stdout().lock();
    loop {
        let Some((raw, line)) = conn.next()? else {
            return Err(Failure::new(
                EXIT_PROTOCOL,
                "the agent closed the stream without ending it".to_owned(),
            ));
        };
        match line.response {
            Response::Event(event) => {
                let mut bytes = if json {
                    raw
                } else {
                    output::event(&event).into_bytes()
                };
                bytes.push(b'\n');
                write_out(&mut out, &bytes)?;
            }
            Response::Lost(lost) => eprintln!(
                "antimalware-ctl: the agent dropped {} events for this client (it read too slowly)",
                lost.count
            ),
            Response::End(end) => {
                return match end.reason {
                    EndReason::Complete => Ok(EXIT_OK),
                    EndReason::Shutdown => {
                        eprintln!("antimalware-ctl: the agent is shutting down; stream ended");
                        Ok(EXIT_OK)
                    }
                    EndReason::TooSlow => Err(Failure::new(
                        EXIT_STREAM_ENDED,
                        "the agent ended the stream: this client read too slowly".to_owned(),
                    )),
                    EndReason::Other(reason) => Err(Failure::new(
                        EXIT_STREAM_ENDED,
                        format!(
                            "the agent ended the stream: {}",
                            output::escape(reason.as_str())
                        ),
                    )),
                };
            }
            other => return Err(Failure::unexpected(&other)),
        }
    }
}

/// Runs the agent's own `--check-config` on `file` (the default path
/// when `None`): the same reader checks, parser and messages as the
/// agent at start and on reload, with no second implementation. Without
/// `--file` a missing file means the defaults, as for the agent started
/// by the unit; with `--file` a missing file is an error, as with the
/// agent's `--config`.
fn config_check(file: Option<&std::path::Path>) -> Result<u8, Failure> {
    let agent = std::env::current_exe()
        .map(|exe| exe.with_file_name(AGENT_BIN))
        .map_err(|e| Failure::new(EXIT_ERROR, format!("cannot find {AGENT_BIN}: {e}")))?;
    let mut command = std::process::Command::new(&agent);
    command.arg("--check-config");
    if let Some(file) = file {
        command.arg("--config").arg(file);
    }
    let out = command
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| {
            Failure::new(
                EXIT_ERROR,
                format!(
                    "cannot run the check: {}: {e}; config check uses the {AGENT_BIN} \
                     installed next to ctl",
                    output::escape(&agent.to_string_lossy())
                ),
            )
        })?;
    let lines = |bytes: &[u8]| -> String {
        bytes
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| format!("{}\n", output::escape_bytes(line)))
            .collect()
    };
    match out.status.code() {
        Some(AGENT_CHECK_OK) => print(&lines(&out.stdout)),
        Some(AGENT_CHECK_REFUSED) => Err(Failure::new(
            EXIT_CONFIG_INVALID,
            lines(&out.stderr).trim_end().to_owned(),
        )),
        Some(AGENT_CHECK_UNREADABLE) => Err(Failure::new(
            EXIT_CONFIG_UNREADABLE,
            format!(
                "{}\nantimalware-ctl: cannot read the file, so it was not checked; agent.toml is \
                 root-only (0600): run the check as root",
                lines(&out.stderr).trim_end()
            ),
        )),
        _ => Err(Failure::new(
            EXIT_ERROR,
            format!(
                "the check failed: {} exited with {}: {}",
                output::escape(&agent.to_string_lossy()),
                out.status,
                lines(&out.stderr).trim_end()
            ),
        )),
    }
}

/// The message for a socket this user may not open.
fn permission_message(path: &str) -> String {
    format!(
        "permission denied on {path}: the control socket is open to root and to members of \
         the agent's admin group (`{NAME}` unless agent.toml sets control.admin_group)"
    )
}
