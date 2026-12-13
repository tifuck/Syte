//! Admin CLI: talks to the local agent over its unix control socket.
//!
//! A small synchronous client: one connection per run, one request, the
//! answer read with a timeout (a stream without one). `config check`
//! needs no connection: it reads the file with the agent's own reader. `USAGE` lists the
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
    CONFIG_PATH, EndReason, EventsTailParams, KindFilter, NAME, Request, Response, SCHEMA_VERSION,
    StatusParams,
};
use antimalware_trusted_files::config_file::{self, LoadError, Origin};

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
/// The agent is busy (error code `busy`, for example too many clients):
/// try again later.
pub const EXIT_BUSY: u8 = 10;

/// How long `status` waits for its answer, and `events tail` for the
/// acknowledgement of its subscription.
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
                                  (not the subscription's acknowledgement)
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
  10 the agent is busy (too many clients): try again later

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
    // An agent that acknowledges subscriptions does so at once; an older
    // one sends nothing before the first event (README, `events tail`).
    let mut pending = match conn.next() {
        Ok(first) => Some(first),
        Err(failure) if failure.code == EXIT_TIMEOUT => {
            eprintln!(
                "antimalware-ctl: the agent did not acknowledge the subscription in time \
                 (an agent older than this ctl does not); waiting for events"
            );
            None
        }
        Err(failure) => return Err(failure),
    };
    // A stream may stay quiet for as long as nothing happens.
    conn.set_timeout(None)?;
    let mut out = io::stdout().lock();
    let mut first = true;
    loop {
        let next = match pending.take() {
            Some(line) => line,
            None => conn.next()?,
        };
        let Some((raw, line)) = next else {
            return Err(Failure::new(
                EXIT_PROTOCOL,
                "the agent closed the stream without ending it".to_owned(),
            ));
        };
        let at_start = std::mem::replace(&mut first, false);
        match line.response {
            Response::Subscribed(_) if at_start => {}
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

/// Checks `file` (the default path when `None`) with the agent's own
/// reader (`antimalware_trusted_files::config_file::load`): the same
/// owner, mode and size checks, parser and messages as the agent at
/// start, on reload and with `--check-config`. In-process, so it needs
/// neither a running agent nor a child process. Without `--file` a
/// missing file means the defaults, as for the agent started by the unit;
/// with `--file` a missing file is an error, as with the agent's
/// `--config`.
fn config_check(file: Option<&std::path::Path>) -> Result<u8, Failure> {
    let path = file.unwrap_or(std::path::Path::new(CONFIG_PATH));
    let shown = output::escape(&path.to_string_lossy());
    match config_file::load(path, file.is_some()) {
        Ok((_, Origin::File)) => print(&format!("{shown}: configuration is valid\n")),
        Ok((_, Origin::Defaults)) => print(&format!("{shown}: no file; the defaults apply\n")),
        Err(LoadError::Io(path, e)) => {
            let hint = if e.kind() == std::io::ErrorKind::PermissionDenied {
                "; agent.toml is root-only (0600): run the check as root"
            } else {
                ""
            };
            let error = LoadError::Io(path, e);
            Err(Failure::new(
                EXIT_CONFIG_UNREADABLE,
                format!(
                    "configuration refused: {}\nantimalware-ctl: cannot read the file, so it was \
                     not checked{hint}",
                    output::escape(&error.to_string())
                ),
            ))
        }
        Err(e) => Err(Failure::new(
            EXIT_CONFIG_INVALID,
            format!("configuration refused: {}", output::escape(&e.to_string())),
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
