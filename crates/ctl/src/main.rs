//! Admin CLI: talks to the local agent over its unix control socket.
//!
//! A small synchronous client: one connection per run, one request, the
//! answer read with a timeout (a stream waits as long as it stays quiet).
//! `events tail` and `alerts tail` with `--reconnect` open a new
//! connection after the agent went away (`follow.rs`). `config check`
//! needs no connection: it reads the file with the agent's own reader. `USAGE` lists the
//! commands and the exit codes; `crates/ctl/README.md` repeats them.
//!
//! Signals: Rust ignores SIGPIPE, so a closed stdout (`ctl events tail |
//! head`) shows up as a write error, on which `ctl` exits 0 without a
//! message. SIGINT keeps its default action: the process ends at once,
//! silently.

mod args;
mod conn;
mod follow;
mod output;

use std::ffi::OsString;
use std::io::{self, ErrorKind, Write};
use std::process::ExitCode;
use std::time::Duration;

use antimalware_common::limits::ALERT_EVENTS_MAX;
use antimalware_common::{
    Alert, AlertItem, AlertsAckParams, AlertsGetParams, AlertsListParams, AlertsTailParams,
    CONFIG_PATH, ConfigShowParams, Cursor, EndReason, ErrorCode, EventKey, EventsTailParams,
    INCIDENTS_PAGE_SIZE, IncidentsListParams, IncidentsShowParams, KindFilter, NAME,
    ObservationsParams, PageSize, ProcessesListParams, Request, RequestType, Response,
    ResponseLine, SCHEMA_VERSION, SkipReason, StatusParams,
};
use antimalware_trusted_files::config_file::{self, LoadError, Origin};

use args::{Command, Options};
use conn::{Conn, Failure, Item};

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
/// for a reason this `ctl` does not know), or ended an answer (`alerts
/// list`, `alerts show`) before it was complete.
pub const EXIT_STREAM_ENDED: u8 = 7;
/// `config check`: the agent would refuse the file (invalid or unsafe).
pub const EXIT_CONFIG_INVALID: u8 = 8;
/// `config check`: the file could not be read (missing, permission
/// denied), so it could not be judged.
pub const EXIT_CONFIG_UNREADABLE: u8 = 9;
/// The agent is busy (error code `busy`, for example too many clients):
/// try again later.
pub const EXIT_BUSY: u8 = 10;
/// `alerts ack`: the request may have reached the agent and its outcome
/// is unknown: the alert may be acknowledged, and a repeat may have
/// reopened it since. Not a reason to retry: inspect the alert first.
pub const EXIT_ACK_UNKNOWN: u8 = 11;

/// How long `status` waits for its answer, `events tail` and `alerts
/// tail` for the acknowledgement of their subscription, and `alerts list` and `alerts
/// show` for each line of their answer.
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
  processes [--json]              observed live process tree (up to 512);
                                  --json prints the list and coverage flags
  rules list [--offset <n>] [--json]
                                  one page of up to 64 loaded rules and
                                  effective modes, starting at index n
  config show [--json]            public running settings and capabilities
  observations [--json]           one sample of up to 128 live processes:
                                  resources, executable metadata, TCP and UDP
                                  sockets and both gap counts; refreshed at
                                  most every 5 s, stale samples flagged
  allowlist list [--before <id>] [--json]
                                  up to 8 stored entries, newest id first
  actions list [--before <seq>] [--json]
                                  up to 32 audit records, newest sequence first;
                                  both lists exclude the --before cursor
  events tail [--kind <kind>]... [--json] [--reconnect]
                                  live events, one line each, until the agent
                                  stops or ctl is interrupted; --kind selects
                                  kinds (process.exec, file.create, ...);
                                  --json prints each event line as received
                                  (not the subscription's acknowledgement);
                                  --reconnect subscribes again after the
                                  agent went away and says what was missed
  alerts list [--since <cursor>] [--limit <n>] [--unacked] [--json]
                                  stored alerts, oldest first, one page (at
                                  most --limit, 1 to 1000; the agent's page
                                  otherwise); --since continues after a
                                  cursor ctl printed; --unacked lists only
                                  unacknowledged (also reopened) alerts;
                                  --json prints each alert line as received
  alerts show <alert id> [--json]
                                  one alert in full: state, evidence, audit
                                  history, cited events; the id is the first
                                  column of alerts list (<boot id>/<event id>)
  alerts tail [--since <cursor>] [--json] [--reconnect]
                                  alert changes (stored, repeated,
                                  acknowledged, reopened) as they happen,
                                  until the agent stops or ctl is
                                  interrupted; --since first sends the
                                  latest state of each alert changed after
                                  a cursor ctl printed; --json prints each
                                  alert and lost line as received; a loss
                                  or an end names the --since to resume
                                  from (from before the first loss);
                                  --reconnect resumes from it on its own
                                  after the agent went away
  incidents list [--since <cursor>] [--limit <n>] [--json]
                                  stored incidents (groups of alerts of one
                                  process tree or login session), oldest
                                  change first, one page of at most --limit
                                  (1 to 100, the default); --since continues
                                  after a cursor ctl printed (alerts list
                                  cursors work too)
  incidents show <incident id> [--json]
                                  one incident: state, severity, times,
                                  root process and its alert ids; the id is
                                  the first column of incidents list
  alerts ack <alert id> [--json]
                                  acknowledge one alert as yourself (root
                                  only); acknowledging again keeps the first
                                  acknowledgement; prints the alert's state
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
  (--reconnect: the first connection exits as without it; later a stopped,
  busy or silent agent is retried, waiting 0.1 s doubling to 5 s; a
  refusal, a protocol error or an end with too_slow still exits)
  1  the agent answered with an error, or output failed
  2  usage error
  3  the agent is not running (no socket, or nothing listens on it)
  4  permission denied on the socket (root or the admin group only)
  5  protocol error (version mismatch, malformed or unexpected answer)
  6  no answer from the agent in time
  7  the agent ended a stream (this client read too slowly) or an answer early
  8  config check: the agent would refuse the file
  9  config check: the file could not be read (missing, permission denied)
  10 the agent is busy (too many clients): try again later
  11 alerts ack: the outcome is unknown (the alert may be acknowledged, or
     reopened since): do not retry automatically; check it with alerts show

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
        Command::Status { json } => snapshot(&options, Request::Status(StatusParams {}), *json),
        Command::RulesList { params, json } => {
            snapshot(&options, Request::RulesList(params.clone()), *json)
        }
        Command::AllowlistList { params, json } => {
            snapshot(&options, Request::AllowlistList(*params), *json)
        }
        Command::ActionsList { params, json } => {
            snapshot(&options, Request::ActionsList(*params), *json)
        }
        Command::ConfigShow { json } => {
            snapshot(&options, Request::ConfigShow(ConfigShowParams {}), *json)
        }
        Command::Observations { json } => snapshot(
            &options,
            Request::Observations(ObservationsParams {}),
            *json,
        ),
        Command::Processes { json } => processes(&options, *json),
        Command::EventsTail {
            kinds,
            json,
            reconnect,
        } => tail(&options, kinds, *json, *reconnect),
        Command::AlertsList { params, json } => alerts_list(&options, params, *json),
        Command::AlertsShow { alert, json } => alerts_show(&options, *alert, *json),
        Command::AlertsTail {
            params,
            json,
            reconnect,
        } => alerts_tail(&options, params, *json, *reconnect),
        Command::AlertsAck { alert, json } => alerts_ack(&options, *alert, *json),
        Command::IncidentsList { params, json } => incidents_list(&options, params, *json),
        Command::IncidentsShow { incident, json } => incidents_show(&options, *incident, *json),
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

fn snapshot(options: &Options, request: Request, json: bool) -> Result<u8, Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout()))?;
    let ty = request.request_type();
    conn.send(request)?;
    let (_, line) = conn.next()?.ok_or_else(Failure::closed)?;
    // Re-encode typed bodies, not arbitrary fields from the socket.
    let body = match (ty, line.response) {
        (RequestType::Status, Response::Status(status)) => {
            if !json {
                return print(&output::status(&status));
            }
            serde_json::to_string(&status)
        }
        (RequestType::RulesList, Response::Rules(list)) => {
            if !json {
                return print(&output::rules(&list));
            }
            serde_json::to_string(&list)
        }
        (RequestType::AllowlistList, Response::Allowlist(page)) if !page.entries.is_truncated() => {
            if !json {
                return print(&output::allowlist(&page));
            }
            serde_json::to_string(&page)
        }
        (RequestType::ActionsList, Response::Actions(page)) if !page.actions.is_truncated() => {
            if !json {
                return print(&output::actions(&page));
            }
            serde_json::to_string(&page)
        }
        // The agent never cuts these lists: a cut one is not its answer.
        (RequestType::Observations, Response::Observations(sample))
            if !sample.processes.is_truncated() && !sample.sockets.is_truncated() =>
        {
            if !json {
                return print(&output::observations(&sample));
            }
            serde_json::to_string(&sample)
        }
        (RequestType::ConfigShow, Response::Config(config)) => {
            if !json {
                return print(&output::config(&config));
            }
            serde_json::to_string(&config)
        }
        (_, other) => return Err(Failure::unexpected(&other)),
    };
    let mut text = body.map_err(|e| {
        Failure::new(
            EXIT_ERROR,
            format!("cannot encode the {}: {e}", ty.as_str()),
        )
    })?;
    text.push('\n');
    print(&text)
}

fn processes(options: &Options, json: bool) -> Result<u8, Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout()))?;
    conn.send(Request::ProcessesList(ProcessesListParams {}))?;
    let (_, line) = conn.next()?.ok_or_else(Failure::closed)?;
    let Response::Processes(list) = line.response else {
        return Err(Failure::unexpected(&line.response));
    };
    if !json {
        return print(&output::processes(&list));
    }
    // Keep the array shape stable even when common's List is truncated.
    let document = serde_json::json!({
        "boot_id": list.boot_id,
        "seeding": list.seeding,
        "incomplete": list.incomplete,
        "truncated": list.processes.is_truncated(),
        "processes": list.processes.items(),
    });
    print(&format!("{document}\n"))
}

/// How a stream ended without a failure.
enum Stop {
    /// Exit with this code.
    Exit(u8),
    /// The agent sent `end` with `shutdown`.
    Shutdown,
}

/// The next line of a live stream, however long the stream stays quiet:
/// the connection's read timeout is [`follow::IDLE_CHECK`], and at each
/// timeout `ctl` checks that the reader of stdout is still there (else
/// the quiet exit 0), so `ctl events tail | head` never waits forever.
fn stream_item(conn: &mut Conn) -> Result<Option<(Vec<u8>, Item)>, Failure> {
    loop {
        match conn.next_item() {
            Err(failure) if failure.code == EXIT_TIMEOUT => {
                if follow::output_closed(Duration::ZERO) {
                    return Err(Failure::quiet(EXIT_OK));
                }
            }
            other => return other,
        }
    }
}

/// As [`stream_item`], skipping lines this `ctl` cannot interpret.
fn stream_message(conn: &mut Conn) -> Result<Option<(Vec<u8>, ResponseLine)>, Failure> {
    loop {
        match stream_item(conn)? {
            Some((raw, Item::Message(line))) => return Ok(Some((raw, line))),
            Some((_, Item::Skipped(_))) => {}
            None => return Ok(None),
        }
    }
}

/// With `--reconnect`: says on stderr why the stream is gone, once per
/// reason until a stream is live again, so retries every few seconds do
/// not repeat it.
fn reconnect_notice(last: &mut Option<String>, why: &str) {
    if last.as_deref() != Some(why) {
        eprintln!("antimalware-ctl: {why}; reconnecting (--reconnect)");
        *last = Some(why.to_owned());
    }
}

/// What an `events tail` run knows across its connections.
struct EventStream {
    /// `--kind` was given: gaps are never counted.
    filtered: bool,
    /// A connection got its first line: from then on, a lost connection
    /// is retried with `--reconnect`; before it, every failure exits.
    started: bool,
    /// The last connection got its first line (resets the backoff).
    fresh: bool,
    /// Where the stream stands, for the next reconnection's notice.
    mark: Option<follow::Mark>,
}

/// `events tail`: `events.tail`, each event as it arrives. With
/// `reconnect`, a stream that started subscribes again after the agent
/// went away (a shutdown, a closed or reset connection, no socket or
/// nothing listening, no answer in time, `busy`), waiting
/// [`follow::Backoff`] between attempts, and says what it may have
/// missed ([`follow::events_gap`]). Refusals (permission, protocol,
/// other errors) and an `end` with `too_slow` still exit; a connection
/// closed before an `end` is taken as the agent going away.
fn tail(
    options: &Options,
    kinds: &[antimalware_common::EventKind],
    json: bool,
    reconnect: bool,
) -> Result<u8, Failure> {
    let params = EventsTailParams {
        kinds: KindFilter::new(kinds.iter().copied()),
    };
    let mut out = io::stdout().lock();
    let mut stream = EventStream {
        filtered: !kinds.is_empty(),
        started: false,
        fresh: false,
        mark: None,
    };
    let mut backoff = follow::Backoff::new();
    let mut last_notice = None;
    loop {
        let why = match events_session(options, &params, json, &mut out, &mut stream) {
            Ok(Stop::Exit(code)) => return Ok(code),
            Ok(Stop::Shutdown) if !reconnect => {
                eprintln!("antimalware-ctl: the agent is shutting down; stream ended");
                return Ok(EXIT_OK);
            }
            Ok(Stop::Shutdown) => "the agent is shutting down".to_owned(),
            Err(failure) if reconnect && stream.started && failure.link_lost => failure.message,
            Err(failure) => return Err(failure),
        };
        if std::mem::take(&mut stream.fresh) {
            backoff.reset();
            last_notice = None;
        }
        reconnect_notice(&mut last_notice, &why);
        backoff.wait()?;
    }
}

/// One connection of `events tail`.
fn events_session(
    options: &Options,
    params: &EventsTailParams,
    json: bool,
    out: &mut impl Write,
    stream: &mut EventStream,
) -> Result<Stop, Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout()))?;
    conn.send(Request::EventsTail(params.clone()))?;
    // An agent that acknowledges subscriptions does so at once; an older
    // one sends nothing before the first event (README, `events tail`).
    // A reconnection waits for the acknowledgement as for any answer.
    let mut pending = match conn.next() {
        Ok(first) => Some(first),
        Err(failure) if failure.code == EXIT_TIMEOUT && !stream.started => {
            eprintln!(
                "antimalware-ctl: the agent did not acknowledge the subscription in time \
                 (an agent older than this ctl does not); waiting for events"
            );
            None
        }
        Err(failure) => return Err(failure),
    };
    let reconnected = std::mem::replace(&mut stream.started, true);
    stream.fresh = true;
    // A stream may stay quiet for as long as nothing happens.
    conn.set_timeout(Some(follow::IDLE_CHECK))?;
    let mut first = true;
    loop {
        let next = match pending.take() {
            Some(line) => line,
            None => stream_message(&mut conn)?,
        };
        let Some((raw, line)) = next else {
            return Err(Failure::new(
                EXIT_PROTOCOL,
                "the agent closed the stream without ending it".to_owned(),
            )
            .link());
        };
        let at_start = std::mem::replace(&mut first, false);
        if at_start {
            let ack = match &line.response {
                Response::Subscribed(ack) => Some(ack),
                _ => None,
            };
            if reconnected {
                eprintln!(
                    "antimalware-ctl: {}",
                    follow::events_gap(stream.mark, ack, stream.filtered)
                );
            }
            stream.mark = ack.and_then(|ack| {
                ack.next_event_id.map(|next| follow::Mark {
                    boot_id: ack.boot_id,
                    next,
                    lost_after: false,
                })
            });
        }
        match line.response {
            Response::Subscribed(_) if at_start => {}
            Response::Event(event) => {
                let mut bytes = if json {
                    raw
                } else {
                    output::event(&event).into_bytes()
                };
                bytes.push(b'\n');
                write_out(out, &bytes)?;
                stream.mark = Some(follow::Mark::after(event.boot_id, event.event_id));
            }
            Response::Lost(lost) => {
                if let Some(mark) = stream.mark.as_mut() {
                    mark.lost_after = true;
                }
                eprintln!(
                    "antimalware-ctl: the agent dropped {} events for this client (it read too slowly)",
                    lost.count
                );
            }
            Response::End(end) => {
                return match end.reason {
                    EndReason::Complete => Ok(Stop::Exit(EXIT_OK)),
                    EndReason::Shutdown => Ok(Stop::Shutdown),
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

/// The `alert.raise` payload of an `alert` line; any other event there is
/// a protocol error.
fn alert_of(item: &AlertItem) -> Result<&Alert, Failure> {
    item.alert.alert().ok_or_else(|| {
        Failure::new(
            EXIT_PROTOCOL,
            format!(
                "an `alert` line from the agent carries a {} event",
                item.alert.kind()
            ),
        )
    })
}

/// The `end` of a finite answer: only `complete` means it is whole.
fn answer_ended(reason: &EndReason) -> Result<(), Failure> {
    let why = match reason {
        EndReason::Complete => return Ok(()),
        EndReason::Shutdown => "the agent is shutting down".to_owned(),
        EndReason::TooSlow => "this client read too slowly".to_owned(),
        EndReason::Other(reason) => output::escape(reason.as_str()),
    };
    Err(Failure::new(
        EXIT_STREAM_ENDED,
        format!("the agent ended the answer early ({why}); it is incomplete"),
    ))
}

/// A cursor quoted for a shell: it is printable ASCII without spaces
/// (`Cursor`), but may hold quotes and `$`.
fn shell_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// A line the decoder skipped, named by its `type` for the message.
fn unreadable(raw: &[u8]) -> Failure {
    let value: serde_json::Value = serde_json::from_slice(raw).unwrap_or_default();
    let ty = value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .map_or_else(|| "?".to_owned(), output::escape);
    Failure::new(
        EXIT_PROTOCOL,
        format!(
            "the agent sent a `{ty}` line this ctl cannot read (malformed, or newer than this \
             ctl); the answer is incomplete"
        ),
    )
}

/// The key of a skipped `event` line of a kind this `ctl` does not know;
/// `None` for any other line.
fn skipped_event(raw: &[u8]) -> Option<EventKey> {
    let value: serde_json::Value = serde_json::from_slice(raw).ok()?;
    if value.get("type")?.as_str()? != "event" {
        return None;
    }
    serde_json::from_value(value.get("body")?.clone()).ok()
}

fn too_many_events() -> Failure {
    Failure::new(
        EXIT_PROTOCOL,
        format!("the agent sent more than the {ALERT_EVENTS_MAX} cited events"),
    )
}

/// `alerts list`: one page of `alerts.list`, each alert as it arrives.
fn alerts_list(options: &Options, params: &AlertsListParams, json: bool) -> Result<u8, Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout()))?;
    conn.send(Request::AlertsList(params.clone()))?;
    let unacked = params.acknowledged == Some(false);
    let limit = params.limit.unwrap_or(PageSize::MAX).get();
    let mut out = io::stdout().lock();
    let mut count: u32 = 0;
    let mut last = None;
    loop {
        let (raw, line) = match conn.next_item()?.ok_or_else(Failure::closed)? {
            (raw, Item::Message(line)) => (raw, line),
            (_, Item::Skipped(SkipReason::UnknownType)) => continue,
            (raw, Item::Skipped(_)) => return Err(unreadable(&raw)),
        };
        match line.response {
            Response::Alert(item) => {
                let alert = alert_of(&item)?;
                count = count.saturating_add(1);
                if count > limit {
                    return Err(Failure::new(
                        EXIT_PROTOCOL,
                        format!("the agent sent more than the {limit} alerts asked for"),
                    ));
                }
                let acknowledged = item
                    .state
                    .as_ref()
                    .is_some_and(|s| s.acknowledged.is_some());
                if unacked && acknowledged {
                    return Err(Failure::new(
                        EXIT_PROTOCOL,
                        format!(
                            "the agent listed the acknowledged alert {} for --unacked",
                            output::key(&item.alert)
                        ),
                    ));
                }
                let mut bytes = if json {
                    raw
                } else {
                    output::alert_line(&item, alert).into_bytes()
                };
                bytes.push(b'\n');
                write_out(&mut out, &bytes)?;
                last = Some(item.cursor);
            }
            Response::End(end) => {
                answer_ended(&end.reason)?;
                if count == 0 && !json {
                    let what = if unacked {
                        "unacknowledged alerts"
                    } else {
                        "alerts"
                    };
                    let after = if params.since.is_some() {
                        " after this cursor"
                    } else {
                        ""
                    };
                    write_out(&mut out, format!("no {what}{after}\n").as_bytes())?;
                }
                let next = end.cursor.or(last).filter(|_| count == limit);
                if let Some(next) = next {
                    let mut again = format!("--since {}", shell_quoted(next.as_str()));
                    if let Some(limit) = params.limit {
                        again.push_str(&format!(" --limit {}", limit.get()));
                    }
                    if unacked {
                        again.push_str(" --unacked");
                    }
                    eprintln!("antimalware-ctl: more alerts may follow: alerts list {again}");
                }
                return Ok(EXIT_OK);
            }
            other => return Err(Failure::unexpected(&other)),
        }
    }
}

/// Sends `request` and reads its one answer line.
fn one_answer(options: &Options, request: Request) -> Result<Response, Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout()))?;
    conn.send(request)?;
    let (_, line) = conn.next()?.ok_or_else(Failure::closed)?;
    Ok(line.response)
}

/// A typed body encoded as JSON (`encoded`), printed as one line.
fn json_line(encoded: serde_json::Result<String>, what: &str) -> Result<u8, Failure> {
    let mut text =
        encoded.map_err(|e| Failure::new(EXIT_ERROR, format!("cannot encode the {what}: {e}")))?;
    text.push('\n');
    print(&text)
}

/// `incidents list`: one `incidents.list` page; a full one names the
/// `--since` to continue from on stderr.
fn incidents_list(
    options: &Options,
    params: &IncidentsListParams,
    json: bool,
) -> Result<u8, Failure> {
    let limit = params.limit.map_or(INCIDENTS_PAGE_SIZE, |l| {
        usize::try_from(l.get()).unwrap_or(usize::MAX)
    });
    let page = match one_answer(options, Request::IncidentsList(params.clone()))? {
        // The agent never cuts a page or sends more than asked for.
        Response::Incidents(page)
            if !page.incidents.is_truncated() && page.incidents.items().len() <= limit =>
        {
            page
        }
        other => return Err(Failure::unexpected(&other)),
    };
    if json {
        json_line(serde_json::to_string(&page), "incidents.list")?;
    } else {
        let mut text = String::new();
        for row in page.incidents.items() {
            text.push_str(&output::incident_line(row));
            text.push('\n');
        }
        if text.is_empty() {
            let after = if params.since.is_some() {
                " after this cursor"
            } else {
                ""
            };
            text = format!("no incidents{after}\n");
        }
        print(&text)?;
    }
    if let (true, Some(next)) = (page.more, &page.cursor) {
        let mut again = format!("--since {}", shell_quoted(next.as_str()));
        if let Some(limit) = params.limit {
            again.push_str(&format!(" --limit {}", limit.get()));
        }
        eprintln!("antimalware-ctl: more incidents may follow: incidents list {again}");
    }
    Ok(EXIT_OK)
}

/// `incidents show`: one `incidents.show` answer for exactly this id.
fn incidents_show(options: &Options, id: EventKey, json: bool) -> Result<u8, Failure> {
    let request = Request::IncidentsShow(IncidentsShowParams { incident: id });
    let detail = match one_answer(options, request)? {
        Response::Incident(detail) if detail.incident.id == id => detail,
        Response::Incident(detail) => {
            return Err(Failure::new(
                EXIT_PROTOCOL,
                format!(
                    "the agent answered with incident {}, not {id}",
                    detail.incident.id
                ),
            ));
        }
        other => return Err(Failure::unexpected(&other)),
    };
    if json {
        return json_line(serde_json::to_string(&detail), "incidents.show");
    }
    print(&output::incident_detail(&detail))
}

/// How to resume an alert stream from `cursor`. The agent then sends the
/// latest state of every alert changed after it, not each change in
/// between, so the advice never promises more.
fn resume_hint(cursor: &Cursor) -> String {
    format!(
        "to resume: alerts tail --since {} (sends the latest state of each alert changed since)",
        shell_quoted(cursor.as_str())
    )
}

/// A failure of `alerts tail` once a stream was live names the
/// `--since` to resume from, except when the agent refused that cursor
/// (`invalid_request` on a reconnection: its store does not know it), where
/// retrying it cannot help.
fn with_resume(failure: Failure, resume: Option<&Cursor>) -> Failure {
    match resume {
        Some(cursor) if matches!(failure.agent, Some(ErrorCode::InvalidRequest)) => Failure {
            message: format!(
                "{}\nantimalware-ctl: the agent does not know the checkpoint {} (its store was \
                 replaced or reset): list from the start with alerts list",
                failure.message,
                shell_quoted(cursor.as_str())
            ),
            ..failure
        },
        Some(cursor) if !failure.message.is_empty() => Failure {
            message: format!(
                "{}\nantimalware-ctl: {}",
                failure.message,
                resume_hint(cursor)
            ),
            ..failure
        },
        _ => failure,
    }
}

/// `alerts tail`: `alerts.tail`, each alert change as it arrives. A
/// failure after `subscribed` names the `--since` to resume from. With
/// `reconnect`, a stream that was live subscribes again from its checkpoint
/// after the agent went away (as `events tail`), so the agent replays every
/// change after it, the ones made while no client was connected included:
/// no gap, and nothing past the checkpoint is skipped.
fn alerts_tail(
    options: &Options,
    params: &AlertsTailParams,
    json: bool,
    reconnect: bool,
) -> Result<u8, Failure> {
    let mut params = params.clone();
    let mut resume = None;
    let mut backoff = follow::Backoff::new();
    let mut last_notice = None;
    loop {
        let mut fresh = false;
        let result = alerts_session(options, &params, json, &mut resume, &mut fresh);
        let why = match result {
            Ok(Stop::Exit(code)) => return Ok(code),
            Ok(Stop::Shutdown) if !reconnect => {
                if let Some(at) = &resume {
                    eprintln!(
                        "antimalware-ctl: the agent is shutting down; stream ended; {}",
                        resume_hint(at)
                    );
                }
                return Ok(EXIT_OK);
            }
            Ok(Stop::Shutdown) => "the agent is shutting down".to_owned(),
            Err(failure) if reconnect && resume.is_some() && failure.link_lost => failure.message,
            Err(failure) => return Err(with_resume(failure, resume.as_ref())),
        };
        if fresh {
            backoff.reset();
            last_notice = None;
        }
        reconnect_notice(&mut last_notice, &why);
        backoff.wait()?;
        params.since.clone_from(&resume);
    }
}

/// One connection of `alerts tail`; `fresh` once it is live.
fn alerts_session(
    options: &Options,
    params: &AlertsTailParams,
    json: bool,
    resume: &mut Option<Cursor>,
    fresh: &mut bool,
) -> Result<Stop, Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout()))?;
    conn.send(Request::AlertsTail(params.clone()))?;
    alert_stream(&mut conn, params, json, resume, fresh)
}

/// Reads the stream of `alerts tail`. `resume` is `None` until the first
/// `subscribed`, then the checkpoint: the cursor of the last alert line
/// printed, else `since` when given (the agent replays the changes after
/// it first; a reconnection sends the checkpoint as `since`), else the
/// acknowledgement's cursor (the live boundary). The first `lost` of a
/// connection freezes it: later lines are past the gap, so all advice
/// from then on names the cursor from before the first loss, and a
/// reconnection replays from there. Cursors are opaque: kept, never
/// compared.
fn alert_stream(
    conn: &mut Conn,
    params: &AlertsTailParams,
    json: bool,
    resume: &mut Option<Cursor>,
    fresh: &mut bool,
) -> Result<Stop, Failure> {
    let mut out = io::stdout().lock();
    let reconnected = resume.is_some();
    let mut live = false;
    let mut gap = false;
    loop {
        let next = if live {
            stream_item(conn)?
        } else {
            conn.next_item()?
        };
        let (raw, line) = match next {
            Some((raw, Item::Message(line))) => (raw, line),
            Some((_, Item::Skipped(SkipReason::UnknownType))) => continue,
            Some((raw, Item::Skipped(_))) => return Err(unreadable(&raw)),
            None if !live => return Err(Failure::closed()),
            None => {
                return Err(Failure::new(
                    EXIT_PROTOCOL,
                    "the agent closed the stream without ending it".to_owned(),
                )
                .link());
            }
        };
        if !live {
            // No agent serves `alerts.tail` without acknowledging it.
            let ack = match line.response {
                Response::Subscribed(ack) => ack,
                other => return Err(Failure::unexpected(&other)),
            };
            let cursor = ack.cursor.ok_or_else(|| {
                Failure::new(
                    EXIT_PROTOCOL,
                    "the agent acknowledged the alert stream without a cursor".to_owned(),
                )
            })?;
            if let (true, Some(since)) = (reconnected, &params.since) {
                eprintln!(
                    "antimalware-ctl: reconnected (agent boot id {}); sending the latest state \
                     of each alert changed after {}",
                    ack.boot_id,
                    shell_quoted(since.as_str())
                );
            }
            *resume = Some(params.since.clone().unwrap_or(cursor));
            live = true;
            *fresh = true;
            // A stream may stay quiet for as long as nothing changes.
            conn.set_timeout(Some(follow::IDLE_CHECK))?;
            continue;
        }
        // Set with `live` above.
        let Some(at) = resume.as_mut() else {
            return Err(Failure::closed());
        };
        match line.response {
            Response::Alert(item) => {
                let alert = alert_of(&item)?;
                let mut bytes = if json {
                    raw
                } else {
                    output::alert_line(&item, alert).into_bytes()
                };
                bytes.push(b'\n');
                write_out(&mut out, &bytes)?;
                if !gap {
                    at.clone_from(&item.cursor);
                }
            }
            Response::Lost(lost) => {
                gap = true;
                if json {
                    let mut bytes = raw;
                    bytes.push(b'\n');
                    write_out(&mut out, &bytes)?;
                }
                eprintln!(
                    "antimalware-ctl: the agent dropped {} alert changes for this client (it read \
                     too slowly); only the latest state of each alert is stored: alerts list \
                     --since {} (from before the first loss)",
                    lost.count,
                    shell_quoted(at.as_str())
                );
            }
            Response::End(end) => {
                return match end.reason {
                    EndReason::Complete => Ok(Stop::Exit(EXIT_OK)),
                    EndReason::Shutdown => Ok(Stop::Shutdown),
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

/// `alerts show`: `alerts.get`, read whole, then printed.
fn alerts_show(options: &Options, key: EventKey, json: bool) -> Result<u8, Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout()))?;
    conn.send(Request::AlertsGet(AlertsGetParams { alert: key }))?;
    let mut item = None;
    let mut events = Vec::new();
    let mut unknown = Vec::new();
    let mut raw_lines = Vec::new();
    loop {
        let (raw, line) = match conn.next_item()?.ok_or_else(Failure::closed)? {
            (raw, Item::Message(line)) => (raw, line),
            (_, Item::Skipped(SkipReason::UnknownType)) => continue,
            // A cited event of a kind newer than this ctl: named in the
            // text form, printed as received with --json.
            (raw, Item::Skipped(SkipReason::UnknownKind)) if item.is_some() => {
                let Some(key) = skipped_event(&raw) else {
                    return Err(unreadable(&raw));
                };
                if events.len() + unknown.len() >= ALERT_EVENTS_MAX {
                    return Err(too_many_events());
                }
                unknown.push(key);
                raw_lines.push(raw);
                continue;
            }
            (raw, Item::Skipped(_)) => return Err(unreadable(&raw)),
        };
        match line.response {
            Response::Alert(got) if item.is_none() => {
                if output::key(&got.alert) != key {
                    return Err(Failure::new(
                        EXIT_PROTOCOL,
                        format!(
                            "the agent answered with alert {}, not {key}",
                            output::key(&got.alert)
                        ),
                    ));
                }
                alert_of(&got)?;
                item = Some(got);
            }
            Response::Event(event) if item.is_some() => {
                if events.len() + unknown.len() >= ALERT_EVENTS_MAX {
                    return Err(too_many_events());
                }
                events.push(*event);
            }
            Response::End(end) => {
                answer_ended(&end.reason)?;
                break;
            }
            other => return Err(Failure::unexpected(&other)),
        }
        raw_lines.push(raw);
    }
    let item = item.ok_or_else(|| {
        Failure::new(
            EXIT_PROTOCOL,
            "the agent ended its answer without the alert".to_owned(),
        )
    })?;
    let text = if json {
        let mut text = raw_lines.join(&b'\n');
        text.push(b'\n');
        text
    } else {
        let alert = alert_of(&item)?;
        output::alert_detail(&item, alert, &events, &unknown).into_bytes()
    };
    write_out(&mut io::stdout().lock(), &text).map(|()| EXIT_OK)
}

/// `alerts ack`: `alerts.ack`; the answer is the alert, acknowledged.
fn alerts_ack(options: &Options, key: EventKey, json: bool) -> Result<u8, Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout()))?;
    let (raw, item) = ack_answer(&mut conn, key).map_err(|f| ack_outcome_unknown(f, key))?;
    let mut text = if json {
        raw
    } else {
        output::acknowledged(&item).into_bytes()
    };
    text.push(b'\n');
    write_out(&mut io::stdout().lock(), &text).map(|()| EXIT_OK)
}

/// A failure once `alerts ack` may have reached the agent exits with
/// [`EXIT_ACK_UNKNOWN`], unless the agent said it did not act (unknown
/// alert, denied, invalid, or a connection error, after which it served
/// no request): the alert may be acknowledged, and a repeat may have
/// reopened it since. No advice to try again: the operator looks at the
/// alert first. Decided by the error code and the line's id, never by
/// the message.
fn ack_outcome_unknown(failure: Failure, key: EventKey) -> Failure {
    let not_done = matches!(
        failure.agent,
        Some(
            ErrorCode::NotFound
                | ErrorCode::Stale
                | ErrorCode::PermissionDenied
                | ErrorCode::InvalidRequest
                | ErrorCode::UnknownRequest
                | ErrorCode::UnsupportedVersion
                | ErrorCode::Malformed
        )
    );
    if not_done || failure.connection_error || failure.message.is_empty() {
        return failure;
    }
    let message = match failure.message.strip_prefix(conn::BUSY_PREFIX) {
        Some(rest) => format!("the agent is busy: {rest}"),
        None => failure.message.clone(),
    };
    Failure {
        message: format!(
            "{message}\nantimalware-ctl: whether alert {key} is acknowledged is unknown, and a \
             repeat may have reopened it: run `antimalware-ctl alerts show {key}` and review its \
             state and history before you decide; do not acknowledge it again automatically"
        ),
        code: EXIT_ACK_UNKNOWN,
        ..failure
    }
}

/// Sends `alerts.ack` and reads its answer: the alert, acknowledged.
fn ack_answer(conn: &mut Conn, key: EventKey) -> Result<(Vec<u8>, Box<AlertItem>), Failure> {
    conn.send(Request::AlertsAck(AlertsAckParams {
        alert: key,
        condition: None,
    }))?;
    let mut answer = None;
    loop {
        let (raw, line) = match conn.next_item()?.ok_or_else(Failure::closed)? {
            (raw, Item::Message(line)) => (raw, line),
            (_, Item::Skipped(SkipReason::UnknownType)) => continue,
            (raw, Item::Skipped(_)) => return Err(unreadable(&raw)),
        };
        match line.response {
            Response::Alert(item) if answer.is_none() => {
                if output::key(&item.alert) != key {
                    return Err(Failure::new(
                        EXIT_PROTOCOL,
                        format!(
                            "the agent answered with alert {}, not {key}",
                            output::key(&item.alert)
                        ),
                    ));
                }
                alert_of(&item)?;
                let acknowledged = item
                    .state
                    .as_ref()
                    .is_some_and(|s| s.acknowledged.is_some());
                if !acknowledged {
                    return Err(Failure::new(
                        EXIT_PROTOCOL,
                        format!("the agent answered with alert {key} not acknowledged"),
                    ));
                }
                answer = Some((raw, item));
            }
            Response::End(end) => {
                answer_ended(&end.reason)?;
                break;
            }
            other => return Err(Failure::unexpected(&other)),
        }
    }
    answer.ok_or_else(|| {
        Failure::new(
            EXIT_PROTOCOL,
            "the agent ended its answer without the alert".to_owned(),
        )
    })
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
