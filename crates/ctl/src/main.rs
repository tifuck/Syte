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
//! head`) shows up as a write error. Tails exit 0 quietly, but a lost
//! scan answer or manual action result is not success. SIGINT keeps its
//! default action: the process ends at once, silently.

mod args;
mod conn;
mod follow;
mod output;
#[path = "bin/session/spawn.rs"]
mod spawn;
mod update;

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use syte_common::limits::ALERT_EVENTS_MAX;
use syte_common::{
    ActionOutcome, Alert, AlertItem, AlertsAckParams, AlertsGetParams, AlertsListParams,
    AlertsTailParams, AllowlistRemoveParams, BootId, CONFIG_PATH, Config, ConfigReloadParams,
    ConfigShowParams, Cursor, EndReason, ErrorCode, EventKey, EventsTailParams,
    INCIDENTS_PAGE_SIZE, IncidentsListParams, IncidentsShowParams, KindFilter, Mode, NAME,
    NetworkParams, ObservationsParams, PageSize, PathText, ProcessesListParams, Request,
    RequestType, RespondParams, RespondResult, Response, ResponseLine, RulesResetParams,
    SCHEMA_VERSION, ScanFile, ScanParams, ScanSummary, SkipReason, StatusParams,
};
use syte_trusted_files::config_file::{self, LoadError, Origin};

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

/// A change was saved but is not in force: the agent refused the reload
/// after it, or is not running (`mode`).
pub const EXIT_NOT_APPLIED: u8 = 12;

/// How long `respond`, `allowlist add` and `remove`, `rules set` and `reset`
/// and `mode` wait for the agent's answer: past its own 30 s limit for a
/// policy change, so the agent says first when the outcome is unknown.
pub const CHANGE_TIMEOUT: Duration = Duration::from_secs(40);

/// One deadline for connecting, sending and reading the whole scan answer,
/// past the agent's 120 s scan limit and the 10 s it waits beyond.
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(150);

/// Bound pending output independently of the protocol's per-line limit.
const SCAN_ANSWER_BYTES: usize = 128 << 20;

/// `scan`: at least one file matched.
pub const EXIT_SCAN_MATCHED: u8 = 13;
/// `respond`: a guard refused the action.
pub const EXIT_REFUSED: u8 = 14;
/// `respond`: the agent reported an action failure.
pub const EXIT_ACTION_FAILED: u8 = 15;
/// `scan`: no match reported, but complete coverage was not established.
pub const EXIT_SCAN_INCOMPLETE: u8 = 16;
/// `alerts show --json`: the agent explicitly found no alert for this key.
pub const EXIT_ALERT_NOT_FOUND: u8 = 17;

/// How long `status` waits for its answer, `events tail` and `alerts
/// tail` for the acknowledgement of their subscription, and `alerts list` and `alerts
/// show` for each line of their answer.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(10);

/// Debug builds only: replaces [`STATUS_TIMEOUT`] (milliseconds), so the
/// integration tests can check the timeout without waiting for it.
/// Release builds never read it.
pub const TEST_TIMEOUT_VAR: &str = "SYTE_CTL_TEST_TIMEOUT_MS";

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
usage: syte-ctl [--socket <path>] <command> [options]

commands:
  status [--json]                 the agent's identity, uptime and counters;
                                  --json prints the response body as JSON
  processes [--json]              observed live process tree (up to 512);
                                  --json prints the list and coverage flags
  rules list [--offset <n>] [--json]
                                  one page of up to 64 loaded rules and
                                  effective modes, starting at index n
  config show [--json]            public running settings and capabilities
  observations [--json]           one sample of the live process list:
                                  resources, executable metadata, TCP and UDP
                                  sockets and both gap counts; optional recent
                                  TCP flows and UDP activity are independent.
                                  Refreshed at most every 5 s, stale samples flagged
  network [--before <cursor>] [--limit <n>] [--json]
          [--protocol <tcp|udp>] [--direction <inbound|outbound>]
          [--process <boot>/<pid>@<start_ns>]
                                  opt-in evidence, not current socket holders;
                                  newest page first (1 to 64, default 64);
                                  --before excludes the supplied cursor;
                                  start fresh if the cursor is lost.
                                  Traffic and DNS are current-run windows.
                                  Filters apply to text only, after paging;
                                  --json prints the whole validated page
  allowlist list [--before <id>] [--json]
                                  up to 8 stored entries, newest id first
  actions list [--before <seq>] [--json]
                                  up to 32 audit records, newest sequence first;
                                  both lists exclude the --before cursor
  respond <action> <alert-id> [--receipt <seq>] [--force]
          [--apply <agent-boot>/<preview-seq>] [--json]
                                  local root only; peer PIDFD support required
                                  use the alert id from alerts list, never a
                                  PID, path or IP
                                  kill, kill-tree (irreversible), suspend,
                                  suspend-tree, quarantine, block-ip (10 min,
                                  conntrack NEW only)
                                  multi-member suspend-tree and resume refused
                                  resume, restore and unblock require the
                                  original effect's --receipt (only these)
                                  default: audited preview, no effect; review
                                  before repeating with --apply and the exact
                                  one-use token (60 s), including recovery
                                  quarantine requires pre-existing fs-verity
                                  and --force even for preview; --force only
                                  acknowledges possible package ownership
                                  for quarantine, bypasses no other guard
                                  --json prints the result body (preview
                                  token: boot_id/seq on simulated only)
                                  never retry automatically; check actions list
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
  allowlist add --scope <scope> --value <value> [--rule <id>]
                [--expires <when>] --reason <text> [--json]
                                  add an exemption (root only), checked by
                                  the agent and in force at once; scope
                                  path, hash, lineage (2 to 4 --value
                                  paths, oldest first), user (never uid 0)
                                  or rule; --expires takes 30m, 12h, 7d or
                                  2027-01-31T00:00:00Z
  allowlist remove <id> [--json]  remove an exemption (root only)
  rules set <rule id> [--mode <off|audit|protect>] [--severity <s>] [--json]
                                  write the rule's override file managed by
                                  ctl in rules.d (root only), checked with
                                  the rule loader, then reload
  rules reset <rule id> [--json]  remove that file, then reload
  mode <off|audit|protect> [--config <path>]
                                  set response.mode in agent.toml (default
                                  /etc/syte/agent.toml; comments and
                                  other keys kept), then ask the agent to
                                  reload; protect permits approved manual
                                  actions (recovery does not require protect).
                                  Behavior rules remain report-only.
                                  In protect, preexec-lab with pre_exec_list
                                  may deny known-bad files directly in /var/tmp
                                  by SHA-256. A 0 ms timeout allows immediately.
                                  See status for the separate pre-exec state.
  scan <path> [--json]            scan a file or directory with the running
                                  IOC lists and YARA rules (root only), one
                                  result per file with detector checks and
                                  a summary; symlinks are not followed,
                                  other file systems not entered. A digest
                                  is not a verdict. Queued findings are not
                                  proof of storage. --json prints valid lines
                                  as received; unverified success claims
                                  are withheld
  config check [--file <path>]    check agent.toml as the agent reads it at
                                  start and on reload (default
                                  /etc/syte/agent.toml); works with
                                  the agent stopped; run as root
  update check [--config <path>] [--json]
                                  fetch the latest release manifest (GitHub
                                  Releases of updates.repo, or
                                  updates.base_url) with curl, verify its
                                  minisign signature with updates.public_keys
                                  (empty: the built-in release key)
                                  before reading it, compare versions and
                                  record the result in
                                  /var/lib/syte-update/status.json;
                                  run as root (agent.toml is root-only)
  update status [--json]          show the installed version and last
                                  recorded check (any user). After a failed
                                  install without a complete receipt, the
                                  last observed version may be stale.
                                  Verification covers the manifest signature,
                                  not installation or service health
  update apply [--auto] [--config <path>] [--json]
                                  check, then download the bundle of this
                                  installation (cli or desktop), verify its
                                  size and SHA-256, unpack it privately and
                                  run its install.sh (root only). If
                                  activation fails, the installer attempts
                                  rollback. Check the installed version,
                                  service state and store after failure.
                                  --auto (the daily syte-update.timer) does
                                  nothing unless updates.enabled, and only
                                  checks unless updates.auto_apply
                                  update options for tests and staging:
                                  --root <dir> (an install.sh --stage
                                  root), --status-file <path>
  help                            this text

options:
  --socket <path>   the agent's control socket (default /run/syte/ctl.sock;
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
  10 the agent is busy (respond: check actions list; do not retry blindly)
  11 alerts ack: the outcome is unknown (the alert may be acknowledged, or
     reopened since): do not retry automatically; check it with alerts show
  12 a change was saved but is not in force: the agent refused the reload,
     or is not running (mode: it applies at the next start)
  13 scan: at least one match, even if coverage was incomplete
  14 respond: action refused by a guard
  15 respond: action failed; check actions list for possible partial effects
  16 scan: incomplete or unverified; 0 requires complete checks with no match
  17 alerts show --json: the agent reported no stored alert with this id
  (update: 1 when a release is refused, a download or install fails; 8 and
  9 as for config check)

Text from the agent is printed with control characters escaped.
";

fn main() -> ExitCode {
    ExitCode::from(run(std::env::args_os().skip(1)))
}

fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    let options = match args::parse(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("syte-ctl: {message}\n\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    let result = match &options.command {
        Command::Help => print(USAGE),
        Command::Version => print(&format!(
            "syte-ctl {} (protocol v{SCHEMA_VERSION})\n",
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
        Command::Respond { params, json } => respond(&options, params, *json),
        Command::ConfigShow { json } => {
            snapshot(&options, Request::ConfigShow(ConfigShowParams {}), *json)
        }
        Command::Observations { json } => snapshot(
            &options,
            Request::Observations(ObservationsParams {}),
            *json,
        ),
        Command::Network {
            params,
            filter,
            json,
        } => network(&options.socket, *params, filter, *json).and_then(|shown| print(&shown)),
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
        Command::AllowlistAdd { params, json } => {
            change(&options, Request::AllowlistAdd(params.clone()), *json)
        }
        Command::AllowlistRemove { id, json } => change(
            &options,
            Request::AllowlistRemove(AllowlistRemoveParams { id: *id }),
            *json,
        ),
        Command::RulesSet { params, json } => {
            change(&options, Request::RulesSet(params.clone()), *json)
        }
        Command::RulesReset { rule, json } => change(
            &options,
            Request::RulesReset(RulesResetParams { rule: rule.clone() }),
            *json,
        ),
        Command::Mode { mode, config } => set_mode(&options, *mode, config.as_deref()),
        Command::Scan { path, json } => scan(&options, path, *json),
        Command::ConfigCheck { file } => config_check(file.as_deref()),
        Command::UpdateCheck { paths, json } => update::check(paths, *json),
        Command::UpdateStatus { paths, json } => update::status(paths, *json),
        Command::UpdateApply { paths, auto, json } => update::apply(paths, *auto, *json),
    };
    match result {
        Ok(code) => code,
        Err(failure) => {
            if !failure.message.is_empty() {
                eprintln!("syte-ctl: {}", failure.message);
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
            if !sample.processes.is_truncated()
                && !sample.sockets.is_truncated()
                && sample.sockets.items().iter().all(|s| s.valid_tcp_state())
                && sample.valid_activity() =>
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

/// One page only. No retries, cached evidence or substitution of sampled holders.
fn network(
    socket: &Path,
    params: NetworkParams,
    filter: &args::NetworkFilter,
    json: bool,
) -> Result<String, Failure> {
    let mut conn = Conn::connect_until(socket, Instant::now() + status_timeout())?;
    conn.send(Request::NetworkList(params))?;
    let (raw, item) = conn.next_item()?.ok_or_else(Failure::closed)?;
    let Item::Message(line) = item else {
        return Err(unreadable(&raw));
    };
    let Response::Network(page) = line.response else {
        return Err(Failure::unexpected(&line.response));
    };
    if !page.valid_for(&params) {
        return Err(Failure::new(
            EXIT_PROTOCOL,
            "network page does not match the requested limit or cursor".into(),
        ));
    }
    if json {
        output::terminal_json(&page)
            .map_err(|e| Failure::new(EXIT_ERROR, format!("cannot encode the network page: {e}")))
    } else {
        Ok(output::network(&page, filter))
    }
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
        eprintln!("syte-ctl: {why}; reconnecting (--reconnect)");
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
    kinds: &[syte_common::EventKind],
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
                eprintln!("syte-ctl: the agent is shutting down; stream ended");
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
                "syte-ctl: the agent did not acknowledge the subscription in time \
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
                    "syte-ctl: {}",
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
                    "syte-ctl: the agent dropped {} events for this client (it read too slowly)",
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

/// All rows must agree on the loaded content of this one generation.
/// The sorted depth-first walk only needs the previous path for comparison.
#[derive(Default)]
struct ScanAnswer {
    previous: Option<PathText>,
    files: u32,
    matched: u32,
    skipped: u32,
    timed_out: u32,
    findings: u32,
    loaded: Option<(bool, bool)>,
    gap: bool,
    conflict: bool,
    summarized: bool,
}

impl ScanAnswer {
    fn file(&mut self, file: &ScanFile, root: &Path) {
        let matches = file.matches.items();
        let matched = file.outcome.as_str() == "matched" || !matches.is_empty();
        self.files += 1;
        self.matched += u32::from(matched);
        self.findings += u32::try_from(matches.len()).unwrap_or(0);
        let path = Path::new(OsStr::from_bytes(file.path.as_bytes()));
        self.conflict |= file.path.is_truncated()
            || file.path.as_bytes().contains(&0)
            || !path.strip_prefix(root).is_ok_and(|relative| {
                relative
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
            })
            || self.previous.as_ref().is_some_and(|last| {
                let previous = Path::new(OsStr::from_bytes(last.as_bytes()));
                // Compare components, not joined bytes: a/z precedes a-b.
                // A reported directory was skipped; it cannot have children.
                path.components().cmp(previous.components()).is_le() || path.starts_with(previous)
            });
        self.previous = Some(file.path.clone());
        let ioc = file.ioc_check.as_ref().map(syte_common::Ident::as_str);
        let yara = file.yara_check.as_ref().map(syte_common::Ident::as_str);
        match file.outcome.as_str() {
            "skipped" => self.skipped += 1,
            "timed_out" => self.timed_out += 1,
            "clean" | "matched" => {}
            _ => self.conflict = true,
        }
        self.conflict |= (file.outcome.as_str() == "matched") == matches.is_empty();
        if !matches!(file.outcome.as_str(), "clean" | "matched") {
            self.gap = true;
            return;
        }
        let loaded = match (ioc, yara) {
            (Some("checked"), Some("checked" | "not_target")) => (true, true),
            (Some("checked"), Some("unavailable")) => (true, false),
            (Some("unavailable"), Some("checked")) => (false, true),
            _ => {
                self.gap = true;
                self.conflict |= !matched;
                return;
            }
        };
        self.conflict |= file.sha256.is_none()
            || file.reason.is_some()
            || file.matches.is_truncated()
            || matches.iter().any(|id| {
                id.is_truncated()
                    || match id.as_str().and_then(|s| s.split_once(':')) {
                        Some(("ioc", list)) => ioc != Some("checked") || list.is_empty(),
                        Some(("yara", rule)) => yara != Some("checked") || !rule.contains(':'),
                        _ => true,
                    }
            })
            || *self.loaded.get_or_insert(loaded) != loaded;
    }

    fn summary(&mut self, summary: &ScanSummary) {
        self.summarized = true;
        let total = summary
            .clean
            .checked_add(summary.matched)
            .and_then(|n| n.checked_add(summary.skipped))
            .and_then(|n| n.checked_add(summary.timed_out));
        let findings = summary.findings_queued.zip(summary.findings_dropped);
        self.conflict |= summary.files != self.files
            || summary.matched != self.matched
            || summary.skipped != self.skipped
            || summary.timed_out != self.timed_out
            || total != Some(self.files)
            || findings.is_none_or(|(queued, dropped)| {
                queued > self.findings
                    || dropped < self.findings - queued
                    || (self.matched == 0 && dropped != 0)
            })
            || self
                .loaded
                .is_some_and(|loaded| loaded != (summary.ioc_hashes > 0, summary.yara_rules > 0));
        self.gap |=
            summary.stopped.is_some() || self.files == 0 || summary.findings_dropped != Some(0);
        self.conflict |= summary.complete != Some(!self.gap);
        self.gap |= self.conflict;
        // A contradictory summary cannot erase a match, in either direction.
        self.matched = self.matched.max(summary.matched);
    }

    fn line(&mut self, response: Response, root: &Path) -> Result<Option<ScanRow>, Failure> {
        match response {
            Response::ScanFile(file) if !self.summarized => {
                self.file(&file, root);
                Ok(Some(ScanRow::File(file)))
            }
            Response::ScanFile(file)
                if file.outcome.as_str() == "matched" || !file.matches.items().is_empty() =>
            {
                // A late match invalidates the summary, not the finding.
                self.matched = self.matched.max(1);
                self.conflict = true;
                self.gap = true;
                Ok(Some(ScanRow::File(file)))
            }
            Response::Scan(summary) if !self.summarized => {
                self.summary(&summary);
                Ok(Some(ScanRow::Summary(summary)))
            }
            Response::End(end) if end.cursor.is_none() => {
                answer_ended(&end.reason)?;
                if !self.summarized {
                    return Err(Failure::new(
                        EXIT_PROTOCOL,
                        "the scan answer ended without its summary".to_owned(),
                    ));
                }
                Ok(None)
            }
            other => Err(Failure::unexpected(&other)),
        }
    }

    fn code(&self) -> u8 {
        if self.matched != 0 {
            EXIT_SCAN_MATCHED
        } else if self.gap || !self.summarized {
            EXIT_SCAN_INCOMPLETE
        } else {
            EXIT_OK
        }
    }

    fn interrupted(&self, mut failure: Failure) -> Failure {
        if self.matched != 0 {
            failure.code = EXIT_SCAN_MATCHED;
        } else if failure.code == EXIT_OK {
            // A broken pipe can end a tail successfully, not a scan.
            failure.code = EXIT_SCAN_INCOMPLETE;
        }
        failure
    }
}

/// Delay verdicts until the summary and final end agree. For valid JSON
/// reports, keep the exact frame rather than retaining two copies.
#[derive(Debug)]
enum ScanRow {
    File(Box<ScanFile>),
    Summary(Box<ScanSummary>),
    Json { raw: Vec<u8>, claims_success: bool },
}

impl ScanRow {
    fn raw(self, raw: Vec<u8>, id: Option<syte_common::RequestId>) -> Result<Self, Failure> {
        let claims_success = matches!(&self, Self::File(f) if f.outcome.as_str() == "clean")
            || matches!(&self, Self::Summary(s) if s.complete == Some(true));
        // Only a contradictory clean row needs rewriting: keep its bounded
        // match IDs without forwarding the untrusted no-match claim.
        if claims_success
            && let Self::File(mut file) = self
            && !file.matches.items().is_empty()
        {
            file.outcome =
                syte_common::Ident::new("matched").map_err(|_| Failure::quiet(EXIT_PROTOCOL))?;
            let mut raw = ResponseLine {
                id,
                response: Response::ScanFile(file),
            }
            .encode()
            .map_err(|e| Failure::new(EXIT_PROTOCOL, format!("cannot encode scan match: {e}")))?;
            let _ = raw.pop(); // ScanRow::write appends the line terminator.
            return Ok(Self::Json {
                raw,
                claims_success: false,
            });
        }
        Ok(Self::Json {
            raw,
            claims_success,
        })
    }

    fn write(self, out: &mut impl Write, consistent: bool) -> Result<(), Failure> {
        match self {
            Self::File(mut file) => {
                if !consistent && file.outcome.as_str() == "clean" {
                    file.outcome = syte_common::Ident::new("unverified")
                        .map_err(|_| Failure::quiet(EXIT_SCAN_INCOMPLETE))?;
                }
                write_out(out, output::scan_file(&file).as_bytes())
            }
            Self::Summary(mut summary) => {
                if !consistent && summary.complete == Some(true) {
                    summary.complete = Some(false);
                }
                write_out(out, output::scan_summary(&summary).as_bytes())
            }
            Self::Json {
                mut raw,
                claims_success,
            } => {
                if consistent || !claims_success {
                    raw.push(b'\n');
                    write_out(out, &raw)?;
                }
                Ok(())
            }
        }
    }
}

fn scan(options: &Options, path: &Path, json: bool) -> Result<u8, Failure> {
    scan_until(
        &options.socket,
        path,
        json,
        Instant::now() + SCAN_TIMEOUT,
        &mut io::stdout().lock(),
    )
}

fn scan_until(
    socket: &Path,
    path: &Path,
    json: bool,
    deadline: Instant,
    out: &mut impl Write,
) -> Result<u8, Failure> {
    let root = std::path::absolute(path)
        .map_err(|e| Failure::new(EXIT_USAGE, format!("cannot resolve the path: {e}")))?;
    let path = PathText::from_bytes(root.as_os_str().as_bytes());
    if path.is_truncated() {
        return Err(Failure::new(
            EXIT_USAGE,
            format!("the path is longer than {} bytes", PathText::MAX_BYTES),
        ));
    }
    let mut conn = Conn::connect_until(socket, deadline)?;
    conn.send(Request::Scan(ScanParams { path }))?;
    read_scan(|| conn.next_item(), &root, json, out, SCAN_ANSWER_BYTES)
}

fn read_scan(
    mut next: impl FnMut() -> Result<Option<(Vec<u8>, Item)>, Failure>,
    root: &Path,
    json: bool,
    out: &mut impl Write,
    budget: usize,
) -> Result<u8, Failure> {
    let mut answer = ScanAnswer::default();
    let mut rows = Vec::new();
    let mut bytes = 0;
    let received = (|| {
        // At most 10,000 entries, one summary and one end. Keep a match
        // even on the final over-budget frame (itself line-size bounded).
        for _ in 0..10_002 {
            let (raw, item) = next()?.ok_or_else(Failure::closed)?;
            bytes += raw.len() + 1;
            match item {
                Item::Message(line) => {
                    let Some(row) = answer.line(line.response, root)? else {
                        return Ok(());
                    };
                    rows.push(if json { row.raw(raw, line.id)? } else { row });
                }
                Item::Skipped(skipped) if skipped.reason == SkipReason::UnknownType => {
                    answer.gap = true;
                    answer.conflict = true;
                }
                Item::Skipped(_) => return Err(unreadable(&raw)),
            }
            if bytes > budget {
                break;
            }
        }
        Err(Failure::new(
            EXIT_PROTOCOL,
            "the scan answer exceeded its line or byte limit".to_owned(),
        ))
    })();
    let consistent = received.is_ok() && !answer.conflict;
    if answer.conflict && answer.matched != 0 {
        eprintln!("syte-ctl: scan incomplete; inconsistent protocol evidence, matches retained");
    } else if answer.gap || (received.is_err() && !rows.is_empty()) {
        eprintln!("syte-ctl: scan incomplete or unverified; check detector and delivery details");
    }
    for row in rows {
        row.write(out, consistent)
            .map_err(|failure| answer.interrupted(failure))?;
    }
    received.map_err(|failure| answer.interrupted(failure))?;
    Ok(answer.code())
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
    // Cursors are opaque. Each row must pass the previous position, but
    // `end` may repeat the current one or advance past filtered changes.
    let mut earlier = HashSet::new();
    let mut last = params.since.clone();
    loop {
        let (raw, line) = match conn.next_item()?.ok_or_else(Failure::closed)? {
            (raw, Item::Message(line)) => (raw, line),
            (_, Item::Skipped(skipped)) if skipped.reason == SkipReason::UnknownType => continue,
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
                earlier.extend(last.take());
                if earlier.contains(&item.cursor) {
                    return Err(Failure::new(
                        EXIT_PROTOCOL,
                        "the agent repeated an alert list cursor".to_owned(),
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
                if end.cursor.as_ref().is_some_and(|c| earlier.contains(c)) {
                    return Err(Failure::new(
                        EXIT_PROTOCOL,
                        "the agent ended the alert list at an earlier cursor".to_owned(),
                    ));
                }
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
                    eprintln!("syte-ctl: more alerts may follow: alerts list {again}");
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
        eprintln!("syte-ctl: more incidents may follow: incidents list {again}");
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
                "{}\nsyte-ctl: the agent does not know the checkpoint {} (its store was \
                 replaced or reset): list from the start with alerts list",
                failure.message,
                shell_quoted(cursor.as_str())
            ),
            ..failure
        },
        Some(cursor) if !failure.message.is_empty() => Failure {
            message: format!("{}\nsyte-ctl: {}", failure.message, resume_hint(cursor)),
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
                        "syte-ctl: the agent is shutting down; stream ended; {}",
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
            Some((_, Item::Skipped(skipped))) if skipped.reason == SkipReason::UnknownType => {
                continue;
            }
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
                    "syte-ctl: reconnected (agent boot id {}); sending the latest state \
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
                    "syte-ctl: the agent dropped {} alert changes for this client (it read \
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

/// Only a request-scoped refusal before any alert proves the key is absent.
fn show_failure(mut failure: Failure, json: bool, got_alert: bool) -> Failure {
    if json && !got_alert && !failure.connection_error && failure.agent == Some(ErrorCode::NotFound)
    {
        failure.code = EXIT_ALERT_NOT_FOUND;
    }
    failure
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
        let next = conn
            .next_item()
            .map_err(|failure| show_failure(failure, json, item.is_some()))?;
        let (raw, line) = match next.ok_or_else(Failure::closed)? {
            (raw, Item::Message(line)) => (raw, line),
            (_, Item::Skipped(skipped)) if skipped.reason == SkipReason::UnknownType => continue,
            // A cited event of a kind newer than this ctl: named in the
            // text form, printed as received with --json.
            (raw, Item::Skipped(skipped))
                if skipped.reason == SkipReason::UnknownKind && item.is_some() =>
            {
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
            "{message}\nsyte-ctl: whether alert {key} is acknowledged is unknown, and a \
             repeat may have reopened it: run `syte-ctl alerts show {key}` and review its \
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
            (_, Item::Skipped(skipped)) if skipped.reason == SkipReason::UnknownType => continue,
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

/// One request, one answer. Never skip a line, reconnect or fall back to preview.
fn respond_answer(conn: &mut Conn, params: &RespondParams) -> Result<RespondResult, Failure> {
    conn.send(Request::Respond(*params))?;
    let (_, item) = conn.next_item()?.ok_or_else(Failure::closed)?;
    let Item::Message(line) = item else {
        return Err(Failure::new(
            EXIT_PROTOCOL,
            "unreadable `respond` answer".to_owned(),
        ));
    };
    let result = match line.response {
        Response::Respond(result) => result,
        other => return Err(Failure::unexpected(&other)),
    };
    validate_respond(params, &result, conn.root_peer())?;
    Ok(result)
}

fn validate_respond(
    params: &RespondParams,
    result: &RespondResult,
    root_peer: bool,
) -> Result<(), Failure> {
    // A restarted agent has lost the preview. Only its explicit negative
    // answer can cross the token's boot boundary, never a success.
    let stale = root_peer
        && matches!(
            &result.outcome,
            ActionOutcome::Refused { guard } if guard.as_str() == "stale_preview"
        );
    let success = matches!(
        result.outcome,
        ActionOutcome::Done | ActionOutcome::Simulated
    );
    if result.alert != params.alert
        || result.action != params.action
        || result.dry_run != params.apply.is_none()
        || result.boot_id == BootId::from_bytes([0; 16])
        || result.seq == 0
        || params.receipt.is_some_and(|seq| result.seq <= seq)
        || (success && !params.action.is_recovery() && result.boot_id != params.alert.boot_id)
        || params.apply.is_some_and(|token| {
            result.seq <= token.event_id.get() || (result.boot_id != token.boot_id && !stale)
        })
        || result.summary.is_truncated()
        || result.summary.as_bytes().trim_ascii().is_empty()
        || matches!(result.outcome, ActionOutcome::Done) && result.dry_run
        || matches!(result.outcome, ActionOutcome::Simulated) && !result.dry_run
    {
        return Err(Failure::new(
            EXIT_PROTOCOL,
            "incomplete or mismatched `respond` answer".to_owned(),
        ));
    }
    Ok(())
}

fn respond_failure(mut failure: Failure, applying: bool) -> Failure {
    if let Some(message) = failure.message.strip_prefix(conn::BUSY_PREFIX) {
        failure.message = format!("the agent is busy: {message}");
    }
    if applying
        && !failure.connection_error
        && matches!(
            failure.agent,
            None | Some(ErrorCode::Busy | ErrorCode::Internal | ErrorCode::Other(_))
        )
    {
        failure.message.push_str(
            "; manual action outcome unknown: check `actions list`; do not retry automatically",
        );
    }
    failure
}

fn respond(options: &Options, params: &RespondParams, json: bool) -> Result<u8, Failure> {
    let deadline = Instant::now() + CHANGE_TIMEOUT;
    let mut conn = Conn::connect_until(&options.socket, deadline)?;
    let result = respond_answer(&mut conn, params)
        .map_err(|failure| respond_failure(failure, params.apply.is_some()))?;
    let code = match result.outcome {
        ActionOutcome::Done | ActionOutcome::Simulated => EXIT_OK,
        ActionOutcome::Refused { .. } => EXIT_REFUSED,
        ActionOutcome::Failed { .. } => EXIT_ACTION_FAILED,
    };
    let shown = if json {
        output::terminal_json(&result).map_err(|e| {
            Failure::new(EXIT_ERROR, format!("cannot encode the manual action: {e}"))
        })?
    } else {
        output::respond(&result)
    };
    // A lost receipt is not a successful command, even on a broken pipe.
    print(&shown).map_err(|_| {
        Failure::new(
            EXIT_ERROR,
            format!(
                "cannot write manual action result: check audit sequence {} in `actions list`; \
                 do not retry automatically",
                result.seq
            ),
        )
    })?;
    Ok(code)
}

/// Sends a change and reads its one answer, waiting [`CHANGE_TIMEOUT`]. A
/// timeout after sending leaves the outcome unknown, and says so.
fn change_answer(options: &Options, request: Request) -> Result<(Vec<u8>, Response), Failure> {
    let mut conn = Conn::connect(&options.socket)?;
    conn.set_timeout(Some(status_timeout().max(CHANGE_TIMEOUT)))?;
    let ty = request.request_type();
    conn.send(request)?;
    match conn.next() {
        Ok(Some((raw, line))) => Ok((raw, line.response)),
        Ok(None) => Err(Failure::closed()),
        Err(failure) if failure.code == EXIT_TIMEOUT => Err(Failure {
            message: format!(
                "{}; whether `{}` was applied is unknown: check before trying again",
                failure.message,
                ty.as_str()
            ),
            ..failure
        }),
        Err(failure) => Err(failure),
    }
}

/// `allowlist add` and `remove`, `rules set` and `reset`: one change
/// request, its answer printed. A rule change saved but not in force
/// exits [`EXIT_NOT_APPLIED`].
fn change(options: &Options, request: Request, json: bool) -> Result<u8, Failure> {
    let asked = request.clone();
    let (raw, response) = change_answer(options, request)?;
    let (text, code) = match (&asked, response) {
        (Request::AllowlistAdd(params), Response::AllowlistChanged(changed))
            if !changed.removed
                && changed.entry.value == params.value
                && changed.entry.scope == params.scope =>
        {
            (output::allowlist_changed(&changed), EXIT_OK)
        }
        (Request::AllowlistRemove(params), Response::AllowlistChanged(changed))
            if changed.removed && changed.entry.id == params.id =>
        {
            (output::allowlist_changed(&changed), EXIT_OK)
        }
        (Request::RulesSet(_) | Request::RulesReset(_), Response::Policy(changed)) => {
            let code = if changed.reloaded {
                EXIT_OK
            } else {
                EXIT_NOT_APPLIED
            };
            (output::policy(&changed), code)
        }
        (_, other) => return Err(Failure::unexpected(&other)),
    };
    if json {
        let mut raw = raw;
        raw.push(b'\n');
        write_out(&mut io::stdout().lock(), &raw)?;
    } else {
        print(&text)?;
    }
    Ok(code)
}

/// `response.mode` in the TOML `text` set to `mode`: the one `mode` key
/// of the `[response]` table (or a top-level `response.mode`) gets the
/// new value, its comment kept; without one, a `mode` line goes right
/// after `[response]`, or a new `[response]` table at the end. Nothing
/// else changes. `None` when the key appears more than once or in a form
/// this edit does not handle (the caller checks the result anyway).
fn with_mode(text: &str, mode: Mode) -> Option<String> {
    let value = format!("\"{mode}\"");
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut table = String::new();
    let mut found = None;
    let mut header = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            table = trimmed
                .trim_start_matches('[')
                .split(']')
                .next()?
                .trim()
                .to_owned();
            if table == "response" {
                header = Some(i);
            }
            continue;
        }
        let Some((key, _)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let ours = (table == "response" && key == "mode")
            || (table.is_empty() && key.replace(' ', "") == "response.mode");
        if ours {
            if found.is_some() {
                return None;
            }
            found = Some(i);
        } else if table.is_empty() && key.starts_with("response") {
            // An inline table or another form: not edited here.
            return None;
        }
    }
    match (found, header) {
        (Some(i), _) => {
            let line = &lines[i];
            let (key, rest) = line.split_once('=')?;
            let rest = rest.trim_start();
            let quote = rest.chars().next().filter(|c| *c == '"' || *c == '\'')?;
            let end = rest[1..].find(quote)? + 2;
            lines[i] = format!("{key}= {value}{}", &rest[end..]);
        }
        (None, Some(i)) => lines.insert(i + 1, format!("mode = {value}")),
        (None, None) => {
            if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                lines.push(String::new());
            }
            lines.push("[response]".to_owned());
            lines.push(format!("mode = {value}"));
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Some(out)
}

/// Writes `text` over `path` through a temporary file in the same
/// directory with the old file's owner and mode (`0600` for a new one),
/// synced, then renamed into place.
fn replace_file(path: &Path, text: &str, old: Option<&fs::Metadata>) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("no file name"))?;
    let mut tmp_name = OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(".ctl-tmp");
    let tmp = dir.join(tmp_name);
    let mode = old.map_or(0o600, |m| m.permissions().mode() & 0o7777);
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        if let Some(old) = old {
            std::os::unix::fs::fchown(&file, Some(old.uid()), Some(old.gid()))?;
        }
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written?;
    fs::File::open(dir)?.sync_all()
}

/// `mode`: sets `response.mode` in the configuration file the way the
/// agent reads it (owner, mode and content checks of `config check`
/// before and after the edit), then asks the running agent to reload
/// (`config.reload`) and reports the mode in force. The agent not
/// running: saved, applied at its next start.
fn set_mode(options: &Options, mode: Mode, file: Option<&Path>) -> Result<u8, Failure> {
    let path = file.unwrap_or(Path::new(CONFIG_PATH));
    let shown = output::escape(&path.to_string_lossy());
    let refuse = |code: u8, why: String| Failure::new(code, format!("mode not changed: {why}"));
    let origin = match config_file::load(path, file.is_some()) {
        Ok((_, origin)) => origin,
        Err(e @ LoadError::Io(..)) => {
            return Err(refuse(
                EXIT_CONFIG_UNREADABLE,
                output::escape(&e.to_string()),
            ));
        }
        Err(e) => return Err(refuse(EXIT_CONFIG_INVALID, output::escape(&e.to_string()))),
    };
    let (old, meta) = match origin {
        Origin::File => {
            let meta = fs::symlink_metadata(path)
                .map_err(|e| refuse(EXIT_CONFIG_UNREADABLE, format!("{shown}: {e}")))?;
            let text = fs::read_to_string(path)
                .map_err(|e| refuse(EXIT_CONFIG_UNREADABLE, format!("{shown}: {e}")))?;
            (text, Some(meta))
        }
        Origin::Defaults => (String::new(), None),
    };
    let edited = with_mode(&old, mode).ok_or_else(|| {
        refuse(
            EXIT_CONFIG_INVALID,
            format!("{shown}: response.mode is set in a form ctl does not edit; edit it by hand"),
        )
    })?;
    let checked = Config::from_toml_str(&edited).map_err(|e| {
        refuse(
            EXIT_CONFIG_INVALID,
            format!("{shown}: the edited file would not load: {e}"),
        )
    })?;
    if checked.response().mode != mode {
        return Err(refuse(
            EXIT_CONFIG_INVALID,
            format!("{shown}: the edit would not set response.mode; edit it by hand"),
        ));
    }
    if edited == old {
        print(&format!("{shown}: response.mode is already {mode}\n"))?;
    } else {
        replace_file(path, &edited, meta.as_ref())
            .map_err(|e| refuse(EXIT_ERROR, format!("cannot write {shown}: {e}")))?;
        print(&format!("{shown}: response.mode set to {mode}\n"))?;
    }
    let reloaded = match change_answer(options, Request::ConfigReload(ConfigReloadParams {})) {
        Ok((_, Response::Policy(changed))) => changed,
        Ok((_, other)) => return Err(Failure::unexpected(&other)),
        Err(failure) if failure.code == EXIT_UNREACHABLE => {
            eprintln!(
                "syte-ctl: {}\nsyte-ctl: saved, not in force: the agent applies \
                 it at its next start",
                failure.message
            );
            return Ok(EXIT_NOT_APPLIED);
        }
        Err(failure) => {
            return Err(Failure {
                message: format!(
                    "{}\nsyte-ctl: the file is saved; it is in force once the agent \
                     reloads (systemctl reload) or starts",
                    failure.message
                ),
                ..failure
            });
        }
    };
    if !reloaded.reloaded {
        eprint!("syte-ctl: {}", output::policy(&reloaded));
        return Ok(EXIT_NOT_APPLIED);
    }
    let config = match one_answer(options, Request::ConfigShow(ConfigShowParams {}))? {
        Response::Config(config) => config,
        other => return Err(Failure::unexpected(&other)),
    };
    let mut text = format!(
        "reloaded: configured mode {}, effective mode {} (behavior rules only)\n",
        config.configured_mode, config.effective_mode
    );
    if config.configured_mode != mode {
        text.push_str(&format!(
            "warning: the agent reads another configuration file than {shown}: its \
             configured mode is {}\n",
            config.configured_mode
        ));
    } else if config.effective_mode != mode && !config.enforcement_supported {
        text.push_str(
            "the behavior rule engine does not enforce automatically; \
             configured protect permits approved manual actions\n",
        );
    }
    if config.configured_mode == Mode::Protect {
        text.push_str("experimental pre-exec denial is a separate opt-in; see `status`\n");
    }
    print(&text)
}

/// Checks `file` (the default path when `None`) with the agent's own
/// reader (`syte_trusted_files::config_file::load`): the same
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
                    "configuration refused: {}\nsyte-ctl: cannot read the file, so it was \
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

#[cfg(test)]
mod network_tests;

#[cfg(test)]
mod tests {
    use syte_common::{End, Ident, List, NameText, Sha256};

    use super::*;

    fn checked_scan() -> (ScanFile, ScanSummary) {
        let file = ScanFile {
            path: PathText::from("/fixture/file"),
            outcome: Ident::new("clean").unwrap(),
            reason: None,
            sha256: Some(Sha256::from_bytes([1; 32])),
            matches: List::new(),
            ioc_check: Some(Ident::new("checked").unwrap()),
            yara_check: Some(Ident::new("not_target").unwrap()),
        };
        let summary = ScanSummary {
            boot_id: BootId::from_bytes([2; 16]),
            generation: 0,
            ioc_hashes: 1,
            yara_rules: 1,
            files: 1,
            matched: 0,
            clean: 1,
            skipped: 0,
            timed_out: 0,
            bytes: 0,
            elapsed_ns: 1,
            stopped: None,
            complete: Some(true),
            findings_queued: Some(0),
            findings_dropped: Some(0),
        };
        (file, summary)
    }

    fn scan_code(file: &ScanFile, summary: &ScanSummary) -> u8 {
        let mut answer = ScanAnswer::default();
        answer.file(file, Path::new("/fixture"));
        answer.summary(summary);
        answer.code()
    }

    #[test]
    fn scan_success_requires_checks_that_agree_with_the_content_snapshot() {
        let (mut file, mut summary) = checked_scan();
        assert_eq!(scan_code(&file, &summary), EXIT_OK);
        for state in [None, Some("unavailable"), Some("skipped"), Some("future")] {
            file.ioc_check = state.map(|name| Ident::new(name).unwrap());
            assert_eq!(scan_code(&file, &summary), EXIT_SCAN_INCOMPLETE);
        }
        file.ioc_check = Some(Ident::new("unavailable").unwrap());
        file.yara_check = Some(Ident::new("checked").unwrap());
        assert_eq!(scan_code(&file, &summary), EXIT_SCAN_INCOMPLETE);
        summary.ioc_hashes = 0;
        assert_eq!(scan_code(&file, &summary), EXIT_OK);
        file.ioc_check = Some(Ident::new("checked").unwrap());
        summary.ioc_hashes = 1;
        assert_eq!(scan_code(&file, &summary), EXIT_OK);
        for state in ["timed_out", "failed", "skipped", "unavailable", "unknown"] {
            file.yara_check = Some(Ident::new(state).unwrap());
            assert_eq!(scan_code(&file, &summary), EXIT_SCAN_INCOMPLETE, "{state}");
        }
        summary.yara_rules = 0;
        file.yara_check = Some(Ident::new("unavailable").unwrap());
        assert_eq!(scan_code(&file, &summary), EXIT_OK);
        file.yara_check = None;
        assert_eq!(scan_code(&file, &summary), EXIT_SCAN_INCOMPLETE);
    }

    #[test]
    fn scan_does_not_accept_missing_or_contradictory_evidence() {
        use serde_json::json;

        let (file, summary) = checked_scan();
        for (key, value) in [
            ("files", json!(2)),
            ("clean", json!(u32::MAX)),
            ("skipped", json!(1)),
            ("timed_out", json!(1)),
            ("stopped", json!("time_limit")),
            ("complete", json!(false)),
            ("complete", json!(null)),
            ("findings_queued", json!(1)),
            ("findings_queued", json!(null)),
            ("findings_dropped", json!(1)),
            ("findings_dropped", json!(null)),
        ] {
            let mut body = json!(summary);
            body[key] = value;
            let bad = serde_json::from_value(body).unwrap();
            assert_eq!(scan_code(&file, &bad), EXIT_SCAN_INCOMPLETE, "{key}");
        }
        for (key, value) in [
            ("sha256", json!(null)),
            ("path", json!("/other")),
            ("path", json!("/fixture/../other")),
            ("path", json!(PathText::from_partial_bytes(b"/fixture"))),
            ("reason", json!("changed")),
            ("outcome", json!("skipped")),
            ("outcome", json!("timed_out")),
            ("outcome", json!("unknown")),
            ("matches", json!({"items":[], "truncated":true})),
        ] {
            let mut body = json!(file);
            body[key] = value;
            let bad = serde_json::from_value(body).unwrap();
            assert_eq!(scan_code(&bad, &summary), EXIT_SCAN_INCOMPLETE, "{key}");
        }
        let mut empty = ScanAnswer::default();
        empty.summary(&ScanSummary {
            files: 0,
            clean: 0,
            ..summary
        });
        assert_eq!(empty.code(), EXIT_SCAN_INCOMPLETE);
    }

    #[test]
    fn scan_keeps_a_match_despite_incomplete_or_conflicting_reports() {
        let (mut file, mut summary) = checked_scan();
        summary.matched = 1;
        assert_eq!(scan_code(&file, &summary), EXIT_SCAN_MATCHED);
        summary.matched = 0;
        file.matches = List::from_items([NameText::from("ioc:fixture")]);
        assert_eq!(scan_code(&file, &summary), EXIT_SCAN_MATCHED);
        file.outcome = Ident::new("matched").unwrap();
        summary.matched = 1;
        summary.clean = 0;
        summary.findings_queued = Some(1);
        let mut valid = ScanAnswer::default();
        valid.file(&file, Path::new("/fixture"));
        valid.summary(&summary);
        assert!(!valid.gap);
        assert_eq!(valid.code(), EXIT_SCAN_MATCHED);
        let mut wrong_engine = ScanAnswer::default();
        file.matches = List::from_items([NameText::from("yara:demo:fixture")]);
        wrong_engine.file(&file, Path::new("/fixture"));
        wrong_engine.summary(&summary);
        assert!(wrong_engine.gap, "YARA did not check this file");
        assert_eq!(wrong_engine.code(), EXIT_SCAN_MATCHED);
        file.matches = List::from_items([NameText::from("ioc:fixture")]);
        file.yara_check = Some(Ident::new("timed_out").unwrap());
        summary.findings_queued = Some(0);
        summary.complete = Some(false);
        summary.findings_dropped = Some(1);
        assert_eq!(scan_code(&file, &summary), EXIT_SCAN_MATCHED);
        let mut answer = ScanAnswer::default();
        answer.file(&file, Path::new("/fixture"));
        assert_eq!(
            answer.interrupted(Failure::closed()).code,
            EXIT_SCAN_MATCHED
        );
    }

    #[test]
    fn scan_needs_one_final_summary_and_a_complete_end() {
        let (file, summary) = checked_scan();
        let root = Path::new("/fixture");
        let mut answer = ScanAnswer::default();
        let end = |reason| {
            Response::End(End {
                reason,
                cursor: None,
            })
        };
        let row = Response::ScanFile(Box::new(file));
        assert!(answer.line(row.clone(), root).unwrap().is_some());
        assert_eq!(
            answer
                .line(end(EndReason::Complete), root)
                .unwrap_err()
                .code,
            EXIT_PROTOCOL
        );
        let report = Response::Scan(Box::new(summary));
        assert!(answer.line(report.clone(), root).unwrap().is_some());
        for extra in [row, report] {
            assert_eq!(answer.line(extra, root).unwrap_err().code, EXIT_PROTOCOL);
        }
        let early = answer.line(end(EndReason::Shutdown), root).unwrap_err();
        assert_eq!(answer.interrupted(early).code, EXIT_STREAM_ENDED);
        let pipe = Failure::quiet(EXIT_OK);
        assert_eq!(answer.interrupted(pipe).code, EXIT_SCAN_INCOMPLETE);
        assert!(
            answer
                .line(end(EndReason::Complete), root)
                .unwrap()
                .is_none()
        );
        assert_eq!(answer.code(), EXIT_OK);
    }

    fn scan_frame(response: Response) -> (Vec<u8>, Item) {
        let line = ResponseLine {
            id: Some(syte_common::RequestId::new(1)),
            response,
        };
        let mut raw = line.encode().unwrap();
        assert_eq!(raw.pop(), Some(b'\n'));
        raw.insert(0, b' '); // A re-encoded frame would lose this whitespace.
        (raw, Item::Message(line))
    }

    fn scan_output(lines: &[Response], json: bool, budget: usize) -> (u8, String) {
        let mut reply = lines.iter().cloned().map(scan_frame);
        let mut out = Vec::new();
        let code = read_scan(
            || Ok(reply.next()),
            Path::new("/fixture"),
            json,
            &mut out,
            budget,
        )
        .unwrap_or_else(|failure| failure.code);
        (code, String::from_utf8(out).unwrap())
    }

    fn scan_end(reason: EndReason) -> Response {
        Response::End(End {
            reason,
            cursor: None,
        })
    }

    fn assert_no_scan_success(lines: &[Response], code: u8) {
        for json in [false, true] {
            let (actual, out) = scan_output(lines, json, SCAN_ANSWER_BYTES);
            assert_eq!(actual, code, "{out}");
            assert!(!out.contains("clean"), "{out}");
            assert!(!out.contains("complete=true"), "{out}");
            assert!(!out.contains("\"complete\":true"), "{out}");
        }
    }

    #[test]
    fn scan_checks_component_order_duplicate_paths_and_impossible_children() {
        let (file, mut summary) = checked_scan();
        summary.files = 2;
        summary.clean = 2;
        let pair = |a: &str, b: &str| {
            let row = |path: &str| {
                Response::ScanFile(Box::new(ScanFile {
                    path: PathText::from(path),
                    ..file.clone()
                }))
            };
            [
                row(a),
                row(b),
                Response::Scan(Box::new(summary.clone())),
                scan_end(EndReason::Complete),
            ]
        };
        for (a, b) in [
            ("/fixture/a", "/fixture/a"),
            ("/fixture", "/fixture/a"),
            ("/fixture/a", "/fixture"),
            ("/fixture/a", "/fixture/a/b"),
            ("/fixture/b", "/fixture/a"),
        ] {
            assert_no_scan_success(&pair(a, b), EXIT_SCAN_INCOMPLETE);
        }
        let valid = pair("/fixture/a/z", "/fixture/a-b");
        let (code, text) = scan_output(&valid, false, SCAN_ANSWER_BYTES);
        assert_eq!(code, EXIT_OK);
        assert_eq!(text.matches("clean      /fixture/").count(), 2);
        assert!(text.contains("scan complete=true"));
        let (code, json) = scan_output(&valid, true, SCAN_ANSWER_BYTES);
        assert_eq!(code, EXIT_OK);
        let expected: String = valid[..3]
            .iter()
            .cloned()
            .map(|row| String::from_utf8(scan_frame(row).0).unwrap() + "\n")
            .collect();
        assert_eq!(json, expected);
    }

    #[test]
    fn partial_scan_preserves_individual_checks_not_an_overall_success() {
        let (file, mut summary) = checked_scan();
        let skipped = ScanFile {
            path: PathText::from("/fixture/link"),
            outcome: Ident::new("skipped").unwrap(),
            reason: Some(Ident::new("symlink").unwrap()),
            sha256: None,
            matches: List::new(),
            ioc_check: Some(Ident::new("skipped").unwrap()),
            yara_check: Some(Ident::new("skipped").unwrap()),
        };
        summary.files = 2;
        summary.skipped = 1;
        summary.complete = Some(false);
        let lines = [
            Response::ScanFile(Box::new(file)),
            Response::ScanFile(Box::new(skipped)),
            Response::Scan(Box::new(summary)),
            scan_end(EndReason::Complete),
        ];
        let (code, text) = scan_output(&lines, false, SCAN_ANSWER_BYTES);
        assert_eq!(code, EXIT_SCAN_INCOMPLETE);
        assert!(text.contains("clean      /fixture/file\n"));
        assert!(text.contains("skipped    /fixture/link  (symlink)"));
        assert!(text.contains("scan complete=false"));
        let (code, json) = scan_output(&lines, true, SCAN_ANSWER_BYTES);
        assert_eq!(code, EXIT_SCAN_INCOMPLETE);
        assert_eq!(json.lines().count(), 3);
        assert!(json.contains("\"complete\":false"));
    }

    #[test]
    fn scan_withholds_success_until_a_consistent_summary_and_valid_end() {
        let (file, mut summary) = checked_scan();
        let row = Response::ScanFile(Box::new(file));
        let report = Response::Scan(Box::new(summary.clone()));
        let mut lines = vec![row, report];
        assert_no_scan_success(&lines, EXIT_PROTOCOL);
        lines.push(scan_end(EndReason::Shutdown));
        assert_no_scan_success(&lines, EXIT_STREAM_ENDED);
        lines[2] = Response::End(End {
            reason: EndReason::Complete,
            cursor: Some(Cursor::new("unexpected").unwrap()),
        });
        assert_no_scan_success(&lines, EXIT_PROTOCOL);
        lines[2] = scan_end(EndReason::Complete);
        summary.ioc_hashes = 0;
        lines[1] = Response::Scan(Box::new(summary));
        assert_no_scan_success(&lines, EXIT_SCAN_INCOMPLETE);
        let (code, text) = scan_output(&lines, false, 1);
        assert_eq!(code, EXIT_PROTOCOL);
        assert!(text.starts_with("unverified"));
    }

    #[test]
    fn scan_keeps_a_match_after_the_summary_without_endorsing_the_summary() {
        let (file, summary) = checked_scan();
        let mut hit = file.clone();
        hit.path = PathText::from("/fixture/late");
        hit.outcome = Ident::new("matched").unwrap();
        hit.matches = List::from_items([NameText::from("ioc:late")]);
        let lines = [
            Response::ScanFile(Box::new(file)),
            Response::Scan(Box::new(summary)),
            Response::ScanFile(Box::new(hit)),
            scan_end(EndReason::Complete),
        ];
        let (code, text) = scan_output(&lines, false, SCAN_ANSWER_BYTES);
        assert_eq!(code, EXIT_SCAN_MATCHED);
        assert!(text.contains("matched    /fixture/late  ioc:late"));
        assert!(text.contains("scan complete=false"));
        assert!(!text.contains("clean"));
        let (code, json) = scan_output(&lines, true, SCAN_ANSWER_BYTES);
        assert_eq!(code, EXIT_SCAN_MATCHED);
        let expected = String::from_utf8(scan_frame(lines[2].clone()).0).unwrap();
        assert_eq!(json, expected + "\n");
    }

    #[test]
    fn contradictory_clean_json_preserves_the_match_ids_not_the_verdict() {
        let (mut file, summary) = checked_scan();
        file.yara_check = Some(Ident::new("checked").unwrap());
        file.matches = List::from_items([NameText::from("ioc:demo"), NameText::from("yara:t:x")]);
        let lines = [
            Response::ScanFile(Box::new(file)),
            Response::Scan(Box::new(summary)),
            scan_end(EndReason::Complete),
        ];
        let (code, json) = scan_output(&lines, true, SCAN_ANSWER_BYTES);
        assert_eq!(code, EXIT_SCAN_MATCHED);
        assert_eq!(json.lines().count(), 1);
        let row: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(row["id"], "1");
        assert_eq!(row["type"], "scan_file");
        assert_eq!(row["body"]["outcome"], "matched");
        assert_eq!(
            row["body"]["matches"],
            serde_json::json!(["ioc:demo", "yara:t:x"])
        );
        assert!(!json.contains("clean"));
    }

    #[test]
    fn scan_keeps_late_ioc_hits_on_a_budget_stop_or_broken_stream() {
        let (mut file, mut summary) = checked_scan();
        file.ioc_check = Some(Ident::new("timed_out").unwrap());
        file.outcome = Ident::new("matched").unwrap();
        file.matches = List::from_items([NameText::from("ioc:fixture")]);
        summary.complete = Some(false);
        summary.matched = 1;
        summary.clean = 0;
        summary.findings_queued = Some(1);
        let lines = [
            Response::ScanFile(Box::new(file)),
            Response::Scan(Box::new(summary)),
            scan_end(EndReason::Complete),
        ];
        for (limit, budget) in [(3, 1), (1, SCAN_ANSWER_BYTES), (3, SCAN_ANSWER_BYTES)] {
            for json in [false, true] {
                let (code, out) = scan_output(&lines[..limit], json, budget);
                assert_eq!(code, EXIT_SCAN_MATCHED);
                assert!(out.contains("ioc:fixture"), "{out}");
                assert!(out.contains("timed_out"), "{out}");
                assert!(!out.contains("complete=true"), "{out}");
            }
        }
    }

    #[test]
    fn scan_trickle_cannot_renew_the_deadline_or_erase_a_match() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        use std::thread;

        for matched in [false, true] {
            let socket = std::env::temp_dir().join(format!(
                "syte-scan-deadline-{}-{matched}.sock",
                std::process::id()
            ));
            let listener = UnixListener::bind(&socket).unwrap();
            let (mut file, _) = checked_scan();
            if matched {
                file.outcome = Ident::new("matched").unwrap();
                file.matches = List::from_items([NameText::from("ioc:fixture")]);
            }
            let mut first = scan_frame(Response::ScanFile(Box::new(file))).0;
            first.extend_from_slice(b"\n{");
            let peer = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = String::new();
                BufReader::new(&stream).read_line(&mut request).unwrap();
                stream.write_all(&first).unwrap();
                for _ in 0..60 {
                    thread::sleep(Duration::from_millis(25));
                    if stream.write_all(b" ").is_err() {
                        break;
                    }
                }
            });
            let mut out = Vec::new();
            let failure = scan_until(
                &socket,
                Path::new("/fixture"),
                false,
                Instant::now() + Duration::from_millis(750),
                &mut out,
            )
            .unwrap_err();
            fs::remove_file(&socket).unwrap();
            assert!(failure.message.contains("in time"), "{failure:?}");
            peer.join().unwrap();
            let text = String::from_utf8(out).unwrap();
            if matched {
                assert_eq!(failure.code, EXIT_SCAN_MATCHED);
                assert!(text.starts_with("matched"));
                assert!(text.contains("ioc:fixture"));
            } else {
                assert_eq!(failure.code, EXIT_TIMEOUT);
                assert!(text.starts_with("unverified"));
            }
            assert!(!text.contains("clean"));
        }
    }

    #[test]
    fn only_a_typed_missing_alert_request_has_a_distinct_json_exit() {
        let generic = Failure::new(EXIT_ERROR, "not_found".to_owned());
        assert_eq!(show_failure(generic.clone(), true, false), generic);
        let mut missing = Failure {
            agent: Some(ErrorCode::NotFound),
            ..Failure::new(EXIT_ERROR, "no stored row".to_owned())
        };
        assert_eq!(show_failure(missing.clone(), false, false), missing);
        assert_eq!(show_failure(missing.clone(), true, true), missing);
        assert_eq!(show_failure(missing.clone(), true, false).code, 17);
        missing.connection_error = true;
        assert_eq!(show_failure(missing.clone(), true, false), missing);
        missing.connection_error = false;
        missing.agent = Some(ErrorCode::Unavailable);
        assert_eq!(show_failure(missing.clone(), true, false), missing);
    }

    #[test]
    fn only_an_authenticated_stale_refusal_can_cross_the_preview_boot() {
        use syte_common::{EventId, Guard, ManualAction, MessageText};

        let alert = EventKey {
            boot_id: BootId::from_bytes([1; 16]),
            event_id: EventId::new(7),
        };
        let mut params = RespondParams {
            alert,
            action: ManualAction::Suspend,
            apply: Some(EventKey {
                boot_id: alert.boot_id,
                event_id: EventId::new(11),
            }),
            receipt: None,
            force: false,
        };
        let mut result = RespondResult {
            boot_id: BootId::from_bytes([2; 16]),
            alert,
            action: params.action,
            seq: 12,
            dry_run: false,
            outcome: ActionOutcome::Refused {
                guard: Guard::from_name("stale_preview").unwrap(),
            },
            summary: MessageText::from("manual response not approved"),
        };
        assert!(validate_respond(&params, &result, true).is_ok());
        assert!(validate_respond(&params, &result, false).is_err());
        result.seq = 11;
        assert!(validate_respond(&params, &result, true).is_err());
        result.seq = 12;
        result.outcome = ActionOutcome::Refused {
            guard: Guard::Allowlist,
        };
        assert!(validate_respond(&params, &result, true).is_err());
        result.outcome = ActionOutcome::Done;
        assert!(validate_respond(&params, &result, true).is_err());

        params.action = ManualAction::Resume;
        params.receipt = Some(8);
        result.action = params.action;
        assert!(validate_respond(&params, &result, true).is_err());
        params.apply = None;
        result.dry_run = true;
        result.outcome = ActionOutcome::Simulated;
        assert!(validate_respond(&params, &result, true).is_ok());
    }

    #[test]
    fn respond_timeout_does_not_claim_an_effect_or_suggest_a_retry() {
        let timeout = Failure::new(EXIT_TIMEOUT, "no answer".to_owned()).link();
        let apply = respond_failure(timeout.clone(), true);
        assert_eq!(apply.code, EXIT_TIMEOUT);
        assert!(apply.message.contains("outcome unknown"));
        assert!(apply.message.contains("do not retry automatically"));
        assert_eq!(respond_failure(timeout.clone(), false), timeout);
    }

    #[test]
    fn the_mode_edit_keeps_everything_else() {
        let file =
            "# agent\n[agent]\nlog_level = \"info\" # keep\n\n[response]\n  mode = 'audit' # why\n";
        assert_eq!(
            with_mode(file, Mode::Protect).unwrap(),
            "# agent\n[agent]\nlog_level = \"info\" # keep\n\n[response]\n  mode = \"protect\" # why\n"
        );
        assert_eq!(
            with_mode("[response]\n# none yet\n", Mode::Off).unwrap(),
            "[response]\nmode = \"off\"\n# none yet\n"
        );
        assert_eq!(
            with_mode("[agent]\nlog_level = \"info\"", Mode::Off).unwrap(),
            "[agent]\nlog_level = \"info\"\n\n[response]\nmode = \"off\"\n"
        );
        assert_eq!(
            with_mode("", Mode::Audit).unwrap(),
            "[response]\nmode = \"audit\"\n"
        );
        assert_eq!(
            with_mode("response.mode = \"off\"\n[agent]\nmode = 1\n", Mode::Audit).unwrap(),
            "response.mode = \"audit\"\n[agent]\nmode = 1\n"
        );
        // Forms not edited here.
        assert_eq!(
            with_mode("response = { mode = \"off\" }\n", Mode::Audit),
            None
        );
        assert_eq!(
            with_mode(
                "[response]\nmode = \"off\"\nmode = \"audit\"\n",
                Mode::Audit
            ),
            None
        );
        for edited in [file, "", "[response]\n"].map(|t| with_mode(t, Mode::Off).unwrap()) {
            let config = Config::from_toml_str(&edited).unwrap();
            assert_eq!(config.response().mode, Mode::Off);
        }
    }

    #[test]
    fn a_file_is_replaced_with_its_mode() {
        let dir = std::env::temp_dir().join(format!("syte-ctl-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let path = dir.join("agent.toml");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let meta = fs::symlink_metadata(&path).unwrap();
        replace_file(&path, "new\n", Some(&meta)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new\n");
        let after = fs::symlink_metadata(&path).unwrap();
        assert_eq!(after.permissions().mode() & 0o7777, 0o640);
        assert_ne!(after.ino(), meta.ino(), "renamed into place");
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            1,
            "no temporary file left"
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
