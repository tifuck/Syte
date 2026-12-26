//! Read-only graphical login client. Notifications use severity, count,
//! fixed reasons and numeric PIDs, never agent-supplied text. The top bar
//! indicator (`session/indicator.rs`) shows a closed state from
//! `session/status.rs`, never agent text.

#[path = "session/bus.rs"]
mod bus;
#[path = "session/indicator.rs"]
mod indicator;
#[path = "session/spawn.rs"]
mod spawn;
#[path = "session/status.rs"]
mod status;

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::{self, File, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{getegid, geteuid, getgid, getuid};
use syte_common::limits::LINE_MAX_BYTES;
use syte_common::{
    AlertItem, AlertsListParams, AlertsTailParams, Cursor, Decoded, EndReason, ErrorCode, EventKey,
    LineSplitter, PageSize, Request, RequestId, RequestLine, Response, ResponseLine, SOCKET_PATH,
    Severity, SkipReason,
};

const LIST: RequestId = RequestId::new(1);
const TAIL: RequestId = RequestId::new(2);
const LOGIN_LIMIT: u32 = 32;
const BATCH_LIMIT: usize = 256;
const MIN_SEVERITY: Severity = Severity::High;
const TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);
const COALESCE: Duration = Duration::from_secs(1);
const NOTICE_INTERVAL: Duration = Duration::from_secs(10);
/// The wait after a denial, `unavailable` or an invalid stream before the
/// helper tries again (access can be granted without a new login).
const RECHECK: Duration = Duration::from_secs(300);

fn main() -> ExitCode {
    if geteuid().is_root() || geteuid() != getuid() || getegid() != getgid() {
        eprintln!("syte-session: run as an unprivileged desktop user");
        return ExitCode::FAILURE;
    }
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let _lock = match runtime.as_deref().map(instance) {
        Some(Ok(Some(lock))) => lock,
        Some(Ok(None)) => return ExitCode::SUCCESS,
        _ => {
            eprintln!("syte-session: cannot lock the private runtime directory");
            return ExitCode::FAILURE;
        }
    };

    let mut session = Session {
        changed: start_indicator(),
        ..Session::default()
    };
    loop {
        let _ = run(
            &mut session,
            || UnixStream::connect(SOCKET_PATH),
            notify,
            thread::sleep,
        );
        session.refresh();
        eprintln!("syte-session: trying again in five minutes");
        thread::sleep(RECHECK);
    }
}

/// Starts the indicator and the thread that reads its state; returns the
/// wake-up for alert changes. Notifications go on without either.
fn start_indicator() -> Option<SyncSender<()>> {
    let publisher = indicator::start()
        .inspect_err(|e| eprintln!("syte-session: no status indicator: {e}"))
        .ok()?;
    let (changed, wakes) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("status".into())
        .spawn(move || {
            status::watch(
                || UnixStream::connect(SOCKET_PATH),
                &wakes,
                |state| publisher.set(state),
            );
        })
        .inspect_err(|e| eprintln!("syte-session: no status indicator: {e}"))
        .ok()?;
    Some(changed)
}

fn run(
    session: &mut Session,
    mut connect: impl FnMut() -> io::Result<UnixStream>,
    mut deliver: impl FnMut(Notice) -> bool,
    mut backoff: impl FnMut(Duration),
) -> ExitCode {
    let mut delay = FIRST_RETRY;
    let mut previous = None;
    loop {
        let start = Instant::now();
        let result = connect()
            .map_err(Stop::from)
            .and_then(|stream| session.follow(stream, &mut deliver));
        let reason = match result {
            Err(Stop::Denied) => {
                eprintln!("syte-session: read access to the agent denied");
                return ExitCode::FAILURE;
            }
            Err(Stop::Unavailable) => {
                eprintln!("syte-session: this agent cannot serve alerts");
                return ExitCode::FAILURE;
            }
            Err(Stop::Protocol) => {
                eprintln!("syte-session: invalid alert stream");
                return ExitCode::FAILURE;
            }
            Err(Stop::Reset) => {
                session.refresh();
                "agent refused the checkpoint; refreshing open alerts"
            }
            Err(Stop::Busy) => "agent busy",
            Err(Stop::Gap) => "alert stream lost changes; resuming from last checkpoint",
            Err(Stop::Full) => "notification batch full; resuming before overflow",
            _ => "agent unavailable or disconnected",
        };
        if start.elapsed() >= MAX_RETRY {
            delay = FIRST_RETRY;
            previous = None;
        }
        if previous != Some(reason) {
            eprintln!("syte-session: {reason}; reconnecting");
            previous = Some(reason);
        }
        // Finish only a confirmed stream's batch. If delivery fails, the
        // next connection replays it from the unadvanced checkpoint.
        if let Some(due) = session.due {
            thread::sleep(due.saturating_duration_since(Instant::now()));
            session.flush(Instant::now(), &mut deliver);
        }
        backoff(delay);
        delay = next_delay(delay);
    }
}

// Both launchers share one user runtime directory. Lock a private child
// directory, not a PID file that could go stale or a global socket name.
fn instance(runtime: &Path) -> io::Result<Option<File>> {
    let meta = runtime.symlink_metadata()?;
    if !runtime.is_absolute()
        || !meta.is_dir()
        || meta.uid() != geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let path = runtime.join("syte-session");
    fs::create_dir_all(&path)?;
    if !path.symlink_metadata()?.is_dir() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let lock = File::open(path)?;
    match lock.try_lock() {
        Ok(()) => Ok(Some(lock)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

fn next_delay(delay: Duration) -> Duration {
    delay.saturating_mul(2).min(MAX_RETRY)
}

#[derive(Debug, PartialEq, Eq)]
enum Stop {
    Link,
    Denied,
    Busy,
    Unavailable,
    Protocol,
    Gap,
    Full,
    Reset,
}

impl From<io::Error> for Stop {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            ErrorKind::PermissionDenied => Self::Denied,
            _ => Self::Link,
        }
    }
}

fn send(stream: &mut UnixStream, id: RequestId, request: Request) -> Result<(), Stop> {
    let line = RequestLine { id, request }
        .encode()
        .map_err(|_| Stop::Protocol)?;
    stream.write_all(&line)?;
    Ok(())
}

struct Reader {
    stream: UnixStream,
    lines: LineSplitter,
    skipped: u64,
}

impl Reader {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            lines: LineSplitter::new(LINE_MAX_BYTES),
            skipped: 0,
        }
    }

    fn reply(&mut self, id: RequestId) -> Result<Response, Stop> {
        self.next(id, false, None)?.ok_or(Stop::Link)
    }

    // None wakes the caller for delivery even on a silent stream. Keep
    // partial lines over a wake-up and check time even under a flood.
    fn next(
        &mut self,
        id: RequestId,
        live: bool,
        due: Option<Instant>,
    ) -> Result<Option<Response>, Stop> {
        let timeout = Instant::now() + TIMEOUT;
        loop {
            let now = Instant::now();
            if let Some(line) = self.lines.pop() {
                let raw = line.map_err(|_| Stop::Protocol)?;
                if let Some(response) = decode(raw, id, live)? {
                    return Ok(Some(response));
                }
                self.skipped = self.skipped.saturating_add(1);
                continue;
            }
            // Drain complete replies (including acknowledgements) before
            // dispatch. At most one 8 KiB read can be buffered after a
            // partial frame; never refill it past the deadline.
            if due.is_some_and(|at| now >= at) {
                return Ok(None);
            }
            if now >= timeout {
                return if live && !self.lines.has_partial() {
                    Ok(None)
                } else {
                    Err(Stop::Link)
                };
            }
            let until = due.map_or(timeout, |at| at.min(timeout));
            self.stream.set_read_timeout(Some(until - now))?;
            let mut buf = [0; 8192];
            match self.stream.read(&mut buf) {
                // A restart can interrupt a write. Discard the unfinished
                // frame with this connection, not the resume checkpoint.
                Ok(0) => return Err(Stop::Link),
                Ok(n) => self.lines.push(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

fn decode(raw: &[u8], id: RequestId, live: bool) -> Result<Option<Response>, Stop> {
    let reply = match ResponseLine::decode(raw).map_err(|_| Stop::Protocol)? {
        Decoded::Message(reply) => reply,
        Decoded::Skipped(skip) if skip.id == Some(id) && skip.reason == SkipReason::UnknownType => {
            return Ok(None);
        }
        Decoded::Skipped(_) => return Err(Stop::Protocol),
    };
    match reply.response {
        Response::Error(error) => Err(match error.code {
            ErrorCode::PermissionDenied => Stop::Denied,
            _ if reply.id.is_some_and(|got| got != id) => Stop::Protocol,
            ErrorCode::Busy => Stop::Busy,
            ErrorCode::Unavailable => Stop::Unavailable,
            ErrorCode::InvalidRequest if reply.id == Some(TAIL) && !live => Stop::Reset,
            _ => Stop::Protocol,
        }),
        Response::End(end) if reply.id == Some(id) && end.reason == EndReason::Shutdown => {
            Err(Stop::Link)
        }
        response if reply.id == Some(id) => Ok(Some(response)),
        _ => Err(Stop::Protocol),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark {
    key: EventKey,
    reopened: bool,
    severity: Severity,
}

#[derive(Clone, Copy)]
struct Chain {
    severity: Severity,
    pid: Option<u32>,
    reason: &'static str,
}

impl Chain {
    fn from_alert(alert: &syte_common::Alert, item: &AlertItem) -> Option<Self> {
        if alert.rule_id.is_truncated() || alert.category != syte_common::Category::Behavior {
            return None;
        }
        let reason = match alert.rule_id.as_str()? {
            "LNX-C2-0002" => {
                "launch from shared memory and TCP connection attempt observed. Success unknown. Open Syte to review."
            }
            "LNX-PERSIST-0005" => {
                "temporary program launch and cron or systemd file change observed. Persistence not confirmed. Check timing in Syte."
            }
            _ => return None,
        };
        let pid = item.alert.proc.as_ref().map(|p| p.key.pid());
        Some(Self {
            severity: alert.severity,
            pid: pid.filter(|&p| p != 0),
            reason,
        })
    }
}

struct Pending {
    mark: Mark,
    chain: Option<Chain>,
}

struct Notice {
    severity: Severity,
    count: usize,
    chain: Option<Chain>,
}

#[derive(Default)]
struct Session {
    // Keep the committed checkpoint, successful marks and rate limit on reconnect.
    checkpoint: Option<Cursor>,
    recent: VecDeque<Mark>,
    next_allowed: Option<Instant>,
    through: Option<Cursor>,
    pending: Vec<Pending>,
    due: Option<Instant>,
    /// Asks the status thread to read the state again (bounded, lossy).
    changed: Option<SyncSender<()>>,
}

impl Session {
    // Re-list open alerts without dispatching stale work or losing delivered marks.
    fn refresh(&mut self) {
        self.pending.clear();
        self.due = None;
        self.through = None;
        self.checkpoint = None;
    }

    fn follow(
        &mut self,
        stream: UnixStream,
        mut deliver: impl FnMut(Notice) -> bool,
    ) -> Result<(), Stop> {
        self.pending.clear();
        self.due = None;
        self.through.clone_from(&self.checkpoint);
        stream.set_write_timeout(Some(TIMEOUT))?;
        let mut reader = Reader::new(stream);
        if self.through.is_none() {
            self.catch_up(&mut reader)?;
        }
        let request = Request::AlertsTail(AlertsTailParams {
            since: self.through.clone(),
        });
        send(&mut reader.stream, TAIL, request)?;
        match reader.reply(TAIL)? {
            // This marks the live boundary, not how far replay got.
            Response::Subscribed(ack) if ack.cursor.is_some() => {}
            _ => return Err(Stop::Protocol),
        }
        loop {
            self.schedule(Instant::now());
            match reader.next(TAIL, true, self.due)? {
                None => self.flush(Instant::now(), &mut deliver),
                Some(Response::Alert(item)) => {
                    if let Some(changed) = &self.changed {
                        let _ = changed.try_send(());
                    }
                    self.change(&item)?;
                    self.advance(item.cursor);
                }
                Some(Response::Lost(_)) => return Err(Stop::Gap),
                Some(Response::End(_)) => return Err(Stop::Link),
                _ => return Err(Stop::Protocol),
            }
        }
    }

    // One bounded page. Its end cursor includes changes the filter skipped,
    // even for an empty page. Tail replays the rest before going live.
    fn catch_up(&mut self, reader: &mut Reader) -> Result<(), Stop> {
        let request = Request::AlertsList(AlertsListParams {
            since: None,
            limit: PageSize::new(LOGIN_LIMIT),
            acknowledged: Some(false),
        });
        send(&mut reader.stream, LIST, request)?;
        for n in 0..=LOGIN_LIMIT {
            match reader.reply(LIST)? {
                Response::Alert(item) if n < LOGIN_LIMIT => {
                    if item.state.as_ref().is_none_or(|s| s.acknowledged.is_some()) {
                        return Err(Stop::Protocol);
                    }
                    self.change(&item)?;
                }
                Response::End(end) if end.reason == EndReason::Complete => {
                    self.advance(end.cursor.ok_or(Stop::Protocol)?);
                    return Ok(());
                }
                _ => return Err(Stop::Protocol),
            }
        }
        Err(Stop::Protocol)
    }

    fn advance(&mut self, cursor: Cursor) {
        self.through = Some(cursor);
        if self.pending.is_empty() {
            self.due = None;
            self.checkpoint.clone_from(&self.through);
        }
    }

    fn change(&mut self, item: &AlertItem) -> Result<(), Stop> {
        let alert = item.alert.alert().ok_or(Stop::Protocol)?;
        let severity = alert.severity;
        let key = item.alert.key();
        let Some(state) = item
            .state
            .as_ref()
            .filter(|s| s.acknowledged.is_none() && severity >= MIN_SEVERITY)
        else {
            // Unknown is not open. An observed acknowledgement also ends
            // deduplication so the next reopen can notify again.
            self.pending.retain(|p| p.mark.key != key);
            self.recent.retain(|m| m.key != key);
            return Ok(());
        };
        // Replay can collapse an acknowledgement followed by a reopen.
        let mark = Mark {
            key,
            reopened: state.reopened,
            severity,
        };
        // Presentation details are not part of replay identity.
        let pending = Pending {
            mark,
            chain: Chain::from_alert(alert, item),
        };
        if let Some(old) = self.pending.iter_mut().find(|p| p.mark.key == key) {
            *old = pending;
        } else if !self.recent.contains(&mark) {
            if self.pending.len() == BATCH_LIMIT {
                // Never evict a pending alert or pass the overflow cursor.
                return Err(Stop::Full);
            }
            self.pending.push(pending);
        }
        Ok(())
    }

    fn schedule(&mut self, now: Instant) {
        if !self.pending.is_empty() && self.due.is_none() {
            self.due = Some((now + COALESCE).max(self.next_allowed.unwrap_or(now)));
        }
    }

    fn flush(&mut self, now: Instant, mut deliver: impl FnMut(Notice) -> bool) {
        if self.due.is_none_or(|due| now < due) {
            return;
        }
        let Some(severity) = self.pending.iter().map(|p| p.mark.severity).max() else {
            return;
        };
        let notice = Notice {
            severity,
            count: self.pending.len(),
            chain: self.pending.iter().find_map(|p| p.chain),
        };
        self.next_allowed = Some(now + NOTICE_INTERVAL);
        if !deliver(notice) {
            eprintln!("syte-session: desktop notification failed; retrying");
            self.due = self.next_allowed;
            return;
        }
        for Pending { mark, .. } in self.pending.drain(..) {
            self.recent.retain(|m| m.key != mark.key);
            if self.recent.len() == BATCH_LIMIT {
                self.recent.pop_front();
            }
            self.recent.push_back(mark);
        }
        self.due = None;
        self.checkpoint.clone_from(&self.through);
    }
}

fn notification(notice: Notice) -> (&'static str, Vec<String>) {
    let Notice {
        severity,
        count,
        chain,
    } = notice;
    let mut args = Vec::new();
    if severity == Severity::Critical {
        args.push("--urgency=critical".into());
    }
    let alerts = if count == 1 { "alert" } else { "alerts" };
    args.extend(["--icon=syte", "--app-name=Syte", "--", "Syte"].map(String::from));
    let mut body = format!(
        "{count} {alerts}. Highest severity: {}. ",
        severity.as_str()
    );
    if let Some(chain) = chain {
        if count > 1 {
            body.push_str(if chain.severity == Severity::Critical {
                "Critical alert: "
            } else {
                "High alert: "
            });
        }
        match chain.pid {
            Some(pid) => body.push_str(&format!("PID {pid}: ")),
            None => body.push_str("PID unavailable: "),
        }
        body.push_str(chain.reason);
    } else {
        body.push_str("Open Syte to review.");
    }
    args.push(body);
    ("/usr/bin/notify-send", args)
}

fn notify(notice: Notice) -> bool {
    let (program, args) = notification(notice);
    let env = std::env::vars_os().collect();
    let Ok(mut child) = spawn::spawn(OsStr::new(program), &args, env, None) else {
        return false;
    };
    wait_for_notification(&mut child, Instant::now() + Duration::from_secs(3))
}

fn wait_for_notification(child: &mut spawn::Child, deadline: Instant) -> bool {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

#[cfg(test)]
#[path = "session/tests.rs"]
mod tests;
