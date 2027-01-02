//! Read-only graphical login client. Notifications use severity, count,
//! fixed reasons, canonical IDs and numeric PIDs, never free text. The top bar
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

use std::collections::{HashMap, HashSet, VecDeque};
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
/// Shared history budget for delivered marks and retry evidence from a
/// previous stream. Only the current batch reserves delivery capacity.
const RECENT_LIMIT: usize = 8192;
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
/// wake-up for alert stream changes. Notifications go on without either.
fn start_indicator() -> Option<SyncSender<()>> {
    let publisher = indicator::start()
        .inspect_err(|e| eprintln!("syte-session: no status indicator: {e}"))
        .ok();
    let (changed, wakes) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("status".into())
        .spawn(move || {
            status::watch(
                || UnixStream::connect(SOCKET_PATH),
                &wakes,
                |state| {
                    if let Some(publisher) = &publisher {
                        publisher.set(state);
                    }
                },
                |warning| submit(notice_args(warning.urgent(), warning.body().into())),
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
                eprintln!("syte-session: unreadable alert or invalid stream; catch-up incomplete");
                return ExitCode::FAILURE;
            }
            Err(Stop::Reset) => {
                session.refresh();
                "agent changed or refused the checkpoint; refreshing open alerts"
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
        use syte_common::Category::{Anomaly, Behavior};

        if alert.rule_id.is_truncated() {
            return None;
        }
        let reason = match (alert.category, alert.rule_id.as_str()?) {
            (Behavior, "LNX-C2-0002") => {
                "launch from shared memory and TCP connection attempt observed. Success unknown. Open Syte to review."
            }
            (Behavior, "LNX-C2-0003") => {
                "memory-backed or deleted program launch and TCP attempt observed. Success unknown. Open Syte to review."
            }
            (Behavior, "LNX-PERSIST-0005") => {
                "temporary program launch and cron or systemd file change observed. Persistence not confirmed. Check timing in Syte."
            }
            (Anomaly, _) if alert.confidence == syte_common::Confidence::Low => return None,
            (Anomaly, "network:beacon") => {
                "repeated network activity with supporting evidence. Review the timing and peer in Syte."
            }
            (Anomaly, "network:exfiltration") => {
                "unusual upload with supporting evidence. Review the destination and byte counts in Syte."
            }
            (Anomaly, "network:download-surge") => {
                "unusual download with supporting evidence. Review the source and byte counts in Syte."
            }
            (Anomaly, "network:unexpected-service") => {
                "unexpected outbound service with supporting evidence. Review the process and port in Syte."
            }
            (Anomaly, "network:generated-domains") => {
                "unusual pattern of DNS names. Review the requester and timing in Syte. No visit confirmed."
            }
            (Anomaly, "network:dns-tunnel") => {
                "unusual DNS questions with supporting evidence. Review the requester in Syte. No visit confirmed."
            }
            (Anomaly, "network:fan-out") => {
                "unusual outbound activity across destinations. Review the process and peers in Syte."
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

#[derive(Clone, Copy)]
struct Pending {
    mark: Mark,
    chain: Option<Chain>,
}

struct Notice {
    severity: Severity,
    count: usize,
    chain: Option<Chain>,
    reference: EventKey,
}

#[derive(Default)]
struct Session {
    // Keep the committed checkpoint, successful marks and rate limit on reconnect.
    checkpoint: Option<Cursor>,
    boot: Option<syte_common::BootId>,
    recent: HashMap<EventKey, Mark>,
    order: VecDeque<EventKey>,
    // Inert until the same key actually reappears in the stream. A full
    // first page cannot establish which older failures were acknowledged.
    prior: HashMap<EventKey, Pending>,
    next_allowed: Option<Instant>,
    through: Option<Cursor>,
    // After an unknown state, keep reading but never commit past the gap.
    incomplete: bool,
    pending: Vec<Pending>,
    // A partial replay proves nothing about the other failed keys.
    // The union with pending is bounded by BATCH_LIMIT before dispatch.
    // A fresh list may stage up to LOGIN_LIMIT candidates until subscribed.
    failed: HashMap<EventKey, Pending>,
    deferred: bool,
    due: Option<Instant>,
    /// Asks the status thread to read the state again (bounded, lossy).
    changed: Option<SyncSender<()>>,
}

impl Session {
    fn wake_status(&self) {
        if let Some(changed) = &self.changed {
            let _ = changed.try_send(());
        }
    }

    // Re-list open alerts without dispatching stale work or losing delivered marks.
    fn refresh(&mut self) {
        self.pending.clear();
        self.due = None;
        self.through = None;
        self.checkpoint = None;
        // Keep the provenance of failed submissions until a new subscription
        // confirms the fresh unacknowledged read, never as a resume position.
        if self.failed.is_empty() && self.prior.is_empty() {
            self.boot = None;
        }
        self.incomplete = false;
        self.deferred = false;
    }

    fn follow(
        &mut self,
        stream: UnixStream,
        mut deliver: impl FnMut(Notice) -> bool,
    ) -> Result<(), Stop> {
        // If the previous stream could not free a slot, replay from the
        // start instead of deferring the same row at the same cursor forever.
        if self.deferred && !self.has_room() {
            self.checkpoint = None;
        }
        self.pending.clear();
        self.due = None;
        self.through.clone_from(&self.checkpoint);
        self.incomplete = false;
        self.deferred = false;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let mut reader = Reader::new(stream);
        let mut seen = VecDeque::new();
        let resuming = self.through.is_some();
        let reconcile = !resuming && !(self.failed.is_empty() && self.prior.is_empty());
        let mut listed = HashSet::new();
        let since = match self.through.clone() {
            Some(cursor) => cursor,
            None => self.catch_up(&mut reader, &mut seen, &mut listed, reconcile)?,
        };
        // Capture provenance before the new subscription supplies a boot.
        // An incomplete or unbound read cannot establish acknowledgement.
        let complete = self.boot.is_some()
            && seen.len() < LOGIN_LIMIT as usize
            && !self.incomplete
            && reader.skipped == 0;
        if seen.back() != Some(&since) {
            seen.push_back(since.clone());
        }
        let request = Request::AlertsTail(AlertsTailParams {
            since: Some(since.clone()),
        });
        send(&mut reader.stream, TAIL, request)?;
        match reader.reply(TAIL)? {
            // This marks the live boundary, not how far replay got.
            Response::Subscribed(ack) if ack.cursor.is_some() && ack.next_event_id.is_none() => {
                // A replacement store can accept an old cursor even though it
                // no longer names the same prefix. Relist on every new boot.
                if resuming && self.boot != Some(ack.boot_id) {
                    if self.boot.is_some() {
                        self.wake_status();
                    }
                    return Err(Stop::Reset);
                }
                self.boot = Some(ack.boot_id);
                self.wake_status();
            }
            _ => return Err(Stop::Protocol),
        }
        if reconcile {
            // Only a confirmed, complete unacknowledged list proves absence.
            // Otherwise keep unseen keys recoverable without reserving slots.
            if complete {
                self.prior.retain(|key, _| listed.contains(key));
            }
            for (key, notice) in std::mem::take(&mut self.failed) {
                if listed.contains(&key) {
                    self.failed.insert(key, notice);
                } else if !complete {
                    self.prior.insert(key, notice);
                }
            }
            self.trim_history();
            for pending in std::mem::take(&mut self.pending) {
                self.enqueue(pending, false)?;
            }
            self.advance(since);
        }
        let mut retry_at = None;
        loop {
            self.schedule(Instant::now());
            if self.deferred {
                if self.has_room() {
                    return Err(Stop::Gap);
                }
                // Give in-flight acknowledgements one coalescing window.
                // A quiet stream and a flood must both allow a fresh read.
                retry_at.get_or_insert_with(|| Instant::now() + COALESCE);
            }
            match reader.next(TAIL, true, self.due.or(retry_at)) {
                Err(Stop::Link) | Ok(Some(Response::End(_))) => {
                    self.wake_status();
                    return Err(Stop::Link);
                }
                Err(stop) => return Err(stop),
                Ok(None) if self.deferred && self.pending.is_empty() => return Err(Stop::Gap),
                Ok(None) => self.flush(Instant::now(), &mut deliver),
                Ok(Some(Response::Alert(item))) => {
                    // Cursors are opaque. Reject cycles within a rolling
                    // batch, including a return to the subscription cursor.
                    if seen.contains(&item.cursor) {
                        return Err(Stop::Protocol);
                    }
                    if seen.len() == BATCH_LIMIT {
                        seen.pop_front();
                    }
                    seen.push_back(item.cursor.clone());
                    self.wake_status();
                    self.tail_change(&item, &mut deliver)?;
                    self.advance(item.cursor);
                }
                Ok(Some(Response::Lost(_))) => return Err(Stop::Gap),
                _ => return Err(Stop::Protocol),
            }
        }
    }

    // Read one login page. Tail replays every subsequent retained change;
    // never scan the backlog first to reconcile old notification failures.
    fn catch_up(
        &mut self,
        reader: &mut Reader,
        seen: &mut VecDeque<Cursor>,
        listed: &mut HashSet<EventKey>,
        reconcile: bool,
    ) -> Result<Cursor, Stop> {
        let list = AlertsListParams {
            since: None,
            limit: PageSize::new(LOGIN_LIMIT),
            acknowledged: Some(false),
        };
        send(&mut reader.stream, LIST, Request::AlertsList(list))?;
        let deadline = Instant::now() + TIMEOUT;
        for n in 0..=LOGIN_LIMIT {
            match reader
                .next(LIST, false, Some(deadline))?
                .ok_or(Stop::Link)?
            {
                Response::Alert(item) if n < LOGIN_LIMIT => {
                    if item
                        .state
                        .as_ref()
                        .is_some_and(|s| s.acknowledged.is_some())
                        || seen.contains(&item.cursor)
                    {
                        return Err(Stop::Protocol);
                    }
                    self.record(&item, reconcile)?;
                    listed.insert(item.alert.key());
                    seen.push_back(item.cursor);
                }
                Response::End(end) if end.reason == EndReason::Complete => {
                    let cursor = end.cursor.ok_or(Stop::Protocol)?;
                    if (n == LOGIN_LIMIT || seen.contains(&cursor)) && seen.back() != Some(&cursor)
                    {
                        return Err(Stop::Protocol);
                    }
                    if !reconcile {
                        self.advance(cursor.clone());
                    }
                    return Ok(cursor);
                }
                _ => return Err(Stop::Protocol),
            }
        }
        Err(Stop::Protocol)
    }

    fn advance(&mut self, cursor: Cursor) {
        if !self.incomplete {
            self.through = Some(cursor);
        }
        if self.pending.is_empty() {
            self.due = None;
            self.checkpoint.clone_from(&self.through);
        }
    }

    fn has_room(&self) -> bool {
        if self.failed.len() + self.pending.len() < BATCH_LIMIT {
            return true;
        }
        let new = self
            .pending
            .iter()
            .filter(|p| !self.failed.contains_key(&p.mark.key))
            .count();
        self.failed.len() + new < BATCH_LIMIT
    }

    fn change(&mut self, item: &AlertItem) -> Result<(), Stop> {
        self.record(item, false)
    }

    fn record(&mut self, item: &AlertItem, staging: bool) -> Result<(), Stop> {
        let alert = item.alert.alert().ok_or(Stop::Protocol)?;
        let severity = alert.severity;
        let key = item.alert.key();
        let Some(state) = &item.state else {
            if !self.incomplete {
                eprintln!(
                    "syte-session: unknown alert state; catch-up incomplete, checkpoint held"
                );
                self.incomplete = true;
            }
            if !self.pending.iter().any(|p| p.mark.key == key)
                && let Some(previous) = self.failed.get(&key).or_else(|| self.prior.get(&key))
            {
                return self.enqueue(*previous, staging);
            }
            return Ok(());
        };
        // Only the detector's corroborated rules can interrupt. Never infer a
        // reason from an activity label, title, score or the severity alone.
        let chain = Chain::from_alert(alert, item);
        let unconfirmed = alert.rule_id.as_bytes().starts_with(b"network:") && chain.is_none();
        if state.acknowledged.is_some() || severity < MIN_SEVERITY || unconfirmed {
            // Observed acknowledgement ends deduplication, so a reopen
            // can notify again.
            self.pending.retain(|p| p.mark.key != key);
            if state.acknowledged.is_some() {
                self.failed.remove(&key);
                self.prior.remove(&key);
            }
            if self.recent.remove(&key).is_some() {
                self.order.retain(|k| *k != key);
            }
            return Ok(());
        }
        // Replay can collapse an acknowledgement followed by a reopen.
        let mark = Mark {
            key,
            reopened: state.reopened,
            severity,
        };
        if self.recent.get(&key) == Some(&mark) {
            self.pending.retain(|p| p.mark.key != key);
            return Ok(());
        }
        // Presentation details are not part of replay identity.
        let pending = Pending { mark, chain };
        self.enqueue(pending, staging)
    }

    fn enqueue(&mut self, pending: Pending, staging: bool) -> Result<(), Stop> {
        let key = pending.mark.key;
        if let Some(old) = self.pending.iter_mut().find(|p| p.mark.key == key) {
            *old = pending;
        } else {
            if self.pending.len() == BATCH_LIMIT {
                // Never evict a pending alert or pass the overflow cursor.
                return Err(Stop::Full);
            }
            if !staging && !self.failed.contains_key(&key) && !self.has_room() {
                // Older failed keys may appear later in this replay. Keep
                // reading for their acknowledgements or retries, then replay
                // this row from the pinned checkpoint once a slot is free.
                if !self.deferred {
                    eprintln!("syte-session: notification retries full; checkpoint held");
                }
                self.incomplete = true;
                self.deferred = true;
                return Ok(());
            }
            self.pending.push(pending);
        }
        if !staging && let Some(previous) = self.prior.remove(&key) {
            self.failed.insert(key, previous);
        }
        Ok(())
    }

    fn tail_change(
        &mut self,
        item: &AlertItem,
        deliver: impl FnMut(Notice) -> bool,
    ) -> Result<(), Stop> {
        match self.change(item) {
            // Reconnecting at a pinned checkpoint for every full batch
            // would eventually replay more rows than the dedupe window.
            // Hold this one bounded row while the confirmed batch drains.
            Err(Stop::Full) if self.incomplete => {
                let due = self.due.ok_or(Stop::Full)?;
                let delay = due.saturating_duration_since(Instant::now());
                if delay > NOTICE_INTERVAL {
                    return Err(Stop::Full);
                }
                thread::sleep(delay);
                self.flush(Instant::now(), deliver);
                self.change(item)
            }
            result => result,
        }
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
        // The ID must belong to the specific reason shown, otherwise to
        // an alert at the highest severity in the batch.
        let Some(example) = self
            .pending
            .iter()
            .find(|p| p.chain.is_some())
            .or_else(|| self.pending.iter().find(|p| p.mark.severity == severity))
        else {
            return;
        };
        let notice = Notice {
            severity,
            count: self.pending.len(),
            chain: example.chain,
            reference: example.mark.key,
        };
        self.next_allowed = Some(now + NOTICE_INTERVAL);
        if !deliver(notice) {
            eprintln!("syte-session: desktop notification failed; retrying");
            self.due = self.next_allowed;
            self.failed
                .extend(self.pending.iter().map(|p| (p.mark.key, *p)));
            return;
        }
        for Pending { mark, .. } in self.pending.drain(..) {
            self.failed.remove(&mark.key);
            if self.recent.insert(mark.key, mark).is_none() {
                self.order.push_back(mark.key);
            }
        }
        self.trim_history();
        self.due = None;
        self.checkpoint.clone_from(&self.through);
    }

    fn trim_history(&mut self) {
        while self.recent.len() + self.prior.len() > RECENT_LIMIT {
            if let Some(oldest) = self.order.pop_front() {
                self.recent.remove(&oldest);
            } else {
                // Even many interrupted restarts cannot grow retry evidence
                // without bound. Known-open rows still replay normally.
                eprintln!("syte-session: retry history full; unknown-state recovery incomplete");
                let mut retained = 0;
                self.prior.retain(|_, _| {
                    retained += 1;
                    retained <= RECENT_LIMIT
                });
            }
        }
    }
}

fn notification(notice: Notice) -> (&'static str, Vec<String>) {
    let Notice {
        severity,
        count,
        chain,
        reference,
    } = notice;
    let alerts = if count == 1 { "alert" } else { "alerts" };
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
    body.push_str(&format!("\nsyte-ctl alerts show {reference}"));
    notice_args(severity == Severity::Critical, body)
}

fn notice_args(critical: bool, body: String) -> (&'static str, Vec<String>) {
    let mut args = Vec::new();
    if critical {
        args.push("--urgency=critical".into());
    }
    args.extend(["--icon=syte", "--app-name=Syte", "--", "Syte"].map(String::from));
    args.push(body);
    ("/usr/bin/notify-send", args)
}

fn notify(notice: Notice) -> bool {
    submit(notification(notice))
}

fn submit((program, args): (&str, Vec<String>)) -> bool {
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
