//! Single-flight local response. Only the worker owns policy and previews.
//! The store thread linearizes a forward intent with the last revision and
//! allowlist check. No SQLite or configuration lock spans an effect.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, ResolveFlags, fstatfs, open, openat2};
use syte_common::{
    ActionOutcome, BootId, ErrorCode, EventId, EventKey, Guard, ManualAction, ManualReceipt,
    ManualTarget, MessageText, Mode, RespondParams, RespondResult, User, UserId,
};
use syte_response::{Plan, Policy, ProcessBinding};
use syte_store::ManualLog;

use super::scan::Scanner;
use super::tap::Hub;
use crate::alerts::{AlertClient, ClientAnswer, ClientRequest, health_clock};
use crate::reload::ConfigState;

const WAIT: Duration = Duration::from_secs(10);
const VALID_FOR: Duration = Duration::from_secs(60);
const PREVIEWS: usize = 32;

type Failure = (ErrorCode, String);
type Answer = Result<RespondResult, Failure>;

#[derive(Debug, Default)]
struct Gate {
    busy: AtomicBool,
    stopping: AtomicBool,
}

#[derive(Clone, Debug)]
pub(crate) struct Manual {
    jobs: SyncSender<Option<Job>>,
    gate: Arc<Gate>,
    socket: Option<Arc<UnixStream>>,
}

#[derive(Debug)]
pub(crate) struct ManualThread {
    manual: Arc<Manual>,
    ended: Receiver<()>,
    thread: Option<JoinHandle<()>>,
}

struct Job {
    params: RespondParams,
    uid: u32,
    pid: u32,
    operator: Option<OwnedFd>,
    socket: Option<Arc<UnixStream>>,
    deadline: Instant,
    answer: SyncSender<Answer>,
}

impl Manual {
    pub(crate) fn start(
        alerts: AlertClient,
        config: Arc<ConfigState>,
        hub: Arc<Hub>,
        boot_id: BootId,
        state_dir: PathBuf,
        scanner: Option<Arc<Scanner>>,
    ) -> io::Result<(Arc<Self>, ManualThread)> {
        let (jobs, requests) = mpsc::sync_channel(1);
        let gate = Arc::new(Gate::default());
        let manual = Arc::new(Self {
            jobs,
            gate: Arc::clone(&gate),
            socket: None,
        });
        let (done, ended) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("manual".to_owned())
            .spawn(move || {
                let _done = done;
                let mut worker = Worker {
                    alerts,
                    config,
                    boot_id,
                    state_dir,
                    scanner,
                    gate,
                    policy: Policy::default(),
                    previews: Previews::default(),
                };
                while let Some(job) = worker.previews.next_job(&requests) {
                    let answer = worker.respond(&job, Path::new("/"));
                    worker.gate.busy.store(false, Ordering::Release);
                    let _ = job.answer.try_send(answer);
                    hub.waker().wake();
                    if worker.gate.stopping.load(Ordering::Acquire) {
                        break;
                    }
                }
            })?;
        let handle = ManualThread {
            manual: Arc::clone(&manual),
            ended,
            thread: Some(thread),
        };
        Ok((manual, handle))
    }

    // The answer channel cannot tell us about a disconnect before we send.
    // Keep the connection itself for a zero-time HUP check, never for I/O.
    pub(crate) fn connected(&self, stream: &UnixStream) -> Self {
        Self {
            socket: stream.try_clone().ok().map(Arc::new),
            ..self.clone()
        }
    }

    pub(crate) fn request(
        &self,
        params: RespondParams,
        uid: u32,
        pid: u32,
    ) -> Option<Receiver<Answer>> {
        if self.gate.stopping.load(Ordering::Acquire) || self.gate.busy.swap(true, Ordering::AcqRel)
        {
            return None;
        }
        let deadline = Instant::now() + WAIT;
        let operator = self.socket.as_deref().and_then(peer_pidfd);
        let (answer, receive) = mpsc::sync_channel(1);
        let job = Job {
            params,
            uid,
            pid,
            operator,
            socket: self.socket.clone(),
            deadline,
            answer,
        };
        if self.jobs.try_send(Some(job)).is_err() {
            self.gate.busy.store(false, Ordering::Release);
            return None;
        }
        Some(receive)
    }
}

impl ManualThread {
    pub(crate) fn stop(&self) {
        self.manual.gate.stopping.store(true, Ordering::Release);
        // A full queue already wakes the worker, which checks stopping too.
        let _ = self.manual.jobs.try_send(None);
    }

    pub(crate) fn shutdown(mut self, deadline: Instant) -> bool {
        self.stop();
        let left = deadline.saturating_duration_since(Instant::now());
        match self.ended.recv_timeout(left) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => self
                .thread
                .take()
                .is_some_and(|thread| thread.join().is_ok()),
            Err(RecvTimeoutError::Timeout) => false,
        }
    }
}

impl Drop for ManualThread {
    fn drop(&mut self) {
        self.stop();
    }
}

// SO_PEERPIDFD refers to the socket's original peer even if it passed
// the stream to another process. Never reopen a possibly recycled PID.
#[allow(unsafe_code)]
fn peer_pidfd(stream: &UnixStream) -> Option<OwnedFd> {
    // Linux asm-generic/socket.h on the supported bundle architectures.
    // Do not interpret any other ABI's socket option as an owned fd.
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return None;
    }
    const SO_PEERPIDFD: libc::c_int = 77;
    let mut fd: libc::c_int = -1;
    let size = libc::socklen_t::try_from(std::mem::size_of_val(&fd)).ok()?;
    let mut len = size;
    // SAFETY: stream is borrowed for the call. Both output buffers are
    // writable and len describes exactly the space available for the fd.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut fd).cast(),
            &raw mut len,
        )
    };
    if rc != 0 || len != size || fd < 0 {
        return None;
    }
    // SAFETY: a successful SO_PEERPIDFD returns a new descriptor owned
    // by the caller. Transfer it once; all refusal paths drop it.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn reports_peer(info: &str, pid: u32) -> bool {
    let mut fields = info.lines().filter_map(|line| line.strip_prefix("Pid:"));
    pid != 0
        && info.ends_with('\n')
        && fields
            .next()
            .is_some_and(|s| s.trim_ascii() == pid.to_string())
        && fields.next().is_none()
}

fn operator_identity(fd: &OwnedFd, pid: u32) -> Option<()> {
    let root = open(
        "/proc",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .ok()?;
    if fstatfs(&root).ok()?.f_type != 0x9fa0 {
        return None;
    }
    let info = openat2(
        &root,
        format!("{}/fdinfo/{}", std::process::id(), fd.as_raw_fd()),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .ok()?;
    let mut data = String::new();
    std::fs::File::from(info)
        .take(4097)
        .read_to_string(&mut data)
        .ok()?;
    (data.len() <= 4096 && reports_peer(&data, pid)).then_some(())
}

impl Job {
    fn live(&self) -> bool {
        let (Some(operator), Some(socket)) = (&self.operator, &self.socket) else {
            return false;
        };
        // Policy checks both namespace pairs in prepare and execute. Keep
        // the operator pinned across the store wait, not just a numeric PID.
        let mut fds = [
            PollFd::new(operator, PollFlags::IN),
            PollFd::new(socket.as_ref(), PollFlags::empty()),
        ];
        operator_identity(operator, self.pid).is_some()
            && poll(&mut fds, Some(&Timespec::default())) == Ok(0)
    }
}

// CLOCK_BOOTTIME, unlike Instant, includes time spent suspended.
fn boottime() -> Duration {
    Duration::from_nanos(health_clock().0.as_nanos())
}

#[derive(Clone, Copy)]
struct Deadline {
    request: Instant,
    confirmation: Option<Duration>,
}

impl Deadline {
    fn valid(self, now: Instant, boot: Duration) -> bool {
        now < self.request && self.confirmation.is_none_or(|until| boot < until)
    }
}

struct Preview {
    token: EventKey,
    params: RespondParams,
    generation: u64,
    changed: Option<u64>,
    target: ManualTarget,
    // Private process pins belong only to this one-use token, never the journal.
    binding: Option<ProcessBinding>,
    until: Duration,
}

impl Preview {
    fn matches(&self, changed: Option<u64>, target: &ManualTarget) -> bool {
        self.changed == changed && &self.target == target
    }
}

#[derive(Default)]
struct Previews(VecDeque<Preview>);

impl Previews {
    fn expire(&mut self, now: Duration) {
        self.0.retain(|preview| now < preview.until);
    }

    // Sleep until a request or the next expiry. Release pins even if no
    // operator returns, and recheck boot time after sleep on every request.
    fn next_job(&mut self, requests: &Receiver<Option<Job>>) -> Option<Job> {
        loop {
            let now = boottime();
            self.expire(now);
            let Some(first) = self.0.front() else {
                return requests.recv().ok().flatten();
            };
            match requests.recv_timeout(first.until - now) {
                Ok(job) => return job,
                Err(RecvTimeoutError::Disconnected) => return None,
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    fn insert(&mut self, preview: Preview) {
        if self.0.len() == PREVIEWS {
            self.0.pop_front();
        }
        self.0.push_back(preview);
    }

    // Consume before rechecking anything: even a failed apply needs a fresh preview.
    fn take(&mut self, params: RespondParams, generation: u64, now: Duration) -> Option<Preview> {
        let token = params.apply?;
        let index = self.0.iter().position(|p| p.token == token)?;
        let preview = self.0.remove(index)?;
        let request = RespondParams {
            apply: None,
            ..params
        };
        (now < preview.until && preview.generation == generation && preview.params == request)
            .then_some(preview)
    }
}

fn refused(name: &str) -> ActionOutcome {
    match Guard::from_name(name) {
        Ok(guard) => ActionOutcome::Refused { guard },
        Err(_) => ActionOutcome::Failed {
            reason: MessageText::from("invalid response guard"),
        },
    }
}

fn review(params: RespondParams) -> ClientRequest {
    let tree = matches!(
        params.action,
        ManualAction::KillTree | ManualAction::SuspendTree
    );
    ClientRequest::ManualReview(params.alert, tree)
}

fn matches_receipt(params: RespondParams, receipt: &ManualReceipt) -> bool {
    use ManualAction::{BlockIp, Quarantine, Restore, Resume, Suspend, SuspendTree, Unblock};
    params.receipt == Some(receipt.seq)
        && receipt.seq != 0
        && params.alert == receipt.alert
        && matches!(
            (params.action, receipt.action),
            (Resume, Suspend | SuspendTree) | (Restore, Quarantine) | (Unblock, BlockIp)
        )
}

// Lock the private state inode, not its spelling: a bind mount may name
// the same store. The fixed backup path survives an interrupted upgrade.
fn portable_guard(root: &Path, state_dir: &Path) -> Result<File, Failure> {
    let blocked = || {
        (
            ErrorCode::Unavailable,
            "manual response unavailable: portable update interlock".to_owned(),
        )
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = open(state_dir, flags, rustix::fs::Mode::empty()).map_err(|_| blocked())?;
    let lock = File::from(fd);
    let meta = lock.metadata().map_err(|_| blocked())?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
        return Err(blocked());
    }
    lock.try_lock_shared().map_err(|_| blocked())?;
    match fs::symlink_metadata(root.join("var/lib/syte.portable-old")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(lock),
        _ => Err(blocked()),
    }
}

struct Worker {
    alerts: AlertClient,
    config: Arc<ConfigState>,
    boot_id: BootId,
    state_dir: PathBuf,
    scanner: Option<Arc<Scanner>>,
    gate: Arc<Gate>,
    policy: Policy,
    previews: Previews,
}

fn ask(alerts: &AlertClient, request: ClientRequest, deadline: Instant) -> Option<ClientAnswer> {
    let pending = alerts.request(request).ok()?;
    pending
        .wait(deadline.saturating_duration_since(Instant::now()))?
        .ok()
}

impl Worker {
    fn prepare(
        &mut self,
        alerts: &AlertClient,
        job: &Job,
        generation: u64,
        mode: Mode,
    ) -> Result<(Plan, Option<u64>, Deadline), ActionOutcome> {
        let p = job.params;
        let start = Instant::now();
        let boot = boottime();
        self.previews.expire(boot);
        let stale = || refused("stale_preview");
        let preview = if p.apply.is_some() {
            Some(self.previews.take(p, generation, boot).ok_or_else(stale)?)
        } else {
            None
        };
        let confirmation = preview.as_ref().map(|v| v.until);
        let deadline = confirmation.map_or(job.deadline, |until| {
            job.deadline.min(start + until.saturating_sub(boot))
        });
        if (p.force && p.action != ManualAction::Quarantine)
            || p.action.is_recovery() != p.receipt.is_some()
            || p.receipt == Some(0)
        {
            return Err(refused("invalid_request"));
        }
        if self.gate.stopping.load(Ordering::Acquire) || !job.live() || Instant::now() >= deadline {
            return Err(refused("operator_unavailable"));
        }
        let unavailable = || ActionOutcome::Failed {
            reason: MessageText::from("manual response evidence unavailable"),
        };
        let (alert, receipt) = if let Some(seq) = p.receipt {
            match ask(alerts, ClientRequest::ManualReceipt(seq), deadline) {
                Some(ClientAnswer::ManualReceipt(Ok(Some(r)))) if matches_receipt(p, &r) => {
                    (None, Some(r))
                }
                Some(ClientAnswer::ManualReceipt(Ok(_))) => return Err(refused("invalid_receipt")),
                _ => return Err(unavailable()),
            }
        } else {
            if p.alert.boot_id != self.boot_id {
                return Err(refused("stale_alert"));
            }
            if p.apply.is_some() && mode != Mode::Protect {
                return Err(refused("response_mode"));
            }
            match ask(alerts, review(p), deadline) {
                Some(ClientAnswer::ManualReview(Ok(Some((a, false)))))
                    if a.event.key() == p.alert && a.acknowledged.is_none() =>
                {
                    (Some(a), None)
                }
                Some(ClientAnswer::ManualReview(Ok(Some((_, true))))) => {
                    return Err(ActionOutcome::Refused {
                        guard: Guard::Allowlist,
                    });
                }
                Some(ClientAnswer::ManualReview(Ok(_))) => return Err(refused("stale_alert")),
                _ => return Err(unavailable()),
            }
        };
        let changed = alert.as_ref().map(|a| a.changed.get());
        let plan = self.policy.prepare(
            &p,
            alert.as_ref().map(|a| &a.event),
            receipt.as_ref(),
            job.pid,
            mode,
            false,
            &self.state_dir,
            deadline,
        )?;
        if preview.is_some_and(|v| {
            !v.matches(changed, plan.target()) || !plan.confirms_process(v.binding.as_ref())
        }) || receipt.is_some_and(|r| &r.target != plan.target())
        {
            return Err(stale());
        }
        let limits = Deadline {
            request: deadline,
            confirmation,
        };
        Ok((plan, changed, limits))
    }

    fn respond(&mut self, job: &Job, root: &Path) -> Answer {
        if job.uid != 0 || job.pid == 0 {
            return Err((
                ErrorCode::PermissionDenied,
                "local root required".to_owned(),
            ));
        }
        let p = job.params;
        // Hold through evidence review, the effect and audit finalization.
        let guard = portable_guard(root, &self.state_dir).inspect_err(|_| {
            // A refused apply still consumes its one-use confirmation.
            self.previews.0.retain(|v| Some(v.token) != p.apply);
        })?;
        let alerts = self.alerts.with_manual_guard(guard);
        let (generation, config, _) = self.config.published();
        let prepared = self.prepare(&alerts, job, generation, config.response().mode);
        let mut log = ManualLog {
            alert: p.alert,
            action: p.action,
            by: User {
                id: Some(UserId::from_uid(job.uid)),
                name: None,
            },
            at: health_clock().1,
            target: None,
            receipt: p.receipt,
            dry_run: p.apply.is_none(),
            outcome: None,
        };
        let send = |request| ask(&alerts, request, job.deadline);
        let mut summary = MessageText::from("manual response not approved");
        let (seq, outcome) = match prepared {
            Err(outcome) => record(send, log, outcome)?,
            Ok((mut plan, changed, deadline)) => {
                let state = &self.config;
                let gate = &self.gate;
                let valid = || {
                    job.live()
                        && state.published().0 == generation
                        && !gate.stopping.load(Ordering::Acquire)
                        && deadline.valid(Instant::now(), boottime())
                };
                log.target = Some(plan.target().clone());
                let binding = if log.dry_run {
                    plan.take_process_binding()
                } else {
                    None
                };
                let process = matches!(plan.target(), ManualTarget::Processes { .. });
                let missing_pin = log.dry_run && process != binding.is_some();
                if missing_pin || !valid() {
                    record(send, log, refused("stale_review"))?
                } else if log.dry_run {
                    let result = record_preview(send, log, changed)?;
                    if result.1 == ActionOutcome::Simulated {
                        if !valid() {
                            return Err((ErrorCode::Stale, "preview no longer valid".to_owned()));
                        }
                        summary = plan.summary();
                        self.previews.insert(Preview {
                            token: EventKey {
                                boot_id: self.boot_id,
                                event_id: EventId::new(result.0),
                            },
                            params: p,
                            generation,
                            changed,
                            target: plan.target().clone(),
                            binding,
                            until: boottime() + VALID_FOR,
                        });
                    }
                    result
                } else {
                    summary = plan.summary();
                    let policy = &mut self.policy;
                    let scanner = self.scanner.as_deref();
                    commit(
                        send,
                        log,
                        changed,
                        valid,
                        move |seq| policy.execute(plan, seq),
                        |seq, target| {
                            let scheduled = match (scanner, target) {
                                (
                                    Some(scanner),
                                    ManualTarget::File {
                                        path, id, sha256, ..
                                    },
                                ) => scanner.rescan(path, *id, *sha256),
                                _ => false,
                            };
                            let status = if scheduled {
                                "rescan scheduled; no verdict"
                            } else {
                                log::warn!("restore audit {seq}: rescan unavailable");
                                "rescan unavailable; check the file manually"
                            };
                            summary = MessageText::from(format!("{status}: {summary}").as_str());
                        },
                    )?
                }
            }
        };
        Ok(RespondResult {
            boot_id: self.boot_id,
            alert: p.alert,
            action: p.action,
            seq,
            dry_run: p.apply.is_none(),
            outcome,
            summary,
        })
    }
}

fn audit_error() -> Failure {
    (
        ErrorCode::Unavailable,
        "manual audit not confirmed; no action taken".to_owned(),
    )
}

fn record(
    send: impl FnOnce(ClientRequest) -> Option<ClientAnswer>,
    mut log: ManualLog,
    outcome: ActionOutcome,
) -> Result<(u64, ActionOutcome), Failure> {
    log.outcome = Some(outcome.clone());
    // Even when the alert disappeared, a refused request must be auditable.
    log.target = None;
    match send(ClientRequest::ManualRecord {
        log: Box::new(log),
        expected: None,
    }) {
        Some(ClientAnswer::ManualRecord(Ok(seq))) if seq > 0 => Ok((seq, outcome)),
        _ => Err(audit_error()),
    }
}

fn record_preview(
    mut send: impl FnMut(ClientRequest) -> Option<ClientAnswer>,
    mut log: ManualLog,
    expected: Option<u64>,
) -> Result<(u64, ActionOutcome), Failure> {
    if !log.dry_run || expected.is_some() == log.action.is_recovery() {
        return record(send, log, refused("stale_alert"));
    }
    log.outcome = Some(ActionOutcome::Simulated);
    match send(ClientRequest::ManualRecord {
        log: Box::new(log.clone()),
        expected,
    }) {
        Some(ClientAnswer::ManualRecord(Ok(seq))) if seq > 0 => Ok((seq, ActionOutcome::Simulated)),
        Some(ClientAnswer::Stale) => record(send, log, refused("stale_alert")),
        _ => Err(audit_error()),
    }
}

fn commit(
    mut send: impl FnMut(ClientRequest) -> Option<ClientAnswer>,
    log: ManualLog,
    expected: Option<u64>,
    valid: impl FnOnce() -> bool,
    execute: impl FnOnce(u64) -> ActionOutcome,
    restored: impl FnOnce(u64, &ManualTarget),
) -> Result<(u64, ActionOutcome), Failure> {
    let seq = match send(ClientRequest::ManualRecord {
        log: Box::new(log.clone()),
        expected,
    }) {
        Some(ClientAnswer::ManualRecord(Ok(seq))) if seq > 0 => seq,
        Some(ClientAnswer::Stale) => return record(send, log, refused("stale_alert")),
        _ => return Err(audit_error()),
    };
    // The wait can outlive the client, configuration or confirmation. After
    // this last check a concurrent change cannot recall an in-flight effect.
    let outcome = if valid() {
        execute(seq)
    } else {
        refused("stale_review")
    };
    let finish = send(ClientRequest::ManualFinish {
        seq,
        outcome: outcome.clone(),
    });
    // Once the file is back, a lost finish acknowledgement cannot undo
    // that exposure. Schedule the same verified scan, never retry the action.
    if log.action == ManualAction::Restore
        && outcome == ActionOutcome::Done
        && let Some(target) = &log.target
    {
        restored(seq, target);
    }
    if !matches!(finish, Some(ClientAnswer::ManualFinish(Ok(())))) {
        log::warn!("manual audit {seq}: finish not confirmed; check outcome before retrying");
        return Err((
            ErrorCode::Internal,
            format!("outcome of manual audit {seq} unconfirmed; check actions before retrying"),
        ));
    }
    Ok((seq, outcome))
}

#[cfg(test)]
mod tests;
