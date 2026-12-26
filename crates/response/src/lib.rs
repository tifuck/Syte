//! Enforcement actions behind mode, allowlist, critical-process guard and
//! rate-limit checks. Every action writes an audit record.
//!
//! Manual only. The isolated worker authenticates the root peer, checks the
//! current agent boot, alert revision, acknowledgement and exemptions, and
//! binds a one-use preview to the exact target. It must durably audit the
//! pending action before handing the corresponding plan back to `execute`.

use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use syte_common::{
    ActionOutcome, Category, Confidence, Event, Guard, ManualAction, ManualReceipt, ManualTarget,
    MessageText, Mode, MonoTime, ProcessKey, RespondParams, Severity,
};

mod network;
pub mod preexec;
mod process;
#[cfg(not(test))]
#[path = "../../ctl/src/bin/session/spawn.rs"]
mod spawn;
#[cfg(test)]
mod tests;
mod vault;

// Do not import the shared helper's live child-process tests here.
#[cfg(test)]
mod spawn {
    use std::ffi::{OsStr, OsString};
    use std::io;
    use std::os::fd::BorrowedFd;
    pub use std::process::Child;

    pub fn spawn(
        _: &OsStr,
        _: &[String],
        _: Vec<(OsString, OsString)>,
        _: Option<BorrowedFd<'_>>,
    ) -> io::Result<Child> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn failed(reason: &str) -> ActionOutcome {
    ActionOutcome::Failed {
        reason: MessageText::from(reason),
    }
}

fn refused(guard: &str) -> ActionOutcome {
    match Guard::from_name(guard) {
        Ok(guard) => ActionOutcome::Refused { guard },
        Err(_) => failed("invalid response guard"),
    }
}

/// One worker owns the rolling attempt budget. Recovery never consumes it.
#[derive(Default)]
pub struct Policy {
    attempts: Vec<Instant>,
    last_seq: u64,
}

const ATTEMPTS: usize = 5;
const WINDOW: Duration = Duration::from_secs(60);
// The original event clock, not last_seen (a wall clock updated by dedupe).
const MAX_AGE: Duration = Duration::from_secs(300);

/// Opaque, in-memory process pins for one preview. Drop with the preview;
/// the process layout and descriptors never belong in IPC or audit records.
pub struct ProcessBinding(process::Binding);

/// A single-use selection. Not a rule action or rule approval.
pub struct Plan {
    params: RespondParams,
    target: ManualTarget,
    summary: MessageText,
    operator_pid: u32,
    state_dir: PathBuf,
    deadline: Instant,
    forward_stamp: Option<MonoTime>,
    network_actor: Option<ProcessKey>,
    process_binding: Option<ProcessBinding>,
}

impl Plan {
    /// Transfer the preview's pins into the worker's bounded preview cache.
    pub fn take_process_binding(&mut self) -> Option<ProcessBinding> {
        self.process_binding.take()
    }

    /// Supplement the worker's exact target comparison with live process proof.
    pub fn confirms_process(&self, previous: Option<&ProcessBinding>) -> bool {
        match (&self.target, previous, &self.process_binding) {
            (ManualTarget::Processes { .. }, Some(earlier), Some(current)) => {
                earlier.0.matches(&current.0)
            }
            (ManualTarget::File { .. } | ManualTarget::Address { .. }, None, None) => true,
            _ => false,
        }
    }

    /// Exact selection to compare against the worker's preview before audit.
    pub fn target(&self) -> &ManualTarget {
        &self.target
    }

    /// Complete operator-facing selection; a truncated preview is refused.
    pub fn summary(&self) -> MessageText {
        self.summary.clone()
    }
}

impl Policy {
    /// Resolve and check a target without taking action or spending the budget.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        &mut self,
        params: &RespondParams,
        alert: Option<&Event>,
        receipt: Option<&ManualReceipt>,
        operator_pid: u32,
        mode: Mode,
        allowlisted: bool,
        state_dir: &Path,
        deadline: Instant,
    ) -> Result<Plan, ActionOutcome> {
        let forward_stamp = validate(params, alert, receipt, mode, allowlisted)?;
        let network_actor = network_actor(params.action, alert)?;
        self.check(operator_pid, forward_stamp, deadline)?;
        let (target, process_binding) = match params.action {
            ManualAction::Quarantine | ManualAction::Restore => (
                vault::prepare(params, alert, receipt, operator_pid, state_dir, deadline)?,
                None,
            ),
            ManualAction::BlockIp | ManualAction::Unblock => (
                network::prepare(params, alert, receipt, operator_pid, state_dir, deadline)?,
                None,
            ),
            ManualAction::Kill
            | ManualAction::KillTree
            | ManualAction::Suspend
            | ManualAction::SuspendTree
            | ManualAction::Resume => {
                let (target, binding) =
                    process::prepare(params, alert, receipt, operator_pid, state_dir, deadline)?;
                (target, Some(ProcessBinding(binding)))
            }
        };
        if receipt.is_some_and(|effect| target != effect.target) {
            return Err(refused("receipt_target"));
        }
        let summary = describe(params, &target)?;
        if Instant::now() >= deadline {
            return Err(refused("deadline"));
        }
        Ok(Plan {
            params: *params,
            target,
            summary,
            operator_pid,
            state_dir: state_dir.to_owned(),
            deadline,
            forward_stamp,
            network_actor,
            process_binding,
        })
    }

    /// Consume a fresh apply plan after the worker's pending audit write.
    /// Each executor must revalidate its live target before mutation.
    pub fn execute(&mut self, plan: Plan, seq: u64) -> ActionOutcome {
        let Some(token) = plan.params.apply else {
            return refused("preview_only");
        };
        let preview_seq = token.event_id.get();
        if preview_seq == 0 || seq <= preview_seq || seq <= self.last_seq {
            return refused("audit_sequence");
        }
        if plan.network_actor.is_some() != (plan.params.action == ManualAction::BlockIp) {
            return refused("network_evidence");
        }
        let process_binding = match (&plan.target, &plan.process_binding) {
            (ManualTarget::Processes { .. }, Some(binding)) => Some(&binding.0),
            (ManualTarget::File { .. } | ManualTarget::Address { .. }, None) => None,
            _ => return refused("process_binding"),
        };
        if let Err(outcome) = self.check(plan.operator_pid, plan.forward_stamp, plan.deadline) {
            return outcome;
        }
        self.last_seq = seq;
        if plan.forward_stamp.is_some() {
            self.attempts.push(Instant::now());
        }
        let params = &plan.params;
        let target = &plan.target;
        let pid = plan.operator_pid;
        let dir = &plan.state_dir;
        let deadline = plan.deadline;
        if let Some(binding) = process_binding {
            process::execute(params, target, pid, dir, seq, deadline, binding)
        } else if matches!(target, ManualTarget::Address { .. }) {
            network::execute(params, target, pid, dir, seq, deadline, plan.network_actor)
        } else {
            vault::execute(params, target, pid, dir, seq, deadline)
        }
    }

    fn check(
        &mut self,
        operator_pid: u32,
        forward_stamp: Option<MonoTime>,
        deadline: Instant,
    ) -> Result<(), ActionOutcome> {
        if Instant::now() >= deadline {
            return Err(refused("deadline"));
        }
        if operator_pid <= 1
            || i32::try_from(operator_pid).is_err()
            || operator_pid == std::process::id()
        {
            return Err(refused("operator_pid"));
        }
        if let Some(stamp) = forward_stamp {
            let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
            let (Ok(secs), Ok(nanos)) = (u64::try_from(now.tv_sec), u32::try_from(now.tv_nsec))
            else {
                return Err(refused("event_clock"));
            };
            if nanos >= 1_000_000_000 || !fresh(stamp, Duration::new(secs, nanos)) {
                return Err(refused("stale_alert"));
            }
            self.budget(Instant::now())?;
        }
        if !initial_namespaces("self") || !initial_namespaces(&operator_pid.to_string()) {
            return Err(refused("operator_namespace"));
        }
        if Instant::now() >= deadline {
            return Err(refused("deadline"));
        }
        Ok(())
    }

    fn budget(&mut self, now: Instant) -> Result<(), ActionOutcome> {
        self.attempts.retain(|t| now.duration_since(*t) < WINDOW);
        if self.attempts.len() >= ATTEMPTS {
            return Err(refused("rate_limit"));
        }
        Ok(())
    }
}

// Same nsfs proof as the agent's startup probe. Check both ends of the
// authenticated connection and refuse unreadable or missing namespaces.
fn initial_namespaces(pid: &str) -> bool {
    [("pid", 0xefff_fffc), ("time", 0xefff_fffa)]
        .into_iter()
        .all(|(name, ino)| {
            let Ok(file) = File::open(format!("/proc/{pid}/ns/{name}")) else {
                return false;
            };
            rustix::fs::fstatfs(&file).is_ok_and(|s| i128::from(s.f_type) == 0x6e73_6673)
                && file.metadata().is_ok_and(|m| m.ino() == ino)
        })
}

fn fresh(stamp: MonoTime, now: Duration) -> bool {
    stamp.as_nanos() != 0
        && now
            .checked_sub(Duration::from_nanos(stamp.as_nanos()))
            .is_some_and(|age| age < MAX_AGE)
}

// Only a forward block depends on the alert actor. Recovery uses the receipt.
fn network_actor(
    action: ManualAction,
    alert: Option<&Event>,
) -> Result<Option<ProcessKey>, ActionOutcome> {
    if action != ManualAction::BlockIp {
        return Ok(None);
    }
    let actor = alert
        .and_then(|event| event.proc.as_ref())
        .map(|actor| actor.key)
        .filter(|key| key.pid() > 1 && key.start_ns() != 0)
        .ok_or_else(|| refused("network_evidence"))?;
    Ok(Some(actor))
}

fn validate(
    params: &RespondParams,
    event: Option<&Event>,
    receipt: Option<&ManualReceipt>,
    mode: Mode,
    allowlisted: bool,
) -> Result<Option<MonoTime>, ActionOutcome> {
    use ManualAction::*;

    if params.force && params.action != Quarantine {
        return Err(refused("invalid_force"));
    }
    if let Some(token) = params.apply
        && (token.event_id.get() == 0
            || (!params.action.is_recovery() && token.boot_id != params.alert.boot_id)
            || params
                .receipt
                .is_some_and(|seq| seq >= token.event_id.get()))
    {
        return Err(refused("invalid_preview"));
    }
    if event.is_some_and(|e| e.key() != params.alert || e.alert().is_none()) {
        return Err(refused("alert_mismatch"));
    }
    if allowlisted {
        return Err(refused("allowlist"));
    }
    if params.action.is_recovery() {
        let effect = receipt.ok_or_else(|| refused("receipt_required"))?;
        if effect.seq == 0
            || params.receipt != Some(effect.seq)
            || params.alert != effect.alert
            || !matches!(
                (params.action, effect.action),
                (Resume, Suspend | SuspendTree) | (Restore, Quarantine) | (Unblock, BlockIp)
            )
        {
            return Err(refused("receipt_mismatch"));
        }
        return Ok(None);
    }
    if params.receipt.is_some() || receipt.is_some() {
        return Err(refused("unexpected_receipt"));
    }
    if params.apply.is_some() && mode != Mode::Protect {
        return Err(refused("protect_required"));
    }
    let event = event.ok_or_else(|| refused("alert_required"))?;
    let alert = event.alert().ok_or_else(|| refused("alert_required"))?;
    if alert.rule_id.is_truncated()
        || alert
            .rule_id
            .as_str()
            .is_none_or(|id| id.trim().is_empty() || id.starts_with("agent:"))
        || !matches!(alert.category, Category::Behavior | Category::Malware)
        || !matches!(alert.severity, Severity::High | Severity::Critical)
        || !matches!(alert.confidence, Confidence::Medium | Confidence::High)
        || (matches!(params.action, Kill | KillTree) && alert.confidence != Confidence::High)
    {
        return Err(refused("ineligible_alert"));
    }
    // A passive scan has no triggering event. Never infer a live subject.
    let events = &alert.evidence.events;
    if events.is_truncated()
        || events.items().is_empty()
        || events
            .items()
            .iter()
            .any(|key| key.boot_id != event.boot_id || key.event_id >= event.event_id)
    {
        return Err(refused("event_evidence"));
    }
    Ok(Some(event.ts_mono_ns))
}

fn describe(params: &RespondParams, target: &ManualTarget) -> Result<MessageText, ActionOutcome> {
    use ManualAction::*;

    let action = params.action.as_str();
    let text = match (params.action, target) {
        (
            Kill | KillTree | Suspend | SuspendTree | Resume,
            ManualTarget::Processes { boot, members },
        ) => {
            if members.is_truncated()
                || members.items().is_empty()
                || (matches!(params.action, Kill | Suspend) && members.items().len() != 1)
            {
                return Err(refused("process_selection"));
            }
            let warning = if matches!(params.action, Kill | KillTree) {
                " (irreversible)"
            } else {
                ""
            };
            let keys = members
                .items()
                .iter()
                .map(|m| m.key.to_string())
                .collect::<Vec<_>>();
            format!(
                "{action}{warning} pid@start_ns={} os_boot={boot}",
                keys.join(",")
            )
        }
        (
            Quarantine | Restore,
            ManualTarget::File {
                path,
                id,
                sha256,
                mode,
            },
        ) => {
            if path.is_truncated()
                || !path.as_bytes().starts_with(b"/")
                || path.as_bytes().contains(&0)
            {
                return Err(refused("file_selection"));
            }
            let force = if params.force {
                " (force package file)"
            } else {
                ""
            };
            let path = path.as_bytes().escape_ascii();
            format!("{action}{force} \"{path}\" id={id} mode={mode:o} sha256={sha256}")
        }
        (BlockIp, ManualTarget::Address { ip }) => format!(
            "{action} {ip}: conntrack NEW traffic only, all protocols (not just the observed \
             TCP connection); input, output and forward, including container transit. Excludes \
             established, related, invalid and untracked traffic; expires in 10 minutes"
        ),
        (Unblock, ManualTarget::Address { ip }) => format!("{action} {ip}"),
        _ => return Err(refused("target_kind")),
    };
    let summary = MessageText::from(text.as_str());
    if summary.is_truncated() {
        return Err(refused("target_too_long"));
    }
    Ok(summary)
}
