//! Manual process actions. The policy supplies the approval; only a live,
//! guarded pidfd can reach the signal syscall. No PID or path from the caller.

pub(super) mod guard;
#[cfg(test)]
mod tests;

use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open};
use syte_common::{
    ActionOutcome, BootId, Event, EventPayload, List, ManualAction, ManualProcess, ManualReceipt,
    ManualTarget, RespondParams,
};
use syte_sensor_linux::procfs::NS_PER_TICK;

use self::guard::{Context, Identity};
use crate::{failed, refused};

const LIMIT: usize = 32;

fn subject(params: &RespondParams, alert: &Event) -> Option<ManualProcess> {
    let EventPayload::AlertRaise(body) = &alert.payload else {
        return None;
    };
    let actor = alert.proc.as_ref()?;
    // File and network alerts can carry a key only. The final chain
    // entry is the actor, never the secondary `evidence.target`.
    let chain = &body.evidence.processes;
    let snapshot = match actor.snapshot.as_deref() {
        Some(snapshot) => snapshot,
        None => {
            let (last, ancestors) = chain.items().split_last()?;
            if chain.is_truncated()
                || last.key != actor.key
                || ancestors.iter().any(|p| p.key == actor.key)
            {
                return None;
            }
            last.snapshot.as_deref()?
        }
    };
    let exe_id = snapshot.exe_id?;
    if alert.key() != params.alert
        || actor.key.pid() <= 1
        || actor.key.start_ns() == 0
        || actor.key.start_ns() > alert.ts_mono_ns.as_nanos()
        || snapshot.effective_user().is_some_and(|u| u.is_superuser())
        || exe_id.object() == 0
        || snapshot.container.is_some()
        || snapshot.login_ip.is_some()
        || body.evidence.login_ip.is_some()
        || chain.items().iter().any(|p| {
            p.key == actor.key
                && p.snapshot
                    .as_ref()
                    .and_then(|s| s.exe_id)
                    .is_some_and(|id| id != exe_id)
        })
    {
        return None;
    }
    Some(ManualProcess {
        key: actor.key,
        exe_id,
    })
}

fn members(target: &ManualTarget, boot: BootId) -> Option<&[ManualProcess]> {
    let ManualTarget::Processes { boot: os, members } = target else {
        return None;
    };
    (*os == boot && !members.is_truncated() && !members.items().is_empty())
        .then_some(members.items())
}

fn recovery<'a>(
    params: &RespondParams,
    receipt: &'a ManualReceipt,
    boot: BootId,
) -> Option<(&'a ManualProcess, bool)> {
    let tree = match receipt.action {
        ManualAction::Suspend => false,
        ManualAction::SuspendTree => true,
        _ => return None,
    };
    let group = members(&receipt.target, boot)?;
    if params.action != ManualAction::Resume
        || receipt.seq == 0
        || params.receipt != Some(receipt.seq)
        || params.alert != receipt.alert
        || (!tree && group.len() != 1)
    {
        return None;
    }
    Some((group.first()?, tree))
}

pub(super) fn prepare(
    params: &RespondParams,
    alert: Option<&Event>,
    receipt: Option<&ManualReceipt>,
    operator_pid: u32,
    _state_dir: &Path,
    deadline: Instant,
) -> Result<(ManualTarget, Binding), ActionOutcome> {
    let invalid = || refused("process_evidence");
    if params.force || operator_pid <= 1 || Instant::now() >= deadline {
        return Err(invalid());
    }
    let boot = guard::boot().ok_or_else(invalid)?;
    let (root, tree, stopped) = match params.action {
        ManualAction::Resume => {
            let receipt = receipt.ok_or_else(invalid)?;
            let (first, tree) = recovery(params, receipt, boot).ok_or_else(invalid)?;
            if let Some(event) = alert
                && subject(params, event).as_ref() != Some(first)
            {
                return Err(invalid());
            }
            (*first, tree, true)
        }
        ManualAction::Kill
        | ManualAction::KillTree
        | ManualAction::Suspend
        | ManualAction::SuspendTree => {
            if receipt.is_some() || params.receipt.is_some() {
                return Err(invalid());
            }
            let root = alert
                .and_then(|event| subject(params, event))
                .ok_or_else(invalid)?;
            (root, is_tree(params.action), false)
        }
        _ => return Err(invalid()),
    };
    let (_, binding) = preflight(&root, tree, stopped, operator_pid, deadline)
        .ok_or_else(|| refused("critical_process"))?;
    check_count(params.action, binding.tasks.len())?;
    let target = ManualTarget::Processes {
        boot,
        members: List::from_items(binding.tasks.iter().map(|task| task.identity.process)),
    };
    if receipt.is_some_and(|r| r.target != target) || guard::boot() != Some(boot) {
        return Err(invalid());
    }
    Ok((target, binding))
}

// One audit receipt has no durable per-member continuation progress.
// Refuse the entire operation, never a prefix of the reviewed tree.
fn check_count(action: ManualAction, count: usize) -> Result<(), ActionOutcome> {
    use ManualAction::*;
    match (action, count) {
        (KillTree, 1..=LIMIT) | (Kill | Suspend | SuspendTree | Resume, 1) => Ok(()),
        _ => Err(refused("process_selection")),
    }
}

fn is_tree(action: ManualAction) -> bool {
    matches!(action, ManualAction::KillTree | ManualAction::SuspendTree)
}

// In-memory only. The worker bounds the number and lifetime of previews.
// Do not retain the peer: a fresh root connection makes the apply request.
pub(super) struct Binding {
    tasks: Vec<Task>,
}

impl Binding {
    pub(super) fn matches(&self, other: &Self) -> bool {
        same_group(&self.tasks, &other.tasks, |fd, pid| {
            guard::live(fd, pid).is_some()
        })
    }
}

fn same_group<F>(a: &[Task<F>], b: &[Task<F>], live: impl Fn(&F, u32) -> bool) -> bool {
    (1..=LIMIT).contains(&a.len())
        && a.len() == b.len()
        && a.iter().zip(b).all(|(left, right)| {
            let pid = left.identity.process.key.pid();
            left.identity == right.identity
                && left.children == right.children
                && live(&left.fd, pid)
                && live(&right.fd, pid)
        })
}

struct Task<F = OwnedFd> {
    fd: F,
    identity: Identity,
    children: Option<Vec<u32>>,
}

fn open(pid: u32) -> Option<OwnedFd> {
    let pid = Pid::from_raw(i32::try_from(pid).ok()?)?;
    pidfd_open(pid, PidfdFlags::empty()).ok()
}

impl Task {
    fn matches(&self, context: &Context, stopped: bool, deadline: Instant) -> bool {
        let pid = self.identity.process.key.pid();
        Instant::now() < deadline
            && guard::inspect(context, &self.fd, pid, stopped).as_ref() == Some(&self.identity)
            && Instant::now() < deadline
    }

    fn complete(&self, context: &Context, stopped: bool, deadline: Instant) -> bool {
        let pid = self.identity.process.key.pid();
        self.matches(context, stopped, deadline)
            && self
                .children
                .as_ref()
                .is_none_or(|expected| guard::children(pid).as_ref() == Some(expected))
    }

    fn signal(&self, context: &Context, signal: Signal, deadline: Instant) -> bool {
        if !self.matches(context, signal != Signal::STOP, deadline) {
            return false;
        }
        #[cfg(not(test))]
        {
            rustix::process::pidfd_send_signal(&self.fd, signal).is_ok()
        }
        #[cfg(test)]
        {
            false
        }
    }
}

// Deterministic breadth-first order; never truncate, follow a cycle or
// accept a child twice. A fresh walk must reproduce the approved list.
fn enqueue(queue: &mut Vec<(u32, Option<u32>)>, parent: u32, children: &[u32]) -> Option<()> {
    for &pid in children {
        if pid <= 1 || queue.len() >= LIMIT || queue.iter().any(|&(seen, _)| seen == pid) {
            return None;
        }
        queue.push((pid, Some(parent)));
    }
    Some(())
}

// Require each pinned task to survive its start tick, including for
// recovery receipts which cannot carry a pidfd across agent restarts.
fn closed_tick(start: u64, now: Duration) -> bool {
    start.is_multiple_of(NS_PER_TICK)
        && start != 0
        && start
            .checked_add(NS_PER_TICK)
            .is_some_and(|end| Duration::from_nanos(end) <= now)
}

fn preflight(
    root: &ManualProcess,
    tree: bool,
    stopped: bool,
    operator_pid: u32,
    deadline: Instant,
) -> Option<(Context, Binding)> {
    let context = Context::new(operator_pid, deadline)?;
    let mut queue = vec![(root.key.pid(), None)];
    let mut group = Vec::new();
    while let Some(&(pid, parent)) = queue.get(group.len()) {
        if Instant::now() >= deadline || pid <= 1 {
            return None;
        }
        let fd = open(pid)?;
        let identity = guard::inspect(&context, &fd, pid, stopped)?;
        match parent {
            Some(p) if identity.parent != p => return None,
            None if identity.process != *root => return None,
            None => guard::local_lineage(identity.parent, deadline)?,
            _ => {}
        }
        let children = if tree {
            let ids = guard::children(pid)?;
            enqueue(&mut queue, pid, &ids)?;
            Some(ids)
        } else {
            None
        };
        group.push(Task {
            fd,
            identity,
            children,
        });
    }
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    let secs = u64::try_from(now.tv_sec).ok()?;
    let nanos = u32::try_from(now.tv_nsec).ok()?;
    if nanos >= 1_000_000_000 {
        return None;
    }
    let now = Duration::new(secs, nanos);
    group
        .iter()
        .all(|task| {
            closed_tick(task.identity.process.key.start_ns(), now)
                && task.complete(&context, stopped, deadline)
        })
        .then_some((context, Binding { tasks: group }))
}

pub(super) fn execute(
    params: &RespondParams,
    target: &ManualTarget,
    operator_pid: u32,
    _state_dir: &Path,
    seq: u64,
    deadline: Instant,
    binding: &Binding,
) -> ActionOutcome {
    let reject = || refused("critical_process");
    let Some(token) = params.apply else {
        return reject();
    };
    let resume = params.action == ManualAction::Resume;
    if params.force
        || seq == 0
        || token.event_id.get() == 0
        || operator_pid <= 1
        || Instant::now() >= deadline
        || (resume && params.receipt.is_none_or(|s| s == 0))
        || (!resume && (params.receipt.is_some() || token.boot_id != params.alert.boot_id))
        || !(resume
            || is_tree(params.action)
            || matches!(params.action, ManualAction::Kill | ManualAction::Suspend))
    {
        return reject();
    }
    let Some(expected) = guard::boot().and_then(|boot| members(target, boot)) else {
        return reject();
    };
    let Some(first) = expected.first() else {
        return reject();
    };
    if let Err(outcome) = check_count(params.action, expected.len()) {
        return outcome;
    }
    // A singleton SuspendTree receipt still requires an exact child walk.
    let tree = is_tree(params.action)
        || (resume && binding.tasks.first().is_some_and(|t| t.children.is_some()));
    let Some((context, current)) = preflight(first, tree, resume, operator_pid, deadline) else {
        return reject();
    };
    if !current
        .tasks
        .iter()
        .map(|t| &t.identity.process)
        .eq(expected)
        || !binding.matches(&current)
        || Instant::now() >= deadline
    {
        return reject();
    }
    // Signal only through the apply plan's original pidfds, not the new walk.
    drop(current);
    if resume {
        let [task] = binding.tasks.as_slice() else {
            return reject();
        };
        return if task.signal(&context, Signal::CONT, deadline) {
            ActionOutcome::Done
        } else {
            failed("resume incomplete; check suspended process")
        };
    }
    let kill = matches!(params.action, ManualAction::Kill | ManualAction::KillTree);
    stop_group(&context, &binding.tasks, kill, deadline)
}

// /proc children can omit concurrent exits. Stop parents first, then
// validate the entire stationary tree before committing even one kill.
// Leave time for the final audit. Cleanup has its own deadline even when
// staging overruns this one or the requesting client has disappeared.
fn stop_group(context: &Context, group: &[Task], kill: bool, deadline: Instant) -> ActionOutcome {
    let Some(cutoff) = deadline.checked_sub(CLEANUP + Duration::from_millis(100)) else {
        return refused("deadline");
    };
    let mut sent = Vec::with_capacity(group.len());
    for task in group {
        if !task.signal(context, Signal::STOP, cutoff) {
            return rollback(context, sent, false);
        }
        sent.push(task);
        let pid = task.identity.process.key.pid();
        for _ in 0..32 {
            if Instant::now() >= cutoff || guard::stopped(pid) {
                break;
            }
            std::thread::sleep(Duration::from_micros(250));
        }
        if !task.complete(context, true, cutoff) {
            return rollback(context, sent, false);
        }
    }
    if !group
        .iter()
        .all(|task| task.complete(context, true, cutoff))
    {
        return rollback(context, sent, false);
    }
    if kill {
        while let Some(task) = sent.last() {
            if !task.signal(context, Signal::KILL, cutoff) {
                let partial = sent.len() != group.len();
                return rollback(context, sent, partial);
            }
            let _ = sent.pop();
        }
    }
    ActionOutcome::Done
}

const CLEANUP: Duration = Duration::from_millis(250);

// Only the successfully stopped prefix, minus any successful kills. Never
// reopen a PID for signalling. A delayed STOP may not be visible yet, so
// revisit unresolved members without holding up the others or resending CONT.
fn rollback(context: &Context, mut sent: Vec<&Task>, partial_kill: bool) -> ActionOutcome {
    let until = Instant::now() + CLEANUP;
    sent.reverse();
    for _ in 0..128 {
        cleanup_pass(&mut sent, |task| {
            if Instant::now() >= until
                || !guard::unwindable(context, &task.fd, &task.identity)
                || Instant::now() >= until
            {
                return false;
            }
            #[cfg(not(test))]
            {
                rustix::process::pidfd_send_signal(&task.fd, Signal::CONT).is_ok()
            }
            #[cfg(test)]
            {
                false
            }
        });
        if sent.is_empty() || Instant::now() >= until {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let pids = sent.iter().map(|t| t.identity.process.key.pid());
    rollback_outcome(pids, partial_kill)
}

fn cleanup_pass<T>(pending: &mut Vec<T>, mut undone: impl FnMut(&T) -> bool) {
    pending.retain(|task| !undone(task));
}

fn rollback_outcome(pids: impl Iterator<Item = u32>, partial_kill: bool) -> ActionOutcome {
    let unresolved = pids.map(|pid| pid.to_string()).collect::<Vec<_>>();
    if !unresolved.is_empty() {
        let action = if partial_kill {
            "partial kill"
        } else {
            "action aborted"
        };
        failed(&format!(
            "{action}; suspension rollback uncertain for pids={}",
            unresolved.join(",")
        ))
    } else if partial_kill {
        failed("kill incomplete; remaining suspensions rolled back")
    } else {
        failed("process action aborted; no suspensions retained")
    }
}
