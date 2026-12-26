//! One audit in flight, separate from the manual receipt and finish reserve.
//! Only the analysis worker waits. The responder never sends on a channel.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::time::Instant;

use syte_store::ExecIntent;

use super::{
    AlertClient, FINISH_RETRY, READS_MAX, Request, Shared, Worker, acquire, release, retry_finish,
};

const OFFERED: u8 = 0;
const CLAIMED: u8 = 1;
const ALLOWED: u8 = 2;
const DENIED: u8 = 3;
const UNKNOWN: u8 = 4;

fn available(shared: &Shared, deadline: Instant) -> bool {
    !shared.stopping.load(Ordering::Acquire)
        && shared.shutdown_deadline.get().is_none()
        && !shared.failed.load(Ordering::Acquire)
        && !shared.unresolved.load(Ordering::Acquire)
        && Instant::now() < deadline
}

/// Single use. Each intent has a fresh atomic, never reused by a later row.
#[derive(Debug)]
pub(crate) struct PreExecPermit {
    state: Arc<AtomicU8>,
    deadline: Instant,
    shared: Arc<Shared>,
}

impl PreExecPermit {
    /// Linearizes against revocation before any allowlist mutation.
    pub(crate) fn claim(&self) -> bool {
        if self
            .state
            .compare_exchange(OFFERED, CLAIMED, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        if !available(&self.shared, self.deadline) {
            self.resolve(ALLOWED);
            return false;
        }
        true
    }

    /// Only a confirmed denial after a successful claim can record success.
    pub(crate) fn finish(self, denied: bool) {
        self.resolve(if denied { DENIED } else { ALLOWED });
    }

    fn resolve(&self, outcome: u8) {
        let _ = self
            .state
            .compare_exchange(CLAIMED, outcome, Ordering::AcqRel, Ordering::Acquire);
    }
}

impl Drop for PreExecPermit {
    fn drop(&mut self) {
        revoke(&self.state);
    }
}

fn revoke(state: &AtomicU8) {
    let _ = state.compare_exchange(OFFERED, ALLOWED, Ordering::AcqRel, Ordering::Acquire);
}

pub(super) struct Submission {
    intent: ExecIntent,
    deadline: Instant,
    reply: SyncSender<PreExecPermit>,
    shared: Arc<Shared>,
}

impl Drop for Submission {
    fn drop(&mut self) {
        release(&self.shared.reads_queued, 1);
    }
}

impl Submission {
    pub(super) fn run(&self, worker: &mut Worker) {
        if let Some(permit) = worker.begin_preexec(&self.intent, self.deadline) {
            // A lost handoff drops the permit, cancelling the pending intent.
            let _ = self.reply.try_send(permit);
        }
    }
}

impl AlertClient {
    pub(crate) fn preexec(&self, intent: ExecIntent, deadline: Instant) -> Option<PreExecPermit> {
        let shared = &self.shared;
        if !available(shared, deadline) || !acquire(&shared.reads_held, 1, READS_MAX) {
            return None;
        }
        if !acquire(&shared.reads_queued, 1, READS_MAX) {
            release(&shared.reads_held, 1);
            return None;
        }
        let (reply, receiver) = mpsc::sync_channel(1);
        let request = Request::PreExec(Box::new(Submission {
            intent,
            deadline,
            reply,
            shared: Arc::clone(shared),
        }));
        let permit = if self.requests.try_send(request).is_ok() {
            receiver
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .ok()
        } else {
            None
        };
        release(&shared.reads_held, 1);
        permit.filter(|p| available(shared, deadline) && p.state.load(Ordering::Acquire) == OFFERED)
    }
}

pub(super) struct Flight {
    seq: u64,
    state: Arc<AtomicU8>,
    deadline: Instant,
}

impl Drop for Flight {
    fn drop(&mut self) {
        // Also invalidate an outstanding offer on writer unwind.
        revoke(&self.state);
    }
}

impl Worker {
    pub(super) fn begin_preexec(
        &mut self,
        intent: &ExecIntent,
        deadline: Instant,
    ) -> Option<PreExecPermit> {
        if self.shared.stopping.load(Ordering::Acquire) {
            return None;
        }
        // The responder may have finished while the writer waited for this request.
        let _ = self.sweep_preexec(Instant::now());
        let entries = self.manual_allowlist.as_ref()?.entries();
        let now = (self.clock)().1;
        if self.preexec.is_some()
            || entries.iter().any(|entry| entry.is_live(now))
            || !available(&self.shared, deadline)
        {
            return None;
        }
        let seq = self.store.begin_preexec(intent).ok()?;
        let state = Arc::new(AtomicU8::new(OFFERED));
        self.preexec = Some(Flight {
            seq,
            state: Arc::clone(&state),
            deadline,
        });
        let permit = PreExecPermit {
            state,
            deadline,
            shared: Arc::clone(&self.shared),
        };
        available(&self.shared, deadline).then_some(permit)
    }

    pub(super) fn revoke_preexec(&self) {
        if let Some(flight) = &self.preexec {
            revoke(&flight.state);
        }
    }

    /// Sweep between requests and on a timed wake even when idle. A claim
    /// without a result is uncertain: leave it pending and close this slot.
    pub(super) fn sweep_preexec(&mut self, now: Instant) -> Option<Instant> {
        let flight = self.preexec.as_ref()?;
        if now >= flight.deadline || self.shared.stopping.load(Ordering::Acquire) {
            revoke(&flight.state);
        }
        let seq = flight.seq;
        let state = &flight.state;
        let mut outcome = state.load(Ordering::Acquire);
        if outcome == CLAIMED {
            if now < flight.deadline {
                return Some(flight.deadline);
            }
            let until = flight.deadline.checked_add(FINISH_RETRY)?;
            if now < until {
                return Some(until);
            }
            match state.compare_exchange(CLAIMED, UNKNOWN, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    log::error!("pre-exec audit {seq}: no outcome; further intents disabled");
                    return None;
                }
                Err(result) => outcome = result,
            }
        }
        let denied = match outcome {
            OFFERED => return Some(flight.deadline),
            ALLOWED => false,
            DENIED => true,
            _ => return None,
        };
        if retry_finish(|| self.store.finish_preexec(seq, denied)).is_ok() {
            self.preexec = None;
        } else {
            state.store(UNKNOWN, Ordering::Release);
            log::error!("pre-exec audit {seq}: finalization failed; further intents disabled");
        }
        None
    }
}
