//! A single bounded read for the store owner. The control loop never waits
//! for SQLite and never treats a store cursor as a live record sequence.

use syte_common::{ErrorCode, NETWORK_PAGE_SIZE};

use super::*;
use crate::control::tap::Hub;

/// Result of one store read. No DNS names, rates, or display enrichment.
pub struct Retained {
    /// Newest first in database order, no more than the requested limit.
    pub records: List<NetworkRecord, NETWORK_PAGE_SIZE>,
    /// Exclusive database cursor, independent of per-boot record sequences.
    pub next_before: Option<u64>,
    /// The cursor or a required preceding row is no longer available.
    pub cursor_lost: bool,
}

/// The low-priority store reader answers with [`Self::finish`] or drops the
/// request on failure. Enforce these restrictions in the store too.
pub struct HistoryRead {
    /// Client's validated limit and exclusive database cursor.
    pub params: NetworkParams,
    /// Current agent run, not necessarily the boot of each retained row.
    pub boot_id: BootId,
    /// Wall clock at the request. Expiry is checked again on publication.
    pub wall: WallTime,
    /// Requested scope intersected with the running policy and verification.
    pub coverage: NetworkCoverage,
    /// After revocation, only current-boot rows observed since this instant.
    pub since: Option<MonoTime>,
    permit: Permit,
    waiting: Weak<()>,
    answer: Option<SyncSender<Retained>>,
    hub: Arc<Hub>,
}

impl HistoryRead {
    /// Check before querying. Obsolete requests should be dropped.
    pub fn current(&self) -> bool {
        self.waiting.strong_count() != 0 && self.permit.while_current(|| ()).is_some()
    }

    /// Answer once. A late or revoked reply is discarded.
    pub fn finish(self, page: Retained) {
        if let Some(answer) = &self.answer {
            self.permit.while_current(|| answer.try_send(page));
        }
    }
}

impl Drop for HistoryRead {
    fn drop(&mut self) {
        self.answer.take();
        self.hub.waker().wake();
    }
}

pub(crate) struct PendingHistory {
    pub params: NetworkParams,
    pub generation: u64,
    pub answer: Receiver<Retained>,
    _waiting: Arc<()>,
}

impl Network {
    pub(crate) fn history(
        &self,
        params: NetworkParams,
        hub: &Arc<Hub>,
    ) -> Result<Option<PendingHistory>, ErrorCode> {
        let scope = self.0.scope.read().map_err(|_| ErrorCode::Unavailable)?;
        *self.0.control.lock().map_err(|_| ErrorCode::Unavailable)? = Arc::downgrade(hub);
        let Some(reader) = &self.0.hooks.history else {
            return Ok(None);
        };
        if !scope.active() || scope.settings.history_ms == 0 {
            return Ok(None);
        }
        let (tx, answer) = mpsc::sync_channel(1);
        let waiting = Arc::new(());
        let request = HistoryRead {
            params,
            boot_id: self.0.boot,
            wall: health_clock().1,
            coverage: scope.coverage(&self.0.hooks),
            since: scope.restricted.then_some(scope.since),
            permit: Permit::new(&self.0, &scope),
            waiting: Arc::downgrade(&waiting),
            answer: Some(tx),
            hub: Arc::clone(hub),
        };
        reader.try_send(request).map_err(|e| match e {
            mpsc::TrySendError::Full(_) => ErrorCode::Busy,
            mpsc::TrySendError::Disconnected(_) => ErrorCode::Unavailable,
        })?;
        Ok(Some(PendingHistory {
            params,
            generation: scope.generation,
            answer,
            _waiting: waiting,
        }))
    }
}
