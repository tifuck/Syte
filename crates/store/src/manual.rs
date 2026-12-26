//! Operator requests only. A committed intent precedes execution. Neither
//! a receipt nor a pending intent proves that the effect actually happened.

use rusqlite::{Connection, TransactionBehavior, params};
use syte_common::{
    ActionOutcome, EventKey, ManualAction, ManualReceipt, ManualTarget, MessageText, User, UserId,
    WallTime,
};

use crate::alerts::alert_seq;
use crate::sql::u64_to_sql;
use crate::{AuditedAction, Error, ExePath, Result, Store, audit};

/// A manual response audit entry. Never send the target or operator to clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualLog {
    /// The reviewed alert.
    pub alert: EventKey,
    /// The operator's request.
    pub action: ManualAction,
    /// Identity from the control socket.
    pub by: User,
    /// Time of the request.
    pub at: WallTime,
    /// Exact reviewed target; absent on an early refusal or failure.
    pub target: Option<ManualTarget>,
    /// Original effect audit sequence, only for recovery.
    pub receipt: Option<u64>,
    /// Preview only.
    pub dry_run: bool,
    /// `None` commits an intent before execution. Only `finish_manual` can record success.
    pub outcome: Option<ActionOutcome>,
}

const INSERT: &str = "INSERT INTO action_audit (at_ns, action, alert_boot_id, alert_event_id, \
     actor_kind, actor_user, target, outcome, dry_run, detail) \
     VALUES (?1, ?2, ?3, ?4, 'operator', ?5, ?6, ?7, ?8, ?9)";

// First eight columns as in audit::record. Bound every private value before
// decoding. Even a fully escaped 4095-byte path fits within 32 KiB.
const LOOKUP: &str = "SELECT seq, at_ns, action, \
     CASE WHEN octet_length(alert_boot_id) = 16 THEN alert_boot_id END, alert_event_id, \
     CASE WHEN octet_length(actor_kind) <= 8 THEN actor_kind END, \
     CASE WHEN octet_length(outcome) <= 9 THEN outcome END, dry_run, \
     CASE WHEN octet_length(actor_user) <= 2048 THEN actor_user END, \
     CASE WHEN target IS NULL THEN 'null' WHEN octet_length(target) <= 32768 THEN target END, \
     CASE WHEN octet_length(detail) <= 4096 THEN detail END, actor_rule IS NULL \
     FROM action_audit WHERE seq = ?1 AND octet_length(action) <= 32 AND action GLOB 'manual.*'";

const RETIRED: &str = r#""retired""#;

// The network executor's exact indeterminate-commit result, not a substring.
pub(super) const NFT_UNKNOWN: &str = "nft transaction unsuccessful or result unknown";

fn invalid() -> Error {
    Error::Malformed("action_audit.manual")
}

fn recovery(action: ManualAction) -> Option<ManualAction> {
    use ManualAction::*;
    match action {
        Suspend | SuspendTree => Some(Resume),
        Quarantine => Some(Restore),
        BlockIp => Some(Unblock),
        _ => None,
    }
}

fn valid_target(action: ManualAction, target: &ManualTarget) -> bool {
    use ManualAction::*;
    match target {
        ManualTarget::Processes { boot, members } => {
            let items = members.items();
            let count_ok = match action {
                Kill | Suspend => items.len() == 1,
                KillTree | SuspendTree | Resume => !items.is_empty(),
                _ => false,
            };
            count_ok
                && !members.is_truncated()
                && boot.as_bytes() != &[0; 16]
                && items.iter().enumerate().all(|(i, p)| {
                    p.key.pid() > 1
                        && i32::try_from(p.key.pid()).is_ok()
                        && p.key.start_ns() != 0
                        && p.exe_id.object() != 0
                        && !items[..i].iter().any(|q| q.key.pid() == p.key.pid())
                })
        }
        ManualTarget::File { path, id, mode, .. } => {
            matches!(action, Quarantine | Restore)
                && ExePath::new(path).is_some()
                && path.as_bytes()[1..]
                    .split(|&b| b == b'/')
                    .all(|s| !s.is_empty() && s != b"." && s != b"..")
                && id.object() != 0
                && mode & !0o107_777 == 0
        }
        ManualTarget::Address { ip } => {
            matches!(action, BlockIp | Unblock)
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_loopback()
        }
    }
}

impl ManualLog {
    fn valid(&self) -> bool {
        let mode = match self.outcome {
            None | Some(ActionOutcome::Done) => !self.dry_run,
            Some(ActionOutcome::Simulated) => self.dry_run,
            Some(ActionOutcome::Refused { .. } | ActionOutcome::Failed { .. }) => true,
        };
        mode && self.by.id.is_some_and(UserId::is_superuser)
            && self.action.is_recovery() == self.receipt.is_some()
            && self
                .receipt
                .is_none_or(|n| n > 0 && (self.target.is_none() || i64::try_from(n).is_ok()))
            && match &self.target {
                Some(target) => valid_target(self.action, target),
                None => matches!(
                    self.outcome,
                    Some(ActionOutcome::Refused { .. } | ActionOutcome::Failed { .. })
                ),
            }
    }

    fn reversible(&self) -> bool {
        if self.dry_run || self.target.is_none() {
            return false;
        }
        match &self.outcome {
            Some(ActionOutcome::Done) => recovery(self.action).is_some(),
            // A stopped task alone cannot prove who stopped it. Vault metadata
            // and nft entries, in contrast, carry the exact original sequence.
            None => matches!(
                self.action,
                ManualAction::Quarantine | ManualAction::BlockIp
            ),
            Some(ActionOutcome::Failed { reason }) => {
                self.action == ManualAction::BlockIp && reason == &MessageText::from(NFT_UNKNOWN)
            }
            _ => false,
        }
    }

    fn label(&self) -> &'static str {
        self.outcome
            .as_ref()
            .map_or("pending", ActionOutcome::as_str)
    }

    fn detail(&self, claim: Option<u64>) -> Result<String> {
        serde_json::to_string(&(self.receipt, &self.outcome, claim)).map_err(|_| Error::Encode)
    }
}

struct Stored {
    log: ManualLog,
    // The exact pending recovery that owns this receipt, not a preview.
    claim: Option<u64>,
    retired: bool,
}

pub(super) fn operator(row: &rusqlite::Row<'_>) -> Result<User> {
    let json = row.get_ref(8)?.as_str().map_err(|_| invalid())?;
    let user: User = serde_json::from_str(json).map_err(|_| invalid())?;
    if !user.id.is_some_and(UserId::is_superuser)
        || serde_json::to_string(&user).map_err(|_| invalid())? != json
    {
        return Err(invalid());
    }
    Ok(user)
}

fn lookup(conn: &Connection, seq: u64) -> Result<Option<Stored>> {
    let Ok(id) = i64::try_from(seq) else {
        return Ok(None);
    };
    let mut stmt = conn.prepare_cached(LOOKUP)?;
    let mut rows = stmt.query([id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let meta = audit::record(row)?;
    let AuditedAction::Manual { action, alert } = meta.action else {
        return Err(invalid());
    };
    let text = |i: usize| row.get_ref(i)?.as_str().map_err(|_| invalid());
    let subject = text(9)?;
    let detail = text(10)?;
    let retired = detail == RETIRED;
    let (receipt, outcome, claim): (Option<u64>, Option<ActionOutcome>, Option<u64>) = if retired {
        let outcome = match meta.outcome {
            "pending" => None,
            "done" => Some(ActionOutcome::Done),
            // The only failed original that can ever be retired.
            "failed" if action == ManualAction::BlockIp => Some(ActionOutcome::Failed {
                reason: MessageText::from(NFT_UNKNOWN),
            }),
            _ => return Err(invalid()),
        };
        (None, outcome, None)
    } else {
        serde_json::from_str(detail).map_err(|_| invalid())?
    };
    let log = ManualLog {
        alert,
        action,
        by: operator(row)?,
        at: meta.at,
        target: serde_json::from_str(subject).map_err(|_| invalid())?,
        receipt,
        dry_run: meta.dry_run,
        outcome,
    };
    // Exact round trips also reject ignored, duplicated and truncated fields.
    if !row.get::<_, bool>(11)?
        || !log.valid()
        || log.label() != meta.outcome
        || (retired || claim.is_some()) && !log.reversible()
        || claim.is_some_and(|n| n <= seq || i64::try_from(n).is_err())
        || receipt.is_some_and(|n| n >= seq) && log.target.is_some()
        || serde_json::to_string(&log.target).map_err(|_| invalid())? != subject
        || !retired && log.detail(claim)? != detail
    {
        return Err(invalid());
    }
    Ok(Some(Stored {
        log,
        claim,
        retired,
    }))
}

// Recheck in the same immediate transaction as the reservation or release.
fn original(
    conn: &Connection,
    seq: u64,
    request: &ManualLog,
    claim: Option<u64>,
) -> Result<ManualLog> {
    let row = lookup(conn, seq)?.ok_or_else(invalid)?;
    if row.retired
        || row.claim != claim
        || !row.log.reversible()
        || recovery(row.log.action) != Some(request.action)
        || row.log.alert != request.alert
        || row.log.target != request.target
    {
        return Err(invalid());
    }
    Ok(row.log)
}

fn set_detail(conn: &Connection, seq: u64, detail: &str) -> Result<()> {
    let seq = i64::try_from(seq).map_err(|_| invalid())?;
    if conn.execute(
        "UPDATE action_audit SET detail = ?1 WHERE seq = ?2",
        (detail, seq),
    )? != 1
    {
        return Err(invalid());
    }
    Ok(())
}

impl Store {
    /// Commits a preview, early refusal/failure, or a pending intent. Only a
    /// successful return for a pending intent permits proceeding to execution.
    pub fn record_manual(&mut self, log: &ManualLog) -> Result<u64> {
        // Early failures cannot create recovery authority. Only finish_manual
        // can attach the executor's indeterminate result to a real intent.
        if !log.valid()
            || matches!(log.outcome, Some(ActionOutcome::Done))
            || log.outcome.is_some() && log.reversible()
        {
            return Err(invalid());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !log.action.is_recovery() && log.target.is_some() && alert_seq(&tx, log.alert)?.is_none()
        {
            return Err(Error::NotFound(log.alert));
        }
        let target = log
            .target
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| Error::Encode)?;
        let user = serde_json::to_string(&log.by).map_err(|_| Error::Encode)?;
        let seq = tx.prepare_cached(INSERT)?.insert(params![
            u64_to_sql(log.at.as_unix_nanos()),
            format!("manual.{}", log.action.as_str()),
            &log.alert.boot_id.as_bytes()[..],
            u64_to_sql(log.alert.event_id.get()),
            user,
            target,
            log.label(),
            log.dry_run,
            log.detail(None)?,
        ])?;
        let seq = u64::try_from(seq).map_err(|_| invalid())?;
        if let Some(id) = log.receipt.filter(|_| log.target.is_some()) {
            let effect = original(&tx, id, log, None)?;
            if log.outcome.is_none() {
                set_detail(&tx, id, &effect.detail(Some(seq))?)?;
            }
        }
        tx.commit()?;
        Ok(seq)
    }

    /// Finalizes exactly one real intent. An identical retry is a no-op.
    /// A successful recovery retires its original in the same transaction.
    pub fn finish_manual(&mut self, seq: u64, outcome: &ActionOutcome) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut row = lookup(&tx, seq)?.ok_or_else(invalid)?;
        if row.log.dry_run || matches!(outcome, ActionOutcome::Simulated) {
            return Err(invalid());
        }
        if row.log.outcome.as_ref() == Some(outcome) {
            return Ok(());
        }
        if row.log.outcome.is_some() || row.retired || row.claim.is_some() {
            return Err(invalid());
        }
        if let Some(id) = row.log.receipt {
            let effect = original(&tx, id, &row.log, Some(seq))?;
            if matches!(outcome, ActionOutcome::Done) {
                set_detail(&tx, id, RETIRED)?;
            } else {
                set_detail(&tx, id, &effect.detail(None)?)?;
            }
        }
        row.log.outcome = Some(outcome.clone());
        let seq = i64::try_from(seq).map_err(|_| invalid())?;
        if tx.execute(
            "UPDATE action_audit SET outcome = ?1, detail = ?2 \
             WHERE seq = ?3 AND outcome = 'pending' AND dry_run = 0",
            (outcome.as_str(), row.log.detail(None)?, seq),
        )? != 1
        {
            return Err(invalid());
        }
        tx.commit()?;
        Ok(())
    }

    /// Resume requires a completed suspension. A pending quarantine or block,
    /// or an indeterminate nft commit, requires independent proof from the
    /// vault or live nft entry. Never replay an intent.
    pub fn manual_receipt(&self, seq: u64) -> Result<Option<ManualReceipt>> {
        let Some(row) = lookup(&self.conn, seq)? else {
            return Ok(None);
        };
        if row.retired || row.claim.is_some() || !row.log.reversible() {
            return Ok(None);
        }
        Ok(Some(ManualReceipt {
            seq,
            alert: row.log.alert,
            action: row.log.action,
            target: row.log.target.ok_or_else(invalid)?,
        }))
    }
}
