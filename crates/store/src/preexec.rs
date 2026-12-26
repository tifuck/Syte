//! Private pre-execution audit. A permission request precedes any exec event.

use rusqlite::{TransactionBehavior, params};
use serde_json::{Value, json};
use syte_common::{FileId, NameText, PathText, ProcessKey, Sha256, WallTime};

use crate::sql::{u64_from_sql, u64_to_sql};
use crate::{Error, ExePath, Result, Store};

/// Private evidence for one proposed denial, not an alert or a recovery receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecIntent {
    /// Time of the request.
    pub at: WallTime,
    /// Process attempting the exec.
    pub process: ProcessKey,
    /// Identity from the permission event's descriptor.
    pub file_id: FileId,
    /// Complete observed path, never reopened by the store.
    pub path: PathText,
    /// SHA-256 matched against the selected list.
    pub digest: Sha256,
    /// Operator-selected local IOC list id, without `ioc:`.
    pub list: NameText,
}

const INSERT: &str = "INSERT INTO action_audit (at_ns, action, actor_kind, actor_rule, \
     target, outcome, dry_run) VALUES (?1, 'block_exec', 'rule', ?2, ?3, 'pending', 0)";

// A fully escaped 4095-byte path plus the fixed fields fits within 32 KiB.
const LOOKUP: &str = "SELECT at_ns, actor_rule, target, outcome FROM action_audit \
     WHERE seq = ?1 AND action = 'block_exec' AND actor_kind = 'rule' AND dry_run = 0 \
     AND alert_boot_id IS NULL AND alert_event_id IS NULL AND actor_user IS NULL \
     AND detail IS NULL AND octet_length(actor_rule) <= 52 AND octet_length(target) <= 32768 \
     AND outcome IN ('pending', 'done', 'failed')";

fn invalid() -> Error {
    Error::Malformed("action_audit.block_exec")
}

// Same local id grammar as engine::ioc::parse, without a dependency on the engine.
pub(super) fn valid_list(id: &[u8]) -> bool {
    id.len() <= 48
        && id.starts_with(b"local-")
        && !id.ends_with(b"-")
        && id
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl ExecIntent {
    fn encode(&self) -> Result<(Vec<u8>, String)> {
        let path = ExePath::new(&self.path).ok_or_else(invalid)?.as_bytes();
        if self.process.pid() <= 1
            || i32::try_from(self.process.pid()).is_err()
            || self.process.start_ns() == 0
            || self.file_id.volume() == 0
            || self.file_id.object() == 0
            || u64::try_from(self.file_id.object()).is_err()
            || self.digest.as_bytes() == &[0; 32]
            || self.list.is_truncated()
            || !valid_list(self.list.as_bytes())
            || path.ends_with(b" (deleted)")
            || path.starts_with(b"/memfd:")
            || path.iter().any(u8::is_ascii_control)
            || path[1..]
                .split(|&b| b == b'/')
                .any(|s| s.is_empty() || s.len() > 255 || s == b"." || s == b"..")
        {
            return Err(invalid());
        }
        let mut target = json!({
            "process": self.process,
            "file_id": self.file_id,
            "path": self.path,
            "digest": self.digest,
            "list": self.list,
        });
        target.sort_all_objects();
        let target = serde_json::to_string(&target).map_err(|_| Error::Encode)?;
        Ok((format!("ioc:{}", self.list).into_bytes(), target))
    }
}

impl Store {
    /// Commits a pending intent on the store owner, never the permission responder.
    /// The caller must verify the live descriptor, list selection and policy first.
    pub fn begin_preexec(&mut self, intent: &ExecIntent) -> Result<u64> {
        let (rule, target) = intent.encode()?;
        let tx = self.conn.transaction()?;
        let seq = tx.prepare_cached(INSERT)?.insert(params![
            u64_to_sql(intent.at.as_unix_nanos()),
            rule,
            target,
        ])?;
        let seq = u64::try_from(seq).map_err(|_| invalid())?;
        tx.commit()?;
        Ok(seq)
    }

    /// Record confirmed denial (`true`) or confirmed non-denial (`false`).
    /// Leave uncertain results pending. Only an identical retry is safe.
    pub fn finish_preexec(&mut self, seq: u64, denied: bool) -> Result<()> {
        let seq = i64::try_from(seq).map_err(|_| invalid())?;
        if seq <= 0 {
            return Err(invalid());
        }
        let outcome = if denied { "done" } else { "failed" };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (at, rule, target, current): (i64, Vec<u8>, String, String) = tx
            .prepare_cached(LOOKUP)?
            .query_row([seq], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        // An exact round trip rejects duplicate, unknown and truncated fields.
        let value: Value = serde_json::from_str(&target).map_err(|_| invalid())?;
        let intent = ExecIntent {
            at: WallTime::from_unix_nanos(u64_from_sql(at)),
            process: serde_json::from_value(value["process"].clone()).map_err(|_| invalid())?,
            file_id: serde_json::from_value(value["file_id"].clone()).map_err(|_| invalid())?,
            path: serde_json::from_value(value["path"].clone()).map_err(|_| invalid())?,
            digest: serde_json::from_value(value["digest"].clone()).map_err(|_| invalid())?,
            list: serde_json::from_value(value["list"].clone()).map_err(|_| invalid())?,
        };
        if intent.encode()? != (rule, target) {
            return Err(invalid());
        }
        if current == outcome {
            return Ok(());
        }
        if tx.execute(
            "UPDATE action_audit SET outcome = ?1 WHERE seq = ?2 AND outcome = 'pending'",
            (outcome, seq),
        )? != 1
        {
            return Err(invalid());
        }
        tx.commit()?;
        Ok(())
    }
}
