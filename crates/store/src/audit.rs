//! Read-only history across all actions, including those without an alert.

use antimalware_common::{ActionKind, BootId, EventId, EventKey, WallTime};
use rusqlite::Row;
use serde_json::Value;

use crate::sql::u64_from_sql;
use crate::{ALLOWLIST_SCOPES, AllowlistId, Error, Result, Store};

/// Most records one [`Store::list_action_audit`] call returns.
pub const ACTION_AUDIT_PAGE_MAX: usize = 64;

/// Public metadata from an allowlist target, even after removal or expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditAllowlist {
    /// The entry's store id.
    pub id: AllowlistId,
    /// One of [`ALLOWLIST_SCOPES`], not the value or rule.
    pub scope: &'static str,
}

/// An action with only its non-sensitive subject metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditedAction {
    /// `alert.acknowledge`.
    Acknowledge(EventKey),
    /// `alert.reopen`.
    Reopen(EventKey),
    /// `allowlist.add`.
    AllowlistAdd(AuditAllowlist),
    /// `allowlist.remove`.
    AllowlistRemove(AuditAllowlist),
    /// `allowlist.expire`.
    AllowlistExpire(AuditAllowlist),
    /// A response named by the common crate. Its raw target stays private.
    Response {
        /// The recorded action.
        kind: ActionKind,
        /// The alert that caused it, if any.
        alert: Option<EventKey>,
    },
}

/// One action in store order. No names, free text or JSON from the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionAuditRecord {
    /// Stable position in the audit, never reused. Not an alert change cursor.
    pub seq: u64,
    /// Wall clock time, not necessarily increasing.
    pub at: WallTime,
    /// What happened and to which subject.
    pub action: AuditedAction,
    /// `agent`, `operator` or `rule`.
    pub actor_kind: &'static str,
    /// `ok`, `done`, `simulated`, `refused` or `failed`.
    pub outcome: &'static str,
    /// Whether the action was requested as a simulation.
    pub dry_run: bool,
}

// Bound variable-width columns before SQLite materializes them. A full
// allowlist entry fits in 128 KiB even with six-byte JSON escapes per byte.
// Count top-level keys before serde_json collapses duplicates. CASE guards
// json_each on hostile input and only passes it bounded allowlist targets.
const LIST: &str = "SELECT page.*, CASE WHEN json_valid(subject) THEN \
     (SELECT count(*) FROM json_each(subject)) END FROM (\
     SELECT seq, at_ns, CASE WHEN octet_length(action) <= 32 THEN action END, \
     alert_boot_id, alert_event_id, CASE WHEN octet_length(actor_kind) <= 8 THEN actor_kind END, \
     CASE WHEN octet_length(outcome) <= 9 THEN outcome END, dry_run, \
     CASE WHEN octet_length(action) > 32 THEN NULL \
          WHEN action IN ('allowlist.add', 'allowlist.remove', 'allowlist.expire') \
          AND octet_length(target) <= 131072 THEN target END AS subject \
     FROM action_audit WHERE seq <= ?1) AS page ORDER BY seq DESC LIMIT ?2";

fn allowlist(row: &Row<'_>) -> Result<AuditAllowlist> {
    let bad = || Error::Malformed("action_audit.target");
    let json = row.get_ref(8)?.as_str().map_err(|_| bad())?;
    let keys = row.get_ref(9)?.as_i64().map_err(|_| bad())?;
    let target: Value = serde_json::from_str(json).map_err(|_| bad())?;
    if i64::try_from(target.as_object().ok_or_else(bad)?.len()) != Ok(keys) {
        return Err(bad());
    }
    let raw_id = target["id"].as_str().ok_or_else(bad)?;
    let id = raw_id
        .parse::<u64>()
        .ok()
        .filter(|&id| id > 0 && i64::try_from(id).is_ok() && id.to_string() == raw_id)
        .ok_or_else(bad)?;
    let scope = ALLOWLIST_SCOPES
        .into_iter()
        .find(|&name| target["scope"].as_str() == Some(name))
        .ok_or_else(bad)?;
    Ok(AuditAllowlist {
        id: AllowlistId::new(id),
        scope,
    })
}

fn record(row: &Row<'_>) -> Result<ActionAuditRecord> {
    let seq = u64::try_from(row.get::<_, i64>(0)?)
        .ok()
        .filter(|&seq| seq > 0)
        .ok_or(Error::Malformed("action_audit.seq"))?;
    let boot: Option<Vec<u8>> = row.get(3)?;
    let event: Option<i64> = row.get(4)?;
    let alert = match (boot, event) {
        (None, None) => None,
        (Some(boot), Some(id)) => Some(EventKey {
            boot_id: BootId::from_bytes(
                boot.try_into()
                    .map_err(|_| Error::Malformed("action_audit.alert_boot_id"))?,
            ),
            event_id: EventId::new(u64_from_sql(id)),
        }),
        _ => return Err(Error::Malformed("action_audit.alert_event_id")),
    };
    let actor_kind = match row.get_ref(5)?.as_str() {
        Ok("operator") => "operator",
        Ok("agent") => "agent",
        Ok("rule") => "rule",
        _ => return Err(Error::Malformed("action_audit.actor_kind")),
    };
    let name = row
        .get_ref(2)?
        .as_str()
        .map_err(|_| Error::Malformed("action_audit.action"))?;
    let action = match (name, alert, actor_kind) {
        ("alert.acknowledge", Some(key), "operator") => AuditedAction::Acknowledge(key),
        ("alert.reopen", Some(key), "agent") => AuditedAction::Reopen(key),
        ("allowlist.add", None, "operator") => AuditedAction::AllowlistAdd(allowlist(row)?),
        ("allowlist.remove", None, "operator") => AuditedAction::AllowlistRemove(allowlist(row)?),
        ("allowlist.expire", None, "agent") => AuditedAction::AllowlistExpire(allowlist(row)?),
        _ => AuditedAction::Response {
            kind: ActionKind::from_name(name)
                .map_err(|_| Error::Malformed("action_audit.action"))?,
            alert,
        },
    };
    let dry_run = match row.get::<_, i64>(7)? {
        0 => false,
        1 => true,
        _ => return Err(Error::Malformed("action_audit.dry_run")),
    };
    // A guard can refuse even a dry run; a failed action was attempted.
    let response = matches!(action, AuditedAction::Response { .. });
    let outcome = match (response, row.get_ref(6)?.as_str(), dry_run) {
        (false, Ok("ok"), false) => "ok",
        (true, Ok("done"), false) => "done",
        (true, Ok("simulated"), true) => "simulated",
        (true, Ok("refused"), _) => "refused",
        (true, Ok("failed"), false) => "failed",
        _ => return Err(Error::Malformed("action_audit.outcome")),
    };
    Ok(ActionAuditRecord {
        seq,
        at: WallTime::from_unix_nanos(u64_from_sql(row.get(1)?)),
        action,
        actor_kind,
        outcome,
        dry_run,
    })
}

impl Store {
    /// Reads at most `limit` records (capped at [`ACTION_AUDIT_PAGE_MAX`]),
    /// newest first by audit sequence. Start with `None`, then pass the last
    /// returned `seq` as `before` to read strictly older rows. New writes do
    /// not shift subsequent pages. Malformed metadata fails the whole page.
    pub fn list_action_audit(
        &self,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<ActionAuditRecord>> {
        let last = before.unwrap_or(u64::MAX).saturating_sub(1);
        let last = i64::try_from(last).unwrap_or(i64::MAX);
        let limit = i64::try_from(limit.min(ACTION_AUDIT_PAGE_MAX)).map_err(|_| Error::Encode)?;
        let mut stmt = self.conn.prepare_cached(LIST)?;
        let mut rows = stmt.query([last, limit])?;
        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            records.push(record(row)?);
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use antimalware_common::{
        Alert, Category, Confidence, Event, EventPayload, Evidence, HostId, List, MonoTime,
        NameText, Severity, TitleText, User,
    };
    use rusqlite::Connection;

    use super::*;
    use crate::{NewAllowlistEntry, migrate};

    fn fixture() -> Store {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate::migrate(&mut conn, migrate::MIGRATIONS).unwrap();
        Store { conn }
    }

    #[test]
    fn stored_changes_keep_only_subject_metadata() {
        let mut store = fixture();
        let at = WallTime::from_unix_nanos;
        let operator = User {
            id: None,
            name: Some(NameText::from("private name")),
        };
        let event = Event {
            event_id: EventId::new(u64::MAX),
            boot_id: BootId::from_bytes([7; 16]),
            host_id: HostId::from_bytes([8; 16]),
            ts_mono_ns: MonoTime::from_nanos(1),
            ts_wall: at(1),
            proc: None,
            payload: EventPayload::AlertRaise(Alert {
                rule_id: NameText::from("private rule"),
                title: TitleText::from("private title"),
                category: Category::Behavior,
                severity: Severity::High,
                confidence: Confidence::Medium,
                attack: List::new(),
                count: NonZeroU32::MIN,
                evidence: Evidence::default(),
            }),
        };
        store.store_alert(&event, &[]).unwrap();
        store
            .acknowledge_alert(event.key(), &operator, at(u64::MAX))
            .unwrap();
        store
            .update_alert(event.key(), NonZeroU32::new(2).unwrap(), at(2))
            .unwrap()
            .unwrap();
        let entry = NewAllowlistEntry {
            scope: "path",
            value: b"/private/value",
            rule: Some(b"private rule"),
            expires: Some(at(5)),
            reason: "private reason",
        };
        let first = store.add_allowlist_entry(&entry, &operator, at(3)).unwrap();
        store
            .remove_allowlist_entry(first, &operator, at(4))
            .unwrap();
        let second = store.add_allowlist_entry(&entry, &operator, at(4)).unwrap();
        store.expire_allowlist_entries(at(5)).unwrap();

        let records = store.list_action_audit(None, 10).unwrap();
        let subject = |id| AuditAllowlist { id, scope: "path" };
        assert_eq!(
            records.iter().map(|r| r.action).collect::<Vec<_>>(),
            [
                AuditedAction::AllowlistExpire(subject(second)),
                AuditedAction::AllowlistAdd(subject(second)),
                AuditedAction::AllowlistRemove(subject(first)),
                AuditedAction::AllowlistAdd(subject(first)),
                AuditedAction::Reopen(event.key()),
                AuditedAction::Acknowledge(event.key()),
            ]
        );
        assert_eq!(records[5].at, at(u64::MAX));
        assert_eq!(records[5].actor_kind, "operator");
        assert_eq!(records[0].actor_kind, "agent");
        assert!(records.iter().all(|r| r.outcome == "ok" && !r.dry_run));
        assert!(!format!("{records:?}").contains("private"));
    }

    const RESPONSE: &str = "INSERT INTO action_audit (at_ns, action, actor_kind, actor_rule, \
         target, outcome, dry_run, detail) VALUES (0, 'block_ip', 'rule', X'FF', \
         'private target', 'simulated', 1, 'private detail')";

    #[test]
    fn pages_are_capped_and_stable_across_appends() {
        let store = fixture();
        assert!(store.list_action_audit(None, 1).unwrap().is_empty());
        for _ in 0..=ACTION_AUDIT_PAGE_MAX {
            store.conn.execute(RESPONSE, []).unwrap();
        }
        let page = store.list_action_audit(Some(u64::MAX), usize::MAX).unwrap();
        assert_eq!(page.len(), ACTION_AUDIT_PAGE_MAX);
        assert!(page.windows(2).all(|pair| pair[0].seq > pair[1].seq));
        assert_eq!(
            page[0].action,
            AuditedAction::Response {
                kind: ActionKind::BlockIp,
                alert: None,
            }
        );
        assert_eq!(page[0].actor_kind, "rule");
        assert_eq!(page[0].outcome, "simulated");
        assert!(page[0].dry_run);
        assert!(!format!("{page:?}").contains("private"));
        store.conn.execute(RESPONSE, []).unwrap();
        let before = page.last().unwrap().seq;
        let rest = store.list_action_audit(Some(before), 2).unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].seq, 1);
        assert!(store.list_action_audit(Some(1), 1).unwrap().is_empty());
        assert!(store.list_action_audit(Some(0), 1).unwrap().is_empty());
        assert!(store.list_action_audit(None, 0).unwrap().is_empty());
    }

    #[test]
    fn response_outcomes_match_the_requested_mode() {
        let store = fixture();
        store.conn.execute(RESPONSE, []).unwrap();
        for (outcome, dry_run, valid) in [
            ("ok", false, false),
            ("ok", true, false),
            ("done", false, true),
            ("done", true, false),
            ("simulated", false, false),
            ("simulated", true, true),
            ("refused", false, true),
            ("refused", true, true),
            ("failed", false, true),
            ("failed", true, false),
        ] {
            store
                .conn
                .execute(
                    "UPDATE action_audit SET outcome = ?1, dry_run = ?2",
                    (outcome, dry_run),
                )
                .unwrap();
            let page = store.list_action_audit(None, 1);
            if valid {
                let row = page.unwrap()[0];
                assert_eq!((row.outcome, row.dry_run), (outcome, dry_run));
            } else {
                assert!(matches!(
                    page,
                    Err(Error::Malformed("action_audit.outcome"))
                ));
            }
        }
    }

    #[test]
    fn administrative_actions_require_a_real_success() {
        let store = fixture();
        store.conn.execute(RESPONSE, []).unwrap();
        for change in [
            "UPDATE action_audit SET actor_kind = 'operator', action = 'alert.acknowledge', \
             alert_boot_id = zeroblob(16), alert_event_id = 1",
            "UPDATE action_audit SET outcome = 'ok'",
            "UPDATE action_audit SET outcome = 'done', dry_run = 0",
            "UPDATE action_audit SET action = 'allowlist.add', alert_boot_id = NULL, \
             alert_event_id = NULL, target = json_object('id','1','scope','path')",
            "UPDATE action_audit SET outcome = 'ok', dry_run = 1",
        ] {
            store.conn.execute(change, []).unwrap();
            let err = store.list_action_audit(None, 1).unwrap_err();
            assert!(matches!(err, Error::Malformed("action_audit.outcome")));
            assert!(!format!("{err:?}").contains("private"));
        }
    }

    #[test]
    fn wrong_actor_or_subject_rejects_the_whole_page() {
        let store = fixture();
        store.conn.execute(RESPONSE, []).unwrap();
        store.conn.execute(RESPONSE, []).unwrap();
        for (name, actor, has_alert) in [
            ("alert.acknowledge", "agent", true),
            ("alert.reopen", "operator", true),
            ("alert.reopen", "agent", false),
            ("allowlist.add", "rule", false),
            ("allowlist.remove", "operator", true),
            ("allowlist.expire", "operator", false),
        ] {
            store
                .conn
                .execute(
                    "UPDATE action_audit SET action = ?1, actor_kind = ?2, \
                     alert_boot_id = CASE WHEN ?3 THEN zeroblob(16) END, \
                     alert_event_id = CASE WHEN ?3 THEN 1 END, outcome = 'ok', dry_run = 0, \
                     target = json_object('id','1','scope','path') WHERE seq = 1",
                    (name, actor, has_alert),
                )
                .unwrap();
            assert_eq!(store.list_action_audit(None, 1).unwrap()[0].seq, 2);
            assert!(matches!(
                store.list_action_audit(None, 2),
                Err(Error::Malformed("action_audit.action"))
            ));
        }
    }

    #[test]
    fn allowlist_subject_requires_unique_keys_and_a_canonical_id() {
        let store = fixture();
        store.conn.execute(RESPONSE, []).unwrap();
        for target in [
            r#"{"id":"1","id":"2","scope":"path"}"#,
            r#"{"id":"1","scope":"private","scope":"path"}"#,
            r#"{"id":"1","\u0069d":"1","scope":"path"}"#,
            r#"{"id":"1","scope":"path","\u0073cope":"path"}"#,
            r#"{"id":"1","scope":"path","reason":"a","reason":"b"}"#,
            r#"{"id":"+1","scope":"path"}"#,
            r#"{"id":"01","scope":"path"}"#,
            r#"{"id":"9223372036854775808","scope":"path"}"#,
            r#"{"id":1,"scope":"path"}"#,
            r#"{"id":"1","scope":"path","private":}"#,
        ] {
            store
                .conn
                .execute(
                    "UPDATE action_audit SET action = 'allowlist.add', actor_kind = 'operator', \
                     outcome = 'ok', dry_run = 0, target = ?1",
                    [target],
                )
                .unwrap();
            let err = store.list_action_audit(None, 1).unwrap_err();
            assert!(matches!(err, Error::Malformed("action_audit.target")));
            assert!(!format!("{err:?}").contains("private"));
        }
    }

    #[test]
    fn malformed_metadata_fails_without_echoing_values() {
        let store = fixture();
        store.conn.execute(RESPONSE, []).unwrap();
        for change in [
            "UPDATE action_audit SET actor_kind = 'private'",
            "UPDATE action_audit SET actor_kind = 'operator', outcome = 'private'",
            "UPDATE action_audit SET outcome = 'ok', dry_run = 0, action = 'private'",
            "UPDATE action_audit SET action = 'alert.acknowledge'",
            "UPDATE action_audit SET action = 'allowlist.add'",
            r#"UPDATE action_audit SET target = '{"id":"0","scope":"path"}'"#,
            r#"UPDATE action_audit SET target = '{"id":"1","scope":"private"}'"#,
            "UPDATE action_audit SET target = json_object('id','1','scope','path', \
             'value',hex(zeroblob(65536)))",
        ] {
            store.conn.execute(change, []).unwrap();
            let err = store.list_action_audit(None, 1).unwrap_err();
            assert!(matches!(err, Error::Malformed(_)), "{err}");
            assert!(!format!("{err:?}").contains("private"));
        }
    }

    #[test]
    fn pages_seek_by_primary_key_without_sorting() {
        let store = fixture();
        let mut stmt = store
            .conn
            .prepare(&format!("EXPLAIN QUERY PLAN {LIST}"))
            .unwrap();
        let plan: Vec<String> = stmt
            .query_map([100, 10], |row| row.get(3))
            .unwrap()
            .map(|detail| detail.unwrap())
            .collect();
        assert!(
            plan.iter()
                .any(|s| s.contains("SEARCH action_audit USING INTEGER PRIMARY KEY")),
            "{plan:?}"
        );
        assert!(!plan.iter().any(|s| s.contains("TEMP B-TREE")), "{plan:?}");
    }
}
