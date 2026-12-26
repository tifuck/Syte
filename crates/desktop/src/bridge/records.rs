//! Only the two public record projections may reach the renderer.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use syte_common::{
    ActionKind, BootId, EventKey, Ident, List, ManualAction, MessageText, NameText, Text, User,
    WallTime,
};

use super::{PROTOCOL, Result};

pub(super) fn key(value: &str) -> Option<i64> {
    value
        .parse::<i64>()
        .ok()
        .filter(|&n| n > 0 && n.to_string() == value)
}

// Check the original line for duplicate fields and require an exact round trip.
// Never pass through private fields, normalized ids or silently clipped Text.
fn public_body<T: serde::de::DeserializeOwned + Serialize>(line: &str, row: &Value) -> Result<T> {
    let body: T = serde_json::from_str(line).map_err(|_| PROTOCOL)?;
    if serde_json::to_value(&body).map_err(|_| PROTOCOL)? != *row {
        return Err(PROTOCOL);
    }
    Ok(body)
}

fn page<'a>(
    before: Option<&str>,
    keys: impl Iterator<Item = &'a str>,
    next: Option<&str>,
) -> Result<()> {
    let mut upper = before.and_then(key);
    let mut last = None;
    for value in keys {
        let id = key(value).ok_or(PROTOCOL)?;
        if upper.is_some_and(|prev| id >= prev) {
            return Err(PROTOCOL);
        }
        upper = Some(id);
        last = Some(value);
    }
    if next.is_some() && (next != last || next == Some("1")) {
        return Err(PROTOCOL);
    }
    Ok(())
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Scope {
    Path,
    Hash,
    Lineage,
    User,
    Rule,
}

#[derive(Deserialize, Serialize)]
struct Subject {
    id: String,
    scope: Scope,
}

#[derive(Deserialize, Serialize)]
struct Action {
    seq: String,
    at: WallTime,
    action: Ident,
    actor: Ident,
    outcome: Ident,
    dry_run: bool,
    alert: Option<EventKey>,
    allowlist: Option<Subject>,
}

impl Action {
    fn valid(&self) -> bool {
        let actor = self.actor.as_str();
        let outcome = self.outcome.as_str();
        if let Some(name) = self.action.as_str().strip_prefix("manual.") {
            return actor == "operator"
                && self.alert.is_some()
                && self.allowlist.is_none()
                && ManualAction::from_name(name).is_ok()
                && matches!(
                    (outcome, self.dry_run),
                    ("pending" | "done", false) | ("simulated", true) | ("failed" | "refused", _)
                );
        }
        let administrative = !self.dry_run && outcome == "ok";
        match (self.action.as_str(), actor) {
            ("alert.acknowledge", "operator") | ("alert.reopen", "agent") => {
                administrative && self.alert.is_some() && self.allowlist.is_none()
            }
            ("allowlist.add" | "allowlist.remove", "operator") | ("allowlist.expire", "agent") => {
                administrative
                    && self.alert.is_none()
                    && self
                        .allowlist
                        .as_ref()
                        .is_some_and(|s| key(&s.id).is_some())
            }
            ("block_exec", "rule") if outcome == "pending" => {
                !self.dry_run && self.alert.is_none() && self.allowlist.is_none()
            }
            (name, "agent" | "operator" | "rule") => {
                ActionKind::from_name(name).is_ok()
                    && self.allowlist.is_none()
                    && matches!(
                        (outcome, self.dry_run),
                        ("done" | "failed", false) | ("simulated", true) | ("refused", _)
                    )
            }
            _ => false,
        }
    }
}

#[derive(Deserialize, Serialize)]
struct ActionsPage {
    boot_id: BootId,
    next_before: Option<String>,
    actions: List<Action, 32>,
}

pub(super) fn actions(line: &str, row: &Value, before: Option<&str>) -> Result<()> {
    let body: ActionsPage = public_body(line, row)?;
    if body.actions.is_truncated() || !body.actions.items().iter().all(Action::valid) {
        return Err(PROTOCOL);
    }
    page(
        before,
        body.actions.items().iter().map(|r| r.seq.as_str()),
        body.next_before.as_deref(),
    )
}

#[derive(Deserialize, Serialize)]
struct Entry {
    id: String,
    scope: Scope,
    value: Text<16_387>,
    rule: Option<NameText>,
    expires: Option<WallTime>,
    added: WallTime,
    added_by: User,
    reason: MessageText,
}

#[derive(Deserialize, Serialize)]
struct AllowlistPage {
    boot_id: BootId,
    next_before: Option<String>,
    entries: List<Entry, 8>,
}

pub(super) fn allowlist(line: &str, row: &Value, before: Option<&str>) -> Result<()> {
    let body: AllowlistPage = public_body(line, row)?;
    if body.entries.is_truncated()
        || body.entries.items().iter().any(|r| {
            r.value.is_empty()
                || r.reason.is_empty()
                || r.rule
                    .as_ref()
                    .is_some_and(|rule| rule.is_empty() || r.scope == Scope::Rule)
        })
    {
        return Err(PROTOCOL);
    }
    page(
        before,
        body.entries.items().iter().map(|r| r.id.as_str()),
        body.next_before.as_deref(),
    )
}
