//! One dedicated table. Check its entire schema, not just the table name,
//! on every use. Never flush, replace, or delete a table, chain, rule or set.

use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Instant;

use serde_json::{Value, json};
use syte_common::{ActionOutcome, EventKey, ProcessKey, RespondParams};

use super::{guard, runner};
use crate::{failed, refused};

const NAME: &str = "syte_manual";
const TABLE: &str = "inet syte_manual";
const TTL: u64 = 600;
const LIMIT: usize = 32;
const SETS: [(&str, &str, &str); 2] = [
    ("blocked4", "ipv4_addr", "ip"),
    ("blocked6", "ipv6_addr", "ip6"),
];
const RULES: [(&str, &str); 4] = [
    ("input", "saddr"),
    ("output", "daddr"),
    ("forward", "saddr"),
    ("forward", "daddr"),
];

fn set_name(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "blocked4" } else { "blocked6" }
}

// The installation marker is not a secret. Like all firewall state, this
// assumes a trusted host administrator and no concurrent external writer
// to Syte's private table. Other tables are never part of the transaction.
fn owner(state_dir: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(state_dir).ok()?;
    (meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
        .then(|| format!("syte-v1-{}-{}", meta.dev(), meta.ino()))
}

fn tag(alert: EventKey, seq: u64) -> String {
    format!("syte:{alert}:{seq}")
}

// Construct the creation statements alongside their expected nft JSON.
fn schema(owner: &str) -> Vec<(String, Value)> {
    let mut objects = vec![(
        format!("create table {TABLE} {{ comment \"{owner}\"; }}"),
        json!({"table":{"family":"inet","name":NAME,"comment":owner}}),
    )];
    for (name, kind, _) in SETS {
        objects.push((
            format!("create set {TABLE} {name} {{ type {kind}; flags timeout; size {LIMIT}; }}"),
            json!({"set":{"family":"inet","table":NAME,"name":name,"type":kind,
                "flags":["timeout"],"size":LIMIT}}),
        ));
    }
    for hook in ["input", "output", "forward"] {
        objects.push((
            format!(
                "create chain {TABLE} {hook} {{ type filter hook {hook} priority 0; policy accept; }}"
            ),
            json!({"chain":{"family":"inet","table":NAME,"name":hook,"hook":hook,
                "type":"filter","prio":0,"policy":"accept"}}),
        ));
    }
    // Forwarded admin sessions are not in the host socket tables; also
    // protect sessions established between the socket check and commit.
    for (chain, field) in RULES {
        for (set, _, protocol) in SETS {
            objects.push((
                format!("add rule {TABLE} {chain} {protocol} {field} @{set} ct state new drop"),
                json!({"rule":{"family":"inet","table":NAME,"chain":chain,"expr":[
                    {"match":{"op":"in","left":{"payload":{"protocol":protocol,"field":field}},
                        "right":format!("@{set}")}},
                    {"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"new"}},
                    {"drop":null}
                ]}}),
            ));
        }
    }
    objects
}

fn transaction(new: Option<&str>, ip: IpAddr, alert: EventKey, seq: u64, undo: bool) -> String {
    let set = set_name(ip);
    if undo {
        return format!("delete element {TABLE} {set} {{ {ip} }}");
    }
    let mut commands = String::new();
    if let Some(owner) = new {
        for (statement, _) in schema(owner) {
            commands.push_str(&statement);
            commands.push_str("; ");
        }
    }
    let label = tag(alert, seq);
    commands.push_str(&format!(
        "create element {TABLE} {set} {{ {ip} timeout {TTL}s comment \"{label}\" }}"
    ));
    commands
}

fn entries(set: &mut Value, ip: IpAddr, receipt: Option<&str>) -> Option<()> {
    let set = set.as_object_mut()?;
    let name = set.get("name")?.as_str()?;
    let selected = name == set_name(ip);
    let ipv4 = name == "blocked4";
    let elements = set.remove("elem").unwrap_or_else(|| json!([]));
    let elements = elements.as_array()?;
    if elements.len() > LIMIT || (selected && receipt.is_none() && elements.len() == LIMIT) {
        return None;
    }
    let mut found = false;
    for element in elements {
        let e = element.get("elem")?;
        let addr: IpAddr = e.get("val")?.as_str()?.parse().ok()?;
        let label = e.get("comment")?.as_str()?;
        if addr.is_ipv4() != ipv4
            || !guard::public(addr)
            || !label.starts_with("syte:")
            || e.get("timeout")?.as_u64()? != TTL
            || !(1..=TTL).contains(&e.get("expires")?.as_u64()?)
        {
            return None;
        }
        if ip == addr {
            if found || receipt != Some(label) {
                return None;
            }
            found = true;
        }
    }
    (!selected || found == receipt.is_some()).then_some(())
}

fn owned(mut listing: Value, owner: &str, ip: IpAddr, receipt: Option<&str>) -> Option<()> {
    let mut expected = schema(owner);
    for item in listing.get_mut("nftables")?.as_array_mut()? {
        let object = item.as_object_mut()?;
        if object.len() != 1 {
            return None;
        }
        if object.contains_key("metainfo") {
            continue;
        }
        let (kind, body) = object.iter_mut().next()?;
        body.as_object_mut()?.remove("handle");
        if kind == "set" {
            entries(body, ip, receipt)?;
        }
        // Accept equality or membership for the named set and single NEW
        // state only. The complete expression tree must still match below.
        if kind == "rule" {
            for path in ["/expr/0/match/op", "/expr/1/match/op"] {
                let op = body.pointer_mut(path)?;
                if op.as_str()? == "==" {
                    *op = json!("in");
                }
            }
        }
        let index = expected.iter().position(|(_, value)| value == &*item)?;
        expected.swap_remove(index);
    }
    expected.is_empty().then_some(())
}

fn present(listing: Value) -> Option<bool> {
    let mut found = false;
    for item in listing.get("nftables")?.as_array()? {
        if item.get("metainfo").is_some() {
            continue;
        }
        let table = item.get("table")?;
        if table.get("family")?.as_str()? == "inet" && table.get("name")?.as_str()? == NAME {
            if found {
                return None;
            }
            found = true;
        }
    }
    Some(found)
}

fn actor_valid(
    undo: bool,
    actor: Option<ProcessKey>,
    live: impl FnOnce(ProcessKey) -> bool,
) -> bool {
    match (undo, actor) {
        (false, Some(key)) => live(key),
        (true, None) => true,
        _ => false,
    }
}

pub(super) fn check(
    params: &RespondParams,
    ip: IpAddr,
    operator: u32,
    state_dir: &Path,
    apply: Option<(u64, Option<ProcessKey>)>,
    deadline: Instant,
) -> Result<(), ActionOutcome> {
    let unavailable = || refused("nft_unavailable");
    if !guard::host_network(operator) || Instant::now() >= deadline {
        return Err(refused("network_namespace"));
    }
    let owner = owner(state_dir).ok_or_else(unavailable)?;
    let mut nft = runner::Nft::open(deadline).ok_or_else(unavailable)?;
    if params.receipt.is_none() && guard::safe(ip, operator, deadline, &mut nft).is_none() {
        return Err(refused("network_protected"));
    }
    let exists = present(nft.tables().ok_or_else(unavailable)?).ok_or_else(unavailable)?;
    if exists {
        let listing = nft.table().ok_or_else(unavailable)?;
        let receipt = params.receipt.map(|seq| tag(params.alert, seq));
        owned(listing, &owner, ip, receipt.as_deref()).ok_or_else(|| refused("nft_ownership"))?;
    } else if params.receipt.is_some() {
        return Err(refused("nft_receipt"));
    }
    if !guard::host_network(operator) || Instant::now() >= deadline {
        return Err(refused("network_namespace"));
    }
    if let Some((seq, actor)) = apply {
        let batch = transaction(
            (!exists).then_some(owner.as_str()),
            ip,
            params.alert,
            seq,
            params.receipt.is_some(),
        );
        if !actor_valid(params.receipt.is_some(), actor, guard::host_process)
            || Instant::now() >= deadline
        {
            return Err(refused("network_namespace"));
        }
        if !nft.commit(batch) {
            return Err(failed("nft transaction unsuccessful or result unknown"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use syte_common::{BootId, EventId};

    fn alert() -> EventKey {
        EventKey {
            boot_id: BootId::from_bytes([3; 16]),
            event_id: EventId::new(9),
        }
    }

    #[test]
    fn commit_requires_the_original_live_actor_only_for_a_block() {
        let actor = ProcessKey::new(7, 11);
        let live = |key| key == actor;
        assert!(actor_valid(false, Some(actor), live));
        assert!(!actor_valid(false, None, live));
        assert!(!actor_valid(false, Some(ProcessKey::new(7, 12)), live));
        assert!(!actor_valid(false, Some(actor), |_| false));
        assert!(!actor_valid(true, Some(actor), live));
        assert!(actor_valid(true, None, |_| false));
    }

    #[test]
    fn reject_an_old_or_broader_conntrack_rule() {
        let ip = IpAddr::from([1, 2, 3, 4]);
        let mut objects: Vec<_> = schema("test").into_iter().map(|(_, obj)| obj).collect();
        let rule = objects
            .iter()
            .position(|row| row.get("rule").is_some())
            .unwrap();
        for (op, state) in [
            ("!=", "established"),
            ("in", "related"),
            ("in", "untracked"),
        ] {
            let ct = &mut objects[rule]["rule"]["expr"][1]["match"];
            ct["op"] = json!(op);
            ct["right"] = json!(state);
            assert!(owned(json!({"nftables":objects}), "test", ip, None).is_none());
        }
    }

    #[test]
    fn single_transaction_with_expiry_and_all_three_hooks() {
        let ip = IpAddr::from([192, 0, 2, 1]);
        let batch = transaction(Some("test"), ip, alert(), 11, false);
        assert!(batch.starts_with("create table inet syte_manual "));
        for hook in ["input", "output", "forward"] {
            assert!(batch.contains(&format!("hook {hook} priority 0")));
        }
        assert_eq!(batch.matches("flags timeout; size 32").count(), 2);
        assert_eq!(batch.matches("ct state new drop;").count(), 8);
        assert!(batch.contains("blocked4 { 192.0.2.1 timeout 600s comment "));
        assert!(!batch.contains("flush"));
        assert!(!batch.contains("delete"));
        assert_eq!(
            transaction(None, ip, alert(), 12, true),
            "delete element inet syte_manual blocked4 { 192.0.2.1 }"
        );
        let v6 = "2001:db8::1".parse().unwrap();
        let update = transaction(None, v6, alert(), 12, false);
        assert!(update.contains("blocked6 { 2001:db8::1 timeout 600s"));
        assert!(!update.contains(';'));
    }

    #[test]
    fn no_adoption_replacement_or_deletion_by_stale_receipt() {
        let ip = IpAddr::from([1, 2, 3, 4]);
        let label = tag(alert(), 11);
        let mut objects: Vec<_> = schema("test").into_iter().map(|(_, obj)| obj).collect();
        let empty = json!({"nftables":objects});
        assert!(owned(empty.clone(), "test", ip, None).is_some());
        assert!(owned(empty.clone(), "test", ip, Some(&label)).is_none());
        assert!(owned(empty, "other", ip, None).is_none());
        objects[1]["set"]["elem"] = json!([{"elem":{
            "val":ip,"comment":label,"timeout":600,"expires":301
        }}]);
        let listing = json!({"nftables":objects});
        assert!(owned(listing.clone(), "test", ip, Some(&label)).is_some());
        assert!(owned(listing.clone(), "test", ip, None).is_none());
        assert!(owned(listing, "test", ip, Some(&tag(alert(), 10))).is_none());
        objects[1]["set"]["elem"][0]["elem"]["expires"] = json!(0);
        assert!(owned(json!({"nftables":objects}), "test", ip, Some(&label)).is_none());
        objects[1]["set"]["elem"][0]["elem"]["expires"] = json!(301);
        objects.pop();
        assert!(owned(json!({"nftables":objects}), "test", ip, Some(&label)).is_none());
    }
}
