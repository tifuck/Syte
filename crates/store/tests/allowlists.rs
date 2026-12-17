//! The allowlist API: add, list, remove and expire, each change audited in
//! the same transaction, and every refusal writing nothing.
#![cfg(test)]

mod support;

use std::path::{Path, PathBuf};

use antimalware_common::{NameText, User, UserId, WallTime};
use antimalware_store::{
    ALLOWLIST_ENTRIES_MAX, ALLOWLIST_REASON_MAX_BYTES, ALLOWLIST_RULE_MAX_BYTES, ALLOWLIST_SCOPES,
    ALLOWLIST_VALUE_MAX_BYTES, AllowlistId, Error, NewAllowlistEntry, Store, StoredAllowlistEntry,
};
use rusqlite::{Connection, params};
use support::TempDir;

fn u64_sql(value: u64) -> i64 {
    (value ^ (1 << 63)).cast_signed()
}

fn open(tmp: &TempDir) -> (Store, PathBuf) {
    let dir = tmp.path().join("state");
    (Store::open(&dir).unwrap(), dir)
}

fn raw(dir: &Path) -> Connection {
    Connection::open(dir.join("store.db")).unwrap()
}

fn operator() -> User {
    User {
        id: Some(UserId::from_uid(0)),
        name: Some(NameText::from("root")),
    }
}

fn at(ns: u64) -> WallTime {
    WallTime::from_unix_nanos(ns)
}

fn new<'a>(scope: &'a str, value: &'a [u8]) -> NewAllowlistEntry<'a> {
    NewAllowlistEntry {
        scope,
        value,
        rule: None,
        expires: None,
        reason: "known admin tool",
    }
}

/// The audit rows: action, actor kind, actor user, target, at.
fn audit(dir: &Path) -> Vec<(String, String, Option<String>, String, i64)> {
    let conn = raw(dir);
    let mut stmt = conn
        .prepare(
            "SELECT action, actor_kind, actor_user, target, at_ns FROM action_audit \
             WHERE alert_boot_id IS NULL AND outcome = 'ok' AND dry_run = 0 ORDER BY seq",
        )
        .unwrap();
    stmt.query_map([], |row| {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
        ))
    })
    .unwrap()
    .map(|r| r.unwrap())
    .collect()
}

#[test]
fn an_added_entry_is_listed_and_audited() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    let entry = NewAllowlistEntry {
        scope: "path",
        value: b"/opt/\xfftool/",
        rule: Some(b"LNX-EXEC-0007"),
        expires: Some(at(9_000)),
        reason: "backup job, ticket 42",
    };
    let id = store
        .add_allowlist_entry(&entry, &operator(), at(5))
        .unwrap();
    let second = store
        .add_allowlist_entry(&new("user", b"1000"), &operator(), at(6))
        .unwrap();
    assert!(second > id);
    assert_eq!(second.get(), id.get() + 1);

    let listed = store.list_allowlist_entries().unwrap();
    assert_eq!(
        listed[0],
        StoredAllowlistEntry {
            id,
            scope: "path".to_owned(),
            value: b"/opt/\xfftool/".to_vec(),
            rule: Some(b"LNX-EXEC-0007".to_vec()),
            expires: Some(at(9_000)),
            added: at(5),
            added_by: operator(),
            reason: "backup job, ticket 42".to_owned(),
        }
    );
    assert_eq!(listed[1].id, second);
    assert_eq!((listed[1].rule.as_ref(), listed[1].expires), (None, None));

    let records = audit(&dir);
    assert_eq!(records.len(), 2);
    let (action, actor, user, target, when) = &records[0];
    assert_eq!(
        (action.as_str(), actor.as_str()),
        ("allowlist.add", "operator")
    );
    assert_eq!(user.as_deref(), Some(r#"{"id":"0","name":"root"}"#));
    assert_eq!(*when, u64_sql(5));
    assert_eq!(
        target,
        &format!(
            r#"{{"added":"5","added_by":{{"id":"0","name":"root"}},"expires":"9000","id":"{}","reason":"backup job, ticket 42","rule":"LNX-EXEC-0007","scope":"path","value":{{"hex":"2f6f70742fff746f6f6c2f"}}}}"#,
            id.get()
        )
    );
    assert_eq!(
        records[1].3,
        format!(
            r#"{{"added":"6","added_by":{{"id":"0","name":"root"}},"id":"{}","reason":"known admin tool","scope":"user","value":"1000"}}"#,
            second.get()
        ),
        "unset fields are omitted"
    );
}

#[test]
fn a_duplicate_is_refused_naming_the_entry() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    let first = store
        .add_allowlist_entry(&new("path", b"/opt/tool"), &operator(), at(1))
        .unwrap();
    let err = store
        .add_allowlist_entry(&new("path", b"/opt/tool"), &operator(), at(2))
        .unwrap_err();
    assert!(
        matches!(err, Error::DuplicateAllowlistEntry(id) if id == first),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        format!(
            "allowlist entry {} has the same scope, value and rule",
            first.get()
        )
    );
    let narrowed = NewAllowlistEntry {
        rule: Some(b"LOCAL-X"),
        ..new("path", b"/opt/tool")
    };
    let second = store
        .add_allowlist_entry(&narrowed, &operator(), at(3))
        .unwrap();
    let err = store
        .add_allowlist_entry(&narrowed, &operator(), at(4))
        .unwrap_err();
    assert!(
        matches!(err, Error::DuplicateAllowlistEntry(id) if id == second),
        "{err}"
    );
    // Another scope or value is another entry.
    store
        .add_allowlist_entry(&new("rule", b"/opt/tool"), &operator(), at(5))
        .unwrap();
    store
        .add_allowlist_entry(&new("path", b"/opt/tool2"), &operator(), at(6))
        .unwrap();
    assert_eq!(store.list_allowlist_entries().unwrap().len(), 4);
    assert_eq!(audit(&dir).len(), 4, "refusals write nothing");
}

#[test]
fn out_of_bounds_fields_are_refused_by_name() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    let long_value = vec![b'a'; ALLOWLIST_VALUE_MAX_BYTES + 1];
    let long_rule = vec![b'R'; ALLOWLIST_RULE_MAX_BYTES + 1];
    let long_reason = "r".repeat(ALLOWLIST_REASON_MAX_BYTES + 1);
    let base = new("path", b"/opt/tool");
    let cases = [
        (
            NewAllowlistEntry {
                scope: "Path",
                ..base
            },
            "scope",
        ),
        (NewAllowlistEntry { scope: "", ..base }, "scope"),
        (NewAllowlistEntry { value: b"", ..base }, "value"),
        (
            NewAllowlistEntry {
                value: &long_value,
                ..base
            },
            "value",
        ),
        (
            NewAllowlistEntry {
                rule: Some(b""),
                ..base
            },
            "rule",
        ),
        (
            NewAllowlistEntry {
                rule: Some(&long_rule),
                ..base
            },
            "rule",
        ),
        (
            NewAllowlistEntry {
                rule: Some(b"LOCAL-X"),
                ..new("rule", b"LOCAL-Y")
            },
            "rule",
        ),
        (NewAllowlistEntry { reason: "", ..base }, "reason"),
        (
            NewAllowlistEntry {
                reason: &long_reason,
                ..base
            },
            "reason",
        ),
        (
            NewAllowlistEntry {
                reason: "a\nb",
                ..base
            },
            "reason",
        ),
        (
            NewAllowlistEntry {
                reason: "a\u{7f}",
                ..base
            },
            "reason",
        ),
        (
            NewAllowlistEntry {
                expires: Some(at(100)),
                ..base
            },
            "expires",
        ),
        (
            NewAllowlistEntry {
                expires: Some(at(99)),
                ..base
            },
            "expires",
        ),
    ];
    for (entry, field) in cases {
        let err = store
            .add_allowlist_entry(&entry, &operator(), at(100))
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidAllowlistEntry(f) if f == field),
            "{field}: {err}"
        );
        assert_eq!(
            err.to_string(),
            format!("allowlist entry {field} is out of bounds")
        );
    }
    assert!(store.list_allowlist_entries().unwrap().is_empty());
    assert!(audit(&dir).is_empty());

    // Each bound itself is accepted.
    let max_value = vec![b'a'; ALLOWLIST_VALUE_MAX_BYTES];
    let max_rule = vec![b'R'; ALLOWLIST_RULE_MAX_BYTES];
    let max_reason = "r".repeat(ALLOWLIST_REASON_MAX_BYTES);
    for (i, entry) in [
        NewAllowlistEntry {
            value: &max_value,
            ..base
        },
        NewAllowlistEntry {
            rule: Some(&max_rule),
            ..base
        },
        NewAllowlistEntry {
            reason: &max_reason,
            value: b"/r",
            ..base
        },
        NewAllowlistEntry {
            expires: Some(at(101)),
            value: b"/e",
            ..base
        },
        NewAllowlistEntry {
            value: b"x",
            reason: "x",
            ..base
        },
    ]
    .iter()
    .enumerate()
    {
        assert!(
            store
                .add_allowlist_entry(entry, &operator(), at(100))
                .is_ok(),
            "{i}"
        );
    }
    for scope in ALLOWLIST_SCOPES {
        store
            .add_allowlist_entry(&new(scope, b"/s"), &operator(), at(100))
            .unwrap();
    }
}

#[test]
fn a_full_allowlist_refuses_more() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    {
        let mut conn = raw(&dir);
        let tx = conn.transaction().unwrap();
        for i in 0..ALLOWLIST_ENTRIES_MAX - 1 {
            tx.execute(
                "INSERT INTO allowlists (scope, value, added_ns, added_by, reason) \
                 VALUES ('user', ?1, 0, '{}', 'r')",
                [i.to_string().as_bytes()],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    store
        .add_allowlist_entry(&new("path", b"/last"), &operator(), at(1))
        .unwrap();
    let err = store
        .add_allowlist_entry(&new("path", b"/one-more"), &operator(), at(2))
        .unwrap_err();
    assert!(matches!(err, Error::AllowlistFull), "{err}");
    assert_eq!(
        err.to_string(),
        "the allowlist holds 4096 entries, the most it may"
    );
    assert_eq!(
        store.list_allowlist_entries().unwrap().len(),
        ALLOWLIST_ENTRIES_MAX
    );
    assert_eq!(audit(&dir).len(), 1);
    // A file with more rows than the limit lists only the limit.
    raw(&dir)
        .execute(
            "INSERT INTO allowlists (scope, value, added_ns, added_by, reason) \
             VALUES ('path', CAST('/extra' AS BLOB), 0, '{}', 'r')",
            [],
        )
        .unwrap();
    assert_eq!(
        store.list_allowlist_entries().unwrap().len(),
        ALLOWLIST_ENTRIES_MAX
    );
}

#[test]
fn removing_audits_the_whole_entry() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    let keep = store
        .add_allowlist_entry(&new("path", b"/keep"), &operator(), at(1))
        .unwrap();
    let id = store
        .add_allowlist_entry(&new("hash", &[b'a'; 64]), &operator(), at(2))
        .unwrap();
    let other = User {
        id: Some(UserId::from_uid(1000)),
        name: None,
    };
    let removed = store.remove_allowlist_entry(id, &other, at(3)).unwrap();
    assert_eq!(removed.map(|e| e.id), Some(id));
    let listed = store.list_allowlist_entries().unwrap();
    assert_eq!(listed.iter().map(|e| e.id).collect::<Vec<_>>(), [keep]);
    let records = audit(&dir);
    let (action, actor, user, target, when) = &records[2];
    assert_eq!(
        (action.as_str(), actor.as_str()),
        ("allowlist.remove", "operator")
    );
    assert_eq!(user.as_deref(), Some(r#"{"id":"1000"}"#));
    assert_eq!(*when, u64_sql(3));
    assert!(
        target.contains(&format!(r#""id":"{}""#, id.get())),
        "{target}"
    );
    assert!(
        target.contains(&format!(r#""value":"{}""#, "a".repeat(64))),
        "{target}"
    );
    assert!(
        target.contains(r#""added_by":{"id":"0","name":"root"}"#),
        "{target}"
    );

    // Unknown ids change nothing and write nothing.
    assert_eq!(
        store.remove_allowlist_entry(id, &other, at(4)).unwrap(),
        None
    );
    assert_eq!(
        store
            .remove_allowlist_entry(AllowlistId::new(u64::MAX), &other, at(4))
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .remove_allowlist_entry(AllowlistId::new(1 << 63), &other, at(4))
            .unwrap(),
        None
    );
    assert_eq!(audit(&dir).len(), 3);
    assert_eq!(store.list_allowlist_entries().unwrap().len(), 1);
}

#[test]
fn expiry_removes_entries_at_or_before_now() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    let expiring = |value: &'static [u8], expires: u64| NewAllowlistEntry {
        expires: Some(at(expires)),
        ..new("path", value)
    };
    let a = store
        .add_allowlist_entry(&expiring(b"/a", 100), &operator(), at(1))
        .unwrap();
    let b = store
        .add_allowlist_entry(&expiring(b"/b", 200), &operator(), at(1))
        .unwrap();
    let c = store
        .add_allowlist_entry(&expiring(b"/c", 100), &operator(), at(1))
        .unwrap();
    let forever = store
        .add_allowlist_entry(&new("path", b"/d"), &operator(), at(1))
        .unwrap();
    let late = store
        .add_allowlist_entry(&expiring(b"/e", u64::MAX), &operator(), at(1))
        .unwrap();

    assert!(store.expire_allowlist_entries(at(99)).unwrap().is_empty());
    assert_eq!(store.expire_allowlist_entries(at(100)).unwrap(), [a, c]);
    assert!(store.expire_allowlist_entries(at(199)).unwrap().is_empty());
    assert_eq!(store.expire_allowlist_entries(at(200)).unwrap(), [b]);
    let left: Vec<AllowlistId> = store
        .list_allowlist_entries()
        .unwrap()
        .iter()
        .map(|e| e.id)
        .collect();
    assert_eq!(left, [forever, late]);
    assert!(
        store
            .expire_allowlist_entries(at(u64::MAX - 1))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.expire_allowlist_entries(at(u64::MAX)).unwrap(),
        [late]
    );

    let records = audit(&dir);
    let expired: Vec<_> = records
        .iter()
        .filter(|r| r.0 == "allowlist.expire")
        .collect();
    assert_eq!(expired.len(), 4);
    for record in &expired {
        assert_eq!(record.1, "agent");
        assert_eq!(record.2, None);
    }
    assert_eq!(expired[0].4, u64_sql(100));
    assert!(expired[0].3.contains(&format!(r#""id":"{}""#, a.get())));
    assert!(expired[0].3.contains(r#""expires":"100""#));
    assert_eq!(expired[2].4, u64_sql(200));
    assert_eq!(expired[3].4, u64_sql(u64::MAX));
}

#[test]
fn allowlist_pages_seek_backwards_and_reject_oversized_values() {
    use antimalware_store::ALLOWLIST_PAGE_MAX;

    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    for n in 0..=ALLOWLIST_PAGE_MAX {
        store
            .add_allowlist_entry(&new("user", n.to_string().as_bytes()), &operator(), at(1))
            .unwrap();
    }
    let page = store
        .list_allowlist_page(Some(u64::MAX), usize::MAX)
        .unwrap();
    assert_eq!(page.len(), ALLOWLIST_PAGE_MAX);
    assert_eq!(page.last().unwrap().id.get(), 2);
    assert!(page.windows(2).all(|pair| pair[0].id > pair[1].id));
    store
        .add_allowlist_entry(&new("path", b"/a"), &operator(), at(2))
        .unwrap();
    let last = store.list_allowlist_page(Some(2), 2).unwrap();
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].id.get(), 1);
    assert!(store.list_allowlist_page(Some(1), 2).unwrap().is_empty());
    assert!(store.list_allowlist_page(None, 0).unwrap().is_empty());
    raw(&dir)
        .execute(
            "UPDATE allowlists SET value = zeroblob(16388) WHERE id = 1",
            [],
        )
        .unwrap();
    assert!(store.list_allowlist_page(Some(2), 2).is_err());
    assert_eq!(store.list_allowlist_page(None, 1).unwrap().len(), 1);
}

#[test]
fn tampered_rows_are_malformed_errors() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    let id = store
        .add_allowlist_entry(&new("path", b"/a"), &operator(), at(1))
        .unwrap();
    raw(&dir)
        .execute(
            "UPDATE allowlists SET added_by = 'not json' WHERE id = ?1",
            params![i64::try_from(id.get()).unwrap()],
        )
        .unwrap();
    let err = store.list_allowlist_entries().unwrap_err();
    assert!(
        matches!(err, Error::Malformed("allowlists.added_by")),
        "{err}"
    );
    let err = store
        .remove_allowlist_entry(id, &operator(), at(2))
        .unwrap_err();
    assert!(
        matches!(err, Error::Malformed("allowlists.added_by")),
        "{err}"
    );
    assert_eq!(audit(&dir).len(), 1, "the failed removal wrote nothing");
    assert_eq!(
        raw(&dir)
            .query_row("SELECT count(*) FROM allowlists", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
}
