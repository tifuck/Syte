//! The schema-only tables: their keys and constraints hold, and the column
//! forms work for the lookups later tasks need.
#![cfg(test)]

mod support;

use std::path::Path;

use antimalware_store::Store;
use rusqlite::{Connection, params};
use support::TempDir;

/// The column form of a u64 (src/sql.rs): top bit flipped, as i64.
fn u64_sql(value: u64) -> i64 {
    (value ^ (1 << 63)).cast_signed()
}

fn open(tmp: &TempDir) -> Connection {
    let dir = tmp.path().join("state");
    drop(Store::open(&dir).unwrap());
    Connection::open(Path::new(&dir).join("store.db")).unwrap()
}

#[test]
fn fim_baseline_looks_up_non_utf8_paths_exactly() {
    let tmp = TempDir::new();
    let conn = open(&tmp);
    let insert = "INSERT INTO fim_baseline (path, class, sha256, size, mode, owner_id, \
                  group_id, mtime_ns, ctime_ns, recorded_ns) \
                  VALUES (?1, 'sensitive', ?2, ?3, 33188, '0', '0', ?4, ?4, ?4)";
    let bad: &[u8] = b"/etc/\xff\xfe";
    let lossy = String::from_utf8_lossy(bad).into_owned();
    conn.execute(insert, params![bad, [0u8; 32], u64_sql(10), u64_sql(1)])
        .unwrap();
    conn.execute(
        insert,
        params![lossy.as_bytes(), [1u8; 32], u64_sql(u64::MAX), u64_sql(2)],
    )
    .unwrap();
    let size: i64 = conn
        .query_row(
            "SELECT size FROM fim_baseline WHERE path = ?1",
            [bad],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(size, u64_sql(10));
    // The same path again is a key conflict.
    assert!(conn.execute(insert, params![bad, [0u8; 32], 0, 0]).is_err());
    // A short hash and a text path are refused.
    assert!(
        conn.execute(insert, params![&b"/x"[..], [0u8; 31], 0, 0])
            .is_err()
    );
    assert!(
        conn.execute(insert, params!["/x", [0u8; 32], 0, 0])
            .is_err()
    );
    // An absent file is a baseline too: metadata may be NULL.
    conn.execute(
        "INSERT INTO fim_baseline (path, class, recorded_ns) VALUES (?1, 'sensitive', 0)",
        [&b"/etc/ld.so.preload"[..]],
    )
    .unwrap();
}

#[test]
fn first_seen_keys_on_kind_subject_and_object() {
    let tmp = TempDir::new();
    let conn = open(&tmp);
    let insert = "INSERT INTO first_seen (kind, subject, object, first_seen_ns, \
                  last_seen_ns, count, learned) VALUES (?1, ?2, ?3, 0, 0, 1, ?4)";
    conn.execute(insert, params!["exe", &b"/usr/bin/curl"[..], &b""[..], 1])
        .unwrap();
    conn.execute(insert, params!["exe", &b"/usr/bin/wget"[..], &b""[..], 0])
        .unwrap();
    assert!(
        conn.execute(insert, params!["exe", &b"/usr/bin/curl"[..], &b""[..], 0])
            .is_err()
    );
    assert!(
        conn.execute(insert, params!["sudo", &b"alice"[..], &b""[..], 2])
            .is_err()
    );
}

#[test]
fn scan_findings_follow_their_run() {
    let tmp = TempDir::new();
    let conn = open(&tmp);
    conn.execute(
        "INSERT INTO scan_history (profile, started_ns) VALUES ('quick', ?1)",
        [u64_sql(5)],
    )
    .unwrap();
    let run = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO scan_findings (run_id, alert_boot_id, alert_event_id) VALUES (?1, ?2, ?3)",
        params![run, [7u8; 16], u64_sql(1)],
    )
    .unwrap();
    assert!(
        conn.execute(
            "INSERT INTO scan_findings (run_id, alert_boot_id, alert_event_id) \
             VALUES (?1, ?2, ?3)",
            params![run + 1, [7u8; 16], u64_sql(1)],
        )
        .is_err(),
        "no such run"
    );
    conn.execute("DELETE FROM scan_history WHERE run_id = ?1", [run])
        .unwrap();
    let left: i64 = conn
        .query_row("SELECT count(*) FROM scan_findings", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, 0);
}

#[test]
fn quarantine_and_allowlists_accept_their_documented_rows() {
    let tmp = TempDir::new();
    let conn = open(&tmp);
    conn.execute(
        "INSERT INTO quarantine (original_path, sha256, link_count, alert_boot_id, \
         alert_event_id, quarantined_ns, state, state_changed_ns) \
         VALUES (?1, ?2, 2, ?3, ?4, 0, 'quarantined', 0)",
        params![&b"/tmp/\xffx"[..], [0u8; 32], [7u8; 16], u64_sql(3)],
    )
    .unwrap();
    assert!(
        conn.execute(
            "INSERT INTO quarantine (original_path, link_count, alert_boot_id, \
             quarantined_ns, state, state_changed_ns) \
             VALUES (?1, 1, ?2, 0, 'quarantined', 0)",
            params![&b"/tmp/y"[..], [7u8; 16]],
        )
        .is_err(),
        "an alert reference needs both key parts"
    );
    conn.execute(
        "INSERT INTO allowlists (scope, value, expires_ns, added_ns, added_by, reason) \
         VALUES ('path', ?1, NULL, 0, ?2, ?3)",
        params![&b"/opt/tool"[..], r#"{"id":"0"}"#, "known admin tool"],
    )
    .unwrap();
    let found: i64 = conn
        .query_row(
            "SELECT count(*) FROM allowlists WHERE scope = 'path' AND value = ?1",
            [&b"/opt/tool"[..]],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(found, 1);
    assert!(
        conn.execute(
            "INSERT INTO action_audit (at_ns, action, actor_kind, outcome, dry_run) \
             VALUES (0, 'kill', 'rule', 'ok', 2)",
            [],
        )
        .is_err(),
        "dry_run is 0 or 1"
    );
}
