//! Allowlist entries (ALLOWLISTS.md): validation of every scope at its
//! bounds, matching with near misses, the expiry instant, the alerts that
//! are never exempt, and the set's limit and order.
#![cfg(test)]

use std::num::NonZeroU32;
use std::sync::Arc;

use antimalware_common::{
    Alert, Category, Confidence, Evidence, FileEvidence, List, NameText, PathText, ProcessEvidence,
    ProcessKey, ProcessSnapshot, Severity, TitleText, User, UserId, WallTime,
};
use antimalware_engine::allowlist::{
    Allowlist, ENTRIES_MAX, Entry, EntryError, EntryId, Scope, TooManyEntries, VALUE_MAX_BYTES,
    Value,
};

const DIGEST: &str = "abababababababababababababababababababababababababababababababab";

fn entry(scope: &str, value: &[u8]) -> Result<Entry, EntryError> {
    Entry::parse(EntryId::new(1), scope, value, None, None)
}

fn err(scope: &str, value: &[u8]) -> EntryError {
    entry(scope, value).unwrap_err()
}

fn process(pid: u32, exe: Option<PathText>) -> ProcessEvidence {
    ProcessEvidence {
        key: ProcessKey::new(pid, 1),
        snapshot: Some(Arc::new(ProcessSnapshot {
            exe,
            ..ProcessSnapshot::default()
        })),
        argv: None,
        provenance: None,
    }
}

/// An alert of rule `LOCAL-X` whose process chain runs these executables,
/// oldest first.
fn alert(chain: &[&str]) -> Alert {
    Alert {
        rule_id: NameText::from("LOCAL-X"),
        title: TitleText::from("t"),
        category: Category::Behavior,
        severity: Severity::High,
        confidence: Confidence::High,
        attack: List::new(),
        count: NonZeroU32::MIN,
        evidence: Evidence {
            processes: chain
                .iter()
                .zip(1..)
                .map(|(exe, pid)| process(pid, Some(PathText::from(*exe))))
                .collect(),
            ..Evidence::default()
        },
    }
}

fn file(path: &str, digest: Option<&str>) -> FileEvidence {
    FileEvidence {
        path: PathText::from(path),
        id: None,
        sha256: digest.map(|d| d.parse().unwrap()),
    }
}

fn with_files(files: Vec<FileEvidence>) -> Alert {
    let mut alert = alert(&[]);
    alert.evidence.files = List::from_items(files);
    alert
}

fn with_user(id: Option<u32>, name: Option<&str>) -> Alert {
    let mut alert = alert(&[]);
    alert.evidence.user = Some(User {
        id: id.map(UserId::from_uid),
        name: name.map(NameText::from),
    });
    alert
}

fn set(entries: Vec<Entry>) -> Allowlist {
    Allowlist::new(entries).unwrap()
}

/// Whether one entry of `scope` and `value` suppresses `alert` at time 0.
fn hits(scope: &str, value: &[u8], alert: &Alert) -> bool {
    set(vec![entry(scope, value).unwrap()])
        .check(alert, WallTime::from_unix_nanos(0))
        .is_some()
}

const NOW: WallTime = WallTime::from_unix_nanos(1_000);

// ---- scopes and values ----

#[test]
fn scopes_have_their_names() {
    let names: Vec<&str> = Scope::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(names, ["path", "hash", "lineage", "user", "rule"]);
    for scope in Scope::ALL {
        assert_eq!(Scope::from_name(scope.as_str()), Some(scope));
        assert_eq!(scope.to_string(), scope.as_str());
    }
    for bad in ["", "Path", "paths", "path ", "all"] {
        assert_eq!(Scope::from_name(bad), None, "{bad:?}");
        assert_eq!(err(bad, b"/a/b"), EntryError::UnknownScope);
    }
}

#[test]
fn path_values_are_absolute_normal_and_narrow() {
    for good in [
        "/x",
        "/usr/bin/curl",
        "/opt/tool/",
        "/a/b/c/",
        "/a/.x",
        "/a/x..y",
    ] {
        let value = entry("path", good.as_bytes()).unwrap();
        assert_eq!(
            value.value(),
            &Value::Path(good.as_bytes().into()),
            "{good}"
        );
        assert_eq!(value.value().scope(), Scope::Path);
    }
    let cases: &[(&[u8], EntryError)] = &[
        (b"", EntryError::NotAbsolute),
        (b"usr/bin", EntryError::NotAbsolute),
        (b"./x", EntryError::NotAbsolute),
        (b"/", EntryError::TooBroad),
        (b"/opt/", EntryError::TooBroad),
        (b"//", EntryError::NotNormal),
        (b"/a//b", EntryError::NotNormal),
        (b"/a/b//", EntryError::NotNormal),
        (b"/a/./b", EntryError::NotNormal),
        (b"/a/../b", EntryError::NotNormal),
        (b"/a/b/..", EntryError::NotNormal),
        (b"/a/b/../", EntryError::NotNormal),
        (b"/..", EntryError::NotNormal),
        (b"/a\0/b", EntryError::NotNormal),
    ];
    for (bad, expected) in cases {
        assert_eq!(err("path", bad), *expected, "{bad:?}");
    }
    // Not UTF-8 is fine: paths are bytes.
    assert!(entry("path", b"/opt/\xff/x").is_ok());
}

#[test]
fn path_values_stop_at_path_max() {
    let longest = format!("/{}", "a".repeat(4095));
    assert!(entry("path", longest.as_bytes()).is_ok());
    let over = format!("/{}", "a".repeat(4096));
    assert_eq!(err("path", over.as_bytes()), EntryError::TooLong);
}

#[test]
fn hash_values_are_64_lowercase_hex_digits() {
    let value = entry("hash", DIGEST.as_bytes()).unwrap();
    assert_eq!(value.value(), &Value::Hash(DIGEST.parse().unwrap()));
    assert_eq!(value.value().scope(), Scope::Hash);
    for bad in [
        String::new(),
        DIGEST[..63].to_owned(),
        format!("{DIGEST}a"),
        DIGEST.to_uppercase(),
        format!("{}g", &DIGEST[..63]),
        format!(" {}", &DIGEST[..63]),
    ] {
        assert_eq!(err("hash", bad.as_bytes()), EntryError::BadHash, "{bad}");
    }
}

#[test]
fn user_values_are_canonical_and_never_the_superuser() {
    let value = entry("user", b"1000").unwrap();
    assert_eq!(value.value(), &Value::User(UserId::from_uid(1000)));
    assert_eq!(value.value().scope(), Scope::User);
    assert!(entry("user", b"4294967295").is_ok());
    assert_eq!(err("user", b"0"), EntryError::Superuser);
    for bad in [
        &b""[..],
        b"01",
        b"-1",
        b"+1",
        b"1 ",
        b"4294967296",
        b"root",
        b"\xff",
    ] {
        assert_eq!(err("user", bad), EntryError::BadUser, "{bad:?}");
    }
}

#[test]
fn rule_values_are_printable_ids_and_never_agent_ids() {
    for good in [
        "LNX-EXEC-0007",
        "LOCAL-X",
        "ioc:default-sha256",
        "fim:etc-passwd",
    ] {
        let value = entry("rule", good.as_bytes()).unwrap();
        assert_eq!(value.value(), &Value::Rule(good.as_bytes().into()));
        assert_eq!(value.value().scope(), Scope::Rule);
    }
    assert!(entry("rule", "R".repeat(256).as_bytes()).is_ok());
    assert_eq!(err("rule", "R".repeat(257).as_bytes()), EntryError::TooLong);
    for bad in [
        &b""[..],
        b"LNX EXEC",
        b"LNX\tX",
        b"LNX\x7f",
        b"R\xc3\xa9",
        b"\x00",
    ] {
        assert_eq!(err("rule", bad), EntryError::BadRuleId, "{bad:?}");
    }
    for agent in ["agent:queue-loss", "agent:", "agent:x"] {
        assert_eq!(err("rule", agent.as_bytes()), EntryError::AgentRule);
    }
    // The prefix is case-sensitive, as rule ids are.
    assert!(entry("rule", b"Agent:x").is_ok());
}

#[test]
fn lineage_values_are_two_to_four_exact_paths() {
    let value = entry("lineage", b"/usr/sbin/cron\0/bin/sh").unwrap();
    assert_eq!(
        value.value(),
        &Value::Lineage(vec![b"/usr/sbin/cron"[..].into(), b"/bin/sh"[..].into()].into())
    );
    assert_eq!(value.value().scope(), Scope::Lineage);
    assert!(entry("lineage", b"/a\0/b\0/c\0/d").is_ok());
    let cases: &[(&[u8], EntryError)] = &[
        (b"/a", EntryError::LineageLength),
        (b"/a\0/b\0/c\0/d\0/e", EntryError::LineageLength),
        (b"/a\0/b/", EntryError::NotNormal),
        (b"/a\0b", EntryError::NotAbsolute),
        (b"/a\0\0/b", EntryError::NotAbsolute),
        (b"/a\0/", EntryError::TooBroad),
        (b"/a\0/b/../c", EntryError::NotNormal),
    ];
    for (bad, expected) in cases {
        assert_eq!(err("lineage", bad), *expected, "{bad:?}");
    }
    let part = format!("/{}", "a".repeat(4095));
    let longest = [part.as_str(); 4].join("\0");
    assert_eq!(longest.len(), VALUE_MAX_BYTES);
    assert!(entry("lineage", longest.as_bytes()).is_ok());
    let over = format!("{longest}a");
    assert_eq!(err("lineage", over.as_bytes()), EntryError::TooLong);
    // Over the total limit is refused before anything else, for any scope.
    assert_eq!(err("rule", over.as_bytes()), EntryError::TooLong);
}

#[test]
fn an_entry_keeps_its_parts() {
    let expires = Some(WallTime::from_unix_nanos(9));
    let e = Entry::parse(
        EntryId::new(7),
        "path",
        b"/opt/x",
        Some(b"LNX-EXEC-0007"),
        expires,
    )
    .unwrap();
    assert_eq!(e.id(), EntryId::new(7));
    assert_eq!(e.id().get(), 7);
    assert_eq!(e.id().to_string(), "7");
    assert_eq!(e.rule(), Some(&b"LNX-EXEC-0007"[..]));
    assert_eq!(e.expires(), expires);
    assert_eq!(entry("path", b"/opt/x").unwrap().rule(), None);
}

#[test]
fn the_rule_narrowing_is_validated() {
    let narrowed = |scope, rule: &[u8]| {
        Entry::parse(EntryId::new(1), scope, b"LOCAL-X", Some(rule), None).unwrap_err()
    };
    assert_eq!(narrowed("rule", b"LOCAL-Y"), EntryError::RuleWithRuleScope);
    let narrowed =
        |rule: &[u8]| Entry::parse(EntryId::new(1), "user", b"1000", Some(rule), None).unwrap_err();
    assert_eq!(narrowed(b"agent:queue-loss"), EntryError::AgentRule);
    assert_eq!(narrowed(b""), EntryError::BadRuleId);
    assert_eq!(narrowed(b"a b"), EntryError::BadRuleId);
    assert_eq!(narrowed("R".repeat(257).as_bytes()), EntryError::TooLong);
}

#[test]
fn errors_name_the_problem_not_the_value() {
    for error in [
        EntryError::UnknownScope,
        EntryError::TooLong,
        EntryError::NotAbsolute,
        EntryError::NotNormal,
        EntryError::TooBroad,
        EntryError::BadHash,
        EntryError::BadUser,
        EntryError::Superuser,
        EntryError::BadRuleId,
        EntryError::AgentRule,
        EntryError::LineageLength,
        EntryError::RuleWithRuleScope,
    ] {
        assert!(!error.to_string().is_empty());
    }
    assert_eq!(
        TooManyEntries { count: 4097 }.to_string(),
        "4097 allowlist entries, more than the limit of 4096"
    );
}

// ---- matching ----

#[test]
fn a_path_entry_matches_the_alert_process_executable() {
    let a = alert(&["/usr/sbin/cron", "/opt/tool/run"]);
    assert!(hits("path", b"/opt/tool/run", &a));
    assert!(hits("path", b"/opt/tool/", &a));
    // Near misses.
    for miss in [
        &b"/opt/tool/ru"[..],
        b"/opt/tool/run2",
        b"/opt/tool",
        b"/opt/too/",
        b"/opt/tool/run/",
        b"/usr/sbin/cron",
    ] {
        assert!(!hits("path", miss, &a), "{miss:?}");
    }
    // A directory entry stops at a component boundary.
    assert!(!hits("path", b"/opt/tool/", &alert(&["/opt/toolbox/run"])));
    // Truncated or not normal executables never match.
    let mut cut = alert(&[]);
    cut.evidence.processes = List::from_items([process(
        1,
        Some(PathText::from_partial_bytes(b"/opt/tool/run")),
    )]);
    assert!(!hits("path", b"/opt/tool/run", &cut));
    assert!(!hits("path", b"/opt/tool/", &cut));
    for path in [
        "/opt/tool/../../tmp/x",
        "/opt/tool//x",
        "/opt/tool/./x",
        "opt/tool/x",
    ] {
        assert!(!hits("path", b"/opt/tool/", &alert(&[path])), "{path}");
    }
    // No snapshot, or no executable: no match.
    let mut bare = alert(&[]);
    bare.evidence.processes = List::from_items([ProcessEvidence {
        key: ProcessKey::new(1, 1),
        snapshot: None,
        argv: None,
        provenance: None,
    }]);
    assert!(!hits("path", b"/opt/tool/", &bare));
    bare.evidence.processes = List::from_items([process(1, None)]);
    assert!(!hits("path", b"/opt/tool/", &bare));
}

#[test]
fn a_path_entry_matches_when_every_file_matches() {
    let both = with_files(vec![file("/srv/app/a", None), file("/srv/app/b", None)]);
    assert!(hits("path", b"/srv/app/", &both));
    assert!(!hits("path", b"/srv/app/a", &both), "b is not allowed");
    let other = with_files(vec![file("/srv/app/a", None), file("/etc/passwd", None)]);
    assert!(!hits("path", b"/srv/app/", &other));
    assert!(!hits("path", b"/srv/app/a", &with_files(vec![])));
    assert!(!hits(
        "path",
        b"/srv/app/",
        &with_files(vec![file("/srv/app/../../etc/x", None)])
    ));
    let mut many = with_files(vec![file("/srv/app/a", None); 16]);
    assert!(hits("path", b"/srv/app/", &many));
    many.evidence.files = List::from_items(vec![file("/srv/app/a", None); 17]);
    assert!(many.evidence.files.is_truncated());
    assert!(!hits("path", b"/srv/app/", &many), "unseen files");
}

#[test]
fn a_hash_entry_matches_when_every_file_has_that_digest() {
    let other = "cd".repeat(32);
    let one = with_files(vec![file("/tmp/x", Some(DIGEST))]);
    assert!(hits("hash", DIGEST.as_bytes(), &one));
    assert!(!hits("hash", other.as_bytes(), &one), "wrong hash");
    assert!(!hits(
        "hash",
        DIGEST.as_bytes(),
        &with_files(vec![file("/tmp/x", None)])
    ));
    assert!(!hits(
        "hash",
        DIGEST.as_bytes(),
        &with_files(vec![
            file("/tmp/x", Some(DIGEST)),
            file("/tmp/y", Some(&other))
        ])
    ));
    assert!(!hits("hash", DIGEST.as_bytes(), &with_files(vec![])));
    let mut many = with_files(vec![]);
    many.evidence.files = List::from_items(vec![file("/tmp/x", Some(DIGEST)); 17]);
    assert!(!hits("hash", DIGEST.as_bytes(), &many));
}

#[test]
fn a_lineage_entry_matches_the_end_of_the_chain() {
    let a = alert(&["/usr/sbin/cron", "/bin/sh", "/opt/backup"]);
    assert!(hits("lineage", b"/bin/sh\0/opt/backup", &a));
    assert!(hits("lineage", b"/usr/sbin/cron\0/bin/sh\0/opt/backup", &a));
    for miss in [
        &b"/usr/sbin/cron\0/opt/backup"[..],
        b"/usr/sbin/cron\0/bin/sh",
        b"/opt/backup\0/bin/sh",
        b"/bin/bash\0/opt/backup",
        b"/sbin/init\0/usr/sbin/cron\0/bin/sh\0/opt/backup",
    ] {
        assert!(!hits("lineage", miss, &a), "{miss:?}");
    }
    let mut gap = a.clone();
    gap.evidence.processes = List::from_items([
        process(1, Some(PathText::from("/usr/sbin/cron"))),
        process(2, None),
        process(3, Some(PathText::from("/opt/backup"))),
    ]);
    assert!(!hits("lineage", b"/bin/sh\0/opt/backup", &gap));
    assert!(hits(
        "lineage",
        b"/opt/backup\0/opt/backup",
        &alert(&["/opt/backup", "/opt/backup"])
    ));
}

#[test]
fn a_user_entry_matches_the_user_id_only() {
    assert!(hits("user", b"1000", &with_user(Some(1000), None)));
    assert!(hits("user", b"1000", &with_user(Some(1000), Some("x"))));
    assert!(!hits("user", b"1000", &with_user(Some(1001), None)));
    assert!(!hits("user", b"1000", &with_user(None, Some("1000"))));
    assert!(!hits("user", b"1000", &alert(&[])));
}

#[test]
fn a_rule_entry_matches_the_exact_rule_id() {
    let a = alert(&[]);
    assert!(hits("rule", b"LOCAL-X", &a));
    assert!(!hits("rule", b"LOCAL-", &a));
    assert!(!hits("rule", b"LOCAL-XY", &a));
    assert!(!hits("rule", b"local-x", &a));
    let mut cut = alert(&[]);
    cut.rule_id = NameText::from_partial_bytes(b"LOCAL-X");
    assert!(
        !hits("rule", b"LOCAL-X", &cut),
        "a truncated id is not the id"
    );
}

#[test]
fn a_rule_narrowing_must_match_too() {
    let a = alert(&["/opt/tool/run"]);
    let narrowed = |rule: &[u8]| {
        set(vec![
            Entry::parse(EntryId::new(1), "path", b"/opt/tool/", Some(rule), None).unwrap(),
        ])
        .check(&a, NOW)
        .is_some()
    };
    assert!(narrowed(b"LOCAL-X"));
    assert!(!narrowed(b"LOCAL-Y"));
    assert!(!narrowed(b"LOCAL-"));
    let mut cut = a.clone();
    cut.rule_id = NameText::from_partial_bytes(b"LOCAL-X");
    let entry = Entry::parse(
        EntryId::new(1),
        "path",
        b"/opt/tool/",
        Some(b"LOCAL-X"),
        None,
    );
    assert!(set(vec![entry.unwrap()]).check(&cut, NOW).is_none());
}

// ---- expiry ----

#[test]
fn an_entry_stops_matching_at_its_expiry_instant() {
    let a = alert(&[]);
    let expiring = |at: u64| {
        Entry::parse(
            EntryId::new(1),
            "rule",
            b"LOCAL-X",
            None,
            Some(WallTime::from_unix_nanos(at)),
        )
        .unwrap()
    };
    let list = set(vec![expiring(1_000)]);
    assert!(list.check(&a, WallTime::from_unix_nanos(0)).is_some());
    assert!(list.check(&a, WallTime::from_unix_nanos(999)).is_some());
    assert!(list.check(&a, WallTime::from_unix_nanos(1_000)).is_none());
    assert!(list.check(&a, WallTime::from_unix_nanos(1_001)).is_none());
    let e = expiring(1_000);
    assert!(e.is_live(WallTime::from_unix_nanos(999)));
    assert!(!e.is_live(WallTime::from_unix_nanos(1_000)));
    let forever = entry("rule", b"LOCAL-X").unwrap();
    assert!(forever.is_live(WallTime::from_unix_nanos(u64::MAX)));
    assert!(
        set(vec![expiring(0)])
            .check(&a, WallTime::from_unix_nanos(0))
            .is_none()
    );
}

// ---- never exempt ----

#[test]
fn health_and_critical_alerts_are_never_exempt() {
    let entries = || {
        set(vec![
            Entry::parse(EntryId::new(1), "user", b"1000", None, None).unwrap(),
            Entry::parse(EntryId::new(2), "path", b"/opt/tool/", None, None).unwrap(),
        ])
    };
    let mut a = alert(&["/opt/tool/run"]);
    a.evidence.user = Some(User {
        id: Some(UserId::from_uid(1000)),
        name: None,
    });
    assert!(entries().check(&a, NOW).is_some());

    let mut health = a.clone();
    health.rule_id = NameText::from("agent:queue-loss");
    assert_eq!(entries().check(&health, NOW), None);
    health.rule_id = NameText::from("agent:");
    assert_eq!(entries().check(&health, NOW), None);

    let mut critical = a.clone();
    critical.severity = Severity::Critical;
    assert_eq!(entries().check(&critical, NOW), None);
    for severity in [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
    ] {
        let mut lower = a.clone();
        lower.severity = severity;
        assert!(entries().check(&lower, NOW).is_some(), "{severity}");
    }
}

// ---- the set ----

#[test]
fn the_lowest_live_matching_id_wins() {
    let a = alert(&[]);
    let rule = |id: u64, expires: Option<u64>| {
        Entry::parse(
            EntryId::new(id),
            "rule",
            b"LOCAL-X",
            None,
            expires.map(WallTime::from_unix_nanos),
        )
        .unwrap()
    };
    let other = Entry::parse(EntryId::new(1), "rule", b"LOCAL-Y", None, None).unwrap();
    let list = set(vec![
        rule(9, None),
        rule(5, None),
        other,
        rule(3, Some(500)),
    ]);
    let ids: Vec<u64> = list.entries().iter().map(|e| e.id().get()).collect();
    assert_eq!(ids, [1, 3, 5, 9]);
    assert_eq!(
        list.check(&a, WallTime::from_unix_nanos(499))
            .map(Entry::id),
        Some(EntryId::new(3))
    );
    assert_eq!(
        list.check(&a, NOW).map(Entry::id),
        Some(EntryId::new(5)),
        "3 has expired"
    );
    assert_eq!(Allowlist::default().check(&a, NOW), None);
}

#[test]
fn a_set_holds_at_most_entries_max() {
    let make = |n: usize| -> Vec<Entry> {
        (0..n)
            .map(|i| Entry::parse(EntryId::new(i as u64), "user", b"1000", None, None).unwrap())
            .collect()
    };
    assert_eq!(set(make(ENTRIES_MAX)).entries().len(), ENTRIES_MAX);
    assert_eq!(
        Allowlist::new(make(ENTRIES_MAX + 1)).unwrap_err(),
        TooManyEntries {
            count: ENTRIES_MAX + 1
        }
    );
}

#[test]
fn hostile_entry_bytes_never_panic() {
    let mut seed: u32 = 0x9e37_79b9;
    for round in 0..2_000 {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        let len = (seed % 64) as usize;
        let bytes: Vec<u8> = (0..len)
            .map(|i| match (seed >> (i % 24)) % 5 {
                0 => b'/',
                1 => 0,
                2 => b'.',
                3 => b'a' + u8::try_from(i % 26).unwrap(),
                _ => seed.to_le_bytes()[1],
            })
            .collect();
        for scope in Scope::ALL {
            if let Ok(e) = Entry::parse(EntryId::new(round), scope.as_str(), &bytes, None, None) {
                let _ = set(vec![e]).check(&alert(&["/opt/tool/run"]), NOW);
            }
        }
    }
}
