//! Agent versions against `min_agent` (PACKS.md 4.3) and the
//! replace-or-refuse decision (PACKS.md 6.2), every row.
#![cfg(test)]

use antimalware_common::Sha256;
use antimalware_engine::pack::{AgentVersion, Decision, PackRecord, Refusal, Request, decide};

fn version(text: &str) -> AgentVersion {
    AgentVersion::parse(text).unwrap_or_else(|| panic!("{text}"))
}

#[test]
fn agent_versions_parse_with_suffixes() {
    let v = version("1.2.3");
    assert_eq!((v.core(), v.is_pre_release()), ([1, 2, 3], false));
    let v = version("1.2.3-rc.1+build.5");
    assert_eq!((v.core(), v.is_pre_release()), ([1, 2, 3], true));
    let v = version("0.0.0+abc");
    assert_eq!((v.core(), v.is_pre_release()), ([0, 0, 0], false));
    assert_eq!(version("0.10.7").core(), [0, 10, 7]);
    assert_eq!(version("18446744073709551615.0.0").core(), [u64::MAX, 0, 0]);
    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "1.2.3-",
        "1.2.3+",
        "a.b.c",
        "1..3",
        "-1.2.3",
        "1.2.3 ",
        "18446744073709551616.0.0",
    ] {
        assert_eq!(AgentVersion::parse(bad), None, "{bad:?}");
    }
    assert_eq!(version("1.2.3").to_string(), "1.2.3");
    assert_eq!(version("1.2.3-rc.1").to_string(), "1.2.3 (pre-release)");
}

#[test]
fn this_build_has_a_version() {
    let current = AgentVersion::current();
    assert_eq!(
        Some(current),
        AgentVersion::parse(env!("CARGO_PKG_VERSION"))
    );
    // The workspace is at 0.0.0 today: it reads packs for 0.0.0 only.
    assert!(current.satisfies([0, 0, 0]));
}

#[test]
fn min_agent_compares_at_the_boundaries() {
    let cases: [(&str, [u64; 3], bool); 16] = [
        ("0.0.0", [0, 0, 0], true),
        ("0.0.0", [0, 0, 1], false),
        ("0.0.1", [0, 0, 0], true),
        ("0.9.3", [0, 10, 0], false),
        ("0.10.0", [0, 9, 3], true),
        ("1.0.0", [0, 99, 99], true),
        ("0.99.99", [1, 0, 0], false),
        ("1.2.3", [1, 2, 3], true),
        ("1.2.3", [1, 2, 4], false),
        ("1.2.3", [1, 3, 0], false),
        ("1.2.3", [2, 0, 0], false),
        ("1.2.4", [1, 2, 3], true),
        ("1.3.0", [1, 2, 9], true),
        ("1.2.0-rc.1", [1, 2, 0], false),
        ("1.2.0-rc.1", [1, 1, 9], true),
        ("1.2.0+build", [1, 2, 0], true),
    ];
    for (agent, min, expected) in cases {
        assert_eq!(
            version(agent).satisfies(min),
            expected,
            "{agent} vs {min:?}"
        );
    }
}

fn digest(n: u8) -> Sha256 {
    Sha256::from_bytes([n; 32])
}

fn record(pack: &str, version: u64, n: u8) -> PackRecord {
    PackRecord::new(pack, version, digest(n)).unwrap()
}

#[test]
fn records_need_a_pack_id_and_a_version() {
    let r = record("default", 3, 1);
    assert_eq!(
        (r.pack(), r.version(), r.digest()),
        ("default", 3, digest(1))
    );
    assert!(PackRecord::new("default", 0, digest(1)).is_none());
    assert!(PackRecord::new("Default", 1, digest(1)).is_none());
    assert!(PackRecord::new("", 1, digest(1)).is_none());
    assert!(PackRecord::new(&"a".repeat(33), 1, digest(1)).is_none());
    assert!(PackRecord::new(&"a".repeat(32), 1, digest(1)).is_some());
    assert!(PackRecord::new("gpl-2", 1, digest(1)).is_some());
}

#[test]
fn install_replaces_only_with_newer_versions() {
    let active = record("default", 5, 5);
    let install = |candidate: &PackRecord| decide(Some(&active), candidate, Request::Install);
    assert_eq!(decide(None, &active, Request::Install), Decision::Replace);
    assert_eq!(install(&record("default", 6, 6)), Decision::Replace);
    assert_eq!(install(&record("default", u64::MAX, 9)), Decision::Replace);
    assert_eq!(install(&record("default", 5, 5)), Decision::Same);
    assert_eq!(
        install(&record("default", 5, 6)),
        Decision::Refuse(Refusal::Conflict)
    );
    assert_eq!(
        install(&record("default", 4, 4)),
        Decision::Refuse(Refusal::Older)
    );
    assert_eq!(
        install(&record("default", 1, 5)),
        Decision::Refuse(Refusal::Older)
    );
    assert_eq!(
        install(&record("gpl", 6, 6)),
        Decision::Refuse(Refusal::OtherPack)
    );
}

#[test]
fn rollback_accepts_exactly_the_stored_previous_pack() {
    let active = record("default", 5, 5);
    let previous = record("default", 4, 4);
    let rollback = |candidate: &PackRecord| {
        decide(
            Some(&active),
            candidate,
            Request::Rollback {
                previous: &previous,
            },
        )
    };
    assert_eq!(rollback(&previous.clone()), Decision::Replace);
    // Same version, other manifest: not the previous pack.
    assert_eq!(
        rollback(&record("default", 4, 9)),
        Decision::Refuse(Refusal::NotThePrevious)
    );
    // An even older pack, or a newer one, is not the previous either.
    assert_eq!(
        rollback(&record("default", 3, 3)),
        Decision::Refuse(Refusal::NotThePrevious)
    );
    assert_eq!(
        rollback(&record("default", 6, 6)),
        Decision::Refuse(Refusal::NotThePrevious)
    );
    // The same older pack as an install is refused.
    assert_eq!(
        decide(Some(&active), &previous, Request::Install),
        Decision::Refuse(Refusal::Older)
    );
    // Another pack id is refused before anything else.
    let other = record("gpl", 4, 4);
    assert_eq!(
        decide(
            Some(&active),
            &other,
            Request::Rollback { previous: &other }
        ),
        Decision::Refuse(Refusal::OtherPack)
    );
    // A stored previous that shares the active version with another
    // manifest is a conflict, not a rollback.
    let twin = record("default", 5, 6);
    assert_eq!(
        decide(Some(&active), &twin, Request::Rollback { previous: &twin }),
        Decision::Refuse(Refusal::Conflict)
    );
    assert_eq!(
        decide(
            Some(&active),
            &active,
            Request::Rollback { previous: &active }
        ),
        Decision::Same
    );
    // Without an active pack only the previous one passes.
    let none = |candidate: &PackRecord| {
        decide(
            None,
            candidate,
            Request::Rollback {
                previous: &previous,
            },
        )
    };
    assert_eq!(none(&previous.clone()), Decision::Replace);
    assert_eq!(
        none(&record("default", 9, 9)),
        Decision::Refuse(Refusal::NotThePrevious)
    );
}

#[test]
fn refusals_say_why() {
    let texts: Vec<String> = [
        Refusal::OtherPack,
        Refusal::NotThePrevious,
        Refusal::Conflict,
        Refusal::Older,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        texts,
        [
            "another pack id",
            "not the previous pack",
            "same version, different manifest",
            "older than the active pack"
        ]
    );
}
