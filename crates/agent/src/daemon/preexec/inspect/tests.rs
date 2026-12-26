use syte_common::Sha256;
use syte_engine::ioc::{IocSetBuilder, parse_list};

use super::*;

fn policy() -> ResponseConfig {
    ResponseConfig {
        mode: syte_common::Mode::Protect,
        pre_exec_list: "local-demo".into(),
        ..ResponseConfig::default()
    }
}

#[test]
fn disabled_and_invalid_budgets_never_inspect() {
    assert!(enabled(&policy()));
    for mode in [syte_common::Mode::Off, syte_common::Mode::Audit] {
        assert!(!enabled(&ResponseConfig { mode, ..policy() }));
    }
    assert!(!enabled(&ResponseConfig {
        pre_exec_list: String::new(),
        ..policy()
    }));
    for pre_exec_timeout_ms in [0, 251] {
        assert!(!enabled(&ResponseConfig {
            pre_exec_timeout_ms,
            ..policy()
        }));
    }
    for pre_exec_max_bytes in [0, (64 << 20) + 1] {
        assert!(!enabled(&ResponseConfig {
            pre_exec_max_bytes,
            ..policy()
        }));
    }
}

#[test]
fn apply_the_cap_even_before_a_cache_lookup() {
    let stats = Stats::default();
    let deadline = Instant::now();
    let policy = policy();
    let max = policy.pre_exec_max_bytes;
    let edge = limits(&policy, max, deadline, &stats).unwrap();
    assert_eq!(edge.max_bytes, max);
    assert_eq!(edge.deadline, Some(deadline));
    assert!(limits(&policy, max + 1, deadline, &stats).is_none());
    assert_eq!(stats.missed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.errors.load(Ordering::Relaxed), 0);
}

#[test]
fn same_digest_requires_the_selected_high_confidence_list_in_this_generation() {
    let digest = Sha256::from_bytes([7; 32]);
    for (id, confidence, expected) in [
        ("local-demo", "high", true),
        ("local-demo", "medium", false),
        ("local-demo-other", "high", false),
    ] {
        let text = format!(
            "#ioc-list 1\n#type: sha256\n#id: {id}\n#source: in-house\n\
             #license: MIT OR Apache-2.0\n#confidence: {confidence}\n{digest}\n"
        );
        let mut builder = IocSetBuilder::new();
        builder.add(parse_list(Source::Local, "demo.ioc.txt", text.as_bytes()));
        let set = builder.finish().into_set();
        let hit = set.lookup_sha256(&digest).unwrap();
        assert_eq!(selected(&policy(), hit.list()), expected);
    }
}

#[test]
fn exact_direct_names_only() {
    assert_eq!(child("/var/tmp/demo-1.bin"), Some("demo-1.bin"));
    for path in [
        "var/tmp/demo",
        "/tmp/demo",
        "/var/tmp/",
        "/var/tmp//demo",
        "/var/tmp/../demo",
        "/var/tmp/sub/demo",
        "/var/tmp/demo (deleted)",
        "/var/tmp/demo\n",
        "/var/tmp/Syte-Agent",
        "/var/tmp/SSH-askpass",
        "/var/tmp/systemd-private",
        "/var/tmp/pkexec",
        "/var/tmp/session-helper",
    ] {
        assert_eq!(child(path), None, "{path:?}");
    }
    assert_eq!(child(&format!("/var/tmp/{}", "a".repeat(256))), None);
}

#[test]
fn require_single_link_same_ordinary_owner_and_no_special_or_shared_write_bits() {
    assert!(ordinary(1001, 1001, 1001, 0o100755, 1));
    assert!(!ordinary(0, 0, 0, 0o755, 1));
    assert!(!ordinary(1001, 1002, 1001, 0o755, 1));
    assert!(!ordinary(1001, 1001, 0, 0o755, 1));
    for links in [0, 2] {
        assert!(!ordinary(1001, 1001, 1001, 0o755, links));
    }
    for mode in [0o644, 0o4775, 0o4755, 0o2755, 0o1755, 0o775, 0o757] {
        assert!(!ordinary(1001, 1001, 1001, mode, 1));
    }
}
