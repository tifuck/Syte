//! Operator approvals and local-only network lookups, independent of the
//! ordinary parser's reserved domain type.
#![cfg(test)]

mod ioc_common;

use sha2::Digest;
use syte_common::{NameText, Sha256, WallTime};
use syte_engine::ioc::network::{
    Approval, Gap, LoadError, MAX_BYTES, MAX_LINES, MAX_LISTS, NetworkIndicators, Publication,
    digest,
};
use syte_engine::ioc::{Code, parse_list};
use syte_engine::rules::Source;

const DAY: u64 = 86_400 * 1_000_000_000;
const PUBLISHED: u64 = 1_709_164_800_000_000_000; // 2024-02-29 UTC

fn at(offset: u64) -> WallTime {
    WallTime::from_unix_nanos(PUBLISHED + offset)
}

fn list(kind: &str, id: &str, entries: &str) -> String {
    let header = ioc_common::head(kind).replace("local-t", id);
    format!("{header}#date: 2024-02-29\n{entries}\n")
}

fn approved(text: &str, expiry: u64) -> (&[u8], Approval) {
    (
        text.as_bytes(),
        Approval {
            sha256: Sha256::from_bytes(sha2::Sha256::digest(text).into()),
            published: at(0),
            expires: at(expiry),
        },
    )
}

#[test]
fn most_specific_live_prefix_and_provenance_at_lookup_not_reload() {
    let base = list("ip", "local-base", "192.0.2.0/24\n2001:db8::/32");
    let narrow = list("ip", "local-extra", "::ffff:192.0.2.0/121\n2001:db8::1");
    let files = [approved(&base, 2 * DAY), approved(&narrow, DAY)];
    let set = NetworkIndicators::load(&files, Some(at(0))).unwrap();
    let peer = |s: &str, t| set.lookup_peer(s.parse().unwrap(), Some(at(t)));
    for (address, prefix) in [
        ("192.0.2.127:80", 25),
        ("[::ffff:192.0.2.1]:80", 25),
        ("[2001:db8::1]:80", 128),
    ] {
        let result = peer(address, DAY - 1).unwrap();
        assert_eq!(result.expired, 0);
        let hit = result.hit.unwrap();
        assert_eq!(hit.indicator.prefix(), prefix);
        assert_eq!(hit.list, "local-extra");
        assert_eq!(hit.source, "in-house");
        assert_eq!(hit.license, "MIT OR Apache-2.0");
        assert_eq!(hit.approval, files[1].1);
        assert_eq!(hit.matched_at, at(DAY - 1));
        assert_eq!(hit.generation, set.generation());
        assert!(hit.publication.is_none());
    }
    assert_eq!(
        peer("192.0.2.128:80", DAY - 1)
            .unwrap()
            .hit
            .unwrap()
            .indicator
            .prefix(),
        24
    );
    let fallback = peer("192.0.2.1:80", DAY).unwrap();
    assert_eq!(fallback.expired, 1);
    assert_eq!(fallback.hit.unwrap().list, "local-base");
    assert!(peer("198.51.100.1:80", DAY).unwrap().hit.is_none());
    assert_eq!(peer("192.0.2.1:80", 2 * DAY), Err(Gap::Expired));
    assert_eq!(peer("192.0.2.1:80", DAY), Err(Gap::Clock));
}

#[test]
fn reject_future_expired_undated_or_unapproved_generations() {
    let text = list("ip", "local-ip", "192.0.2.1");
    let (bytes, approval) = approved(&text, DAY);
    for now in [
        None,
        Some(WallTime::from_unix_nanos(PUBLISHED - 1)),
        Some(at(DAY)),
    ] {
        assert_eq!(
            NetworkIndicators::load(&[(bytes, approval)], now).err(),
            Some(LoadError::Time)
        );
    }
    let load = |text: &str| NetworkIndicators::load(&[approved(text, 30 * DAY)], Some(at(0)));
    let running = load(&text).unwrap();
    let changed = text.replace("192.0.2.1", "192.0.2.2");
    assert_eq!(
        NetworkIndicators::load(&[(changed.as_bytes(), approval)], Some(at(0))).err(),
        Some(LoadError::Digest)
    );
    assert_eq!(
        NetworkIndicators::load(&[approved(&text, 30 * DAY + 1)], Some(at(0))).err(),
        Some(LoadError::Time)
    );
    for bad in [
        text.replace("#date: 2024-02-29\n", ""),
        text.replace("2024-02-29", "2023-02-29"),
        text.replace("in-house", "https://example.com"),
        text.replace("local-ip", "pack-ip"),
        text.replace("MIT OR Apache-2.0", "LicenseRef-unknown"),
        text.replace("192.0.2.1", "192.0.2.1/24"),
        text.replace("#type: ip", "#type: ip\n#type: ip"),
    ] {
        assert_eq!(load(&bad).err(), Some(LoadError::Invalid));
    }
    let peer = "192.0.2.1:80".parse().unwrap();
    assert_eq!(running.lookup_peer(peer, None), Err(Gap::Clock));
    assert!(
        running
            .lookup_peer(peer, Some(at(DAY)))
            .unwrap()
            .hit
            .is_some()
    );
    let removed = NetworkIndicators::load(&[], Some(at(DAY))).unwrap();
    assert_ne!(removed.generation(), running.generation());
    assert_eq!(removed.lookup_peer(peer, Some(at(DAY))), Err(Gap::Absent));
    for invalid in [
        "0.0.0.0:80",
        "[::]:80",
        "[::ffff:0.0.0.0]:80",
        "[ff02::1]:80",
        "192.0.2.1:0",
    ] {
        assert_eq!(
            running.lookup_peer(invalid.parse().unwrap(), Some(at(DAY))),
            Err(Gap::InvalidPeer)
        );
    }
}

#[test]
fn domain_matching_is_opt_in_exact_or_explicit_descendants_only() {
    let text = list(
        "domain",
        "local-names",
        "Example.Com.\n*.A.Example.Com\n*.b.a.example.com.\nX.B.A.Example.Com",
    );
    let ordinary = parse_list(Source::Local, "t.ioc.txt", text.as_bytes());
    assert!(
        ordinary
            .diagnostics()
            .iter()
            .any(|d| d.code() == Code::I009)
    );
    let set = NetworkIndicators::load(&[approved(&text, DAY)], Some(at(0))).unwrap();
    for (question, matched) in [
        ("EXAMPLE.com.", Some("example.com")),
        ("www.example.com", None),
        ("a.example.com", None),
        ("xa.example.com", None),
        ("example.com.test", None),
        ("b.a.example.com", Some("*.a.example.com")),
        ("x.b.a.example.com", Some("x.b.a.example.com")),
        ("A.Y.B.a.example.com.", Some("*.b.a.example.com")),
    ] {
        let hit = set
            .lookup_domain(&question.into(), Some(at(1)))
            .unwrap()
            .hit;
        assert_eq!(hit.map(|h| h.indicator), matched, "{question}");
    }
    assert_eq!(
        set.lookup_domain(&"example.com".into(), Some(at(DAY))),
        Err(Gap::Expired)
    );
    assert_eq!(
        NetworkIndicators::load(&[approved(&text, DAY)], Some(at(DAY))).err(),
        Some(LoadError::Time)
    );
}

#[test]
fn malformed_list_or_question_cannot_match_a_prefix() {
    let valid = list("domain", "local-t", "example.com");
    let load = |text: &str| NetworkIndicators::load(&[approved(text, DAY)], Some(at(0)));
    let set = load(&valid).unwrap();
    let long_label = format!("{}.example.com", "x".repeat(64));
    let long_name = format!("{}z.test", "a.".repeat(124));
    for malformed in [
        "",
        ".",
        "-a.test",
        "a-.test",
        "a..test",
        ".example.com",
        "example.com..",
        "*.test",
        "a*x.test",
        "example.com:80",
        "192.0.2.1",
        "a.é.test",
        "a\0.test",
        &long_label,
        &long_name,
    ] {
        let text = list("domain", "local-t", malformed);
        assert_eq!(load(&text).err(), Some(LoadError::Invalid), "{malformed}");
        assert_eq!(
            set.lookup_domain(&malformed.into(), Some(at(1))),
            Err(Gap::InvalidName)
        );
    }
    for name in [
        NameText::from_partial_bytes(b"example.com"),
        NameText::from_bytes(b"\xff.example.com"),
    ] {
        assert_eq!(set.lookup_domain(&name, Some(at(1))), Err(Gap::InvalidName));
    }
}

#[test]
fn conflicts_are_unknown_until_one_approval_expires() {
    let first = list("domain", "local-a", "example.com");
    let second = list("domain", "local-b", "Example.com.");
    let files = [approved(&first, DAY), approved(&second, DAY * 2)];
    let set = NetworkIndicators::load(&files, Some(at(1))).unwrap();
    let name = "example.com".into();
    assert_eq!(set.lookup_domain(&name, Some(at(2))), Err(Gap::Ambiguous));
    let resolved = set.lookup_domain(&name, Some(at(DAY))).unwrap();
    assert_eq!(resolved.expired, 1);
    assert_eq!(resolved.hit.unwrap().list, "local-b");
    assert_eq!(
        NetworkIndicators::load(&[files[0]; 2], Some(at(1))).err(),
        Some(LoadError::Invalid)
    );
}

#[test]
fn imported_hosts_only_with_bounded_validity_and_stable_provenance() {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    let publication = Publication {
        edition: 2,
        manifest: digest(b"synthetic manifest"),
        signer: digest(b"synthetic signer"),
    };
    let now = Some(at(1));
    let load = |text: &str, expiry| {
        NetworkIndicators::load_import(&[approved(text, expiry)], now, publication)
    };
    // Synthetic neighbors of documentation ranges, never contacted.
    let v4 = Ipv4Addr::new(192, 0, 2, 255).to_bits() + 1;
    let v6 =
        Ipv6Addr::from_bits(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).to_bits() + (1 << 96));
    let peer = Ipv4Addr::from_bits(v4);
    let hosts = list("ip", "local-hosts", &format!("{peer}\n{v6}"));
    let set = load(&hosts, DAY).unwrap();
    for addr in [peer.into(), peer.to_ipv6_mapped().into(), v6.into()] {
        let hit = set
            .lookup_peer(SocketAddr::new(addr, 80), now)
            .unwrap()
            .hit
            .unwrap();
        assert_eq!(hit.publication, Some(publication));
        assert_eq!(hit.approval, approved(&hosts, DAY).1);
    }
    assert!(
        set.lookup_peer(SocketAddr::new(Ipv4Addr::from_bits(v4 + 1).into(), 80), now)
            .unwrap()
            .hit
            .is_none()
    );
    assert_eq!(load(&hosts, DAY + 1).err(), Some(LoadError::Time));
    assert_eq!(
        set.lookup_peer(SocketAddr::new(peer.into(), 80), Some(at(DAY))),
        Err(Gap::Expired)
    );
    let names = list("domain", "local-names", "Example.com.");
    let set = load(&names, DAY).unwrap();
    assert_eq!(
        set.lookup_domain(&"example.com".into(), now)
            .unwrap()
            .hit
            .unwrap()
            .publication,
        Some(publication)
    );
    for near in ["a.example.com", "notexample.com", "example.com.test"] {
        assert!(set.lookup_domain(&near.into(), now).unwrap().hit.is_none());
    }
    for bad in [
        "0.0.0.0/0",
        "127.0.0.1",
        "192.0.2.1",
        "::ffff:127.0.0.1",
        "::1",
        "2001:db8::1",
        &format!("{peer}/24"),
        &format!("{peer}\n::ffff:{peer}"),
    ] {
        assert_eq!(
            load(&list("ip", "local-ip", bad), DAY).err(),
            Some(LoadError::Invalid),
            "{bad}"
        );
    }
    for bad in [
        "*.example.com",
        "a.local",
        "a.arpa",
        "a.012",
        "example.com\nEXAMPLE.COM.",
    ] {
        assert_eq!(
            load(&list("domain", "local-d", bad), DAY).err(),
            Some(LoadError::Invalid),
            "{bad}"
        );
    }
    let second = list("domain", "local-extra", "example.com");
    assert_eq!(
        NetworkIndicators::load_import(
            &[approved(&names, DAY), approved(&second, DAY)],
            now,
            publication
        )
        .err(),
        Some(LoadError::Invalid)
    );
    // Verify every digest before parsing even the first list.
    let invalid = approved("malformed", DAY);
    assert_eq!(
        NetworkIndicators::load_import(
            &[invalid, (second.as_bytes(), approved(&names, DAY).1)],
            now,
            publication
        )
        .err(),
        Some(LoadError::Digest)
    );
}

#[test]
fn input_budgets_cover_whole_generation() {
    let file = list("ip", "local-ip", "192.0.2.1");
    let item = approved(&file, DAY);
    let limit = Some(LoadError::Limit);
    assert_eq!(
        NetworkIndicators::load(&[item; MAX_LISTS + 1], Some(at(1))).err(),
        limit
    );
    for oversized in ["x".repeat(MAX_BYTES), "\n".repeat(MAX_LINES)] {
        assert_eq!(
            NetworkIndicators::load(&[item, approved(&oversized, DAY)], Some(at(1))).err(),
            limit
        );
    }
}
