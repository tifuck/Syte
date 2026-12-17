//! Lookups in the built set, precedence across lists and the failure
//! policy of IOC-LISTS.md 2.3.
#![cfg(test)]

mod ioc_common;

use std::net::IpAddr;

use antimalware_common::Sha256;
use antimalware_engine::ioc::limits::{IP_ENTRIES_MAX, LABELS_MAX, LISTS_MAX};
use antimalware_engine::ioc::{Code, IocSet, IocSetBuilder, parse_list};
use antimalware_engine::rules::{PackStatus, Source};
use ioc_common::{digests, findings, hash_lines, head, hex, load, pack_head};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn ip_set(body: &str) -> IocSet {
    let text = head("ip") + body;
    let load = load(&[(Source::Local, "t.ioc.txt", &text)]);
    assert!(
        load.diagnostics().iter().all(|d| d.code() == Code::I104),
        "{:?}",
        load.diagnostics()
    );
    load.into_set()
}

/// The matched network as `addr/prefix` and the label.
fn hit(set: &IocSet, addr: &str) -> Option<(String, Option<String>)> {
    set.lookup_ip(ip(addr)).map(|m| {
        (
            format!("{}/{}", m.network().addr(), m.network().prefix()),
            m.label().map(str::to_owned),
        )
    })
}

#[test]
fn sha256_membership_at_the_ends_and_the_middle() {
    let mut list = digests(1000, 7);
    let text = head("sha256") + &hash_lines(&list);
    let set = load(&[(Source::Local, "t.ioc.txt", &text)]).into_set();
    assert_eq!(set.sha256_len(), 1000);
    list.sort_unstable();
    for d in [list[0], list[499], list[500], list[999]] {
        let m = set.lookup_sha256(&Sha256::from_bytes(d)).unwrap();
        assert_eq!(m.digest().as_bytes(), &d);
        assert_eq!(m.list().id(), "local-t");
        assert_eq!(m.label(), None);
    }
    let mut between = list[499];
    between[31] ^= 1;
    for d in [[0; 32], [0xff; 32], between] {
        assert!(!list.contains(&d));
        assert!(
            set.lookup_sha256(&Sha256::from_bytes(d)).is_none(),
            "{}",
            hex(&d)
        );
    }
    assert!(
        IocSet::empty()
            .lookup_sha256(&Sha256::from_bytes([0; 32]))
            .is_none()
    );
}

#[test]
fn sha256_match_carries_list_and_label() {
    let d = digests(2, 3);
    let text = format!(
        "{}#severity: medium\n#confidence: high\n{} Example.Family\n{}\n",
        head("sha256")
            .replace("in-house", "https://example.com/feed")
            .replace("MIT OR Apache-2.0", "CC0-1.0"),
        hex(&d[0]),
        hex(&d[1])
    );
    let set = load(&[(Source::Local, "t.ioc.txt", &text)]).into_set();
    let m = set.lookup_sha256(&Sha256::from_bytes(d[0])).unwrap();
    assert_eq!(m.label(), Some("Example.Family"));
    assert_eq!(m.list().license(), "CC0-1.0");
    assert_eq!(m.list().severity(), antimalware_common::Severity::Medium);
    assert_eq!(m.list().confidence(), antimalware_common::Confidence::High);
    assert_eq!(
        set.lookup_sha256(&Sha256::from_bytes(d[1]))
            .unwrap()
            .label(),
        None
    );
}

#[test]
fn nested_networks_match_the_most_specific() {
    let set = ip_set(
        "198.51.100.0/24 wide\n198.51.100.128/25 half\n198.51.100.200 host\n2001:db8::/32 v6-wide\n2001:db8:1::/48 v6-narrow\n2001:db8:1::1/128 v6-host\n",
    );
    assert_eq!(
        hit(&set, "198.51.100.200"),
        Some(("198.51.100.200/32".into(), Some("host".into())))
    );
    assert_eq!(
        hit(&set, "198.51.100.201"),
        Some(("198.51.100.128/25".into(), Some("half".into())))
    );
    assert_eq!(
        hit(&set, "198.51.100.1"),
        Some(("198.51.100.0/24".into(), Some("wide".into())))
    );
    assert_eq!(hit(&set, "198.51.101.0"), None);
    assert_eq!(
        hit(&set, "2001:db8:1::1"),
        Some(("2001:db8:1::1/128".into(), Some("v6-host".into())))
    );
    assert_eq!(
        hit(&set, "2001:db8:1::2"),
        Some(("2001:db8:1::/48".into(), Some("v6-narrow".into())))
    );
    assert_eq!(
        hit(&set, "2001:db8:2::"),
        Some(("2001:db8::/32".into(), Some("v6-wide".into())))
    );
    assert_eq!(hit(&set, "2001:db9::"), None);
    assert_eq!(set.ip_len(), 6);
}

#[test]
fn ipv4_mapped_addresses_compare_as_ipv4_and_families_stay_apart() {
    let set = ip_set("192.0.2.0/24 v4\n::ffff:203.0.113.0/120 mapped-net\n2001:db8::/32 v6\n");
    // A mapped value matches an IPv4 network.
    assert_eq!(
        hit(&set, "::ffff:192.0.2.9"),
        Some(("192.0.2.0/24".into(), Some("v4".into())))
    );
    // A mapped network was stored as IPv4.
    assert_eq!(
        hit(&set, "203.0.113.5"),
        Some(("203.0.113.0/24".into(), Some("mapped-net".into())))
    );
    // IPv4-compatible (not mapped) is IPv6 and matches nothing here.
    assert_eq!(hit(&set, "::192.0.2.9"), None);
    // An IPv6 network never matches IPv4 values and the other way round.
    let set = ip_set("::/0\n");
    assert_eq!(hit(&set, "192.0.2.1"), None);
    assert_eq!(hit(&set, "::ffff:192.0.2.1"), None);
    assert!(hit(&set, "2001:db8::1").is_some());
    let set = ip_set("0.0.0.0/0 all\n");
    assert_eq!(
        hit(&set, "198.51.100.1"),
        Some(("0.0.0.0/0".into(), Some("all".into())))
    );
    assert_eq!(
        hit(&set, "::ffff:198.51.100.1"),
        Some(("0.0.0.0/0".into(), Some("all".into())))
    );
    assert_eq!(hit(&set, "2001:db8::1"), None);
}

#[test]
fn host_networks_and_edges() {
    let set = ip_set("192.0.2.1/32\n192.0.2.255\n2001:db8::ffff/128\n255.255.255.255\n0.0.0.0\n");
    for addr in [
        "192.0.2.1",
        "192.0.2.255",
        "2001:db8::ffff",
        "255.255.255.255",
        "0.0.0.0",
    ] {
        assert!(hit(&set, addr).is_some(), "{addr}");
    }
    for addr in [
        "192.0.2.0",
        "192.0.2.2",
        "2001:db8::fffe",
        "255.255.255.254",
        "0.0.0.1",
    ] {
        assert!(hit(&set, addr).is_none(), "{addr}");
    }
}

#[test]
fn precedence_local_over_pack_then_path_order() {
    let d = digests(1, 11)[0];
    let pack = format!("{}{} PackLabel\n", pack_head("sha256", "a-pack"), hex(&d));
    let local_b = format!(
        "{}{} LocalB\n",
        head("sha256").replace("local-t", "local-b"),
        hex(&d)
    );
    let local_a = format!(
        "{}{} LocalA\n",
        head("sha256").replace("local-t", "local-a"),
        hex(&d)
    );
    let load = load(&[
        (Source::PackagedPack, "a-pack.ioc.txt", &pack),
        (Source::Local, "b.ioc.txt", &local_b),
        (Source::Local, "a.ioc.txt", &local_a),
    ]);
    assert_eq!(load.pack(), PackStatus::Loaded);
    let set = load.into_set();
    let m = set.lookup_sha256(&Sha256::from_bytes(d)).unwrap();
    assert_eq!((m.list().id(), m.label()), ("local-a", Some("LocalA")));
    let ids: Vec<&str> = set.lists().iter().map(|l| l.id()).collect();
    assert_eq!(ids, ["local-a", "local-b", "a-pack"]);
    // Equal networks follow the same rule.
    let pack = pack_head("ip", "b-pack") + "192.0.2.0/24 pack\n";
    let local = head("ip") + "192.0.2.0/24 local\n";
    let set = ioc_common::load(&[
        (Source::PackagedPack, "b-pack.ioc.txt", &pack),
        (Source::Local, "t.ioc.txt", &local),
    ])
    .into_set();
    assert_eq!(hit(&set, "192.0.2.1").unwrap().1.as_deref(), Some("local"));
}

#[test]
fn a_bad_pack_list_fails_every_pack_list_and_locals_still_load() {
    let good = pack_head("ip", "good") + "192.0.2.0/24\n";
    let bad = pack_head("ip", "bad") + "192.0.2.1/24\n";
    let local = head("ip") + "198.51.100.1\n";
    let load = load(&[
        (Source::PackagedPack, "good.ioc.txt", &good),
        (Source::PackagedPack, "bad.ioc.txt", &bad),
        (Source::Local, "t.ioc.txt", &local),
    ]);
    assert_eq!(load.pack(), PackStatus::Failed);
    assert!(load.diagnostics().iter().any(|d| d.code() == Code::I012));
    let set = load.into_set();
    assert!(set.lookup_ip(ip("192.0.2.1")).is_none());
    assert!(set.lookup_ip(ip("198.51.100.1")).is_some());
}

#[test]
fn an_updated_pack_replaces_the_packaged_pack() {
    let packaged = pack_head("ip", "old") + "192.0.2.0/24\n";
    let updated = pack_head("ip", "new") + "198.51.100.0/24\n";
    let load = load(&[
        (Source::PackagedPack, "old.ioc.txt", &packaged),
        (Source::UpdatedPack, "new.ioc.txt", &updated),
    ]);
    assert_eq!(load.pack(), PackStatus::Loaded);
    let set = load.into_set();
    assert!(set.lookup_ip(ip("192.0.2.1")).is_none());
    assert!(set.lookup_ip(ip("198.51.100.1")).is_some());
    assert_eq!(ioc_common::load(&[]).pack(), PackStatus::Absent);
}

#[test]
fn local_files_are_skipped_one_by_one() {
    let good = head("ip").replace("local-t", "local-good") + "192.0.2.1\n";
    let bad = head("ip").replace("local-t", "local-bad") + "192.0.2.300\n";
    let dup = head("ip").replace("local-t", "local-good") + "198.51.100.1\n";
    let mut builder = IocSetBuilder::new();
    assert!(builder.add_file(Source::Local, "a.ioc.txt", good.as_bytes()));
    assert!(builder.add_file(Source::Local, "b.ioc.txt", bad.as_bytes()));
    assert!(builder.add_file(Source::Local, "c.ioc.txt", dup.as_bytes()));
    assert!(builder.add_file(Source::Local, "sub/d.ioc.txt", good.as_bytes()));
    assert!(!builder.add_file(Source::Local, "e.rules.yaml", good.as_bytes()));
    assert!(!builder.add_file(Source::Local, ".hidden.ioc.txt", good.as_bytes()));
    let load = builder.finish();
    let skipped: Vec<&str> = load.skipped_files().iter().map(AsRef::as_ref).collect();
    assert_eq!(skipped, ["b.ioc.txt", "c.ioc.txt"]);
    let codes: Vec<(Code, &str)> = load
        .diagnostics()
        .iter()
        .map(|d| (d.code(), d.path()))
        .collect();
    assert_eq!(
        codes,
        [
            (Code::I101, "sub/d.ioc.txt"),
            (Code::I012, "b.ioc.txt"),
            (Code::I014, "c.ioc.txt")
        ]
    );
    let set = load.into_set();
    assert!(set.lookup_ip(ip("192.0.2.1")).is_some());
    assert!(set.lookup_ip(ip("198.51.100.1")).is_none());
}

#[test]
fn duplicate_ids_in_a_pack_fail_it() {
    let a = pack_head("ip", "same") + "192.0.2.1\n";
    let mut builder = IocSetBuilder::new();
    builder.add(parse_list(
        Source::PackagedPack,
        "same.ioc.txt",
        a.as_bytes(),
    ));
    builder.add(parse_list(
        Source::PackagedPack,
        "same.ioc.txt",
        a.as_bytes(),
    ));
    let load = builder.finish();
    assert_eq!(load.pack(), PackStatus::Failed);
    assert_eq!(findings(load.diagnostics()), [(Code::I014, 0, 0)]);
}

#[test]
fn totals_at_the_boundary_and_one_past() {
    // Lists: the 256th list loads, the 257th is skipped.
    let texts: Vec<(String, String)> = (0..=LISTS_MAX)
        .map(|n| {
            (
                format!("l{n:03}.ioc.txt"),
                head("ip").replace("local-t", &format!("local-{n}")) + "192.0.2.1\n",
            )
        })
        .collect();
    let files: Vec<(Source, &str, &str)> = texts
        .iter()
        .map(|(p, t)| (Source::Local, p.as_str(), t.as_str()))
        .collect();
    let load = load(&files);
    assert_eq!(load.skipped_files().len(), 1);
    assert_eq!(
        &*load.skipped_files()[0],
        format!("l{LISTS_MAX:03}.ioc.txt")
    );
    assert_eq!(findings(load.diagnostics()), [(Code::I015, 0, 0)]);
    assert_limit(load.diagnostics(), "`Lists loaded in total` (256)");
    assert_eq!(load.set().lists().len(), LISTS_MAX);

    // IP entries: a list at the total, then one more entry in another list.
    let mut body = String::new();
    for n in 0..IP_ENTRIES_MAX {
        body.push_str(&format!("10.{}.{}.{}\n", n >> 16, (n >> 8) & 255, n & 255));
    }
    let full = head("ip").replace("local-t", "local-full") + &body;
    let more = head("ip").replace("local-t", "local-more") + "192.0.2.1\n";
    let load = ioc_common::load(&[
        (Source::Local, "a.ioc.txt", &full),
        (Source::Local, "b.ioc.txt", &more),
    ]);
    let skipped: Vec<&str> = load.skipped_files().iter().map(AsRef::as_ref).collect();
    assert_eq!(skipped, ["b.ioc.txt"]);
    assert_eq!(findings(load.diagnostics()), [(Code::I015, 0, 0)]);
    assert_limit(load.diagnostics(), "`IP entries loaded in total` (262144)");
    assert_eq!(load.set().ip_len(), IP_ENTRIES_MAX);

    // Labels: the total is reached by one list; a second list with only
    // known labels loads, one with a new label does not.
    let mut body = String::new();
    for n in 0..LABELS_MAX {
        body.push_str(&format!("10.{}.{}.0/24 L{n}\n", n >> 8, n & 255));
    }
    let full = head("ip").replace("local-t", "local-labels") + &body;
    let known = head("ip").replace("local-t", "local-known") + "192.0.2.1 L7\n";
    let new = head("ip").replace("local-t", "local-new") + "192.0.2.2 L-new\n";
    let load = ioc_common::load(&[
        (Source::Local, "a.ioc.txt", &full),
        (Source::Local, "b.ioc.txt", &known),
        (Source::Local, "c.ioc.txt", &new),
    ]);
    let skipped: Vec<&str> = load.skipped_files().iter().map(AsRef::as_ref).collect();
    assert_eq!(skipped, ["c.ioc.txt"]);
    assert_eq!(findings(load.diagnostics()), [(Code::I015, 0, 0)]);
    assert_limit(
        load.diagnostics(),
        "`Distinct labels loaded in total` (65536)",
    );
    let set = load.into_set();
    let m = set.lookup_ip(ip("192.0.2.1")).unwrap();
    assert_eq!((m.list().id(), m.label()), ("local-known", Some("L7")));
}

/// The single finding names `limit` and its value.
fn assert_limit(diags: &[antimalware_engine::ioc::Diagnostic], limit: &str) {
    let [finding] = diags else {
        panic!("{diags:?}");
    };
    assert!(
        finding
            .message()
            .contains(&format!("over the limit {limit}")),
        "{}",
        finding.message()
    );
}

#[test]
fn memory_counts_each_entry_and_label() {
    // 36 bytes per digest (32 and a 4-byte index into the metadata), 8 per
    // IPv4 and 20 per IPv6 network, a label's length plus 16, and 8 per
    // distinct (list, label) pair.
    let hashes = head("sha256").replace("local-t", "local-h") + &hash_lines(&digests(3, 1));
    let ips = head("ip").replace("local-t", "local-i")
        + "192.0.2.1\n198.51.100.0/24 abc\n2001:db8::/32 abc\n203.0.113.0/24 de\n";
    let load = load(&[
        (Source::Local, "h.ioc.txt", &hashes),
        (Source::Local, "i.ioc.txt", &ips),
    ]);
    assert!(load.diagnostics().is_empty(), "{:?}", load.diagnostics());
    let set = load.set();
    assert_eq!((set.sha256_len(), set.ip_len()), (3, 4));
    let metas = 1 + 3;
    assert_eq!(
        set.memory_bytes(),
        3 * 36 + 3 * 8 + 20 + (3 + 16) + (2 + 16) + metas * 8
    );
}

#[test]
fn generations_increase_and_sets_are_shareable() {
    fn shareable<T: Send + Sync>(_: &T) {}
    let a = IocSet::empty();
    let b = load(&[]).into_set();
    assert!(b.generation() > a.generation());
    shareable(&a);
    assert!(a.memory_bytes() == 0);
}
