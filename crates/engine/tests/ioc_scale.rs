//! Scale: a million hash lines, the entry limits at their boundaries and,
//! in the ignored `measurements` test, the numbers the design relies on.
//! Run the measurements in a release build:
//! `cargo test --release -p antimalware-engine --test ioc_scale -- --ignored --nocapture`
#![cfg(test)]

mod ioc_common;

use std::collections::HashSet;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use antimalware_common::Sha256;
use antimalware_engine::ioc::limits::{ENTRIES_PER_LIST_MAX, FILE_MAX_BYTES, SHA256_ENTRIES_MAX};
use antimalware_engine::ioc::{Code, FileHasher, HashLimits, IocSet, IocSetBuilder, parse_list};
use antimalware_engine::rules::Source;
use ioc_common::{TempDir, codes, digests, hash_lines, head, load};

/// Generous: a debug build on a slow CI machine. Release parses a million
/// lines in well under a second (see `measurements`).
const BOUND: Duration = Duration::from_secs(60);

#[test]
fn a_million_hash_lines_parse_in_bounded_time() {
    let list = digests(1_000_000, 42);
    let text = head("sha256").replace("local-t", "local-big") + &hash_lines(&list);
    assert!(text.len() <= FILE_MAX_BYTES);
    let t = Instant::now();
    let parsed = parse_list(Source::Local, "big.ioc.txt", text.as_bytes());
    let parse = t.elapsed();
    assert_eq!(codes(&parsed), vec![]);
    assert_eq!(parsed.len(), 1_000_000);

    // The SHA-256 total: a second list fills it exactly, a third crosses it.
    let rest = SHA256_ENTRIES_MAX - 1_000_000;
    let fill = head("sha256").replace("local-t", "local-fill") + &hash_lines(&digests(rest, 43));
    let over = head("sha256").replace("local-t", "local-over") + &hash_lines(&digests(1, 44));
    let t = Instant::now();
    let mut builder = IocSetBuilder::new();
    builder.add(parsed);
    builder.add_file(Source::Local, "fill.ioc.txt", fill.as_bytes());
    builder.add_file(Source::Local, "over.ioc.txt", over.as_bytes());
    let load = builder.finish();
    let build = t.elapsed();
    let skipped: Vec<&str> = load.skipped_files().iter().map(AsRef::as_ref).collect();
    assert_eq!(skipped, ["over.ioc.txt"]);
    let set = load.set();
    assert_eq!(set.sha256_len(), SHA256_ENTRIES_MAX);
    for d in [list[0], list[999_999]] {
        assert!(set.lookup_sha256(&Sha256::from_bytes(d)).is_some());
    }
    println!("parse of 10^6 lines: {parse:?}; build of 2^20 entries: {build:?}");
    assert!(parse < BOUND, "{parse:?}");
    assert!(build < BOUND, "{build:?}");
}

#[test]
fn entries_per_list_at_the_boundary_and_one_past() {
    let mut text = head("ip");
    for n in 0..ENTRIES_PER_LIST_MAX {
        text.push_str(&format!("10.{}.{}.{}\n", n >> 16, (n >> 8) & 255, n & 255));
    }
    let full = parse_list(Source::Local, "t.ioc.txt", text.as_bytes());
    assert_eq!(codes(&full), vec![]);
    assert_eq!(full.len(), ENTRIES_PER_LIST_MAX);
    text.push_str("192.0.2.1\n192.0.2.2\n");
    let over = parse_list(Source::Local, "t.ioc.txt", text.as_bytes());
    let line = u32::try_from(ENTRIES_PER_LIST_MAX).unwrap() + 6;
    // One finding, then the read stops.
    assert_eq!(codes(&over), vec![(Code::I015, line, 1)]);
}

#[test]
fn a_list_of_exactly_the_size_limit_parses() {
    let mut text = head("ip") + "192.0.2.1\n";
    let comment = format!("#{}\n", " ".repeat(1000));
    while text.len() + comment.len() <= FILE_MAX_BYTES {
        text.push_str(&comment);
    }
    let pad = FILE_MAX_BYTES - text.len();
    text.push_str(&format!("#{}\n", " ".repeat(pad - 2)));
    assert_eq!(text.len(), FILE_MAX_BYTES);
    let t = Instant::now();
    let list = parse_list(Source::Local, "t.ioc.txt", text.as_bytes());
    println!("64 MiB of comments: {:?}", t.elapsed());
    assert_eq!(codes(&list), vec![]);
    assert_eq!(list.len(), 1);
}

fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches(" kB").trim().parse().ok())
        .unwrap_or(0)
}

/// Nanoseconds per call of `f` over `n` calls.
fn per_call(n: usize, mut f: impl FnMut(usize)) -> f64 {
    let t = Instant::now();
    for i in 0..n {
        f(i);
    }
    t.elapsed().as_nanos() as f64 / n as f64
}

#[test]
#[ignore = "measurement; run in release with --ignored --nocapture"]
fn measurements() {
    // Parse and build: 10^6 hash lines.
    let list = digests(1_000_000, 1);
    let text = head("sha256") + &hash_lines(&list);
    let rss0 = peak_rss_kib();
    let t = Instant::now();
    let parsed = parse_list(Source::Local, "t.ioc.txt", text.as_bytes());
    let parse = t.elapsed();
    let rss1 = peak_rss_kib();
    let t = Instant::now();
    let mut builder = IocSetBuilder::new();
    builder.add(parsed);
    let set = builder.finish().into_set();
    let build = t.elapsed();
    let rss2 = peak_rss_kib();
    println!(
        "10^6 hash lines: {} bytes of text; parse {parse:?}; build {build:?}; set {} bytes; peak RSS {rss0} -> {rss1} -> {rss2} KiB",
        text.len(),
        set.memory_bytes()
    );
    drop((set, text));

    // The hash set at three sizes, against a HashSet of the digests.
    for n in [10_000usize, 100_000, 1_000_000] {
        let list = digests(n, 2);
        let set = load(&[(
            Source::Local,
            "t.ioc.txt",
            &(head("sha256") + &hash_lines(&list)),
        )])
        .into_set();
        let misses = digests(n, 3);
        let lookups = 1_000_000;
        let hit_ns = per_call(lookups, |i| {
            black_box(set.lookup_sha256(&Sha256::from_bytes(list[(i * 7919) % n])));
        });
        let miss_ns = per_call(lookups, |i| {
            black_box(set.lookup_sha256(&Sha256::from_bytes(misses[(i * 7919) % n])));
        });
        let hashset: HashSet<[u8; 32]> = list.iter().copied().collect();
        let hs_ns = per_call(lookups, |i| {
            black_box(hashset.contains(&list[(i * 7919) % n]));
        });
        // hashbrown: a power-of-two bucket count with 7/8 usable, one
        // control byte per bucket plus a group of 16.
        let buckets = (hashset.capacity() * 8 / 7).next_power_of_two();
        let hs_bytes = buckets * 33 + 16;
        println!(
            "sha256 set n={n}: {:.1} bytes/entry, hit {hit_ns:.0} ns, miss {miss_ns:.0} ns; HashSet<[u8;32]>: {:.1} bytes/entry, hit {hs_ns:.0} ns",
            set.memory_bytes() as f64 / n as f64,
            hs_bytes as f64 / n as f64,
        );
    }

    // The IP set: 10^5 networks of mixed prefixes.
    let mut body = String::new();
    for n in 0..25_000u32 {
        body.push_str(&format!("{}\n", Ipv4Addr::from(0x0a00_0000 | (n * 256))));
        body.push_str(&format!("{}/24\n", Ipv4Addr::from(0x6400_0000 | (n * 256))));
        body.push_str(&format!(
            "{}\n",
            Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(n))
        ));
        body.push_str(&format!(
            "{}/48\n",
            Ipv6Addr::from((0x2001_0db8_u128 << 96) | (u128::from(n) << 80))
        ));
    }
    body.push_str("172.16.0.0/12\n2001:db8::/32\n");
    let set: IocSet = load(&[(Source::Local, "t.ioc.txt", &(head("ip") + &body))]).into_set();
    let v4: Vec<IpAddr> = (0..1000u32)
        .map(|n| IpAddr::V4(Ipv4Addr::from(0x6400_0000 | (n * 256 + 7))))
        .collect();
    let v6: Vec<IpAddr> = (0..1000u32)
        .map(|n| {
            IpAddr::V6(Ipv6Addr::from(
                (0x2001_0db8_u128 << 96) | (u128::from(n) << 80) | 5,
            ))
        })
        .collect();
    let miss: Vec<IpAddr> = (0..1000u32)
        .map(|n| IpAddr::V4(Ipv4Addr::from(0xc000_0200 | (n & 255))))
        .collect();
    let v4_ns = per_call(1_000_000, |i| {
        black_box(set.lookup_ip(v4[i % 1000]));
    });
    let v6_ns = per_call(1_000_000, |i| {
        black_box(set.lookup_ip(v6[i % 1000]));
    });
    let miss_ns = per_call(1_000_000, |i| {
        black_box(set.lookup_ip(miss[i % 1000]));
    });
    println!(
        "ip set of {} networks, {} bytes: v4 hit {v4_ns:.0} ns, v6 hit {v6_ns:.0} ns, v4 miss {miss_ns:.0} ns",
        set.ip_len(),
        set.memory_bytes()
    );

    // SHA-256 throughput: in memory, and through the hasher from a file in
    // the page cache.
    use sha2::Digest;
    let buf = vec![0x5au8; 256 << 20];
    let t = Instant::now();
    black_box(sha2::Sha256::digest(&buf));
    let mem = t.elapsed();
    println!(
        "sha2 in memory: {:.0} MB/s",
        buf.len() as f64 / mem.as_secs_f64() / 1e6
    );
    let dir = TempDir::new("throughput");
    let path = dir.file("f", &buf[..64 << 20]);
    let file = std::fs::File::open(path).unwrap();
    let mut hasher = FileHasher::new();
    let limits = HashLimits {
        max_bytes: u64::MAX,
        deadline: None,
    };
    hasher.hash(&file, &limits).unwrap();
    let mut best = Duration::MAX;
    for _ in 0..5 {
        let t = Instant::now();
        hasher.hash(&file, &limits).unwrap();
        best = best.min(t.elapsed());
    }
    println!(
        "FileHasher, 64 MiB from the page cache: {best:?} ({:.0} MB/s)",
        f64::from(64u32 << 20) / best.as_secs_f64() / 1e6
    );
}
