//! The combined check end to end on temp files: the EICAR test file in a
//! generated list, the cache, content changes, timestomping and list
//! updates.
#![cfg(test)]

mod ioc_common;

use std::fs::{File, FileTimes, OpenOptions};
use std::io::Write;
use std::time::{Duration, SystemTime};

use ioc_common::{TempDir, head, hex, load};
use syte_common::Sha256;
use syte_engine::ioc::limits::RACY_WINDOW;
use syte_engine::ioc::{
    FileHasher, FileKind, FileVerdict, HashLimits, IocSet, NotChecked, VerdictCache, check_file,
    open_regular,
};
use syte_engine::rules::Source;

/// The EICAR anti-virus test file, assembled at run time so the source
/// never holds it in one piece.
fn eicar() -> Vec<u8> {
    [
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-",
        "ANTIVIRUS-TEST-",
        "FILE!$H+H*",
    ]
    .concat()
    .into_bytes()
}

/// The well-known digest of the EICAR test file.
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

const LIMITS: HashLimits = HashLimits {
    max_bytes: 64 << 20,
    deadline: None,
};

fn set_with(digests: &[(&str, &str)]) -> IocSet {
    let body: String = digests
        .iter()
        .map(|(d, label)| format!("{d} {label}\n"))
        .collect();
    let text = head("sha256") + "#severity: critical\n" + &body;
    let load = load(&[(Source::Local, "t.ioc.txt", &text)]);
    assert!(load.diagnostics().is_empty(), "{:?}", load.diagnostics());
    load.into_set()
}

fn check<'s>(
    path: &std::path::Path,
    set: &'s IocSet,
    cache: &VerdictCache,
    hasher: &mut FileHasher,
) -> FileVerdict<'s> {
    let opened = open_regular(path).unwrap();
    check_file(opened.file(), set, cache, hasher, &LIMITS)
}

/// The digest and whether it came from the cache.
fn digest_of(verdict: &FileVerdict<'_>) -> (Sha256, bool) {
    match *verdict {
        FileVerdict::Clean { digest, cached, .. } => (digest, cached),
        FileVerdict::KnownBad { hit, cached, .. } => (hit.digest(), cached),
        FileVerdict::NotChecked(n) => panic!("{n}"),
    }
}

#[test]
fn end_to_end() {
    let dir = TempDir::new("check");
    let bad = dir.file("eicar.com", &eicar());
    let clean = dir.file("clean", b"nothing to see");
    let rewritten = dir.file("rewritten", b"version 1 content");
    let stomped = dir.file("stomped", b"version 1 content");
    // Let the files age past the racy window so their digests are cached.
    std::thread::sleep(RACY_WINDOW + Duration::from_millis(200));

    let digest = {
        let file = File::open(&bad).unwrap();
        FileHasher::new().hash(&file, &LIMITS).unwrap().digest
    };
    assert_eq!(digest.to_string(), EICAR_SHA256);
    let set = set_with(&[(&digest.to_string(), "EICAR-Test-File")]);
    let cache = VerdictCache::new(16);
    let mut hasher = FileHasher::new();

    // Known bad, with what the alert needs; then the same from the cache.
    for expect_cached in [false, true] {
        match check(&bad, &set, &cache, &mut hasher) {
            FileVerdict::KnownBad {
                hit,
                generation,
                cached,
            } => {
                assert_eq!(hit.digest(), digest);
                assert_eq!(hit.list().id(), "local-t");
                assert_eq!(hit.label(), Some("EICAR-Test-File"));
                assert_eq!(hit.list().severity(), syte_common::Severity::Critical);
                assert_eq!(generation, set.generation());
                assert_eq!(cached, expect_cached);
            }
            other => panic!("{other:?}"),
        }
    }
    for expect_cached in [false, true] {
        match check(&clean, &set, &cache, &mut hasher) {
            FileVerdict::Clean {
                generation, cached, ..
            } => {
                assert_eq!(generation, set.generation());
                assert_eq!(cached, expect_cached);
            }
            other => panic!("{other:?}"),
        }
    }

    // Same-size rewrite in place: a miss, and the new digest is not
    // cached while the file is within the racy window.
    let (before, _) = digest_of(&check(&rewritten, &set, &cache, &mut hasher));
    let refused = cache.stats().refused_recent;
    OpenOptions::new()
        .write(true)
        .open(&rewritten)
        .unwrap()
        .write_all(b"version 2 content")
        .unwrap();
    let (after, cached) = digest_of(&check(&rewritten, &set, &cache, &mut hasher));
    assert!(!cached);
    assert_ne!(after, before);
    assert_eq!(cache.stats().refused_recent, refused + 1);

    // Timestomp: new content, mtime restored; ctime still moves.
    let (before, _) = digest_of(&check(&stomped, &set, &cache, &mut hasher));
    let old_mtime = std::fs::metadata(&stomped).unwrap().modified().unwrap();
    let file = OpenOptions::new().write(true).open(&stomped).unwrap();
    (&file).write_all(b"version 2 content").unwrap();
    file.set_times(FileTimes::new().set_modified(old_mtime))
        .unwrap();
    drop(file);
    assert_eq!(
        std::fs::metadata(&stomped).unwrap().modified().unwrap(),
        old_mtime
    );
    let (after, cached) = digest_of(&check(&stomped, &set, &cache, &mut hasher));
    assert!(!cached);
    assert_ne!(after, before);

    // A list update: the cached clean file becomes known bad and the
    // cached bad file clean, from the cached digests, without rehashing.
    let clean_digest = digest_of(&check(&clean, &set, &cache, &mut hasher)).0;
    let updated = set_with(&[(&hex(clean_digest.as_bytes()), "Now-Listed")]);
    assert!(updated.generation() > set.generation());
    let misses = cache.stats().misses;
    match check(&clean, &updated, &cache, &mut hasher) {
        FileVerdict::KnownBad { hit, cached, .. } => {
            assert!(cached);
            assert_eq!(hit.label(), Some("Now-Listed"));
        }
        other => panic!("{other:?}"),
    }
    match check(&bad, &updated, &cache, &mut hasher) {
        FileVerdict::Clean {
            cached, generation, ..
        } => {
            assert!(cached);
            assert_eq!(generation, updated.generation());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(cache.stats().misses, misses);
}

#[test]
fn outcomes_without_a_verdict_are_not_cached() {
    let dir = TempDir::new("notchecked");
    let big = dir.file("big", &[0u8; 100]);
    let set = IocSet::empty();
    let cache = VerdictCache::new(16);
    let mut hasher = FileHasher::new();
    let small = HashLimits {
        max_bytes: 10,
        deadline: None,
    };
    let file = File::open(&big).unwrap();
    assert_eq!(
        check_file(&file, &set, &cache, &mut hasher, &small),
        FileVerdict::NotChecked(NotChecked::TooLarge { size: 100, max: 10 })
    );
    let dir_fd = File::open(dir.path()).unwrap();
    assert_eq!(
        check_file(&dir_fd, &set, &cache, &mut hasher, &LIMITS),
        FileVerdict::NotChecked(NotChecked::NotRegular(FileKind::Directory))
    );
    let past = HashLimits {
        max_bytes: u64::MAX,
        deadline: Some(std::time::Instant::now()),
    };
    assert!(matches!(
        check_file(&file, &set, &cache, &mut hasher, &past),
        FileVerdict::NotChecked(NotChecked::BudgetExceeded { hashed: 0, .. })
    ));
    let stats = cache.stats();
    assert_eq!((stats.inserts, stats.len, stats.refused_recent), (0, 0, 0));
    let _ = SystemTime::now();
}

#[test]
fn files_on_non_local_file_systems_bypass_the_cache() {
    // A sysfs file with a real size. Its timestamps can be as recent as
    // the first lookup on a fresh host.
    let path = std::path::Path::new("/sys/kernel/btf/vmlinux");
    let Ok(opened) = open_regular(path) else {
        eprintln!("skipped: {} is not readable", path.display());
        return;
    };
    let set = IocSet::empty();
    let cache = VerdictCache::new(16);
    let mut hasher = FileHasher::new();
    let first = check_file(opened.file(), &set, &cache, &mut hasher, &LIMITS);
    let (digest, cached) = digest_of(&first);
    assert!(!cached);
    assert_eq!(cache.stats().inserts, 0);
    assert_eq!(cache.stats().refused_recent, 0);
    assert_eq!(cache.stats().misses, 0);
    assert_eq!(cache.stats().len, 0);
    // Seed the cache at the exact age boundary without waiting for sysfs.
    let forged = Sha256::from_bytes([0xab; 32]);
    let identity = opened.identity();
    let latest = identity.mtime_ns().max(identity.ctime_ns());
    let changed = SystemTime::UNIX_EPOCH + Duration::from_nanos(u64::try_from(latest).unwrap());
    assert_eq!(
        cache.insert(identity, forged, changed),
        syte_engine::ioc::Insert::TooRecent
    );
    assert_eq!(
        cache.insert(identity, forged, changed + RACY_WINDOW),
        syte_engine::ioc::Insert::Stored
    );
    assert_eq!(cache.get(&identity), Some(forged));
    let hits = cache.stats().hits;
    let again = check_file(opened.file(), &set, &cache, &mut hasher, &LIMITS);
    assert_eq!(digest_of(&again), (digest, false));
    assert_eq!(cache.stats().hits, hits);
}
