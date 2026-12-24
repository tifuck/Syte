//! First-seen executable paths: batches, repeats, the bounds, reopening and
//! the load at startup.
#![cfg(test)]

mod support;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, params};
use support::TempDir;
use syte_common::{PathText, WallTime};
use syte_store::{
    EXE_BATCH_MAX, EXE_PATH_MAX_BYTES, EXE_PATHS_MAX, EXE_PATHS_MAX_BYTES, Error, ExeBaseline,
    ExeObservation, ExeOutcome, ExePath, Retention, Store, StoredExePath,
};

use ExeOutcome::{Existing, Full, New};

fn open(tmp: &TempDir) -> (Store, PathBuf) {
    let dir = tmp.path().join("state");
    (Store::open(&dir).unwrap(), dir)
}

fn raw(dir: &Path) -> Connection {
    Connection::open(dir.join("store.db")).unwrap()
}

fn at(ns: u64) -> WallTime {
    WallTime::from_unix_nanos(ns)
}

/// Records `(path, time, learned)` observations as one batch.
fn record(store: &mut Store, seen: &[(&[u8], u64, bool)]) -> Result<Vec<ExeOutcome>, Error> {
    let texts: Vec<PathText> = seen.iter().map(|s| PathText::from_bytes(s.0)).collect();
    let batch: Vec<ExeObservation<'_>> = texts
        .iter()
        .zip(seen)
        .map(|(text, s)| ExeObservation {
            path: ExePath::new(text).unwrap(),
            at: at(s.1),
            learned: s.2,
        })
        .collect();
    store.record_exe_paths(&batch)
}

/// Records each path in full batches; the outcomes in order.
fn fill(store: &mut Store, paths: &[Vec<u8>]) -> Vec<ExeOutcome> {
    paths
        .chunks(EXE_BATCH_MAX)
        .flat_map(|chunk| {
            let seen: Vec<_> = chunk.iter().map(|p| (p.as_slice(), 1, true)).collect();
            record(store, &seen).unwrap()
        })
        .collect()
}

fn stored(path: &[u8], first: u64, last: u64, count: u64, learned: bool) -> StoredExePath {
    StoredExePath {
        path: path.to_vec(),
        first_seen: at(first),
        last_seen: at(last),
        count,
        learned,
    }
}

/// `n` as a path of exactly `len` bytes, in an order unlike byte order.
fn path(n: usize, len: usize) -> Vec<u8> {
    let mut path = format!("/{:05}", n * 7919 % 100_000).into_bytes();
    assert!(path.len() <= len);
    path.resize(len, b'x');
    path
}

#[test]
fn only_complete_absolute_paths_are_accepted() {
    let ok = |bytes: &[u8]| ExePath::new(&PathText::from_bytes(bytes)).is_some();
    assert!(ok(b"/usr/bin/true"));
    assert!(ok(b"/opt/\xff\nx"), "any other byte");
    assert!(ok(&path(1, EXE_PATH_MAX_BYTES)));
    assert!(!ok(&path(1, EXE_PATH_MAX_BYTES + 1)));
    assert!(!ok(&path(1, EXE_PATH_MAX_BYTES + 2)), "truncated");
    assert!(ExePath::new(&PathText::from_partial_bytes(b"/usr/bin")).is_none());
    for refused in [&b""[..], b"usr/bin/true", b"memfd:x", b"/a\0b"] {
        assert!(!ok(refused), "{refused:?}");
    }
}

#[test]
fn a_batch_tells_new_from_existing_and_keeps_times_in_any_order() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    assert_eq!(store.load_exe_paths().unwrap(), ExeBaseline::default());

    // A duplicate in the batch, its second time earlier.
    let seen: [(&[u8], u64, bool); 4] = [
        (b"/b", 50, true),
        (b"/a\xff", 40, true),
        (b"/b", 30, false),
        (b"/b", 60, false),
    ];
    assert_eq!(
        record(&mut store, &seen).unwrap(),
        [New, New, Existing, Existing]
    );
    let first = ExeBaseline {
        paths: vec![
            stored(b"/a\xff", 40, 40, 1, true),
            stored(b"/b", 30, 60, 3, true),
        ],
        started: Some(at(30)),
    };
    assert_eq!(store.load_exe_paths().unwrap(), first);

    drop(store);
    let mut store = Store::open(&dir).unwrap();
    assert_eq!(store.load_exe_paths().unwrap(), first, "kept on reopening");

    // After learning: a known path keeps its flag, late and early times.
    let seen: [(&[u8], u64, bool); 4] = [
        (b"/a\xff", 20, false),
        (b"/c", u64::MAX, false),
        (b"/a\xff", 45, false),
        (b"/c", 0, true),
    ];
    assert_eq!(
        record(&mut store, &seen).unwrap(),
        [Existing, New, Existing, Existing]
    );
    let second = ExeBaseline {
        paths: vec![
            stored(b"/a\xff", 20, 45, 3, true),
            stored(b"/b", 30, 60, 3, true),
            stored(b"/c", 0, u64::MAX, 2, false),
        ],
        started: Some(at(0)),
    };
    drop(store);
    assert_eq!(Store::open(&dir).unwrap().load_exe_paths().unwrap(), second);
}

#[test]
fn other_kinds_are_left_alone() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    raw(&dir)
        .execute(
            "INSERT INTO first_seen VALUES ('exe_hash', ?1, x'', 1, 1, 1, 0)",
            [&b"/a"[..]],
        )
        .unwrap();
    assert_eq!(store.load_exe_paths().unwrap(), ExeBaseline::default());
    assert_eq!(record(&mut store, &[(b"/a", 9, true)]).unwrap(), [New]);
    assert_eq!(store.load_exe_paths().unwrap().paths.len(), 1);
    let hash: i64 = raw(&dir)
        .query_row(
            "SELECT count FROM first_seen WHERE kind = 'exe_hash'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(hash, 1);
}

#[test]
fn a_batch_is_bounded_and_all_or_nothing() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    assert_eq!(record(&mut store, &[]).unwrap(), []);
    let large = vec![(&b"/a"[..], 1, true); EXE_BATCH_MAX + 1];
    let err = record(&mut store, &large).unwrap_err();
    assert!(matches!(err, Error::ExeBatchTooLarge), "{err}");
    assert_eq!(store.load_exe_paths().unwrap(), ExeBaseline::default());

    // The second path fails in the database: the first is not kept either.
    raw(&dir)
        .execute_batch(
            "CREATE UNIQUE INDEX fail ON first_seen (kind) WHERE first_seen_ns IS NOT NULL;",
        )
        .unwrap();
    let two: [(&[u8], u64, bool); 2] = [(b"/a", 1, true), (b"/b", 2, true)];
    assert!(record(&mut store, &two).is_err());
    assert_eq!(store.load_exe_paths().unwrap(), ExeBaseline::default());
    raw(&dir).execute_batch("DROP INDEX fail;").unwrap();
    assert_eq!(record(&mut store, &two).unwrap(), [New, New], "a retry");
}

#[test]
fn the_path_count_is_bounded_and_known_paths_still_count() {
    let tmp = TempDir::new();
    let (mut store, dir) = open(&tmp);
    let paths: Vec<_> = (0..EXE_PATHS_MAX - 1).map(|n| path(n, 40)).collect();
    assert!(fill(&mut store, &paths).iter().all(|o| *o == New));

    // One place is left: the first new path takes it, within one batch.
    let seen: [(&[u8], u64, bool); 5] = [
        (b"/new", 5, false),
        (b"/over", 6, false),
        (b"/new", 7, false),
        (&paths[3], 8, false),
        (b"/over", 9, false),
    ];
    let expected = [New, Full, Existing, Existing, Full];
    assert_eq!(record(&mut store, &seen).unwrap(), expected);

    drop(store);
    let mut store = Store::open(&dir).unwrap();
    let before = store.load_exe_paths().unwrap();
    assert_eq!(before.paths.len(), EXE_PATHS_MAX);
    assert!(before.paths.is_sorted_by(|a, b| a.path < b.path));
    assert_eq!(before.started, Some(at(1)));
    assert_eq!(record(&mut store, &[(b"/over", 1, true)]).unwrap(), [Full]);
    assert_eq!(store.load_exe_paths().unwrap(), before, "nothing written");

    // A file with more than the bound loads up to it; the row left out is
    // still a known path.
    raw(&dir)
        .execute(
            "INSERT INTO first_seen VALUES ('exe_path', ?1, x'', 0, 0, 1, 0)",
            params![&b"/~"[..]],
        )
        .unwrap();
    assert_eq!(store.load_exe_paths().unwrap(), before);
    assert_eq!(record(&mut store, &[(b"/~", 1, true)]).unwrap(), [Existing]);
}

#[test]
fn the_path_bytes_are_bounded() {
    let tmp = TempDir::new();
    let (mut store, _) = open(&tmp);
    let longest = EXE_PATHS_MAX_BYTES / EXE_PATH_MAX_BYTES;
    let paths: Vec<_> = (0..longest).map(|n| path(n, EXE_PATH_MAX_BYTES)).collect();
    assert!(fill(&mut store, &paths).iter().all(|o| *o == New));
    let left = EXE_PATHS_MAX_BYTES - longest * EXE_PATH_MAX_BYTES;
    assert!(left > 10);
    // A path that does not fit does not keep a shorter one out.
    let outcomes = fill(
        &mut store,
        &[path(90_001, left + 1), path(90_002, left), b"/".to_vec()],
    );
    assert_eq!(outcomes, [Full, New, Full]);
    let baseline = store.load_exe_paths().unwrap();
    let bytes: usize = baseline.paths.iter().map(|p| p.path.len()).sum();
    assert_eq!(bytes, EXE_PATHS_MAX_BYTES);
}

/// Full stores of the path lengths that cost most: the database stays well
/// below the smallest configurable size cap, and a saturated store answers
/// quickly.
#[test]
fn a_full_store_is_small_on_disk() {
    let keep = Retention {
        max_age: Duration::MAX,
        audit_max_age: Duration::MAX,
        max_bytes: u64::MAX,
    };
    for len in [64, 700, 1010, 1351, 2040, EXE_PATH_MAX_BYTES] {
        let tmp = TempDir::new();
        let (mut store, _) = open(&tmp);
        let empty = store.prune(&keep, at(1), 1).unwrap().bytes;
        let fits = (EXE_PATHS_MAX_BYTES / len).min(EXE_PATHS_MAX);
        let paths: Vec<_> = (0..fits).map(|n| path(n, len)).collect();
        let start = Instant::now();
        assert!(fill(&mut store, &paths).iter().all(|o| *o == New));
        let filled = start.elapsed();
        let bytes = store.prune(&keep, at(1), 1).unwrap().bytes - empty;
        let start = Instant::now();
        assert_eq!(store.load_exe_paths().unwrap().paths.len(), fits);
        let loaded = start.elapsed();
        let more: Vec<_> = (0..EXE_BATCH_MAX).map(|n| path(50_000 + n, len)).collect();
        let start = Instant::now();
        assert!(fill(&mut store, &more).iter().all(|o| *o == Full));
        println!(
            "{fits} paths of {len} bytes: {bytes} bytes on disk, filled in {filled:?}, \
             loaded in {loaded:?}, full batch in {:?}",
            start.elapsed()
        );
        assert!(bytes <= 8 << 20, "{len}: {bytes}");
    }
}

#[test]
fn a_damaged_path_fails_the_load() {
    for bad in [&b""[..], b"relative", b"/a\0b", &[b'/'; 5000]] {
        let tmp = TempDir::new();
        let (store, dir) = open(&tmp);
        raw(&dir)
            .execute(
                "INSERT INTO first_seen VALUES ('exe_path', ?1, x'', 0, 0, 1, 0)",
                params![bad],
            )
            .unwrap();
        let err = store.load_exe_paths().unwrap_err();
        assert!(
            matches!(err, Error::Malformed("first_seen.subject")),
            "{err}"
        );
    }
}
