//! Hashing by descriptor: NIST vectors, the size cap, the time budget and
//! the safe open.
#![cfg(test)]

mod ioc_common;

use std::fs::File;
use std::time::{Duration, Instant};

use antimalware_engine::ioc::{
    FileHasher, FileIdentity, FileKind, HashLimits, NotChecked, OpenError, open_regular,
};
use ioc_common::TempDir;

const UNBOUNDED: HashLimits = HashLimits {
    max_bytes: u64::MAX,
    deadline: None,
};

fn sha256_of(dir: &TempDir, name: &str, content: &[u8], chunk: usize) -> String {
    let path = dir.file(name, content);
    let opened = open_regular(&path).unwrap();
    let hashed = FileHasher::with_chunk(chunk)
        .hash(opened.file(), &UNBOUNDED)
        .unwrap();
    assert_eq!(hashed.identity, opened.identity());
    hashed.digest.to_string()
}

#[test]
fn nist_vectors() {
    // FIPS 180-2 appendix B and the empty message.
    let dir = TempDir::new("nist");
    assert_eq!(
        sha256_of(&dir, "empty", b"", 4096),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_of(&dir, "abc", b"abc", 4096),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_of(
            &dir,
            "448",
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            7
        ),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // One million `a`, in 4 KiB chunks and in the default chunk size.
    let million = vec![b'a'; 1_000_000];
    let expected = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    assert_eq!(sha256_of(&dir, "million", &million, 4096), expected);
    let path = dir.path().join("million");
    let file = File::open(path).unwrap();
    let digest = FileHasher::new().hash(&file, &UNBOUNDED).unwrap().digest;
    assert_eq!(digest.to_string(), expected);
}

#[test]
fn the_size_cap_is_checked_before_reading() {
    let dir = TempDir::new("cap");
    let path = dir.file("f", &[0u8; 1000]);
    let file = File::open(path).unwrap();
    let mut hasher = FileHasher::new();
    let at = |max_bytes| HashLimits {
        max_bytes,
        deadline: None,
    };
    assert!(hasher.hash(&file, &at(1000)).is_ok());
    assert_eq!(
        hasher.hash(&file, &at(999)),
        Err(NotChecked::TooLarge {
            size: 1000,
            max: 999
        })
    );
    // An exceeded deadline does not matter for a file that is not read.
    let past = HashLimits {
        max_bytes: 0,
        deadline: Some(Instant::now()),
    };
    assert!(matches!(
        hasher.hash(&file, &past),
        Err(NotChecked::TooLarge { .. })
    ));
}

#[test]
fn the_budget_stops_a_large_file_mid_way() {
    let dir = TempDir::new("budget");
    let size = 64u64 << 20;
    let path = dir.file("big", &vec![7u8; usize::try_from(size).unwrap()]);
    let file = File::open(path).unwrap();
    let mut hasher = FileHasher::with_chunk(4096);
    // Already past: nothing is read.
    let past = HashLimits {
        max_bytes: u64::MAX,
        deadline: Some(Instant::now()),
    };
    assert_eq!(
        hasher.hash(&file, &past),
        Err(NotChecked::BudgetExceeded { hashed: 0, size })
    );
    // A tiny budget stops between two chunks of a file far too large for
    // it (16384 chunks of 4 KiB).
    let tiny = HashLimits {
        max_bytes: u64::MAX,
        deadline: Some(Instant::now() + Duration::from_millis(1)),
    };
    match hasher.hash(&file, &tiny) {
        Err(NotChecked::BudgetExceeded { hashed, size: s }) => {
            assert_eq!(s, size);
            assert!(hashed < size);
            assert_eq!(hashed % 4096, 0);
            println!("hashed {hashed} of {size} bytes within 1 ms");
        }
        other => panic!("{other:?}"),
    }
    // The defaults of ADR-0013.
    let start = Instant::now();
    let exec = HashLimits::exec(start);
    assert_eq!(exec.max_bytes, 64 << 20);
    assert_eq!(exec.deadline, Some(start + Duration::from_millis(100)));
}

#[test]
fn the_safe_open_refuses_everything_but_regular_files() {
    let dir = TempDir::new("open");
    let target = dir.file("target", b"x");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let fifo = dir.path().join("fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();

    let kind = |path: &std::path::Path| match open_regular(path) {
        Err(OpenError::NotRegular(kind)) => Some(kind),
        Err(OpenError::Io(err)) => panic!("{}: {err}", path.display()),
        Ok(_) => None,
    };
    // A FIFO with no writer would block a plain open; here it returns at
    // once.
    assert_eq!(kind(&fifo), Some(FileKind::Fifo));
    assert_eq!(kind(&link), Some(FileKind::Symlink));
    assert_eq!(kind(&sub), Some(FileKind::Directory));
    assert_eq!(
        kind(std::path::Path::new("/dev/null")),
        Some(FileKind::CharDevice)
    );
    assert_eq!(kind(&target), None);
    assert!(matches!(
        open_regular(&dir.path().join("missing")),
        Err(OpenError::Io(_))
    ));
    // A directory component may be a symlink; only the last one is refused.
    let via = dir.path().join("via");
    std::os::unix::fs::symlink(dir.path(), &via).unwrap();
    assert!(open_regular(&via.join("target")).is_ok());

    // Descriptors that are not regular files are refused by the identity
    // and by the hasher.
    let fifo_fd = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fifo)
        .unwrap();
    assert!(matches!(
        FileIdentity::of(&fifo_fd),
        Err(OpenError::NotRegular(FileKind::Fifo))
    ));
    assert_eq!(
        FileHasher::new().hash(&fifo_fd, &UNBOUNDED),
        Err(NotChecked::NotRegular(FileKind::Fifo))
    );
    let dir_fd = File::open(&sub).unwrap();
    assert_eq!(
        FileHasher::new().hash(&dir_fd, &UNBOUNDED),
        Err(NotChecked::NotRegular(FileKind::Directory))
    );
}

#[test]
fn the_opened_descriptor_is_read_only_non_blocking_and_close_on_exec() {
    use rustix::fs::OFlags;
    let dir = TempDir::new("flags");
    let path = dir.file("f", b"x");
    let opened = open_regular(&path).unwrap();
    let status = rustix::fs::fcntl_getfl(opened.file()).unwrap();
    assert!(status.contains(OFlags::NONBLOCK), "{status:?}");
    assert_eq!(status & OFlags::RWMODE, OFlags::RDONLY, "{status:?}");
    assert!(!status.contains(OFlags::PATH), "{status:?}");
    let fd = rustix::io::fcntl_getfd(opened.file()).unwrap();
    assert!(fd.contains(rustix::io::FdFlags::CLOEXEC), "{fd:?}");
}

#[test]
fn read_errors_are_io_outcomes() {
    // A descriptor open for writing only: `fstat` works, `pread` fails
    // (EBADF). The empty file fails in the end-of-file probe, the other
    // in the first chunk.
    let dir = TempDir::new("ebadf");
    for (name, content) in [("empty", &b""[..]), ("full", &b"content"[..])] {
        let path = dir.file(name, content);
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let outcome = FileHasher::new().hash(&file, &UNBOUNDED);
        assert!(
            matches!(outcome, Err(NotChecked::Io(_))),
            "{name}: {outcome:?}"
        );
    }
}

#[test]
fn open_errors_keep_their_cause() {
    use std::error::Error;
    let dir = TempDir::new("errors");
    let err = open_regular(&dir.path().join("missing")).unwrap_err();
    let cause = err
        .source()
        .and_then(|s| s.downcast_ref::<std::io::Error>());
    assert_eq!(
        cause.map(std::io::Error::kind),
        Some(std::io::ErrorKind::NotFound)
    );
    let err = open_regular(dir.path()).unwrap_err();
    assert!(matches!(err, OpenError::NotRegular(FileKind::Directory)));
    assert!(err.source().is_none());
}

#[test]
fn the_identity_comes_from_the_descriptor() {
    use std::os::unix::fs::MetadataExt;
    let dir = TempDir::new("identity");
    let path = dir.file("f", b"content");
    let opened = open_regular(&path).unwrap();
    let id = opened.identity();
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!((id.dev(), id.ino(), id.size()), (meta.dev(), meta.ino(), 7));
    assert_eq!(
        id.mtime_ns(),
        i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec())
    );
    assert_eq!(
        id.ctime_ns(),
        i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec())
    );
    assert_eq!(id.file_id().object(), u128::from(meta.ino()));
    // Replacing the path does not change what the descriptor names (the
    // unlink itself moves the old file's ctime).
    std::fs::remove_file(&path).unwrap();
    dir.file("f", b"other content");
    let now = FileIdentity::of(opened.file()).unwrap();
    assert_eq!((now.dev(), now.ino(), now.size()), (id.dev(), id.ino(), 7));
}
