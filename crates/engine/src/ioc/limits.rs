//! Every limit of the IOC list format (IOC-LISTS.md section 6), in one
//! place, and the defaults of the hashing and caching that use the lists.
//!
//! The parser enforces the per-file limits; the set builder
//! ([`IocSetBuilder`](crate::ioc::IocSetBuilder)) enforces the totals.

use std::time::Duration;

/// Largest list file, in bytes.
pub const FILE_MAX_BYTES: usize = 64 << 20;

/// Longest line, in bytes, without its terminator.
pub const LINE_MAX_BYTES: usize = 1024;

/// Most entries in one list.
pub const ENTRIES_PER_LIST_MAX: usize = 1 << 20;

/// Most distinct labels in one list.
pub const LABELS_PER_LIST_MAX: usize = 1 << 16;

/// Longest label, in bytes.
pub const LABEL_MAX_BYTES: usize = 64;

/// Longest list id, in bytes.
pub const ID_MAX_BYTES: usize = 48;

/// Longest `source`, in bytes.
pub const SOURCE_MAX_BYTES: usize = 512;

/// Longest `description`, in bytes.
pub const DESCRIPTION_MAX_BYTES: usize = 512;

/// Most lists loaded from all sources together.
pub const LISTS_MAX: usize = 256;

/// Most SHA-256 entries loaded from all lists together.
pub const SHA256_ENTRIES_MAX: usize = 1 << 20;

/// Most IP entries loaded from all lists together.
pub const IP_ENTRIES_MAX: usize = 1 << 18;

/// Most distinct labels loaded from all lists together.
pub const LABELS_MAX: usize = 1 << 16;

/// Most findings reported for one file. Further findings are counted, not
/// kept.
pub const FINDINGS_PER_FILE_MAX: usize = 100;

/// Most bytes of an offending text a message quotes.
pub const EXCERPT_MAX_BYTES: usize = 64;

/// Bytes read per `pread` while hashing: the time budget is checked
/// between reads, so this bounds how far a hash can overrun it on fast
/// storage (256 KiB is about 0.1 ms at 2 GB/s).
pub const HASH_CHUNK_BYTES: usize = 256 << 10;

/// Default size cap for hashing on the exec path (ADR-0013).
pub const EXEC_HASH_MAX_BYTES: u64 = 64 << 20;

/// Default time budget for hashing on the exec path (ADR-0013).
pub const EXEC_HASH_BUDGET: Duration = Duration::from_millis(100);

/// The verdict cache refuses a file whose mtime or ctime is less than this
/// before now: a same-size rewrite within the file system's timestamp
/// granularity would keep the identity unchanged ("racy git"). Two seconds
/// covers the coarsest common granularity (FAT mtime).
pub const RACY_WINDOW: Duration = Duration::from_secs(2);

/// The limits of IOC-LISTS.md section 6, one per row of its table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Limit {
    /// [`FILE_MAX_BYTES`].
    FileSize,
    /// [`LINE_MAX_BYTES`].
    Line,
    /// [`ENTRIES_PER_LIST_MAX`].
    EntriesPerList,
    /// [`LABELS_PER_LIST_MAX`].
    LabelsPerList,
    /// [`LABEL_MAX_BYTES`].
    Label,
    /// [`ID_MAX_BYTES`].
    Id,
    /// [`SOURCE_MAX_BYTES`].
    Source,
    /// [`DESCRIPTION_MAX_BYTES`].
    Description,
    /// [`LISTS_MAX`].
    Lists,
    /// [`SHA256_ENTRIES_MAX`].
    Sha256Entries,
    /// [`IP_ENTRIES_MAX`].
    IpEntries,
    /// [`LABELS_MAX`].
    Labels,
    /// [`FINDINGS_PER_FILE_MAX`].
    Findings,
    /// [`EXCERPT_MAX_BYTES`].
    Excerpt,
}

impl Limit {
    /// Every limit, in the order of the specification's table.
    pub const ALL: &'static [Limit] = &[
        Self::FileSize,
        Self::Line,
        Self::EntriesPerList,
        Self::LabelsPerList,
        Self::Label,
        Self::Id,
        Self::Source,
        Self::Description,
        Self::Lists,
        Self::Sha256Entries,
        Self::IpEntries,
        Self::Labels,
        Self::Findings,
        Self::Excerpt,
    ];

    /// The limit's name: its row label in the specification's table.
    pub const fn name(self) -> &'static str {
        match self {
            Self::FileSize => "List file size",
            Self::Line => "Line length",
            Self::EntriesPerList => "Entries per list",
            Self::LabelsPerList => "Distinct labels per list",
            Self::Label => "Label",
            Self::Id => "List id",
            Self::Source => "`source`",
            Self::Description => "`description`",
            Self::Lists => "Lists loaded in total",
            Self::Sha256Entries => "SHA-256 entries loaded in total",
            Self::IpEntries => "IP entries loaded in total",
            Self::Labels => "Distinct labels loaded in total",
            Self::Findings => "Findings per file",
            Self::Excerpt => "Excerpt",
        }
    }

    /// The value as the specification's table writes it, computed from the
    /// constants, so a test can compare the two.
    pub fn value(self) -> String {
        let bytes = |n: usize| format!("{n} bytes");
        match self {
            Self::FileSize => format!("{} MiB", FILE_MAX_BYTES >> 20),
            Self::Line => bytes(LINE_MAX_BYTES),
            Self::EntriesPerList => ENTRIES_PER_LIST_MAX.to_string(),
            Self::LabelsPerList => LABELS_PER_LIST_MAX.to_string(),
            Self::Label => bytes(LABEL_MAX_BYTES),
            Self::Id => bytes(ID_MAX_BYTES),
            Self::Source => bytes(SOURCE_MAX_BYTES),
            Self::Description => bytes(DESCRIPTION_MAX_BYTES),
            Self::Lists => LISTS_MAX.to_string(),
            Self::Sha256Entries => SHA256_ENTRIES_MAX.to_string(),
            Self::IpEntries => IP_ENTRIES_MAX.to_string(),
            Self::Labels => LABELS_MAX.to_string(),
            Self::Findings => FINDINGS_PER_FILE_MAX.to_string(),
            Self::Excerpt => bytes(EXCERPT_MAX_BYTES),
        }
    }
}
