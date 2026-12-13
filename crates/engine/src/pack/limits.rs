//! Every limit of the pack format (PACKS.md 7.1), in one place.

/// Largest manifest, in bytes.
pub const MANIFEST_MAX_BYTES: usize = 1 << 20;

/// Longest manifest line, in bytes, without its LF.
pub const LINE_MAX_BYTES: usize = 512;

/// Most files in the inventory.
pub const FILES_MAX: usize = 8192;

/// Longest inventory path, in bytes.
pub const PATH_MAX_BYTES: usize = 255;

/// Largest content file, in bytes.
pub const CONTENT_FILE_MAX_BYTES: u64 = 64 << 20;

/// Largest sum of the listed file sizes, in bytes.
pub const PACK_MAX_BYTES: u64 = 256 << 20;

/// Most findings reported for one pack. Further findings are counted, not
/// kept.
pub const FINDINGS_MAX: usize = 100;

/// Most bytes of an offending text a message quotes.
pub const EXCERPT_MAX_BYTES: usize = 64;

/// The limits of PACKS.md 7.1, one per row of its table. A finding for an
/// exceeded limit names it with [`Limit::name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Limit {
    /// [`MANIFEST_MAX_BYTES`].
    ManifestSize,
    /// [`LINE_MAX_BYTES`].
    Line,
    /// [`FILES_MAX`].
    Files,
    /// [`PATH_MAX_BYTES`].
    Path,
    /// [`CONTENT_FILE_MAX_BYTES`].
    ContentFile,
    /// [`PACK_MAX_BYTES`].
    PackSize,
    /// [`FINDINGS_MAX`].
    Findings,
    /// [`EXCERPT_MAX_BYTES`].
    Excerpt,
}

impl Limit {
    /// Every limit, in the order of the specification's table.
    pub const ALL: &'static [Limit] = &[
        Self::ManifestSize,
        Self::Line,
        Self::Files,
        Self::Path,
        Self::ContentFile,
        Self::PackSize,
        Self::Findings,
        Self::Excerpt,
    ];

    /// The limit's name: its row label in the specification's table.
    pub const fn name(self) -> &'static str {
        match self {
            Self::ManifestSize => "Manifest file size",
            Self::Line => "Line length",
            Self::Files => "Files in the inventory",
            Self::Path => "Path length",
            Self::ContentFile => "Content file size",
            Self::PackSize => "Pack size",
            Self::Findings => "Findings",
            Self::Excerpt => "Excerpt",
        }
    }

    /// The value as the specification's table writes it, computed from the
    /// constants, so a test can compare the two.
    pub fn value(self) -> String {
        match self {
            Self::ManifestSize => format!("{} MiB", MANIFEST_MAX_BYTES >> 20),
            Self::Line => format!("{LINE_MAX_BYTES} bytes"),
            Self::Files => FILES_MAX.to_string(),
            Self::Path => format!("{PATH_MAX_BYTES} bytes"),
            Self::ContentFile => format!("{} MiB", CONTENT_FILE_MAX_BYTES >> 20),
            Self::PackSize => format!("{} MiB", PACK_MAX_BYTES >> 20),
            Self::Findings => FINDINGS_MAX.to_string(),
            Self::Excerpt => format!("{EXCERPT_MAX_BYTES} bytes"),
        }
    }

    /// `` `<name>` (<value>) ``, for messages.
    pub(crate) fn quoted(self) -> String {
        format!("`{}` ({})", self.name(), self.value())
    }
}
