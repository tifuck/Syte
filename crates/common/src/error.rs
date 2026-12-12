//! Parse errors for ids, timestamps, event kinds and payload values, and
//! line errors for the JSON lines protocol.

use std::fmt;

/// A value from text or the wire that does not have the documented form.
///
/// The error carries no copy of the rejected input: inputs are untrusted and
/// may be large, so callers that need context add it themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Not a canonical decimal `u64`: empty, a non-digit, a leading zero,
    /// or a value above `u64::MAX`.
    InvalidDecimal,
    /// Not a hyphenated UUID text form (8-4-4-4-12 hex digits).
    InvalidUuid,
    /// Not one of the names in [`EventKind::ALL`](crate::EventKind::ALL).
    UnknownEventKind,
    /// Not a file id text form: `<volume>:<object>`, two canonical decimals.
    InvalidFileId,
    /// Not a user or group id text form: a canonical decimal up to
    /// `u32::MAX`.
    InvalidId,
    /// Not an even number of hex digits, or not the expected number.
    InvalidHex,
    /// Not a valid name for an open enum: 1 to 64 bytes of lowercase ASCII
    /// letters, digits, `.`, `_` and `-`.
    InvalidName,
    /// Not an ATT&CK technique id: `T` and four digits, optionally `.` and
    /// three digits.
    InvalidTechniqueId,
    /// Not a cursor: 1 to 128 bytes of printable ASCII without spaces.
    InvalidCursor,
    /// Not one of the names of a closed enum (for example a provenance
    /// label or a response mode).
    UnknownName,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidDecimal => {
                "invalid decimal u64: expected 1 to 20 ASCII digits without a leading zero"
            }
            Self::InvalidUuid => "invalid UUID: expected 8-4-4-4-12 hex digits",
            Self::UnknownEventKind => "unknown event kind",
            Self::InvalidFileId => "invalid file id: expected <volume>:<object> in decimal",
            Self::InvalidId => "invalid user or group id: expected a decimal up to 4294967295",
            Self::InvalidHex => "invalid hex: expected an even number of hex digits",
            Self::InvalidName => "invalid name: expected 1 to 64 of [a-z0-9._-]",
            Self::InvalidTechniqueId => "invalid ATT&CK technique id: expected T0000 or T0000.000",
            Self::InvalidCursor => "invalid cursor: expected 1 to 128 printable ASCII bytes",
            Self::UnknownName => "unknown name",
        })
    }
}

impl std::error::Error for ParseError {}

/// A line that is not a message this reader can decode.
///
/// Like [`ParseError`], it carries no copy of the input: serde_json's own
/// messages can quote a rejected string, so only the category is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineError {
    /// Longer than the limit for its direction
    /// ([`LINE_MAX_BYTES`](crate::limits::LINE_MAX_BYTES) or
    /// [`REQUEST_LINE_MAX_BYTES`](crate::limits::REQUEST_LINE_MAX_BYTES)).
    TooLong,
    /// Empty or only whitespace.
    Empty,
    /// Not valid UTF-8.
    InvalidUtf8,
    /// Not JSON, or nested deeper than the parser allows.
    Syntax,
    /// JSON that ends before the value is complete.
    Truncated,
    /// Not a JSON object with `v`, `type` and `id` of the documented
    /// form.
    InvalidHeader,
    /// `v` is a schema version this reader does not decode, lower or
    /// higher than [`SCHEMA_VERSION`](crate::SCHEMA_VERSION).
    UnsupportedVersion {
        /// The version the line carries.
        found: u64,
    },
    /// A request type this agent does not know.
    UnknownRequest,
    /// The body does not have the form its type needs. Also returned by an
    /// encoder whose value cannot be serialized, which no type in this
    /// crate does.
    InvalidBody,
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("line too long"),
            Self::Empty => f.write_str("empty line"),
            Self::InvalidUtf8 => f.write_str("line is not valid UTF-8"),
            Self::Syntax => f.write_str("line is not valid JSON"),
            Self::Truncated => f.write_str("line ends inside a JSON value"),
            Self::InvalidHeader => {
                f.write_str("line is not an object with valid `v`, `id` and `type` fields")
            }
            Self::UnsupportedVersion { found } => write!(
                f,
                "unsupported schema version {found}: this reader decodes version {}",
                crate::SCHEMA_VERSION
            ),
            Self::UnknownRequest => f.write_str("unknown request type"),
            Self::InvalidBody => f.write_str("message body does not have the form its type needs"),
        }
    }
}

impl std::error::Error for LineError {}
