//! Parse errors for ids, timestamps, event kinds and payload values.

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
        })
    }
}

impl std::error::Error for ParseError {}
