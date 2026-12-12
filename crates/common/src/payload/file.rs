//! File payloads.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{FileId, GroupId, ParseError, PathText, ProcessKey, UserId, WallTime, wire};

/// Payload of `file.create`, `file.write_close`, `file.delete` and
/// `file.attr_change`: the file the event is about (`file.path` and
/// `file.id` in rules) and, when the sensor read it, its metadata after the
/// change.
///
/// Wire form: `{"path":<Text>,"id":<FileId>,"meta":<FileMeta>}`; `path`
/// required, `id` and `meta` omitted when not known.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileEvent {
    /// The file's path.
    pub path: PathText,
    /// The file's identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<FileId>,
    /// The file's metadata after the event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<FileMeta>,
}

/// Payload of `file.rename_to`: a file was renamed or moved. One event
/// carries both ends; the destination is in `path` and `id`, the same
/// fields as the other file kinds, so a rule on `file.path` matches the new
/// name, and `from` holds the old one.
///
/// Wire form: `{"path":<Text>,"id":<FileId>,"from":<Text>,"meta":..}`;
/// `path` and `from` required, `id` and `meta` omitted when not known.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileRename {
    /// The destination path.
    pub path: PathText,
    /// The file's identity (the same at both ends).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<FileId>,
    /// The source path.
    pub from: PathText,
    /// The file's metadata after the rename.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<FileMeta>,
}

/// Payload of `file.sensitive_read`: the event's process opened a watched
/// sensitive file for reading (P2.1.4), or another process's memory through
/// `/proc/<pid>/mem`.
///
/// Wire form: `{"path":<Text>,"id":<FileId>,"target":<ProcessKey>}`; `path`
/// required, the others omitted when not known or not applicable.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SensitiveRead {
    /// The file's path.
    pub path: PathText,
    /// The file's identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<FileId>,
    /// For `/proc/<pid>/mem`: the process whose memory was opened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<ProcessKey>,
}

/// File metadata, as the file integrity baseline compares it (DETECTION.md,
/// file integrity monitoring).
///
/// Size and the two timestamps exist on every platform and are required;
/// FIM and rules compare them without knowing the platform. Mode and group
/// are POSIX, and the owner is missing on file systems without one: those
/// are optional, so another platform fills what it has instead of leaving
/// [`FileEvent::meta`] empty.
///
/// Wire form: `{"mode":<number>,"owner":<UserId>,"group":<GroupId>,
/// "size":"<decimal>","mtime":"<decimal>","ctime":"<decimal>"}`; `mode`,
/// `owner` and `group` omitted when not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileMeta {
    /// File type and permission bits (`st_mode`), including set-user-id and
    /// set-group-id. POSIX-only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Owner.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<UserId>,
    /// Group. POSIX-only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupId>,
    /// Size in bytes.
    #[serde(with = "wire::decimal_u64")]
    pub size: u64,
    /// Last content modification.
    pub mtime: WallTime,
    /// Last status change (POSIX `ctime`, NTFS change time; not a creation
    /// time).
    pub ctime: WallTime,
}

/// A SHA-256 digest of file content.
///
/// Text and wire form: 64 lowercase hex digits. Parsing also accepts
/// uppercase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256([u8; 32]);

impl Sha256 {
    /// Wraps a digest.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The digest.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&wire::Hex(&self.0), f)
    }
}

impl FromStr for Sha256 {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        let (pairs, rest) = s.as_bytes().as_chunks::<2>();
        if pairs.len() != 32 || !rest.is_empty() {
            return Err(ParseError::InvalidHex);
        }
        let mut out = [0u8; 32];
        for (byte, &[hi, lo]) in out.iter_mut().zip(pairs) {
            let (Some(hi), Some(lo)) = (wire::hex_value(hi), wire::hex_value(lo)) else {
                return Err(ParseError::InvalidHex);
            };
            *byte = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

impl Serialize for Sha256 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Sha256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::deserialize_str(d, "a SHA-256 hex string", str::parse)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check<T>(value: &T, json: &str)
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + fmt::Debug,
    {
        assert_eq!(serde_json::to_string(value).unwrap(), json);
        assert_eq!(&serde_json::from_str::<T>(json).unwrap(), value);
    }

    #[test]
    fn file_payloads_have_the_pinned_wire_form() {
        check(
            &FileEvent {
                path: PathText::from("/etc/passwd"),
                id: None,
                meta: None,
            },
            r#"{"path":"/etc/passwd"}"#,
        );
        check(
            &FileEvent {
                path: PathText::from_bytes(b"/tmp/\xff"),
                id: Some(FileId::new(2049, 12)),
                meta: Some(FileMeta {
                    mode: Some(0o104_755),
                    owner: Some(UserId::from_uid(0)),
                    group: Some(GroupId::from_gid(0)),
                    size: 1 << 40,
                    mtime: WallTime::from_unix_nanos(1),
                    ctime: WallTime::from_unix_nanos(2),
                }),
            },
            concat!(
                r#"{"path":{"hex":"2f746d702fff"},"id":"2049:12","meta":{"mode":35309,"#,
                r#""owner":"0","group":"0","size":"1099511627776","mtime":"1","ctime":"2"}}"#
            ),
        );
        check(
            &FileEvent {
                path: PathText::from("C:\\x"),
                id: None,
                meta: Some(FileMeta {
                    mode: None,
                    owner: None,
                    group: None,
                    size: 3,
                    mtime: WallTime::from_unix_nanos(4),
                    ctime: WallTime::from_unix_nanos(5),
                }),
            },
            r#"{"path":"C:\\x","meta":{"size":"3","mtime":"4","ctime":"5"}}"#,
        );
        check(
            &FileRename {
                path: PathText::from("/root/.ssh/authorized_keys"),
                id: Some(FileId::new(1, 2)),
                from: PathText::from("/root/.ssh/tmp"),
                meta: None,
            },
            concat!(
                r#"{"path":"/root/.ssh/authorized_keys","id":"1:2","#,
                r#""from":"/root/.ssh/tmp"}"#
            ),
        );
        check(
            &SensitiveRead {
                path: PathText::from("/proc/7/mem"),
                id: None,
                target: Some(ProcessKey::new(7, 8)),
            },
            r#"{"path":"/proc/7/mem","target":{"pid":7,"start_ns":"8"}}"#,
        );
    }

    #[test]
    fn sha256_has_the_documented_forms() {
        let digest = Sha256::from_bytes([0xab; 32]);
        let hex = "ab".repeat(32);
        assert_eq!(digest.to_string(), hex);
        assert_eq!(hex.to_uppercase().parse::<Sha256>(), Ok(digest));
        assert_eq!(digest.as_bytes(), &[0xab; 32]);
        check(&digest, &format!("\"{hex}\""));
        for bad in [
            String::new(),
            "ab".repeat(31),
            "ab".repeat(33),
            format!("{}a", "ab".repeat(31)),
            format!("{}zz", "ab".repeat(31)),
        ] {
            assert_eq!(bad.parse::<Sha256>(), Err(ParseError::InvalidHex), "{bad}");
        }
    }

    #[test]
    fn rejects_malformed_file_payloads() {
        for bad in [
            "{}",
            r#"{"path":null}"#,
            r#"{"path":"/x","id":"x"}"#,
            r#"{"path":"/x","meta":{"mode":1}}"#,
            r#"{"path":"/x","meta":{"size":"1","mtime":"1"}}"#,
            r#"{"path":"/x","meta":{"mode":-1,"owner":"0","group":"0","size":"1","mtime":"1","ctime":"1"}}"#,
            r#"{"path":"/x","meta":{"mode":1,"owner":"0","group":"0","size":1,"mtime":"1","ctime":"1"}}"#,
            "[]",
        ] {
            assert!(serde_json::from_str::<FileEvent>(bad).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<FileRename>(r#"{"path":"/x"}"#).is_err());
        assert!(serde_json::from_str::<SensitiveRead>(r#"{"path":"/x","target":7}"#).is_err());
    }

    #[test]
    fn ignores_unknown_fields() {
        let json = r#"{"future":{"a":[1]},"path":"/x","hash":"y"}"#;
        assert_eq!(
            serde_json::from_str::<FileEvent>(json).unwrap(),
            FileEvent {
                path: PathText::from("/x"),
                id: None,
                meta: None,
            }
        );
    }
}
