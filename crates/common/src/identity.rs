//! Platform-neutral identities of files and users.
//!
//! Rules, the store and the response side name files and users only through
//! these opaque types, never through raw inode numbers or uids (OVERVIEW.md,
//! event model). Their wire forms can hold the identities of later platforms
//! without a format change (P1.2.4 completes the platform boundary).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{NameText, ParseError, wire};

/// Identifies one file on one host for as long as it exists: a volume plus
/// an object number within it.
///
/// On Linux the volume is the device number and the object the inode
/// number; on Windows they will be the volume serial number and the 128-bit
/// file id. The value is opaque: compare and hash it, do not interpret it.
/// Rules, the store and the response side use it as it is, on every
/// platform.
///
/// Equality and hashing are those of the pair: two ids are equal exactly
/// when volume and object are. So the same file has the same id only when
/// every sensor on the host encodes the volume the same way. That encoding
/// is a contract of each platform's sensors, written in that platform's
/// sensor design: Linux in LINUX-SENSORS.md (P2.1.1 fixes it; fanotify,
/// eBPF and `stat` report the device differently), Windows with P8.1.2 and
/// macOS with P9.1.3. Ids of different platforms never meet on one host.
///
/// Text and wire form: `"<volume>:<object>"`, both canonical decimals, for
/// example `"2049:1234567"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId {
    volume: u64,
    object: u128,
}

impl FileId {
    /// Builds a file id from a volume and an object number.
    pub const fn new(volume: u64, object: u128) -> Self {
        Self { volume, object }
    }

    /// Builds a file id from a device number and a 64-bit inode number, as
    /// POSIX sensors read them. The device must be in the platform's shared
    /// volume encoding (see the type docs).
    pub const fn from_dev_inode(dev: u64, inode: u64) -> Self {
        Self {
            volume: dev,
            object: inode as u128,
        }
    }

    /// The volume part.
    pub const fn volume(self) -> u64 {
        self.volume
    }

    /// The object part (the inode number on Linux).
    pub const fn object(self) -> u128 {
        self.object
    }
}

impl fmt::Display for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.volume, self.object)
    }
}

impl FromStr for FileId {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        let (volume, object) = s.split_once(':').ok_or(ParseError::InvalidFileId)?;
        Ok(Self {
            volume: wire::parse_decimal_u64(volume).map_err(|_| ParseError::InvalidFileId)?,
            object: wire::parse_decimal_u128(object).map_err(|_| ParseError::InvalidFileId)?,
        })
    }
}

impl Serialize for FileId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for FileId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::deserialize_str(d, "a file id string", str::parse)
    }
}

/// Defines an opaque user or group id that holds a POSIX id today.
macro_rules! account_id {
    ($(#[doc = $doc:literal])+ $name:ident, $posix:ident, $from:ident) => {
        $(#[doc = $doc])+
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(u32);

        impl $name {
            #[doc = concat!("Wraps a POSIX ", stringify!($posix), ".")]
            pub const fn $from($posix: u32) -> Self {
                Self($posix)
            }

            #[doc = concat!(
                "The POSIX ", stringify!($posix),
                ", or `None` for an id of another platform (none exist yet)."
            )]
            pub const fn $posix(self) -> Option<u32> {
                Some(self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, ParseError> {
                let value = wire::parse_decimal_u64(s).map_err(|_| ParseError::InvalidId)?;
                u32::try_from(value).map(Self).map_err(|_| ParseError::InvalidId)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                wire::deserialize_str(d, "a user or group id string", str::parse)
            }
        }
    };
}

account_id! {
    /// Identifies a user account on the host. Opaque: a POSIX uid today, a
    /// Windows SID later (P8).
    ///
    /// Wire form: a string, so other platforms' ids fit later. For a POSIX
    /// uid it is the canonical decimal, for example `"1000"`; decoding
    /// rejects anything else, including values above `u32::MAX`.
    UserId, uid, from_uid
}

impl UserId {
    /// Whether this is the platform's superuser, the account permission
    /// checks do not apply to: uid 0 on Linux and macOS. Windows ids (P8)
    /// will map LocalSystem (`S-1-5-18`) here. Membership in an
    /// administrators group is a property of a process or token, not of a
    /// user id, and is not covered.
    ///
    /// A method on the id rather than a flag a sensor sets, so it holds for
    /// an id anywhere (a process user, a file owner, a login, a decoded
    /// event) without a wire field, and the engine never parses a uid.
    pub const fn is_superuser(self) -> bool {
        self.0 == 0
    }
}

account_id! {
    /// Identifies a group on the host. Opaque: a POSIX gid today, a Windows
    /// SID later (P8).
    ///
    /// Wire form: as [`UserId`], for example `"1000"`.
    GroupId, gid, from_gid
}

/// A user as events and alerts show it: the opaque id and the display name,
/// each when known.
///
/// Login records name users that may not exist (a failed SSH login for
/// `admin`), so the name can come without an id; credentials read from the
/// kernel give an id without a name.
///
/// Wire form: `{"id":"<user id>","name":<Text>}`; a field that is not known
/// is omitted (`{}` when neither is).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct User {
    /// The account id, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<UserId>,
    /// The account name, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<NameText>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_id_has_the_documented_forms() {
        let id = FileId::new(2049, 1_234_567);
        assert_eq!(id.volume(), 2049);
        assert_eq!(id.object(), 1_234_567);
        assert_eq!(id.to_string(), "2049:1234567");
        assert_eq!(serde_json::to_string(&id).unwrap(), r#""2049:1234567""#);
        assert_eq!(
            serde_json::from_str::<FileId>(r#""2049:1234567""#).unwrap(),
            id
        );
        assert_eq!(FileId::from_dev_inode(2049, 1_234_567), id);
        assert_eq!(
            FileId::from_dev_inode(u64::MAX, u64::MAX).object(),
            u128::from(u64::MAX)
        );
        let max = FileId::new(u64::MAX, u128::MAX);
        assert_eq!(max.to_string().parse::<FileId>(), Ok(max));
        assert_ne!(FileId::new(1, 2), FileId::new(2, 1));
    }

    #[test]
    fn file_id_rejects_malformed_text() {
        for bad in [
            "",
            ":",
            "1",
            "1:",
            ":1",
            "1:2:3",
            "01:2",
            "1:02",
            "-1:2",
            "1: 2",
            "18446744073709551616:1",
            "1:340282366920938463463374607431768211456",
        ] {
            assert_eq!(
                bad.parse::<FileId>(),
                Err(ParseError::InvalidFileId),
                "{bad:?}"
            );
        }
        for bad in ["12", "null", "[1,2]", r#"{"volume":"1"}"#] {
            assert!(serde_json::from_str::<FileId>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn account_ids_have_the_documented_forms() {
        let uid = UserId::from_uid(1000);
        assert_eq!(uid.uid(), Some(1000));
        assert_eq!(serde_json::to_string(&uid).unwrap(), r#""1000""#);
        assert_eq!(serde_json::from_str::<UserId>(r#""1000""#).unwrap(), uid);
        let gid = GroupId::from_gid(u32::MAX);
        assert_eq!(gid.gid(), Some(u32::MAX));
        assert_eq!(serde_json::to_string(&gid).unwrap(), r#""4294967295""#);
        assert_eq!(gid.to_string().parse::<GroupId>(), Ok(gid));
        for bad in ["", "-1", "01", "4294967296", "S-1-5-18", "0x10"] {
            assert_eq!(bad.parse::<UserId>(), Err(ParseError::InvalidId), "{bad:?}");
            assert_eq!(
                bad.parse::<GroupId>(),
                Err(ParseError::InvalidId),
                "{bad:?}"
            );
        }
        assert!(serde_json::from_str::<UserId>("1000").is_err());
    }

    #[test]
    fn only_uid_0_is_the_superuser() {
        assert!(UserId::from_uid(0).is_superuser());
        for uid in [1, 1000, 65_534, u32::MAX] {
            assert!(!UserId::from_uid(uid).is_superuser(), "{uid}");
        }
    }

    #[test]
    fn user_omits_unknown_parts() {
        let both = User {
            id: Some(UserId::from_uid(0)),
            name: Some(NameText::from("root")),
        };
        let json = r#"{"id":"0","name":"root"}"#;
        assert_eq!(serde_json::to_string(&both).unwrap(), json);
        assert_eq!(serde_json::from_str::<User>(json).unwrap(), both);
        let name_only = User {
            id: None,
            name: Some(NameText::from("admin")),
        };
        assert_eq!(
            serde_json::to_string(&name_only).unwrap(),
            r#"{"name":"admin"}"#
        );
        assert_eq!(
            serde_json::from_str::<User>(r#"{"id":null,"name":"admin","x":1}"#).unwrap(),
            name_only
        );
        let none = User {
            id: None,
            name: None,
        };
        assert_eq!(serde_json::to_string(&none).unwrap(), "{}");
        assert_eq!(serde_json::from_str::<User>("{}").unwrap(), none);
        assert!(serde_json::from_str::<User>(r#"{"id":0}"#).is_err());
    }
}
