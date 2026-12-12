//! Event payloads, one module per domain.

use std::fmt;

use crate::ParseError;
use crate::limits::OTHER_NAME_MAX_BYTES;

/// Defines an open enum: each known name maps to a variant and any other
/// valid name to `Other`, which keeps it as written. A reader older than the
/// writer keeps the value instead of failing on the event.
macro_rules! open_enum {
    (
        $(#[doc = $doc:literal])+
        $name:ident {
            $($(#[doc = $vdoc:literal])+ $variant:ident => $text:literal,)+
        }
    ) => {
        $(#[doc = $doc])+
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[doc = $vdoc])+ $variant,)+
            /// A name this version does not know, kept as written. Never
            /// holds a known name.
            Other($crate::payload::OtherName),
        }

        impl $name {
            /// Parses a name: a known name gives its variant, any other
            /// valid name (see [`OtherName`](crate::OtherName))
            /// gives `Other`.
            pub fn from_name(name: &str) -> Result<Self, $crate::ParseError> {
                match name {
                    $($text => Ok(Self::$variant),)+
                    _ => $crate::payload::OtherName::new(name).map(Self::Other),
                }
            }

            /// The name.
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $text,)+
                    Self::Other(other) => other.as_str(),
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                $crate::wire::deserialize_str(d, "a lowercase name", Self::from_name)
            }
        }
    };
}

mod alert;
mod auth;
mod file;
mod kernel;
mod net;
mod process;

pub use alert::{
    Alert, Category, Confidence, Evidence, FileEvidence, ProcessEvidence, Severity, TechniqueId,
};
pub use auth::{AuthEvent, AuthService, Outcome};
pub use file::{FileEvent, FileMeta, FileRename, SensitiveRead, Sha256};
pub use kernel::{BpfLoad, KernelModule, KexecLoad, Mount};
pub use net::{Connection, Direction, Promisc, Protocol, RawSocket, SocketFamily};
pub use process::{
    Capabilities, Container, CredChange, Credentials, Exec, ExecEnv, Exit, Fileless, Fork,
    MemfdCreate, ProcessAccess, ProcessSnapshot, Rename, Stdio, StdioKind,
};

/// A name of an open enum (such as [`Protocol`]) that this version does not
/// know.
///
/// Invariants: 1 to [`OTHER_NAME_MAX_BYTES`] bytes of lowercase ASCII
/// letters, digits, `.`, `_` and `-`; never a name the enum knows (only
/// the enum's `from_name` builds one). Anything else is
/// [`ParseError::InvalidName`], so a hostile name cannot grow without limit.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OtherName(Box<str>);

impl OtherName {
    pub(crate) fn new(name: &str) -> Result<Self, ParseError> {
        let valid = !name.is_empty()
            && name.len() <= OTHER_NAME_MAX_BYTES
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
        if valid {
            Ok(Self(name.into()))
        } else {
            Err(ParseError::InvalidName)
        }
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OtherName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_names_are_bounded_identifiers() {
        let longest = "a".repeat(OTHER_NAME_MAX_BYTES);
        for good in ["sctp", "sshd-session", "org.example_1", longest.as_str()] {
            assert_eq!(OtherName::new(good).unwrap().as_str(), good);
        }
        let too_long = "a".repeat(OTHER_NAME_MAX_BYTES + 1);
        for bad in ["", "TCP", "a b", "a/b", "\u{e9}", "a\0", too_long.as_str()] {
            assert_eq!(OtherName::new(bad), Err(ParseError::InvalidName), "{bad:?}");
        }
        assert!(serde_json::from_str::<Protocol>(&format!("\"{too_long}\"")).is_err());
    }
}
