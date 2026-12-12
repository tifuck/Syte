//! Event kinds and their stable dotted names.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ParseError;
use crate::wire;

/// Defines [`EventKind`] from one table of variants and wire names, so the
/// enum, [`EventKind::ALL`], [`EventKind::as_str`] and parsing cannot drift.
macro_rules! event_kinds {
    ($($(#[doc = $doc:literal])+ $variant:ident => $name:literal,)+) => {
        /// What happened: selects the payload and the rules that see an
        /// event.
        ///
        /// Each kind has a stable dotted name, `<domain>.<action>`, used on
        /// the wire, in rules and in `ctl` output. Names never change once
        /// released; a kind is added, never renamed.
        ///
        /// Forward compatibility: parsing an unknown name fails with
        /// [`ParseError::UnknownEventKind`], and so does decoding an event
        /// that carries one. A reader older than the writer must treat that
        /// error on one event as "skip it and count it", not as a broken
        /// stream (the line framing in P1.2.3 makes that possible).
        ///
        /// The enum is deliberately not `#[non_exhaustive]`: every consumer
        /// lives in this workspace, and an exhaustive `match` makes the
        /// compiler point at each place that must handle a new kind.
        /// `#[non_exhaustive]` would not help the wire anyway.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum EventKind {
            $($(#[doc = $doc])+ $variant,)+
        }

        impl EventKind {
            /// Every kind, in declaration order.
            pub const ALL: &'static [EventKind] = &[$(EventKind::$variant,)+];

            /// The stable dotted name, for example `process.exec`.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(EventKind::$variant => $name,)+
                }
            }
        }

        impl FromStr for EventKind {
            type Err = ParseError;

            /// Parses an exact dotted name; anything else, including other
            /// case or surrounding whitespace, is
            /// [`ParseError::UnknownEventKind`].
            fn from_str(s: &str) -> Result<Self, ParseError> {
                match s {
                    $($name => Ok(EventKind::$variant),)+
                    _ => Err(ParseError::UnknownEventKind),
                }
            }
        }
    };
}

event_kinds! {
    /// A process started running a new program (exec).
    ProcessExec => "process.exec",
    /// A process created a child process (fork).
    ProcessFork => "process.fork",
    /// A process exited.
    ProcessExit => "process.exit",
    /// A file was created.
    FileCreate => "file.create",
    /// A file opened for writing was closed.
    FileWriteClose => "file.write_close",
    /// A file was renamed or moved; the event is reported for the
    /// destination path.
    FileRenameTo => "file.rename_to",
    /// A file was deleted.
    FileDelete => "file.delete",
    /// A file's attributes (metadata such as mode or owner) changed.
    FileAttrChange => "file.attr_change",
    /// A process connected a socket to a remote address.
    NetConnect => "net.connect",
    /// A process accepted an incoming connection.
    NetAccept => "net.accept",
    /// A process started listening on a socket.
    NetListen => "net.listen",
    /// A connection was closed.
    NetClose => "net.close",
    /// A USB device was attached (v1, P6.5.3).
    UsbAttach => "usb.attach",
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for EventKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for EventKind {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::deserialize_str(d, "an event kind name", str::parse)
    }
}
