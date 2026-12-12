//! Identifiers: event, agent boot, host and process.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ParseError;
use crate::wire;

/// Sequence number of an event within one agent boot ([`BootId`]).
///
/// The agent assigns ids from one counter that starts when the agent starts
/// and only increases, so within one boot id a larger id was assigned later.
/// Ids are not dense: dropped events leave gaps. Assignment order is not
/// occurrence order across sensors; use [`MonoTime`](crate::MonoTime) for
/// that. An event id alone is not unique across restarts; [`EventKey`] is.
///
/// Wire form: a decimal string, for example `"42"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventId(#[serde(with = "wire::decimal_u64")] u64);

impl EventId {
    /// Wraps a counter value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The counter value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Identifies one run of the event-id counter: a new value every time the
/// agent starts and its [`EventId`] counter restarts.
///
/// 128 bits, opaque. The agent generates it; this crate never does. Two
/// boot ids compare only for equality: their order means nothing.
///
/// Text and wire form: lowercase hyphenated UUID, for example
/// `"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"`. Parsing also accepts uppercase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BootId([u8; 16]);

/// Identifies the protected host. Generated once at install by the
/// installer or agent, never by this crate; stable across agent restarts and
/// host reboots.
///
/// 128 bits, opaque; same text and wire form as [`BootId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostId([u8; 16]);

impl BootId {
    /// Wraps 16 bytes in UUID byte order.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes in UUID byte order.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl HostId {
    /// Wraps 16 bytes in UUID byte order.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes in UUID byte order.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Writes 16 bytes as a lowercase hyphenated UUID.
fn fmt_uuid(bytes: &[u8; 16], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for (i, b) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            f.write_str("-")?;
        }
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

/// Parses a hyphenated UUID (36 characters, hex digits in either case).
fn parse_uuid(s: &str) -> Result<[u8; 16], ParseError> {
    const HYPHENS: [usize; 4] = [8, 13, 18, 23];
    let text = s.as_bytes();
    if text.len() != 36 || HYPHENS.iter().any(|&i| text[i] != b'-') {
        return Err(ParseError::InvalidUuid);
    }
    let mut digits = text.iter().filter(|&&c| c != b'-');
    let mut out = [0u8; 16];
    for byte in &mut out {
        let (Some(&hi), Some(&lo)) = (digits.next(), digits.next()) else {
            return Err(ParseError::InvalidUuid);
        };
        *byte = (hex_value(hi)? << 4) | hex_value(lo)?;
    }
    Ok(out)
}

fn hex_value(c: u8) -> Result<u8, ParseError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(ParseError::InvalidUuid),
    }
}

impl fmt::Display for BootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_uuid(&self.0, f)
    }
}

impl fmt::Display for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_uuid(&self.0, f)
    }
}

impl FromStr for BootId {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        parse_uuid(s).map(Self)
    }
}

impl FromStr for HostId {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        parse_uuid(s).map(Self)
    }
}

impl Serialize for BootId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl Serialize for HostId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BootId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::deserialize_str(d, "a UUID string", str::parse)
    }
}

impl<'de> Deserialize<'de> for HostId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::deserialize_str(d, "a UUID string", str::parse)
    }
}

/// Identifies one event across agent restarts and host reboots on one host:
/// the agent boot plus the event's sequence number in it.
///
/// Use it as the map key for events (alert evidence, dedupe). Add the
/// [`HostId`] when events from several hosts are mixed. There is no ordering:
/// event ids are only comparable within the same boot id.
///
/// Text form: `<boot_id>/<event_id>`. Wire form:
/// `{"boot_id":"<uuid>","event_id":"<decimal>"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EventKey {
    /// The agent boot that assigned `event_id`.
    pub boot_id: BootId,
    /// The sequence number within `boot_id`.
    pub event_id: EventId,
}

impl fmt::Display for EventKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.boot_id, self.event_id)
    }
}

/// Identifies one process for its whole life: its pid plus its start time.
///
/// Pids are reused after a process exits; the start time of the new process
/// differs, so the key is not reused. Every event names its process by key,
/// so lineage stays correct after pid reuse.
///
/// `pid` is the operating system's process id as an unsigned 32-bit value
/// (process ids are non-negative and fit in 32 bits on Linux, Windows and
/// macOS). `start_ns` is the process start time in nanoseconds, as the
/// sensors read it from the kernel. Keys only match when every source on a
/// host uses the same clock and resolution for the start time; which clock
/// that is belongs to the sensors (OVERVIEW.md leaves it open).
///
/// Text form: `<pid>@<start_ns>`. Wire form:
/// `{"pid":<number>,"start_ns":"<decimal>"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessKey {
    pid: u32,
    #[serde(with = "wire::decimal_u64")]
    start_ns: u64,
}

impl ProcessKey {
    /// Builds a key from a pid and a start time in nanoseconds.
    pub const fn new(pid: u32, start_ns: u64) -> Self {
        Self { pid, start_ns }
    }

    /// The process id. Not unique over time; compare keys, not pids.
    pub const fn pid(self) -> u32 {
        self.pid
    }

    /// The process start time in nanoseconds.
    pub const fn start_ns(self) -> u64 {
        self.start_ns
    }
}

impl fmt::Display for ProcessKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.pid, self.start_ns)
    }
}
