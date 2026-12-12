//! Identifiers: event, agent boot, host, process and control request.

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
        let (Some(hi), Some(lo)) = (wire::hex_value(hi), wire::hex_value(lo)) else {
            return Err(ParseError::InvalidUuid);
        };
        *byte = (hi << 4) | lo;
    }
    Ok(out)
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

/// Correlates the lines the agent sends for a request with that request.
///
/// The client chooses it; the agent copies it into every line it sends for
/// the request and never checks it for uniqueness. A client that pipelines
/// requests on one connection gives each its own id.
///
/// Wire form: a decimal string, for example `"7"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(#[serde(with = "wire::decimal_u64")] u64);

impl RequestId {
    /// Wraps a value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::hash::{BuildHasher, RandomState};

    use super::*;

    const BOOT: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
    const BOOT_BYTES: [u8; 16] = [
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1,
        0xf0,
    ];

    #[test]
    fn process_key_survives_pid_reuse() {
        let first = ProcessKey::new(4242, 1_000);
        let reused = ProcessKey::new(4242, 2_000);
        assert_ne!(first, reused);
        let hasher = RandomState::new();
        assert_ne!(hasher.hash_one(first), hasher.hash_one(reused));
        let set: HashSet<_> = [first, reused].into_iter().collect();
        assert_eq!(set.len(), 2);

        let same = ProcessKey::new(4242, 1_000);
        assert_eq!(first, same);
        assert_eq!(hasher.hash_one(first), hasher.hash_one(same));
        assert!(set.contains(&same));
    }

    #[test]
    fn process_key_accessors_and_text() {
        let key = ProcessKey::new(u32::MAX, u64::MAX);
        assert_eq!(key.pid(), u32::MAX);
        assert_eq!(key.start_ns(), u64::MAX);
        assert_eq!(key.to_string(), "4294967295@18446744073709551615");
    }

    #[test]
    fn event_ids_order_by_value() {
        assert!(EventId::new(1) < EventId::new(2));
        assert!(EventId::new(u64::MAX) > EventId::new((1 << 53) + 1));
        assert_eq!(EventId::new(7).get(), 7);
        assert_eq!(EventId::new(u64::MAX).to_string(), "18446744073709551615");
    }

    #[test]
    fn event_key_is_unique_per_boot() {
        let boot_a = BootId::from_bytes([1; 16]);
        let boot_b = BootId::from_bytes([2; 16]);
        let a1 = EventKey {
            boot_id: boot_a,
            event_id: EventId::new(1),
        };
        let b1 = EventKey {
            boot_id: boot_b,
            event_id: EventId::new(1),
        };
        assert_ne!(a1, b1);
        let set: HashSet<_> = [a1, b1, a1].into_iter().collect();
        assert_eq!(set.len(), 2);
        assert_eq!(a1.to_string(), "01010101-0101-0101-0101-010101010101/1");
    }

    #[test]
    fn uuid_text_round_trips() {
        let boot: BootId = BOOT.parse().unwrap();
        assert_eq!(boot.as_bytes(), &BOOT_BYTES);
        assert_eq!(boot.to_string(), BOOT);
        let upper: HostId = BOOT.to_uppercase().parse().unwrap();
        assert_eq!(upper, HostId::from_bytes(BOOT_BYTES));
        assert_eq!(upper.to_string(), BOOT);
        for bytes in [[0; 16], [0xff; 16]] {
            let host = HostId::from_bytes(bytes);
            assert_eq!(host.to_string().parse::<HostId>(), Ok(host));
        }
    }

    #[test]
    fn rejects_malformed_uuid_text() {
        for bad in [
            "",
            "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}",
            "urn:uuid:0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f00",
            "0f1e2d3c4-b5a-6978-8796-a5b4c3d2e1f0",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1-0",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1fg",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f ",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e\u{e9}",
        ] {
            assert_eq!(
                bad.parse::<BootId>(),
                Err(ParseError::InvalidUuid),
                "{bad:?}"
            );
            assert_eq!(
                bad.parse::<HostId>(),
                Err(ParseError::InvalidUuid),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn ids_have_the_documented_wire_form() {
        for (value, text) in [
            (0, "\"0\""),
            ((1 << 53) + 1, "\"9007199254740993\""),
            (u64::MAX, "\"18446744073709551615\""),
        ] {
            let id = EventId::new(value);
            assert_eq!(serde_json::to_string(&id).unwrap(), text);
            assert_eq!(serde_json::from_str::<EventId>(text).unwrap(), id);
        }

        let boot = BootId::from_bytes(BOOT_BYTES);
        let json = format!("\"{BOOT}\"");
        assert_eq!(serde_json::to_string(&boot).unwrap(), json);
        assert_eq!(serde_json::from_str::<BootId>(&json).unwrap(), boot);
        let host = HostId::from_bytes(BOOT_BYTES);
        assert_eq!(serde_json::to_string(&host).unwrap(), json);
        assert_eq!(serde_json::from_str::<HostId>(&json).unwrap(), host);

        let key = ProcessKey::new(4242, u64::MAX);
        let json = r#"{"pid":4242,"start_ns":"18446744073709551615"}"#;
        assert_eq!(serde_json::to_string(&key).unwrap(), json);
        assert_eq!(serde_json::from_str::<ProcessKey>(json).unwrap(), key);

        let event_key = EventKey {
            boot_id: boot,
            event_id: EventId::new(9),
        };
        let json = format!(r#"{{"boot_id":"{BOOT}","event_id":"9"}}"#);
        assert_eq!(serde_json::to_string(&event_key).unwrap(), json);
        assert_eq!(serde_json::from_str::<EventKey>(&json).unwrap(), event_key);
    }

    #[test]
    fn request_ids_keep_their_value() {
        for value in [0, 7, u64::MAX] {
            let id = RequestId::new(value);
            assert_eq!(id.get(), value);
            assert_eq!(id.to_string(), value.to_string());
            let json = format!("\"{value}\"");
            assert_eq!(serde_json::to_string(&id).unwrap(), json);
            assert_eq!(serde_json::from_str::<RequestId>(&json).unwrap(), id);
        }
    }

    #[test]
    fn rejects_malformed_id_json() {
        for bad in [
            "42",
            "-1",
            "1.5",
            "null",
            "true",
            "[]",
            "{}",
            r#""""#,
            r#""-1""#,
            r#""01""#,
            r#""1e3""#,
            r#""18446744073709551616""#,
            r#""\u0031x""#,
        ] {
            assert!(serde_json::from_str::<EventId>(bad).is_err(), "{bad}");
        }
        for bad in [
            "null",
            "0",
            r#""""#,
            r#""0f1e2d3c4b5a69788796a5b4c3d2e1f0""#,
            r#""0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1fz""#,
        ] {
            assert!(serde_json::from_str::<BootId>(bad).is_err(), "{bad}");
            assert!(serde_json::from_str::<HostId>(bad).is_err(), "{bad}");
        }
        for bad in [
            r#"{"pid":-1,"start_ns":"1"}"#,
            r#"{"pid":4294967296,"start_ns":"1"}"#,
            r#"{"pid":1.5,"start_ns":"1"}"#,
            r#"{"pid":"1","start_ns":"1"}"#,
            r#"{"pid":1,"start_ns":1}"#,
            r#"{"pid":1,"start_ns":"-1"}"#,
            r#"{"pid":1}"#,
            r#"{"start_ns":"1"}"#,
            r#"{"pid":1,"start_ns":"1","pid":2}"#,
            "null",
        ] {
            assert!(serde_json::from_str::<ProcessKey>(bad).is_err(), "{bad}");
        }
        for bad in [
            r#"{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"}"#,
            r#"{"boot_id":"x","event_id":"1"}"#,
        ] {
            assert!(serde_json::from_str::<EventKey>(bad).is_err(), "{bad}");
        }
    }
}
