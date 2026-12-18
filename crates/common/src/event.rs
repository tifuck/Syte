//! The event envelope shared by every event.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::ser::{SerializeStruct, Serializer};
use serde::{Deserialize, Serialize};

use crate::{
    BootId, EventId, EventKey, EventKind, HostId, MonoTime, ProcessKey, ProcessSnapshot, WallTime,
    wire,
};

/// Kind-specific event data. The payload decides the event's kind.
///
/// The envelope has no `kind` field of its own: [`Envelope::kind`] asks the
/// payload, so the two cannot disagree. On the wire `kind` is written next
/// to `payload`, and decoding reads `kind` first and passes it to
/// [`Payload::deserialize_for_kind`].
///
/// P1.2.2 implements this for the payload enum. The payload's own wire form
/// carries no kind; the envelope writes it.
pub trait Payload: Serialize + Sized {
    /// The kind of event this payload describes.
    fn kind(&self) -> EventKind;

    /// Decodes the payload of an event of `kind`. The result's
    /// [`kind`](Payload::kind) must equal `kind`; the envelope rejects the
    /// event otherwise.
    fn deserialize_for_kind<'de, D: Deserializer<'de>>(
        kind: EventKind,
        deserializer: D,
    ) -> Result<Self, D::Error>;
}

/// The process an event is about: its key and a cached snapshot of its
/// state when the event happened.
///
/// The snapshot is shared (`Arc`): a sensor keeps one per process state and
/// attaches it to each event without copying. It is optional because some
/// sources know only the key; [`ProcessSnapshot`] says which fields it
/// holds and which live only in the process payloads.
///
/// Wire form: `{"key":{"pid":<number>,"start_ns":"<decimal>"},
/// "snapshot":<ProcessSnapshot>}`, `snapshot` omitted when absent; decoding
/// treats a missing `snapshot` and `null` alike. Readers ignore fields they
/// do not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProcessRef {
    /// The process key.
    pub key: ProcessKey,
    /// The process state when the event happened, if known.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire::opt_arc"
    )]
    pub snapshot: Option<Arc<ProcessSnapshot>>,
}

impl ProcessRef {
    /// A reference that carries only the key.
    pub const fn new(key: ProcessKey) -> Self {
        Self {
            key,
            snapshot: None,
        }
    }

    /// A reference with the key and a snapshot.
    pub const fn with_snapshot(key: ProcessKey, snapshot: Arc<ProcessSnapshot>) -> Self {
        Self {
            key,
            snapshot: Some(snapshot),
        }
    }
}

/// One event: the header every event shares, the process it is about and
/// its kind-specific payload `P`.
///
/// Wire form (JSON, field order as written):
///
/// ```text
/// {"event_id":"<decimal>","boot_id":"<uuid>","host_id":"<uuid>",
///  "ts_mono_ns":"<decimal>","ts_wall":"<decimal>","kind":"<name>",
///  "proc":<ProcessRef or null>,"payload":<P>}
/// ```
///
/// Decoding requires every field, rejects duplicates and ignores unknown
/// fields (a newer writer may add some). `kind` must come before `payload`,
/// which is the case in the order above and in alphabetical order; this
/// lets the payload decode without buffering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope<P> {
    /// Sequence number within `boot_id`.
    pub event_id: EventId,
    /// The agent boot that assigned `event_id`.
    pub boot_id: BootId,
    /// The host the event comes from.
    pub host_id: HostId,
    /// When it happened, on the monotonic clock: use for ordering.
    pub ts_mono_ns: MonoTime,
    /// When it happened, on the wall clock: use for display.
    pub ts_wall: WallTime,
    /// The process the event is about, or `None` for events no process
    /// caused or that cannot be attributed (for example `net.promisc`).
    pub proc: Option<ProcessRef>,
    /// Kind-specific data; decides [`Envelope::kind`].
    pub payload: P,
}

impl<P> Envelope<P> {
    /// The key that identifies this event across agent restarts.
    pub const fn key(&self) -> EventKey {
        EventKey {
            boot_id: self.boot_id,
            event_id: self.event_id,
        }
    }
}

impl<P: Payload> Envelope<P> {
    /// The event kind, taken from the payload.
    pub fn kind(&self) -> EventKind {
        self.payload.kind()
    }
}

impl<P: Payload> Serialize for Envelope<P> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Envelope", 8)?;
        st.serialize_field("event_id", &self.event_id)?;
        st.serialize_field("boot_id", &self.boot_id)?;
        st.serialize_field("host_id", &self.host_id)?;
        st.serialize_field("ts_mono_ns", &self.ts_mono_ns)?;
        st.serialize_field("ts_wall", &self.ts_wall)?;
        st.serialize_field("kind", &self.kind())?;
        st.serialize_field("proc", &self.proc)?;
        st.serialize_field("payload", &self.payload)?;
        st.end()
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum Field {
    EventId,
    BootId,
    HostId,
    TsMonoNs,
    TsWall,
    Kind,
    Proc,
    Payload,
    #[serde(other)]
    Unknown,
}

impl<'de, P: Payload> Deserialize<'de> for Envelope<P> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        const FIELDS: &[&str] = &[
            "event_id",
            "boot_id",
            "host_id",
            "ts_mono_ns",
            "ts_wall",
            "kind",
            "proc",
            "payload",
        ];
        d.deserialize_struct("Envelope", FIELDS, EnvelopeVisitor(PhantomData))
    }
}

struct EnvelopeVisitor<P>(PhantomData<P>);

impl<'de, P: Payload> Visitor<'de> for EnvelopeVisitor<P> {
    type Value = Envelope<P>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an event envelope object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Envelope<P>, A::Error> {
        let mut event_id = None;
        let mut boot_id = None;
        let mut host_id = None;
        let mut ts_mono_ns = None;
        let mut ts_wall = None;
        let mut kind = None;
        let mut proc = None;
        let mut payload = None;
        while let Some(field) = map.next_key()? {
            match field {
                Field::EventId => set(&mut event_id, "event_id", map.next_value()?)?,
                Field::BootId => set(&mut boot_id, "boot_id", map.next_value()?)?,
                Field::HostId => set(&mut host_id, "host_id", map.next_value()?)?,
                Field::TsMonoNs => set(&mut ts_mono_ns, "ts_mono_ns", map.next_value()?)?,
                Field::TsWall => set(&mut ts_wall, "ts_wall", map.next_value()?)?,
                Field::Kind => set(&mut kind, "kind", map.next_value()?)?,
                Field::Proc => set(&mut proc, "proc", map.next_value()?)?,
                Field::Payload => {
                    if payload.is_some() {
                        return Err(de::Error::duplicate_field("payload"));
                    }
                    let Some(kind) = kind else {
                        return Err(de::Error::custom("`kind` must come before `payload`"));
                    };
                    let value: P = map.next_value_seed(PayloadSeed(kind, PhantomData))?;
                    if value.kind() != kind {
                        return Err(de::Error::custom("payload does not match `kind`"));
                    }
                    payload = Some(value);
                }
                Field::Unknown => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let missing = <A::Error as de::Error>::missing_field;
        kind.ok_or_else(|| missing("kind"))?;
        Ok(Envelope {
            event_id: event_id.ok_or_else(|| missing("event_id"))?,
            boot_id: boot_id.ok_or_else(|| missing("boot_id"))?,
            host_id: host_id.ok_or_else(|| missing("host_id"))?,
            ts_mono_ns: ts_mono_ns.ok_or_else(|| missing("ts_mono_ns"))?,
            ts_wall: ts_wall.ok_or_else(|| missing("ts_wall"))?,
            proc: proc.ok_or_else(|| missing("proc"))?,
            payload: payload.ok_or_else(|| missing("payload"))?,
        })
    }
}

/// Stores the first value of a field; a second one is an error.
fn set<T, E: de::Error>(slot: &mut Option<T>, name: &'static str, value: T) -> Result<(), E> {
    if slot.is_some() {
        return Err(E::duplicate_field(name));
    }
    *slot = Some(value);
    Ok(())
}

struct PayloadSeed<P>(EventKind, PhantomData<P>);

impl<'de, P: Payload> DeserializeSeed<'de> for PayloadSeed<P> {
    type Value = P;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<P, D::Error> {
        P::deserialize_for_kind(self.0, d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in payload; P1.2.2 brings the real ones.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    struct TestPayload {
        #[serde(skip)]
        kind: EventKind,
        value: u32,
    }

    #[derive(Deserialize)]
    struct TestBody {
        value: u32,
    }

    impl Payload for TestPayload {
        fn kind(&self) -> EventKind {
            self.kind
        }

        fn deserialize_for_kind<'de, D: Deserializer<'de>>(
            kind: EventKind,
            d: D,
        ) -> Result<Self, D::Error> {
            let body = TestBody::deserialize(d)?;
            Ok(Self {
                kind,
                value: body.value,
            })
        }
    }

    /// Breaks the trait contract: always `process.exit`, whatever `kind` says.
    #[derive(Debug, Serialize)]
    struct WrongKindPayload;

    impl Payload for WrongKindPayload {
        fn kind(&self) -> EventKind {
            EventKind::ProcessExit
        }

        fn deserialize_for_kind<'de, D: Deserializer<'de>>(
            _kind: EventKind,
            d: D,
        ) -> Result<Self, D::Error> {
            IgnoredAny::deserialize(d)?;
            Ok(Self)
        }
    }

    fn sample() -> Envelope<TestPayload> {
        Envelope {
            event_id: EventId::new(42),
            boot_id: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".parse().unwrap(),
            host_id: "01234567-89ab-cdef-0123-456789abcdef".parse().unwrap(),
            ts_mono_ns: MonoTime::from_nanos((1 << 53) + 1),
            ts_wall: WallTime::from_unix_nanos(1_765_584_000_123_456_789),
            proc: Some(ProcessRef::new(ProcessKey::new(4242, u64::MAX))),
            payload: TestPayload {
                kind: EventKind::FileWriteClose,
                value: 7,
            },
        }
    }

    const SAMPLE_JSON: &str = concat!(
        r#"{"event_id":"42","#,
        r#""boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","#,
        r#""host_id":"01234567-89ab-cdef-0123-456789abcdef","#,
        r#""ts_mono_ns":"9007199254740993","#,
        r#""ts_wall":"1765584000123456789","#,
        r#""kind":"file.write_close","#,
        r#""proc":{"key":{"pid":4242,"start_ns":"18446744073709551615"}},"#,
        r#""payload":{"value":7}}"#,
    );

    const FIELDS: [&str; 8] = [
        "event_id",
        "boot_id",
        "host_id",
        "ts_mono_ns",
        "ts_wall",
        "kind",
        "proc",
        "payload",
    ];

    fn decode(json: &str) -> Result<Envelope<TestPayload>, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn envelope_has_the_pinned_wire_form() {
        assert_eq!(serde_json::to_string(&sample()).unwrap(), SAMPLE_JSON);
    }

    #[test]
    fn envelope_round_trips() {
        let event = sample();
        let back = decode(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(back, event);
        assert_eq!(back.kind(), EventKind::FileWriteClose);
        assert_eq!(
            back.key(),
            EventKey {
                boot_id: event.boot_id,
                event_id: event.event_id,
            }
        );

        let mut no_proc = sample();
        no_proc.proc = None;
        no_proc.payload.kind = EventKind::NetPromisc;
        let json = serde_json::to_string(&no_proc).unwrap();
        assert!(
            json.contains(r#""kind":"net.promisc","proc":null,"#),
            "{json}"
        );
        assert_eq!(decode(&json).unwrap(), no_proc);
    }

    #[test]
    fn kind_follows_the_payload() {
        let mut event = sample();
        event.payload.kind = EventKind::NetConnect;
        assert_eq!(event.kind(), EventKind::NetConnect);
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains(r#""kind":"net.connect""#), "{json}");
    }

    #[test]
    fn decoding_accepts_sorted_keys() {
        let sorted = concat!(
            r#"{"boot_id":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","event_id":"42","#,
            r#""host_id":"01234567-89ab-cdef-0123-456789abcdef","#,
            r#""kind":"file.write_close","payload":{"value":7},"#,
            r#""proc":{"key":{"pid":4242,"start_ns":"18446744073709551615"}},"#,
            r#""ts_mono_ns":"9007199254740993","ts_wall":"1765584000123456789"}"#,
        );
        assert_eq!(decode(sorted).unwrap(), sample());
    }

    #[test]
    fn decoding_ignores_unknown_fields() {
        let json = SAMPLE_JSON.replacen('{', r#"{"future":{"nested":[1,2]},"#, 1);
        assert_eq!(decode(&json).unwrap(), sample());
        let json = SAMPLE_JSON.replacen(r#"{"key""#, r#"{"snapshot":null,"key""#, 1);
        assert_eq!(decode(&json).unwrap(), sample());
    }

    #[test]
    fn process_ref_carries_an_optional_snapshot() {
        let key = ProcessKey::new(4242, 7);
        let bare = ProcessRef::new(key);
        let json = r#"{"key":{"pid":4242,"start_ns":"7"}}"#;
        assert_eq!(serde_json::to_string(&bare).unwrap(), json);
        assert_eq!(serde_json::from_str::<ProcessRef>(json).unwrap(), bare);

        let snapshot = Arc::new(ProcessSnapshot {
            name: Some(crate::NameText::from("sh")),
            ..ProcessSnapshot::default()
        });
        let full = ProcessRef::with_snapshot(key, Arc::clone(&snapshot));
        let json = r#"{"key":{"pid":4242,"start_ns":"7"},"snapshot":{"name":"sh"}}"#;
        assert_eq!(serde_json::to_string(&full).unwrap(), json);
        assert_eq!(serde_json::from_str::<ProcessRef>(json).unwrap(), full);
        assert!(
            serde_json::from_str::<ProcessRef>(r#"{"key":{"pid":1,"start_ns":"1"},"snapshot":[]}"#)
                .is_err()
        );

        let mut event = sample();
        event.proc = Some(full);
        let back = decode(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(back, event);
    }

    #[test]
    fn decoding_rejects_missing_fields() {
        assert!(decode(SAMPLE_JSON).is_ok());
        let map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(SAMPLE_JSON).unwrap();
        for field in FIELDS {
            // The other fields in wire order, whatever order `Map` keeps
            // (serde_json's `preserve_order` feature changes it).
            let rest: Vec<String> = FIELDS
                .iter()
                .filter(|f| **f != field)
                .map(|f| format!("\"{f}\":{}", map[*f]))
                .collect();
            let json = format!("{{{}}}", rest.join(","));
            let err = decode(&json).unwrap_err();
            assert!(err.to_string().contains(field), "{field}: {err}");
        }
    }

    #[test]
    fn decoding_rejects_bad_values_and_shapes() {
        let cases = [
            SAMPLE_JSON.replace("file.write_close", "file.unknown_kind"),
            SAMPLE_JSON.replace(r#""event_id":"42""#, r#""event_id":42"#),
            SAMPLE_JSON.replace(r#""boot_id":"0f1e"#, r#""boot_id":"zz1e"#),
            SAMPLE_JSON.replace(r#""host_id":"0123"#, r#""host_id":"-123"#),
            SAMPLE_JSON.replace(
                r#""ts_wall":"1765584000123456789""#,
                r#""ts_wall":"2025-12-13T00:00:00Z""#,
            ),
            SAMPLE_JSON.replace(
                r#""ts_mono_ns":"9007199254740993""#,
                r#""ts_mono_ns":9007199254740993"#,
            ),
            SAMPLE_JSON.replace(r#""pid":4242"#, r#""pid":-4242"#),
            SAMPLE_JSON.replace(r#""proc":{"key":"#, r#""proc":{"nokey":"#),
            SAMPLE_JSON.replace(r#""payload":{"value":7}"#, r#""payload":{"value":"7"}"#),
            SAMPLE_JSON.replacen('{', r#"{"event_id":"1","#, 1),
            SAMPLE_JSON.replacen('{', r#"{"kind":"file.create","#, 1),
            SAMPLE_JSON.replacen('{', r#"{"proc":null,"#, 1),
            SAMPLE_JSON.replace(
                r#""payload":{"value":7}}"#,
                r#""payload":{"value":7},"payload":{"value":7}}"#,
            ),
            SAMPLE_JSON[..SAMPLE_JSON.len() - 1].to_owned(),
            String::from("[]"),
            String::from("null"),
            String::from("{}"),
        ];
        for json in &cases {
            assert!(decode(json).is_err(), "{json}");
        }
    }

    #[test]
    fn decoding_rejects_payload_before_kind() {
        let json = SAMPLE_JSON
            .replace(r#""kind":"file.write_close","#, "")
            .replace(
                r#"{"value":7}}"#,
                r#"{"value":7},"kind":"file.write_close"}"#,
            );
        let err = decode(&json).unwrap_err();
        assert!(
            err.to_string()
                .contains("`kind` must come before `payload`"),
            "{err}"
        );
    }

    #[test]
    fn decoding_rejects_a_payload_of_another_kind() {
        let err = serde_json::from_str::<Envelope<WrongKindPayload>>(SAMPLE_JSON).unwrap_err();
        assert!(
            err.to_string().contains("payload does not match `kind`"),
            "{err}"
        );
    }
}
