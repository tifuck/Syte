//! The event envelope shared by every event.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::ser::{SerializeStruct, Serializer};
use serde::{Deserialize, Serialize};

use crate::{BootId, EventId, EventKey, EventKind, HostId, MonoTime, ProcessKey, WallTime};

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

/// The process an event is about: its key and, from P1.2.2, a cached
/// snapshot of its state when the event happened.
///
/// Wire form: `{"key":{"pid":<number>,"start_ns":"<decimal>"}}`; P1.2.2 adds
/// the snapshot as a further field. Readers ignore fields they do not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProcessRef {
    /// The process key.
    pub key: ProcessKey,
}

impl ProcessRef {
    /// A reference that carries only the key.
    pub const fn new(key: ProcessKey) -> Self {
        Self { key }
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
    /// caused or that cannot be attributed (for example `usb.attach`).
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
