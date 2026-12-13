//! Bounded values from the monitored system: text (paths, names, arguments),
//! command lines and lists.
//!
//! # Rules
//!
//! - Every value has a byte or item limit from [`limits`](crate::limits),
//!   part of its type. Constructors and decoding both enforce it, so no value
//!   in memory exceeds it.
//! - A value longer than its limit is truncated and flagged, never rejected:
//!   the start of an over-long path or command line is still evidence. The
//!   same rule applies on decoding, so an over-long value from a newer or
//!   non-conforming writer is cut on read. Decoding copies at most the limit;
//!   the only larger buffer is the one the JSON parser already holds for the
//!   string.
//! - Text keeps its exact bytes. Valid UTF-8 is written as a JSON string;
//!   other bytes are written as hex, so nothing is lost or replaced.
//! - A complete value is written bare (a JSON string or array). A truncated
//!   or non-UTF-8 value is written as an object that says so.

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};

use crate::heap::HeapSize;
use crate::limits::{
    ARGV_MAX_ARGS, ARGV_MAX_BYTES, ENV_MAX_BYTES, MESSAGE_MAX_BYTES, NAME_MAX_BYTES,
    PATH_MAX_BYTES, TITLE_MAX_BYTES,
};
use crate::{ParseError, wire};

/// A path, at most [`PATH_MAX_BYTES`] bytes.
pub type PathText = Text<PATH_MAX_BYTES>;

/// A short name, at most [`NAME_MAX_BYTES`] bytes.
pub type NameText = Text<NAME_MAX_BYTES>;

/// One command-line argument, at most [`ARGV_MAX_BYTES`] bytes. Inside an
/// [`Argv`] the arguments share that budget.
pub type ArgText = Text<ARGV_MAX_BYTES>;

/// An environment variable value, at most [`ENV_MAX_BYTES`] bytes.
pub type EnvText = Text<ENV_MAX_BYTES>;

/// An alert title, at most [`TITLE_MAX_BYTES`] bytes.
pub type TitleText = Text<TITLE_MAX_BYTES>;

/// A human-readable error message, at most [`MESSAGE_MAX_BYTES`] bytes.
pub type MessageText = Text<MESSAGE_MAX_BYTES>;

/// A byte string from the monitored system (a path, a name, an argument),
/// at most `MAX` bytes, with its exact bytes kept.
///
/// Invariants: at most `MAX` bytes; text that is valid UTF-8 is held as a
/// string and anything else as bytes, so equal bytes give equal values;
/// [`is_truncated`](Text::is_truncated) is true when the source was longer
/// than what is kept. Truncation of valid UTF-8 cuts at a character boundary
/// (at most 3 bytes short of `MAX`), so it stays a string; other bytes are cut
/// at exactly `MAX`.
///
/// Wire form, one of:
///
/// - `"<text>"`: complete, valid UTF-8.
/// - `{"str":"<text>","truncated":true}`: valid UTF-8, truncated.
/// - `{"hex":"<hex>"}` or `{"hex":"<hex>","truncated":true}`: bytes that
///   are not valid UTF-8, as lowercase hex digits, two per byte.
///
/// Decoding accepts these forms plus non-canonical ones (`{"str":"a"}`,
/// uppercase hex, hex of valid UTF-8) and normalizes them; unknown object
/// fields are ignored. An over-long value is truncated and flagged, as by
/// [`from_bytes`](Text::from_bytes). Errors: odd-length or non-hex digits,
/// both or neither of `str` and `hex`, any other JSON type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Text<const MAX: usize> {
    repr: Repr,
    truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Repr {
    /// Valid UTF-8.
    Str(Box<str>),
    /// Never valid UTF-8.
    Bytes(Box<[u8]>),
}

impl<const MAX: usize> Text<MAX> {
    /// The byte limit of this text type.
    pub const MAX_BYTES: usize = MAX;

    /// Copies a complete value, truncating it to `MAX` bytes. The result is
    /// flagged as truncated only if it was cut here.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self::bounded(bytes, false, MAX)
    }

    /// Copies a value the source already cut short (for example a path the
    /// kernel side read into a fixed buffer). The result is always flagged
    /// as truncated.
    pub fn from_partial_bytes(bytes: &[u8]) -> Self {
        Self::bounded(bytes, true, MAX)
    }

    /// Keeps at most `limit` (and at most `MAX`) bytes of `bytes`.
    fn bounded(bytes: &[u8], truncated: bool, limit: usize) -> Self {
        let limit = limit.min(MAX);
        let end = match std::str::from_utf8(bytes) {
            Ok(text) => text.floor_char_boundary(limit),
            Err(_) => bytes.len().min(limit),
        };
        let kept = bytes.get(..end).unwrap_or_default();
        let repr = match std::str::from_utf8(kept) {
            Ok(text) => Repr::Str(text.into()),
            Err(_) => Repr::Bytes(kept.into()),
        };
        Self {
            repr,
            truncated: truncated || end < bytes.len(),
        }
    }

    /// This value cut to at most `limit` bytes, by the same rules.
    pub(crate) fn cut(&self, limit: usize) -> Self {
        Self::bounded(self.as_bytes(), self.truncated, limit)
    }

    /// The exact bytes kept.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.repr {
            Repr::Str(text) => text.as_bytes(),
            Repr::Bytes(bytes) => bytes,
        }
    }

    /// The text, if it is valid UTF-8.
    pub fn as_str(&self) -> Option<&str> {
        match &self.repr {
            Repr::Str(text) => Some(text),
            Repr::Bytes(_) => None,
        }
    }

    /// The text for display, with invalid UTF-8 replaced by U+FFFD. Do not
    /// match rules against it when [`as_str`](Text::as_str) is `None`.
    pub fn to_string_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(self.as_bytes())
    }

    /// Whether the source was longer than the bytes kept.
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// The number of bytes kept.
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Whether no bytes are kept.
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }

    /// Decodes the hex wire form.
    fn from_hex(digits: &str) -> Result<Self, ParseError> {
        let digits = digits.as_bytes();
        if !digits.len().is_multiple_of(2) || !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(ParseError::InvalidHex);
        }
        let mut bytes = Vec::with_capacity((digits.len() / 2).min(MAX));
        for &[hi, lo] in digits.as_chunks::<2>().0.iter().take(MAX) {
            let (Some(hi), Some(lo)) = (wire::hex_value(hi), wire::hex_value(lo)) else {
                return Err(ParseError::InvalidHex);
            };
            bytes.push((hi << 4) | lo);
        }
        Ok(Self::bounded(&bytes, digits.len() / 2 > MAX, MAX))
    }
}

impl<const MAX: usize> From<&str> for Text<MAX> {
    fn from(text: &str) -> Self {
        Self::from_bytes(text.as_bytes())
    }
}

impl<const MAX: usize> fmt::Display for Text<MAX> {
    /// Writes [`to_string_lossy`](Text::to_string_lossy).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string_lossy())
    }
}

impl<const MAX: usize> Serialize for Text<MAX> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match &self.repr {
            Repr::Str(text) if !self.truncated => s.serialize_str(text),
            Repr::Str(text) => {
                let mut map = s.serialize_map(Some(2))?;
                map.serialize_entry("str", text)?;
                map.serialize_entry("truncated", &true)?;
                map.end()
            }
            Repr::Bytes(bytes) => {
                let mut map = s.serialize_map(Some(1 + usize::from(self.truncated)))?;
                map.serialize_entry("hex", &wire::Hex(bytes))?;
                if self.truncated {
                    map.serialize_entry("truncated", &true)?;
                }
                map.end()
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum TextField {
    Str,
    Hex,
    Truncated,
    #[serde(other)]
    Unknown,
}

impl<'de, const MAX: usize> Deserialize<'de> for Text<MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(TextVisitor::<MAX>)
    }
}

struct TextVisitor<const MAX: usize>;

impl<'de, const MAX: usize> Visitor<'de> for TextVisitor<MAX> {
    type Value = Text<MAX>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string or an object with `str` or `hex`")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Text<MAX>, E> {
        Ok(Text::from_bytes(v.as_bytes()))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Text<MAX>, A::Error> {
        let mut text: Option<Text<MAX>> = None;
        let mut truncated: Option<bool> = None;
        while let Some(field) = map.next_key()? {
            match field {
                TextField::Str | TextField::Hex if text.is_some() => {
                    return Err(de::Error::custom("expected only one of `str` and `hex`"));
                }
                TextField::Str => text = Some(map.next_value_seed(StrSeed::<MAX>)?),
                TextField::Hex => text = Some(map.next_value_seed(HexSeed::<MAX>)?),
                TextField::Truncated => {
                    if truncated.is_some() {
                        return Err(de::Error::duplicate_field("truncated"));
                    }
                    truncated = Some(map.next_value()?);
                }
                TextField::Unknown => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let mut text = text.ok_or_else(|| de::Error::custom("expected `str` or `hex`"))?;
        text.truncated |= truncated.unwrap_or(false);
        Ok(text)
    }
}

/// Decodes the `str` field of the object form: a JSON string only.
struct StrSeed<const MAX: usize>;

impl<'de, const MAX: usize> DeserializeSeed<'de> for StrSeed<MAX> {
    type Value = Text<MAX>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Text<MAX>, D::Error> {
        d.deserialize_str(StrVisitor::<MAX>)
    }
}

struct StrVisitor<const MAX: usize>;

impl<const MAX: usize> Visitor<'_> for StrVisitor<MAX> {
    type Value = Text<MAX>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Text<MAX>, E> {
        Ok(Text::from_bytes(v.as_bytes()))
    }
}

/// Decodes the `hex` field of the object form.
struct HexSeed<const MAX: usize>;

impl<'de, const MAX: usize> DeserializeSeed<'de> for HexSeed<MAX> {
    type Value = Text<MAX>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Text<MAX>, D::Error> {
        wire::deserialize_str(d, "a hex string", Text::from_hex)
    }
}

/// At most `MAX` items, in order, with a flag for items dropped.
///
/// Invariants: at most `MAX` items; [`is_truncated`](List::is_truncated) is
/// true when items beyond `MAX` were dropped.
///
/// Wire form: `[<item>,...]` when complete;
/// `{"items":[<item>,...],"truncated":true}` when items were dropped.
/// Decoding keeps the first `MAX` items, skips the rest without storing them
/// and sets the flag; an object form ignores unknown fields and needs
/// `items`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct List<T, const MAX: usize> {
    items: Vec<T>,
    truncated: bool,
}

impl<T, const MAX: usize> List<T, MAX> {
    /// The item limit of this list type.
    pub const MAX_ITEMS: usize = MAX;

    /// An empty list.
    pub const fn new() -> Self {
        Self {
            items: Vec::new(),
            truncated: false,
        }
    }

    /// The first `MAX` items; flagged as truncated if there were more.
    pub fn from_items(items: impl IntoIterator<Item = T>) -> Self {
        let mut items = items.into_iter();
        let kept = items.by_ref().take(MAX).collect();
        Self {
            items: kept,
            truncated: items.next().is_some(),
        }
    }

    /// The items kept.
    pub fn items(&self) -> &[T] {
        &self.items
    }

    /// Whether items were dropped.
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// The item slots allocated, for the size estimate's tests.
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.items.capacity()
    }
}

impl<T, const MAX: usize> Default for List<T, MAX> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const MAX: usize> FromIterator<T> for List<T, MAX> {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Self {
        Self::from_items(items)
    }
}

impl<T: Serialize, const MAX: usize> Serialize for List<T, MAX> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !self.truncated {
            return self.items.serialize(s);
        }
        let mut map = s.serialize_map(Some(2))?;
        map.serialize_entry("items", &self.items)?;
        map.serialize_entry("truncated", &true)?;
        map.end()
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum ListField {
    Items,
    Truncated,
    #[serde(other)]
    Unknown,
}

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for List<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ListVisitor::<T, MAX>(PhantomData))
    }
}

struct ListVisitor<T, const MAX: usize>(PhantomData<T>);

impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for ListVisitor<T, MAX> {
    type Value = List<T, MAX>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array or an object with `items`")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<List<T, MAX>, A::Error> {
        read_items(seq)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<List<T, MAX>, A::Error> {
        let mut list: Option<List<T, MAX>> = None;
        let mut truncated: Option<bool> = None;
        while let Some(field) = map.next_key()? {
            match field {
                ListField::Items => {
                    if list.is_some() {
                        return Err(de::Error::duplicate_field("items"));
                    }
                    list = Some(map.next_value_seed(ItemsSeed::<T, MAX>(PhantomData))?);
                }
                ListField::Truncated => {
                    if truncated.is_some() {
                        return Err(de::Error::duplicate_field("truncated"));
                    }
                    truncated = Some(map.next_value()?);
                }
                ListField::Unknown => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let mut list = list.ok_or_else(|| de::Error::missing_field("items"))?;
        list.truncated |= truncated.unwrap_or(false);
        Ok(list)
    }
}

/// Decodes the `items` field of the object form: a JSON array only.
struct ItemsSeed<T, const MAX: usize>(PhantomData<T>);

impl<'de, T: Deserialize<'de>, const MAX: usize> DeserializeSeed<'de> for ItemsSeed<T, MAX> {
    type Value = List<T, MAX>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<List<T, MAX>, D::Error> {
        d.deserialize_seq(ItemsVisitor::<T, MAX>(PhantomData))
    }
}

struct ItemsVisitor<T, const MAX: usize>(PhantomData<T>);

impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for ItemsVisitor<T, MAX> {
    type Value = List<T, MAX>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<List<T, MAX>, A::Error> {
        read_items(seq)
    }
}

/// Keeps the first `MAX` elements and skips the rest without storing them.
/// The size hint is not trusted.
fn read_items<'de, T, A, const MAX: usize>(mut seq: A) -> Result<List<T, MAX>, A::Error>
where
    T: Deserialize<'de>,
    A: SeqAccess<'de>,
{
    let mut items = Vec::new();
    while items.len() < MAX {
        match seq.next_element()? {
            Some(item) => items.push(item),
            None => {
                return Ok(List {
                    items,
                    truncated: false,
                });
            }
        }
    }
    let mut truncated = false;
    while seq.next_element::<IgnoredAny>()?.is_some() {
        truncated = true;
    }
    Ok(List { items, truncated })
}

/// A command line: at most [`ARGV_MAX_ARGS`] arguments of at most
/// [`ARGV_MAX_BYTES`] bytes in total.
///
/// Arguments are kept in order until either limit is reached; the argument
/// that crosses the byte budget is cut to what is left and the rest are
/// dropped. Invariants: both limits hold; [`is_truncated`](Argv::is_truncated)
/// is true when an argument was dropped or cut, here or by the source.
///
/// Wire form: a [`List`] of [`Text`]: `["/bin/sh","-c","id"]` when complete,
/// `{"items":[...],"truncated":true}` otherwise. Decoding applies the same
/// limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct Argv(List<ArgText, ARGV_MAX_ARGS>);

impl Argv {
    /// Copies a complete command line within the limits.
    pub fn from_args<A: AsRef<[u8]>>(args: impl IntoIterator<Item = A>) -> Self {
        Self::within_budget(
            args.into_iter().map(|a| ArgText::from_bytes(a.as_ref())),
            false,
        )
    }

    /// Copies a command line the source already cut short. The result is
    /// always flagged as truncated.
    pub fn from_partial_args<A: AsRef<[u8]>>(args: impl IntoIterator<Item = A>) -> Self {
        Self::within_budget(
            args.into_iter().map(|a| ArgText::from_bytes(a.as_ref())),
            true,
        )
    }

    fn within_budget(args: impl IntoIterator<Item = ArgText>, truncated: bool) -> Self {
        let mut left = ARGV_MAX_BYTES;
        let mut items = Vec::new();
        let mut truncated = truncated;
        for arg in args {
            if items.len() == ARGV_MAX_ARGS || (left == 0 && !arg.is_empty()) {
                truncated = true;
                break;
            }
            let arg = if arg.len() > left { arg.cut(left) } else { arg };
            left = left.saturating_sub(arg.len());
            truncated |= arg.is_truncated();
            items.push(arg);
        }
        Self(List { items, truncated })
    }

    /// The arguments kept, starting with `argv[0]`.
    pub fn args(&self) -> &[ArgText] {
        self.0.items()
    }

    /// Whether an argument was dropped or cut.
    pub const fn is_truncated(&self) -> bool {
        self.0.is_truncated()
    }

    /// The argument slots allocated, for the size estimate's tests.
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

impl<const MAX: usize> HeapSize for Text<MAX> {
    fn heap_size(&self) -> usize {
        // A boxed `str` or byte slice of exactly the bytes kept.
        self.len()
    }
}

impl<T: HeapSize, const MAX: usize> HeapSize for List<T, MAX> {
    fn heap_size(&self) -> usize {
        let Self {
            items,
            truncated: _,
        } = self;
        let slots = items.capacity().saturating_mul(size_of::<T>());
        items
            .iter()
            .map(HeapSize::heap_size)
            .fold(slots, usize::saturating_add)
    }
}

impl HeapSize for Argv {
    fn heap_size(&self) -> usize {
        let Self(list) = self;
        list.heap_size()
    }
}

impl<'de> Deserialize<'de> for Argv {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let list = List::<ArgText, ARGV_MAX_ARGS>::deserialize(d)?;
        Ok(Self::within_budget(list.items, list.truncated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Small = Text<4>;

    fn json<T: Serialize>(value: &T) -> String {
        serde_json::to_string(value).unwrap()
    }

    fn text(json: &str) -> Result<Small, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn complete_utf8_is_a_bare_string() {
        let t = Small::from("ab");
        assert_eq!(t.as_str(), Some("ab"));
        assert!(!t.is_truncated());
        assert_eq!(json(&t), r#""ab""#);
        assert_eq!(text(r#""ab""#).unwrap(), t);
        assert_eq!(json(&Small::from("")), r#""""#);
        let escaped = Small::from("a\"\n");
        assert_eq!(json(&escaped), r#""a\"\n""#);
        assert_eq!(text(&json(&escaped)).unwrap(), escaped);
    }

    #[test]
    fn over_long_utf8_is_cut_at_a_char_boundary() {
        let t = Small::from("abcdef");
        assert_eq!(t.as_str(), Some("abcd"));
        assert!(t.is_truncated());
        assert_eq!(json(&t), r#"{"str":"abcd","truncated":true}"#);
        assert_eq!(text(&json(&t)).unwrap(), t);

        // "aé€" is 1 + 2 + 3 bytes; the euro sign does not fit.
        let t = Small::from("a\u{e9}\u{20ac}");
        assert_eq!(t.as_str(), Some("a\u{e9}"));
        assert_eq!(t.len(), 3);
        assert!(t.is_truncated());
    }

    #[test]
    fn non_utf8_is_kept_exactly_as_hex() {
        let bytes = [0x2f, 0xff, 0x00];
        let t = Small::from_bytes(&bytes);
        assert_eq!(t.as_bytes(), &bytes);
        assert_eq!(t.as_str(), None);
        assert_eq!(t.to_string_lossy(), "/\u{fffd}\0");
        assert!(!t.is_truncated());
        assert_eq!(json(&t), r#"{"hex":"2fff00"}"#);
        assert_eq!(text(&json(&t)).unwrap(), t);

        let t = Small::from_bytes(&[0xff, 1, 2, 3, 4, 5]);
        assert_eq!(t.as_bytes(), &[0xff, 1, 2, 3]);
        assert!(t.is_truncated());
        assert_eq!(json(&t), r#"{"hex":"ff010203","truncated":true}"#);
        assert_eq!(text(&json(&t)).unwrap(), t);
    }

    #[test]
    fn invalid_bytes_past_the_limit_leave_a_string() {
        let t = Small::from_bytes(b"abcd\xff");
        assert_eq!(t.as_str(), Some("abcd"));
        assert!(t.is_truncated());
    }

    #[test]
    fn partial_sources_are_flagged() {
        let t = Small::from_partial_bytes(b"ab");
        assert!(t.is_truncated());
        assert_eq!(json(&t), r#"{"str":"ab","truncated":true}"#);
        let t = Small::from_partial_bytes(b"\xfe");
        assert_eq!(json(&t), r#"{"hex":"fe","truncated":true}"#);
    }

    #[test]
    fn decoding_truncates_over_long_values() {
        let t = text(r#""abcdefgh""#).unwrap();
        assert_eq!(t, Small::from("abcdefgh"));
        assert!(t.is_truncated());
        let t = text(r#"{"hex":"ff0102030405"}"#).unwrap();
        assert_eq!(t.as_bytes(), &[0xff, 1, 2, 3]);
        assert!(t.is_truncated());
        let long = format!("\"{}\"", "x".repeat(100_000));
        let t: PathText = serde_json::from_str(&long).unwrap();
        assert_eq!(t.len(), PATH_MAX_BYTES);
        assert!(t.is_truncated());
    }

    #[test]
    fn decoding_normalizes_other_forms() {
        assert_eq!(text(r#"{"str":"ab"}"#).unwrap(), Small::from("ab"));
        assert_eq!(
            text(r#"{"str":"ab","truncated":false}"#).unwrap(),
            Small::from("ab")
        );
        assert_eq!(text(r#"{"hex":"6162"}"#).unwrap(), Small::from("ab"));
        assert_eq!(text(r#"{"hex":"FF"}"#).unwrap(), Small::from_bytes(&[0xff]));
        assert_eq!(
            text(r#"{"future":[1],"hex":"ff","more":{}}"#).unwrap(),
            Small::from_bytes(&[0xff])
        );
        assert_eq!(
            text(r#"{"truncated":true,"str":"ab"}"#).unwrap(),
            Small::from_partial_bytes(b"ab")
        );
    }

    #[test]
    fn decoding_rejects_malformed_text() {
        for bad in [
            "null",
            "1",
            "true",
            "[]",
            r#"["a"]"#,
            "{}",
            r#"{"truncated":true}"#,
            r#"{"str":"a","hex":"62"}"#,
            r#"{"hex":"62","str":"a"}"#,
            r#"{"str":"a","str":"b"}"#,
            r#"{"str":1}"#,
            r#"{"str":{"str":"a"}}"#,
            r#"{"hex":"f"}"#,
            r#"{"hex":"zz"}"#,
            r#"{"hex":"0x00"}"#,
            r#"{"hex":" ff"}"#,
            r#"{"hex":null}"#,
            r#"{"str":"a","truncated":"yes"}"#,
            r#"{"str":"a","truncated":true,"truncated":true}"#,
            r#""unterminated"#,
        ] {
            assert!(text(bad).is_err(), "{bad}");
        }
    }

    type SmallList = List<u8, 2>;

    #[test]
    fn lists_keep_at_most_max_items() {
        let list = SmallList::from_items([1, 2]);
        assert_eq!(list.items(), &[1, 2]);
        assert!(!list.is_truncated());
        assert_eq!(json(&list), "[1,2]");
        assert_eq!(serde_json::from_str::<SmallList>("[1,2]").unwrap(), list);
        assert_eq!(json(&SmallList::new()), "[]");

        let list: SmallList = [1, 2, 3].into_iter().collect();
        assert_eq!(list.items(), &[1, 2]);
        assert!(list.is_truncated());
        assert_eq!(json(&list), r#"{"items":[1,2],"truncated":true}"#);
        assert_eq!(
            serde_json::from_str::<SmallList>(&json(&list)).unwrap(),
            list
        );
    }

    #[test]
    fn list_decoding_drops_extra_items_and_flags_them() {
        let list = serde_json::from_str::<SmallList>(r#"[1,2,"skipped",{"x":[]}]"#).unwrap();
        assert_eq!(list, SmallList::from_items([1, 2, 3]));
        let list = serde_json::from_str::<SmallList>(r#"{"items":[1],"x":0}"#).unwrap();
        assert_eq!(list, SmallList::from_items([1]));
        for bad in [
            "null",
            "1",
            "{}",
            r#"{"truncated":true}"#,
            r#"{"items":{}}"#,
            r#"{"items":[1],"items":[1]}"#,
            "[256]",
            "[1,-1]",
            r#"["1"]"#,
            "[1,2",
        ] {
            assert!(serde_json::from_str::<SmallList>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn argv_has_the_documented_wire_form() {
        let argv = Argv::from_args(["/bin/sh", "-c", "id"]);
        assert!(!argv.is_truncated());
        assert_eq!(json(&argv), r#"["/bin/sh","-c","id"]"#);
        assert_eq!(serde_json::from_str::<Argv>(&json(&argv)).unwrap(), argv);

        let argv = Argv::from_args([&b"cat"[..], b"\xff\xfe"]);
        assert_eq!(json(&argv), r#"["cat",{"hex":"fffe"}]"#);
        assert_eq!(serde_json::from_str::<Argv>(&json(&argv)).unwrap(), argv);

        let argv = Argv::from_partial_args(["sh"]);
        assert!(argv.is_truncated());
        assert_eq!(json(&argv), r#"{"items":["sh"],"truncated":true}"#);
        assert_eq!(serde_json::from_str::<Argv>(&json(&argv)).unwrap(), argv);
    }

    #[test]
    fn argv_keeps_the_byte_budget() {
        let big = "a".repeat(ARGV_MAX_BYTES - 10);
        let argv = Argv::from_args([big.as_str(), "0123456789abc", "next"]);
        assert_eq!(argv.args().len(), 2);
        assert_eq!(argv.args()[1].as_str(), Some("0123456789"));
        assert!(argv.args()[1].is_truncated());
        assert!(!argv.args()[0].is_truncated());
        assert!(argv.is_truncated());
        let total: usize = argv.args().iter().map(Text::len).sum();
        assert_eq!(total, ARGV_MAX_BYTES);

        // Exactly at the budget: complete; empty arguments still fit.
        let exact = "b".repeat(ARGV_MAX_BYTES);
        let argv = Argv::from_args([exact.as_str(), ""]);
        assert_eq!(argv.args().len(), 2);
        assert!(!argv.is_truncated());
        let argv = Argv::from_args([exact.as_str(), "x"]);
        assert_eq!(argv.args().len(), 1);
        assert!(argv.is_truncated());

        let huge = "c".repeat(ARGV_MAX_BYTES * 3);
        let argv = Argv::from_args([huge.as_str()]);
        assert_eq!(argv.args()[0].len(), ARGV_MAX_BYTES);
        assert!(argv.is_truncated());
    }

    #[test]
    fn argv_keeps_the_count_limit() {
        let many = vec!["x"; ARGV_MAX_ARGS + 5];
        let argv = Argv::from_args(&many);
        assert_eq!(argv.args().len(), ARGV_MAX_ARGS);
        assert!(argv.is_truncated());
        let exact = vec![""; ARGV_MAX_ARGS];
        assert!(!Argv::from_args(&exact).is_truncated());
    }

    #[test]
    fn argv_decoding_applies_the_budget() {
        let a = "a".repeat(ARGV_MAX_BYTES);
        let json = format!(r#"["{a}","{a}"]"#);
        let argv: Argv = serde_json::from_str(&json).unwrap();
        assert_eq!(argv.args().len(), 1);
        assert!(argv.is_truncated());
        let json = format!("[{}\"x\"]", "\"x\",".repeat(ARGV_MAX_ARGS));
        let argv: Argv = serde_json::from_str(&json).unwrap();
        assert_eq!(argv.args().len(), ARGV_MAX_ARGS);
        assert!(argv.is_truncated());
        for bad in ["null", r#""sh""#, "[1]", "[null]", r#"{"items":"sh"}"#] {
            assert!(serde_json::from_str::<Argv>(bad).is_err(), "{bad}");
        }
    }
}
