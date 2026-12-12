//! Wire helpers shared by the serde impls.
//!
//! Every `u64` (ids and nanosecond timestamps) is a JSON string of decimal
//! digits, because many JSON consumers parse numbers as IEEE doubles and lose
//! precision above 2^53. Deserialization reads the string in place through a
//! visitor, so it adds no allocation beyond what the format itself does.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserializer, Visitor};

use crate::ParseError;

/// Longest decimal `u64`: `18446744073709551615`.
const U64_MAX_DIGITS: usize = 20;

/// Parses the canonical decimal form of a `u64`: ASCII digits only, no sign,
/// no whitespace, no leading zero (except `0` itself), no overflow.
pub(crate) fn parse_decimal_u64(s: &str) -> Result<u64, ParseError> {
    let bytes = s.as_bytes();
    let canonical = !bytes.is_empty()
        && bytes.len() <= U64_MAX_DIGITS
        && bytes.iter().all(u8::is_ascii_digit)
        && (bytes.len() == 1 || bytes[0] != b'0');
    if !canonical {
        return Err(ParseError::InvalidDecimal);
    }
    s.parse().map_err(|_| ParseError::InvalidDecimal)
}

/// Deserializes a value from a string with `parse`. Only strings are
/// accepted; numbers, nulls and other types are type errors.
pub(crate) fn deserialize_str<'de, D, T>(
    deserializer: D,
    expecting: &'static str,
    parse: fn(&str) -> Result<T, ParseError>,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_str(ParseVisitor {
        expecting,
        parse,
        marker: PhantomData,
    })
}

struct ParseVisitor<T> {
    expecting: &'static str,
    parse: fn(&str) -> Result<T, ParseError>,
    marker: PhantomData<T>,
}

impl<T> Visitor<'_> for ParseVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.expecting)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<T, E> {
        (self.parse)(v).map_err(E::custom)
    }
}

/// `#[serde(with = "crate::wire::decimal_u64")]` for `u64` fields.
pub(crate) mod decimal_u64 {
    use serde::{Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        super::deserialize_str(d, "a decimal u64 string", super::parse_decimal_u64)
    }
}
