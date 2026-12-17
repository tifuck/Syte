//! Wire helpers shared by the serde impls.
//!
//! Every `u64` (ids and nanosecond timestamps) is a JSON string of decimal
//! digits, because many JSON consumers parse numbers as IEEE doubles and lose
//! precision above 2^53. Deserialization reads the string in place through a
//! visitor, so it adds no allocation beyond what the format itself does.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserializer, Visitor};
use serde::{Serialize, Serializer};

use crate::ParseError;

/// Longest decimal `u64`: `18446744073709551615`.
const U64_MAX_DIGITS: usize = 20;

/// Longest decimal `u128` (39 digits).
const U128_MAX_DIGITS: usize = 39;

/// Whether `s` is ASCII digits only, at most `max_digits` of them, with no
/// sign, no whitespace and no leading zero (except `0` itself).
fn is_canonical_decimal(s: &str, max_digits: usize) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max_digits
        && bytes.iter().all(u8::is_ascii_digit)
        && (bytes.len() == 1 || bytes[0] != b'0')
}

/// Parses the canonical decimal form of a `u64`: ASCII digits only, no sign,
/// no whitespace, no leading zero (except `0` itself), no overflow.
pub(crate) fn parse_decimal_u64(s: &str) -> Result<u64, ParseError> {
    if !is_canonical_decimal(s, U64_MAX_DIGITS) {
        return Err(ParseError::InvalidDecimal);
    }
    s.parse().map_err(|_| ParseError::InvalidDecimal)
}

/// Parses the canonical decimal form of a `u128`, by the same rules as
/// [`parse_decimal_u64`].
pub(crate) fn parse_decimal_u128(s: &str) -> Result<u128, ParseError> {
    if !is_canonical_decimal(s, U128_MAX_DIGITS) {
        return Err(ParseError::InvalidDecimal);
    }
    s.parse().map_err(|_| ParseError::InvalidDecimal)
}

/// The value of one hex digit, in either case.
pub(crate) const fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Bytes written as lowercase hex digits, two per byte, without allocating.
pub(crate) struct Hex<'a>(pub(crate) &'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl Serialize for Hex<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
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

/// `#[serde(default, with = "crate::wire::opt_decimal_u64")]` for
/// `Option<u64>` fields: `None` is `null` (or the field is skipped).
pub(crate) mod opt_decimal_u64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => s.collect_str(v),
            None => s.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct Decimal(#[serde(with = "super::decimal_u64")] u64);
        Ok(Option::<Decimal>::deserialize(d)?.map(|v| v.0))
    }
}

/// `#[serde(default, with = "crate::wire::opt_arc")]` for `Option<Arc<T>>`
/// fields, written as `T` itself or `null`.
pub(crate) mod opt_arc {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(crate) fn serialize<S: Serializer, T: Serialize>(
        v: &Option<Arc<T>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => T::serialize(v, s),
            None => s.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
        d: D,
    ) -> Result<Option<Arc<T>>, D::Error> {
        Ok(Option::<T>::deserialize(d)?.map(Arc::new))
    }
}

/// Parses an `i64` as `-` and a canonical decimal, or a canonical decimal.
/// `-0` is refused, so every value has one form.
pub(crate) fn parse_decimal_i64(s: &str) -> Result<i64, ParseError> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if !is_canonical_decimal(digits, U64_MAX_DIGITS) || s == "-0" {
        return Err(ParseError::InvalidDecimal);
    }
    s.parse().map_err(|_| ParseError::InvalidDecimal)
}

/// `#[serde(with = "crate::wire::decimal_i64")]` for `i64` fields: a JSON
/// string, as for `u64`.
pub(crate) mod decimal_i64 {
    use serde::{Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(v: &i64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
        super::deserialize_str(d, "a decimal i64 string", super::parse_decimal_i64)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_decimals() {
        assert_eq!(parse_decimal_u64("0"), Ok(0));
        assert_eq!(parse_decimal_u64("42"), Ok(42));
        assert_eq!(parse_decimal_u64("9007199254740993"), Ok((1 << 53) + 1));
        assert_eq!(parse_decimal_u64("18446744073709551615"), Ok(u64::MAX));
    }

    #[test]
    fn rejects_non_canonical_decimals() {
        let long = "1".repeat(1000);
        for bad in [
            "",
            "-1",
            "+1",
            "01",
            "00",
            " 1",
            "1 ",
            "1.0",
            "1e3",
            "0x10",
            "abc",
            "\u{0661}",
            "18446744073709551616",
            "99999999999999999999",
            "000000000000000000001",
            long.as_str(),
        ] {
            assert_eq!(
                parse_decimal_u64(bad),
                Err(ParseError::InvalidDecimal),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn parses_canonical_u128_decimals() {
        assert_eq!(parse_decimal_u128("0"), Ok(0));
        assert_eq!(
            parse_decimal_u128("340282366920938463463374607431768211455"),
            Ok(u128::MAX)
        );
        for bad in [
            "",
            "01",
            "-1",
            "340282366920938463463374607431768211456",
            "1000000000000000000000000000000000000000",
        ] {
            assert_eq!(
                parse_decimal_u128(bad),
                Err(ParseError::InvalidDecimal),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn parses_canonical_i64_decimals() {
        assert_eq!(parse_decimal_i64("0"), Ok(0));
        assert_eq!(parse_decimal_i64("-1"), Ok(-1));
        assert_eq!(parse_decimal_i64("-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(parse_decimal_i64("9223372036854775807"), Ok(i64::MAX));
        for bad in [
            "",
            "-",
            "-0",
            "+1",
            "01",
            "-01",
            "9223372036854775808",
            " 1",
            "--1",
        ] {
            assert_eq!(
                parse_decimal_i64(bad),
                Err(ParseError::InvalidDecimal),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn hex_digits() {
        assert_eq!(Hex(&[0x00, 0xab, 0xff]).to_string(), "00abff");
        assert_eq!(hex_value(b'a'), Some(10));
        assert_eq!(hex_value(b'F'), Some(15));
        assert_eq!(hex_value(b'g'), None);
    }
}
