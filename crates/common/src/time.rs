//! Event timestamps: monotonic for ordering, wall clock for display.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::wire;

/// Nanoseconds on the host's monotonic clock: the order in which things
/// happened.
///
/// The clock never goes backwards and is not changed by wall-clock
/// adjustments, but it restarts at host boot. Compare two values only when
/// both events carry the same [`BootId`](crate::BootId). Which OS clock the
/// sensors read is their choice and must be the same for all of them.
///
/// Wire form: a decimal string, for example `"5000000000"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MonoTime(#[serde(with = "wire::decimal_u64")] u64);

impl MonoTime {
    /// Wraps a clock reading in nanoseconds.
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    /// The clock reading in nanoseconds.
    pub const fn as_nanos(self) -> u64 {
        self.0
    }
}

/// Nanoseconds since the Unix epoch (1970-01-01T00:00:00Z), from the host's
/// wall clock, for display.
///
/// The wall clock can jump (NTP, manual changes), so do not order events by
/// it; use [`MonoTime`]. Times before the epoch cannot be represented; the
/// range ends in the year 2554.
///
/// Wire form: a decimal string of nanoseconds, for example
/// `"1765584000000000000"`. Text form ([`Display`](fmt::Display)): RFC 3339
/// in UTC with nanoseconds, for example `2025-12-13T00:00:00.000000000Z`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WallTime(#[serde(with = "wire::decimal_u64")] u64);

impl WallTime {
    /// Wraps nanoseconds since the Unix epoch.
    pub const fn from_unix_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    /// Nanoseconds since the Unix epoch.
    pub const fn as_unix_nanos(self) -> u64 {
        self.0
    }
}

impl fmt::Display for WallTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NANOS_PER_SEC: u64 = 1_000_000_000;
        let secs = self.0 / NANOS_PER_SEC;
        let nanos = self.0 % NANOS_PER_SEC;
        let (year, month, day) = civil_from_days(secs / 86_400);
        let secs_of_day = secs % 86_400;
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
            secs_of_day / 3600,
            secs_of_day / 60 % 60,
            secs_of_day % 60,
        )
    }
}

/// Proleptic Gregorian date of a day count since 1970-01-01, after Howard
/// Hinnant's `civil_from_days`
/// (<https://howardhinnant.github.io/date_algorithms.html>), restricted to
/// non-negative days. `u64::MAX` nanoseconds is about 213 503 days, so no
/// step can overflow.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_order_by_value() {
        assert!(MonoTime::from_nanos(1) < MonoTime::from_nanos(2));
        assert!(MonoTime::from_nanos(u64::MAX) > MonoTime::from_nanos(1 << 53));
        assert!(WallTime::from_unix_nanos(0) < WallTime::from_unix_nanos(u64::MAX));
        assert_eq!(MonoTime::from_nanos(5).as_nanos(), 5);
        assert_eq!(WallTime::from_unix_nanos(5).as_unix_nanos(), 5);
    }

    #[test]
    fn wall_time_displays_as_rfc3339_utc() {
        for (nanos, text) in [
            (0, "1970-01-01T00:00:00.000000000Z"),
            (1_765_584_000_000_000_000, "2025-12-13T00:00:00.000000000Z"),
            (951_782_400_000_000_001, "2000-02-29T00:00:00.000000001Z"),
            (1_709_164_800_999_999_999, "2024-02-29T00:00:00.999999999Z"),
            (4_107_456_000_000_000_000, "2100-02-28T00:00:00.000000000Z"),
            (4_107_542_400_000_000_000, "2100-03-01T00:00:00.000000000Z"),
            (u64::MAX, "2554-07-21T23:34:33.709551615Z"),
        ] {
            assert_eq!(WallTime::from_unix_nanos(nanos).to_string(), text);
        }
    }

    #[test]
    fn timestamps_have_the_documented_wire_form() {
        for (value, text) in [
            (0, "\"0\""),
            ((1 << 53) + 1, "\"9007199254740993\""),
            (u64::MAX, "\"18446744073709551615\""),
        ] {
            let mono = MonoTime::from_nanos(value);
            assert_eq!(serde_json::to_string(&mono).unwrap(), text);
            assert_eq!(serde_json::from_str::<MonoTime>(text).unwrap(), mono);
            let wall = WallTime::from_unix_nanos(value);
            assert_eq!(serde_json::to_string(&wall).unwrap(), text);
            assert_eq!(serde_json::from_str::<WallTime>(text).unwrap(), wall);
        }
    }

    #[test]
    fn rejects_malformed_timestamp_json() {
        for bad in [
            "0",
            "9007199254740993",
            "null",
            r#""""#,
            r#""-5""#,
            r#""2025-12-13T00:00:00Z""#,
            r#""18446744073709551616""#,
        ] {
            assert!(serde_json::from_str::<MonoTime>(bad).is_err(), "{bad}");
            assert!(serde_json::from_str::<WallTime>(bad).is_err(), "{bad}");
        }
    }
}
