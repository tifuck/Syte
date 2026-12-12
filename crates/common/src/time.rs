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
