//! How values from the common crate are written to columns.
//!
//! - `u64` values from the common crate (event ids, nanosecond timestamps,
//!   process start times, file sizes) are `INTEGER` columns holding the value
//!   with its top bit flipped, read as an `i64`: `0` is stored as
//!   `i64::MIN`, `2^63` as `0` and `u64::MAX` as `i64::MAX`. The mapping is
//!   a bijection that keeps the order, so `ORDER BY`, `<` and `BETWEEN` on
//!   the column compare like the `u64` values, as long as every bound value
//!   goes through [`u64_to_sql`]. SQLite's `INTEGER` is a signed 64-bit
//!   value and cannot hold the upper half of `u64` otherwise. Counts and
//!   ids the store assigns itself are plain non-negative `INTEGER`s.
//! - Text from the monitored system ([`Text`](antimalware_common::Text):
//!   paths, names, rule ids, titles) is a `BLOB` of its exact bytes, so a
//!   lookup by path is exact for bytes that are not UTF-8 too. The truncation
//!   flag is not in the column; it is in the JSON wire form kept next to it.
//! - Boot ids are 16-byte `BLOB`s; user, group and file ids are `TEXT` in
//!   their wire form.
//! - Closed enums are `TEXT` wire names, except severity and confidence,
//!   which are `INTEGER` ranks so a minimum can be queried.
//! - Whole values (events, users, details) are `TEXT` holding their JSON
//!   wire form: decoding it gives back exactly what was stored, also when
//!   the types grow.

use antimalware_common::{Category, Confidence, Severity};

const TOP_BIT: u64 = 1 << 63;

/// The column form of a `u64`: top bit flipped, as `i64`.
pub(crate) const fn u64_to_sql(value: u64) -> i64 {
    (value ^ TOP_BIT).cast_signed()
}

/// The `u64` a column value stands for; inverse of [`u64_to_sql`].
pub(crate) const fn u64_from_sql(value: i64) -> u64 {
    value.cast_unsigned() ^ TOP_BIT
}

/// Severity as a rank: `info` 0 to `critical` 4.
pub(crate) const fn severity_rank(severity: Severity) -> i64 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// Confidence as a rank: `low` 0 to `high` 2.
pub(crate) const fn confidence_rank(confidence: Confidence) -> i64 {
    match confidence {
        Confidence::Low => 0,
        Confidence::Medium => 1,
        Confidence::High => 2,
    }
}

/// The category's wire name.
pub(crate) const fn category_name(category: Category) -> &'static str {
    match category {
        Category::Malware => "malware",
        Category::Behavior => "behavior",
        Category::Integrity => "integrity",
        Category::Anomaly => "anomaly",
        Category::Pua => "pua",
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::*;

    const BOUNDARIES: [u64; 7] = [
        0,
        1,
        (1 << 63) - 1,
        1 << 63,
        (1 << 63) + 1,
        u64::MAX - 1,
        u64::MAX,
    ];

    #[test]
    fn u64_round_trips_at_the_boundaries() {
        for value in BOUNDARIES {
            assert_eq!(u64_from_sql(u64_to_sql(value)), value, "{value}");
        }
        assert_eq!(u64_to_sql(0), i64::MIN);
        assert_eq!(u64_to_sql(1 << 63), 0);
        assert_eq!(u64_to_sql(u64::MAX), i64::MAX);
        for value in [i64::MIN, -1, 0, 1, i64::MAX] {
            assert_eq!(u64_to_sql(u64_from_sql(value)), value);
        }
    }

    #[test]
    fn sqlite_orders_u64_columns_like_u64() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t (v INTEGER NOT NULL) STRICT;")
            .unwrap();
        for value in BOUNDARIES.iter().rev() {
            conn.execute("INSERT INTO t (v) VALUES (?1)", [u64_to_sql(*value)])
                .unwrap();
        }
        let mut stmt = conn.prepare("SELECT v FROM t ORDER BY v").unwrap();
        let sorted: Vec<u64> = stmt
            .query_map([], |row| row.get(0).map(u64_from_sql))
            .unwrap()
            .map(|v| v.unwrap())
            .collect();
        assert_eq!(sorted, BOUNDARIES);
        let above: i64 = conn
            .query_row(
                "SELECT count(*) FROM t WHERE v > ?1",
                [u64_to_sql((1 << 63) - 1)],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(above, 4);
    }

    #[test]
    fn enum_columns_match_the_wire_names_and_order() {
        for category in [
            Category::Malware,
            Category::Behavior,
            Category::Integrity,
            Category::Anomaly,
            Category::Pua,
        ] {
            assert_eq!(
                serde_json::to_string(&category).unwrap(),
                format!("\"{}\"", category_name(category))
            );
        }
        let severities = [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ];
        assert!(
            severities
                .windows(2)
                .all(|w| severity_rank(w[0]) < severity_rank(w[1]))
        );
        let confidences = [Confidence::Low, Confidence::Medium, Confidence::High];
        assert!(
            confidences
                .windows(2)
                .all(|w| confidence_rank(w[0]) < confidence_rank(w[1]))
        );
    }
}
