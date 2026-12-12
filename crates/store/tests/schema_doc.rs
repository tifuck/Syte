//! SCHEMA.md and the database agree: every documented table, column (name,
//! order and type) and index exists, and nothing undocumented does.
#![cfg(test)]

mod support;

use std::collections::BTreeMap;

use antimalware_store::Store;
use rusqlite::Connection;
use support::TempDir;

const SCHEMA_MD: &str = include_str!("../SCHEMA.md");

#[derive(Debug, Default, PartialEq, Eq)]
struct Table {
    /// Name and declared type, in order.
    columns: Vec<(String, String)>,
    /// Explicit index names, sorted.
    indices: Vec<String>,
}

/// Parses `## `table`` sections: `- `column` TYPE...` lines are columns,
/// `- Index `name`...` lines are indices.
fn documented() -> BTreeMap<String, Table> {
    let mut tables = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in SCHEMA_MD.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            current = heading
                .strip_prefix('`')
                .and_then(|h| h.strip_suffix('`'))
                .map(str::to_owned);
            if let Some(name) = &current {
                assert!(
                    tables.insert(name.clone(), Table::default()).is_none(),
                    "{name} twice"
                );
            }
            continue;
        }
        let Some(table) = current.as_ref().and_then(|name| tables.get_mut(name)) else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("- Index `") {
            let (name, _) = rest.split_once('`').unwrap();
            table.indices.push(name.to_owned());
        } else if let Some(rest) = line.strip_prefix("- `") {
            let (name, rest) = rest.split_once('`').unwrap();
            let ty = rest
                .trim_start()
                .split(|c: char| !c.is_ascii_uppercase())
                .next()
                .unwrap();
            table.columns.push((name.to_owned(), ty.to_owned()));
        }
    }
    for table in tables.values_mut() {
        table.indices.sort();
    }
    tables
}

fn actual(conn: &Connection) -> BTreeMap<String, Table> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_schema WHERE type = 'table' \
             AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .unwrap();
    let names: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(|n| n.unwrap())
        .collect();
    let mut tables = BTreeMap::new();
    for name in names {
        let mut stmt = conn
            .prepare("SELECT name, type FROM pragma_table_xinfo(?1) ORDER BY cid")
            .unwrap();
        let columns = stmt
            .query_map([&name], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(|c| c.unwrap())
            .collect();
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_schema WHERE type = 'index' AND tbl_name = ?1 \
                 AND sql IS NOT NULL ORDER BY name",
            )
            .unwrap();
        let indices = stmt
            .query_map([&name], |row| row.get(0))
            .unwrap()
            .map(|i| i.unwrap())
            .collect();
        tables.insert(name, Table { columns, indices });
    }
    tables
}

#[test]
fn schema_md_matches_the_database() {
    let tmp = TempDir::new();
    let dir = tmp.path().join("state");
    drop(Store::open(&dir).unwrap());
    let conn = Connection::open(dir.join("store.db")).unwrap();
    let documented = documented();
    let actual = actual(&conn);
    assert_eq!(
        documented.keys().collect::<Vec<_>>(),
        actual.keys().collect::<Vec<_>>(),
        "tables"
    );
    for (name, table) in &actual {
        assert_eq!(&documented[name], table, "table {name}");
    }
    let strict: i64 = conn
        .query_row(
            "SELECT count(*) FROM pragma_table_list WHERE schema = 'main' \
             AND name NOT LIKE 'sqlite_%' AND strict = 0",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(strict, 0, "every table is STRICT");
}
