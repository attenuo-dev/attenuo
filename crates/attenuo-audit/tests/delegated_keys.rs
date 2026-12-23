//! The table `delegated_keys` on SQLite (ADR-0041 section 2): the forms of a row, the triggers
//! that keep it as it was written, and its index. SQLite has no roles, so these catch mistakes
//! only; the Postgres tests (`tests/postgres/delegated_keys.rs`) show the grants. What the
//! store's methods do is in the conformance suite.

mod common;

use attenuo_audit::SqliteAudit;
use common::delegated::{insert_sql, refused, taken, OTHER_VALUES};
use rusqlite::Connection;

/// A new file, opened past the store.
fn file() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    (dir, conn)
}

#[track_caller]
fn refused_with(conn: &Connection, sql: &str, text: &str) {
    let err = conn.execute_batch(sql).expect_err(sql).to_string();
    assert!(err.contains(text), "{sql}: {err}");
}

fn count(conn: &Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM delegated_keys", [], |r| r.get(0))
        .unwrap()
}

/// The schema holds each column to its form, and the times to their order.
#[test]
fn every_check_of_a_row_holds() {
    let (_dir, conn) = file();
    let taken = taken();
    for (i, changes) in taken.iter().enumerate() {
        let kid = format!("'t{i}'");
        let mut changes: Vec<(&str, &str)> =
            changes.iter().map(|(c, v)| (*c, v.as_str())).collect();
        if !changes.iter().any(|(c, _)| *c == "kid") {
            changes.push(("kid", &kid));
        }
        let sql = insert_sql(&changes);
        conn.execute_batch(&sql)
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    let bad = refused();
    // SQLite keeps a value of another type where it cannot convert it.
    let of_another_type = [
        ("tenant", "x'61'"),
        ("kid", "x'61'"),
        ("node", "x'61'"),
        ("certified_by", "x'61'"),
        ("certificate", "x'7b7d'"),
        ("created_at", "CAST('2026-12-10T00:00:00Z' AS BLOB)"),
        ("epoch", "1.5"),
        ("epoch", "'x'"),
        ("not_before", "1.5"),
        ("not_after", "200.5"),
        ("verify_until", "300.5"),
        // The functions of SQLite stop at a NUL, and the text goes on behind it.
        ("tenant", "'acme' || char(0) || '/ x'"),
        ("kid", "'k' || char(0) || '/ x'"),
        ("node", "'n' || char(0) || ' x'"),
        ("certified_by", "'k' || char(0) || '/ x'"),
        ("certificate", "'{}' || char(0) || 'x'"),
        ("created_at", "'2026-12-10T00:00:00Z' || char(0) || 'x'"),
        ("withdrawn_at", "'2026-12-10T00:00:00Z' || char(0) || 'x'"),
    ];
    for (column, value) in bad
        .iter()
        .map(|(c, v)| (*c, v.as_str()))
        .chain(of_another_type)
    {
        refused_with(&conn, &insert_sql(&[(column, value)]), "constraint failed");
    }
    assert_eq!(count(&conn), taken.len() as i64);
}

/// A row is kept as written: no column but `withdrawn_at` changes, that one once and never
/// back, no row is deleted, and a row is not written a second time, not even by `REPLACE`,
/// which runs no delete trigger.
#[test]
fn a_row_is_kept_but_for_its_withdrawal() {
    let (_dir, conn) = file();
    conn.execute_batch(&insert_sql(&[])).unwrap();
    let kept = "only withdrawn_at of a delegated key changes";
    for (column, value) in OTHER_VALUES {
        for verb in ["UPDATE", "UPDATE OR REPLACE", "UPDATE OR IGNORE"] {
            refused_with(
                &conn,
                &format!("{verb} delegated_keys SET {column} = {value}"),
                kept,
            );
        }
        // With a withdrawal beside it.
        refused_with(
            &conn,
            &format!(
                "UPDATE delegated_keys SET withdrawn_at = '2026-12-11T00:00:00Z', \
                 {column} = {value}"
            ),
            kept,
        );
    }
    let once = "the row of a delegated key is written once";
    let again = insert_sql(&[("node", "'node-b'")]);
    refused_with(&conn, &again, once);
    refused_with(&conn, &again.replacen("INSERT", "REPLACE", 1), once);
    refused_with(
        &conn,
        &again.replacen("INSERT", "INSERT OR REPLACE", 1),
        once,
    );
    refused_with(&conn, "DELETE FROM delegated_keys", "never deleted");

    let withdrawal = "UPDATE delegated_keys SET withdrawn_at = '2026-12-11T00:00:00Z'";
    conn.execute_batch("UPDATE delegated_keys SET withdrawn_at = NULL")
        .unwrap();
    conn.execute_batch(withdrawal).unwrap();
    conn.execute_batch(withdrawal).unwrap();
    for value in ["NULL", "'2026-12-12T00:00:00Z'"] {
        refused_with(
            &conn,
            &format!("UPDATE delegated_keys SET withdrawn_at = {value}"),
            "withdrawn_at never changes",
        );
    }
    refused_with(&conn, "DELETE FROM delegated_keys", "never deleted");
    let row: (String, String) = conn
        .query_row("SELECT node, withdrawn_at FROM delegated_keys", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(row, ("node-a".into(), "2026-12-11T00:00:00Z".into()));
}

/// The rows in force are found by the index, not by a read of every row that was ever kept.
#[test]
fn the_rows_in_force_are_read_by_the_index() {
    let (_dir, conn) = file();
    for sql in [
        "SELECT kid FROM delegated_keys WHERE tenant = 'acme' AND verify_until > 5 \
         AND withdrawn_at IS NULL ORDER BY not_before, kid",
        "UPDATE delegated_keys SET withdrawn_at = 'x' WHERE tenant = 'acme' \
         AND verify_until > 5 AND withdrawn_at IS NULL",
    ] {
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map([], |r| r.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan[0].contains("delegated_keys_in_force_idx (tenant=? AND verify_until>?)"),
            "{plan:?}"
        );
    }
}
