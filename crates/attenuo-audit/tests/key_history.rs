//! The table `key_history` on SQLite: the forms of a row, the triggers that let a row only be
//! added, and the durability of an add. SQLite has no roles, so these catch mistakes only; the
//! Postgres tests (`tests/postgres/key_history.rs`) show the grants. What the store's methods do
//! is in the conformance suite.

mod common;

use attenuo_audit::{KeyHistoryIn, SqliteAudit};
use common::history::{
    insert_sql, other_values, refused, refused_of_a_file, repair_of, row, taken, UNKNOWN_EVENTS,
};
use rusqlite::Connection;

/// A new file, opened past the store.
fn file() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.sqlite");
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
    conn.query_row("SELECT count(*) FROM key_history", [], |r| r.get(0))
        .unwrap()
}

/// The schema holds each column to its form, `longest` to the rows of tokens, and `n` to the
/// next number.
#[test]
fn every_check_of_a_row_holds() {
    let (dir, conn) = file();
    let taken = taken(false);
    for (i, changes) in taken.iter().enumerate() {
        let tenant = format!("'t{i}'");
        let mut changes: Vec<(&str, &str)> =
            changes.iter().map(|(c, v)| (*c, v.as_str())).collect();
        if !changes.iter().any(|(c, _)| *c == "tenant") {
            changes.push(("tenant", &tenant));
        }
        let sql = insert_sql(false, &changes);
        conn.execute_batch(&sql)
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    let store = SqliteAudit::open(dir.path().join("history.sqlite")).unwrap();
    // A read takes what the schema takes, but for the `kid`, which only the store compares.
    for (i, changes) in taken.iter().enumerate() {
        let kid = changes.iter().any(|(c, _)| *c == "kid");
        let tenant = attenuo_core::TenantId::parse(&format!("t{i}")).unwrap();
        assert_eq!(store.key_history(&tenant).is_err(), kid, "{changes:?}");
    }
    let bad = refused(false);
    // SQLite keeps a value of another type where it cannot convert it, and its functions stop at
    // a NUL while the text goes on behind it.
    let of_another_type = [
        ("tenant", "x'61'"),
        ("kid", "x'61'"),
        ("source", "x'61'"),
        ("event", "CAST('tokens_direct' AS BLOB)"),
        ("public_key", "'01234567890123456789012345678901'"),
        ("at", "1.5"),
        ("longest", "1.5"),
        ("epoch", "'x'"),
        ("first_known", "2"),
        ("first_known", "'x'"),
        ("tenant", "'acme' || char(0) || '/ x'"),
        ("kid", "'k' || char(0) || '/ x'"),
        ("source", "'v' || char(0) || '/ x'"),
        ("event", "'tokens_direct' || char(0)"),
    ];
    for (column, value) in bad
        .iter()
        .map(|(c, v)| (*c, v.as_str()))
        .chain(of_another_type)
    {
        let sql = insert_sql(false, &[(column, value)]);
        let err = conn.execute_batch(&sql).expect_err(&sql).to_string();
        let next = column == "n" && err.contains("is not the next one");
        assert!(next || err.contains("constraint failed"), "{sql}: {err}");
    }
    for event in UNKNOWN_EVENTS {
        let sql = insert_sql(false, &[("event", event), ("longest", "NULL")]);
        refused_with(&conn, &sql, "constraint failed");
    }
    for changes in refused_of_a_file() {
        refused_with(&conn, &insert_sql(false, &changes), "constraint failed");
    }
    assert_eq!(count(&conn), taken.len() as i64);
    // The bounds of `n` are of the table and not of the trigger alone.
    conn.execute_batch("DROP TRIGGER key_history_next").unwrap();
    for n in ["0", "-1", "10001"] {
        refused_with(&conn, &insert_sql(false, &[("n", n)]), "constraint failed");
    }
    conn.execute_batch(&insert_sql(false, &[("n", "10000")]))
        .unwrap();
}

/// A row is only added: no column changes, no row is deleted, and the next row is the only one
/// taken, not one that is there, not even by `REPLACE`, which runs no delete trigger.
#[test]
fn a_row_is_only_added() {
    let (_dir, conn) = file();
    conn.execute_batch(&insert_sql(false, &[])).unwrap();
    let only = "key_history rows are only added";
    for (column, value) in other_values(false) {
        for verb in ["UPDATE", "UPDATE OR REPLACE", "UPDATE OR IGNORE"] {
            refused_with(
                &conn,
                &format!("{verb} key_history SET {column} = {value}"),
                only,
            );
        }
    }
    refused_with(&conn, "DELETE FROM key_history", only);
    let next = "a row of the key history is not the next one";
    for n in ["1", "3", "0", "-1"] {
        let again = insert_sql(false, &[("n", n)]);
        for verb in ["INSERT", "REPLACE", "INSERT OR REPLACE", "INSERT OR IGNORE"] {
            refused_with(&conn, &again.replacen("INSERT", verb, 1), next);
        }
    }
    conn.execute_batch(&insert_sql(false, &[("n", "2")]))
        .unwrap();
    // Another tenant's numbers are its own.
    refused_with(
        &conn,
        &insert_sql(false, &[("tenant", "'zeta'"), ("n", "3")]),
        next,
    );
    conn.execute_batch(&insert_sql(false, &[("tenant", "'zeta'")]))
        .unwrap();
    assert_eq!(count(&conn), 3);
}

/// The repair of a history that `docs/design/server.md` gives whoever may write the file, as it
/// stands there.
fn repair() -> String {
    let design =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/design/server.md");
    repair_of(&std::fs::read_to_string(design).unwrap(), false)
}

/// 10,000 rows of `acme`, each with its number for its time.
fn fill(conn: &Connection) {
    conn.execute_batch(&insert_sql(false, &[])).unwrap();
    conn.execute_batch(
        "WITH RECURSIVE s(i) AS (SELECT 2 UNION ALL SELECT i + 1 FROM s WHERE i < 10000) \
         INSERT INTO key_history SELECT tenant, i, event, kid, public_key, source, i, longest, \
         first_known, epoch FROM key_history, s WHERE n = 1",
    )
    .unwrap();
}

/// Every table, index and trigger of the file, as its statement.
fn objects(conn: &Connection) -> Vec<(String, Option<String>)> {
    conn.prepare("SELECT name, sql FROM sqlite_master ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// A full history is shortened, keeps its order and takes rows again, and every table and
/// trigger is what it was. A second run changes nothing.
#[test]
fn the_owner_shortens_a_history_as_the_design_says() {
    let (dir, conn) = file();
    fill(&conn);
    let before = objects(&conn);
    let store = SqliteAudit::open(dir.path().join("history.sqlite")).unwrap();
    let tenant = attenuo_core::TenantId::parse("acme").unwrap();
    for _ in 0..2 {
        conn.execute_batch(&repair()).unwrap();
        assert_eq!(objects(&conn), before);
        let after = store.key_history(&tenant).unwrap();
        let times: Vec<i64> = after.iter().map(|r| r.at).collect();
        assert_eq!(times, (9_001..=10_000).collect::<Vec<i64>>());
    }
    store.add_key_history(&tenant, &[row(1_001, 2)]).unwrap();
}

/// The statements of a script, one by one: a line that ends with `;` ends one, but for those
/// within a trigger.
fn statements(script: &str) -> Vec<String> {
    let mut all = vec![String::new()];
    let mut in_trigger = false;
    for line in script.lines() {
        in_trigger |= line.starts_with("CREATE TRIGGER");
        let last = all.last_mut().unwrap();
        last.push_str(line);
        last.push('\n');
        in_trigger &= line != "END;";
        if line.ends_with(';') && !in_trigger {
            all.push(String::new());
        }
    }
    all.retain(|s| !s.trim().is_empty());
    all
}

/// A client that goes on after an error, as the `sqlite3` shell does without `-bail`, loses no
/// row: neither when a row that is kept is not of the stored form, nor when the condition has a
/// slip in it.
#[test]
fn a_repair_that_fails_half_way_changes_nothing() {
    let damage = "PRAGMA ignore_check_constraints = ON; \
                  DROP TRIGGER key_history_no_update; \
                  UPDATE key_history SET source = 'No Word' WHERE n = 9500; \
                  PRAGMA ignore_check_constraints = OFF;";
    let whole = repair();
    let slip = whole.replacen("AND n >", "AND m >", 1);
    assert_ne!(slip, whole);
    for (damage, script) in [(damage, whole), ("", slip)] {
        let (_dir, conn) = file();
        fill(&conn);
        conn.execute_batch(damage).unwrap();
        let before = objects(&conn);
        let all = statements(&script);
        assert_eq!(all.len(), 8, "{all:#?}");
        let failed = all.iter().filter(|s| conn.execute_batch(s).is_err());
        assert!(failed.count() > 0);
        if !conn.is_autocommit() {
            conn.execute_batch("ROLLBACK").unwrap();
        }
        assert_eq!(count(&conn), 10_000);
        assert_eq!(objects(&conn), before);
    }
}
