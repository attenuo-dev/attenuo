//! The table `key_history` on SQLite: the forms of a row, the triggers that let a row only be
//! added, and the durability of an add. SQLite has no roles, so these catch mistakes only; the
//! Postgres tests (`tests/postgres/key_history.rs`) show the grants. What the store's methods do
//! is in the conformance suite.

mod common;

use std::path::{Path, PathBuf};

use attenuo_audit::{KeyHistoryIn, SqliteAudit};
use attenuo_core::TenantId;
use common::history::{
    correcting, design, history_sql, insert_sql, kept, log_names_sql, other_values, printed,
    refused, refused_of_a_file, repaired, row, statements, taken, tenant_id, Repair, Stored,
    UNKNOWN_EVENTS,
};
use rusqlite::{types::ValueRef, Connection};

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
        let tenant = TenantId::parse(&format!("t{i}")).unwrap();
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

/// Run `sql` past the guards of the tables it writes, which are put back as they were, and past
/// the checks of their columns.
fn past_the_guards(path: &Path, sql: &str) {
    let conn = Connection::open(path).unwrap();
    let triggers: Vec<(String, String)> = conn
        .prepare(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name IN \
             ('key_history', 'tenant_checkpoints', 'tenant_audit_anchors')",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    conn.execute_batch("PRAGMA ignore_check_constraints = ON; BEGIN")
        .unwrap();
    for (name, _) in &triggers {
        conn.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
    }
    conn.execute_batch(sql).unwrap();
    for (_, sql) in &triggers {
        conn.execute_batch(sql).unwrap();
    }
    conn.execute_batch("COMMIT").unwrap();
}

/// A file with these rows past the store.
fn file_with(sql: &str) -> (tempfile::TempDir, PathBuf) {
    let (dir, conn) = file();
    drop(conn);
    let path = dir.path().join("history.sqlite");
    past_the_guards(&path, sql);
    (dir, path)
}

fn history(tenant: &str, numbers: impl Iterator<Item = u64>) -> String {
    history_sql(false, tenant, numbers)
}

/// Every row of the table, and every table, index and trigger of the file as its statement.
type State = (Vec<Stored>, Vec<(String, Option<String>)>);

fn state(path: &Path) -> State {
    let conn = Connection::open(path).unwrap();
    let rows = conn
        .prepare(
            "SELECT tenant, n, concat_ws(' ', quote(event), quote(kid), quote(public_key), \
             quote(source), quote(at), quote(longest), quote(first_known), quote(epoch)) \
             FROM key_history ORDER BY tenant, n",
        )
        .unwrap()
        .query_map([], |r| {
            let n: i64 = r.get(1)?;
            Ok((r.get(0)?, n.unsigned_abs(), r.get(2)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let objects = conn
        .prepare("SELECT name, sql FROM sqlite_master ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    (rows, objects)
}

/// Run `script` as the `sqlite3` shell does: on a connection of its own, statement by statement.
/// With `bail` it stops at the first error, as `-bail` has it, else it goes on. What it prints
/// and its first error, with the statement.
fn run(path: &Path, script: &str, bail: bool) -> (Vec<String>, Option<String>) {
    let backup = format!("'{}'", path.with_file_name("backup.sqlite").display());
    let script = script.replace("'backup.sqlite'", &backup);
    let conn = Connection::open(path).unwrap();
    conn.busy_timeout(std::time::Duration::ZERO).unwrap();
    let mut printed = Vec::new();
    let mut error = None;
    for statement in statements(&script) {
        let done: rusqlite::Result<Vec<String>> = conn.prepare(&statement).and_then(|mut s| {
            let columns = s.column_count();
            let line = |r: &rusqlite::Row<'_>| {
                (0..columns)
                    .map(|i| {
                        Ok(match r.get_ref(i)? {
                            ValueRef::Integer(v) => v.to_string(),
                            ValueRef::Text(v) => String::from_utf8_lossy(v).into_owned(),
                            other => format!("{other:?}"),
                        })
                    })
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .map(|v| v.join("|"))
            };
            s.query_map([], line)?.collect()
        });
        match done {
            Ok(lines) => printed.extend(lines),
            Err(e) => {
                error.get_or_insert(format!("{e} in {statement}"));
                if bail {
                    break;
                }
            }
        }
    }
    (printed, error)
}

/// Run `script`, which must end without an error and print the rows of every tenant and the
/// three triggers. Every table and trigger is what it was. The rows after it.
#[track_caller]
fn repair(path: &Path, script: &str) -> Vec<Stored> {
    let objects = state(path).1;
    let (lines, error) = run(path, script, true);
    assert_eq!(error, None);
    let after = state(path);
    assert_eq!(after.1, objects);
    let mut want: Vec<String> = printed(&after.0).into_iter().collect();
    want.extend(
        [
            "key_history_next",
            "key_history_no_delete",
            "key_history_no_update",
        ]
        .map(Into::into),
    );
    assert!(lines.ends_with(&want), "{lines:#?}");
    after.0
}

/// The store reads the history of `tenant` and adds the next row to it.
#[track_caller]
fn next_row_is_taken(path: &Path, tenant: &str, rows: usize) {
    let store = SqliteAudit::open(path).unwrap();
    let tenant = tenant_id(tenant);
    assert_eq!(store.key_history(&tenant).unwrap().len(), rows);
    let next = row(rows as u64 + 1, 2);
    store.add_key_history(&tenant, &[next]).unwrap();
}

/// A full history is shortened to its newest 1,000 rows and the older ones that are needed: of a
/// tenant, of the default tenant and of the platform, with one script. Every column of the rows
/// that stay is as it was, but for the number, and so is every row of the other tenants. A second
/// run changes nothing, and the history takes rows again.
#[test]
fn the_owner_shortens_a_history_as_the_design_says() {
    let (_dir, path) = file_with(
        &[
            log_names_sql(),
            history("acme", 1..=10_000),
            history("default", 1..=10_000),
            history("platform", 1..=1_200),
            history("zeta", 1..=1_300),
        ]
        .concat(),
    );
    for (tenant, rows) in [("acme", 10_000), ("default", 10_000), ("platform", 1_200)] {
        let script = Repair::Shorten.script(false, tenant);
        let want = repaired(&state(&path).0, tenant, |n| kept(rows, n));
        for _ in 0..2 {
            assert_eq!(repair(&path, &script), want, "{tenant}");
        }
        let left = want.iter().filter(|r| r.0 == tenant).count();
        assert_eq!(left, 1_000 + if rows == 1_200 { 2 } else { 9 });
        next_row_is_taken(&path, tenant, left);
    }
}

/// The newest 1,000 rows are counted as rows. A history with a gap keeps all of them, and is
/// whole again.
#[test]
fn a_shortened_history_counts_its_rows_and_not_their_numbers() {
    let few = || (1..=499).chain([5_000]);
    let many = || (1_001..=2_200).chain(5_001..=5_300);
    let (_dir, path) = file_with(
        &[
            history("acme", few()),
            history("beta", many()),
            history("zeta", few()),
        ]
        .concat(),
    );
    for (tenant, first, left) in [("acme", 1, 500), ("beta", 1_501, 1_000)] {
        let want = repaired(&state(&path).0, tenant, |n| n >= first);
        let script = Repair::Shorten.script(false, tenant);
        for _ in 0..2 {
            assert_eq!(repair(&path, &script), want, "{tenant}");
        }
        next_row_is_taken(&path, tenant, left);
    }
}

/// One row is taken out or corrected, also in a history that is full, and a gap is closed. The
/// trigger is made again where it was gone. A second run takes another row out, as the text
/// warns. The only row of a history stays.
#[test]
fn the_owner_takes_one_row_out_or_corrects_it() {
    let zeta = history("zeta", 1..=5);
    let script = Repair::OneRow.script(false, "acme");
    let acme = TenantId::parse("acme").unwrap();
    for rows in [20, 10_000] {
        let (_dir, path) = file_with(&[history("acme", 1..=rows), zeta.clone()].concat());
        let whole = state(&path);
        past_the_guards(
            &path,
            "UPDATE key_history SET source = 'No Word' WHERE tenant = 'acme' AND n = 3",
        );
        let damaged = state(&path).0;
        let store = SqliteAudit::open(&path).unwrap();
        assert!(store.key_history(&acme).is_err());
        assert_eq!(repair(&path, &correcting(&script)), whole.0);

        past_the_guards(
            &path,
            "UPDATE key_history SET source = 'No Word' WHERE tenant = 'acme' AND n = 3",
        );
        assert_eq!(state(&path).0, damaged);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("DROP TRIGGER key_history_no_delete")
            .unwrap();
        assert_eq!(run(&path, &script, true).1, None);
        let after = state(&path);
        assert_eq!(after.0, repaired(&damaged, "acme", |n| n != 3));
        assert_eq!(after.1, whole.1, "the trigger is there again");
        next_row_is_taken(&path, "acme", rows as usize - 1);

        let before = state(&path).0;
        let second = repair(&path, &script);
        assert_eq!(second, repaired(&before, "acme", |n| n != 3));
    }

    let gap = (1..=2).chain(4..=20);
    let (_dir, path) = file_with(&[history("acme", gap), zeta.clone()].concat());
    let want = repaired(&state(&path).0, "acme", |_| true);
    assert_eq!(repair(&path, &script), want);
    next_row_is_taken(&path, "acme", 19);

    let (_dir, path) = file_with(&[history("acme", 3..=3), zeta].concat());
    let before = state(&path);
    for bail in [true, false] {
        let error = run(&path, &script, bail).1.unwrap();
        assert!(error.contains("rows_and_trigger_are_there"), "{error}");
        assert_eq!(state(&path), before);
    }
}

/// The rows of a backup are put back, and those younger than it stay and close up. Other tenants
/// keep the rows they have now. A second run changes nothing. A backup with a gap is refused.
#[test]
fn the_owner_takes_a_history_from_a_backup() {
    for tenant in ["acme", "default", "platform"] {
        let others = [history("zeta", 1..=40), history("beta", 1..=5)].concat();
        let (_dir, path) = file_with(&[history(tenant, 1..=30), others].concat());
        let backup = path.with_file_name("backup.sqlite");
        std::fs::copy(&path, &backup).unwrap();
        past_the_guards(
            &path,
            &[
                history(tenant, (31..=33).chain([40])),
                history("zeta", 41..=44),
                "UPDATE key_history SET epoch = 8 WHERE tenant = 'beta';".into(),
            ]
            .concat(),
        );
        let want = repaired(&state(&path).0, tenant, |_| true);
        past_the_guards(
            &path,
            &format!(
                "DELETE FROM key_history WHERE tenant = '{tenant}' AND n IN (1, 17); \
                 UPDATE key_history SET kid = 'k' WHERE tenant = '{tenant}' AND n = 5;"
            ),
        );
        let script = Repair::FromBackup.script(false, tenant);
        for _ in 0..2 {
            assert_eq!(repair(&path, &script), want);
        }
        next_row_is_taken(&path, tenant, 34);

        past_the_guards(&backup, "DELETE FROM key_history WHERE n = 9");
        let before = state(&path);
        for bail in [true, false] {
            assert!(run(&path, &script, bail).1.is_some());
            assert_eq!(state(&path), before);
        }
    }
}

/// A file with a history that each script changes, and its backup beside it. The rows after each
/// repair are those of [`repaired`].
fn damaged_file() -> (tempfile::TempDir, PathBuf) {
    let (dir, path) = file_with(
        &[
            log_names_sql(),
            history("acme", 1..=1_100),
            history("default", 1..=5),
            history("platform", 1..=5),
            history("zeta", 1..=5),
        ]
        .concat(),
    );
    std::fs::copy(&path, path.with_file_name("backup.sqlite")).unwrap();
    past_the_guards(
        &path,
        &[
            history("acme", 1_101..=1_102),
            "UPDATE key_history SET source = 'file' WHERE tenant = 'acme' AND n = 3;".into(),
        ]
        .concat(),
    );
    (dir, path)
}

/// The name of a tenant with no rows changes nothing and is an error, for a client that stops at
/// it and for one that goes on.
#[test]
fn a_tenant_name_written_wrong_is_an_error() {
    let (_dir, path) = damaged_file();
    let before = state(&path);
    for repair in Repair::ALL {
        let script = repair.script(false, "acne");
        for bail in [true, false] {
            let error = run(&path, &script, bail).1.expect("an error");
            assert!(error.contains("rows_and_trigger_are_there"), "{error}");
            assert_eq!(state(&path), before, "{repair:?}");
        }
    }
}

/// While another program writes to the file, a script stops at its first statement.
#[test]
fn a_repair_beside_a_writer_does_not_begin() {
    let (_dir, path) = damaged_file();
    let before = state(&path);
    let writer = Connection::open(&path).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    for repair in Repair::ALL {
        let (_, error) = run(&path, &repair.script(false, "acme"), true);
        let error = error.expect("an error");
        assert!(
            error.contains("locked") && error.contains("BEGIN"),
            "{error}"
        );
    }
    drop(writer);
    assert_eq!(state(&path), before);
}

/// A file that has lost the trigger against a delete has it again after each script. The backup
/// beside it, which has a trigger of the same name, stays as it was.
#[test]
fn a_lost_trigger_comes_back_and_the_backup_keeps_its_own() {
    for repair in Repair::ALL {
        let (_dir, path) = damaged_file();
        let backup = path.with_file_name("backup.sqlite");
        let (whole, kept) = (state(&path).1, state(&backup));
        Connection::open(&path)
            .unwrap()
            .execute_batch("DROP TRIGGER key_history_no_delete")
            .unwrap();
        let (_, error) = run(&path, &repair.script(false, "acme"), true);
        assert_eq!(error, None, "{repair:?}");
        assert_eq!(state(&path).1, whole, "{repair:?}");
        assert_eq!(state(&backup), kept, "{repair:?}");
    }
}

/// Each script with each of its statements broken in turn, and with a row that the table does
/// not take. A client that stops at the first error, as the text has it, leaves everything as it
/// was. One that goes on does too, or it makes the whole repair: where the statement was not
/// needed for it.
#[test]
fn a_repair_that_fails_half_way_changes_nothing() {
    assert!(design().contains("sqlite3 -bail attenuo.sqlite < repair.sql"));
    let (_dir, path) = damaged_file();
    let copy = path.with_file_name("again.sqlite");
    let before = state(&path);
    for repair in Repair::ALL {
        let script = repair.script(false, "acme");
        let mut scripts = vec![script.clone()];
        if repair == Repair::OneRow {
            scripts.push(correcting(&script));
        }
        for script in scripts {
            std::fs::copy(&path, &copy).unwrap();
            assert_eq!(run(&copy, &script, true).1, None);
            let done = state(&copy);
            assert_ne!(done.0, before.0);
            let all = statements(&script);
            for i in 0..all.len() {
                let mut broken = all.clone();
                broken[i] = "BROKEN;\n".into();
                for bail in [true, false] {
                    std::fs::copy(&path, &copy).unwrap();
                    assert!(run(&copy, &broken.concat(), bail).1.is_some());
                    let after = state(&copy);
                    let whole = !bail && after == done;
                    assert!(whole || after == before, "bail {bail}: {}", all[i]);
                }
            }
        }
        // A row of no stored form, which each script keeps.
        std::fs::copy(&path, &copy).unwrap();
        past_the_guards(
            &copy,
            "UPDATE key_history SET source = 'No Word' WHERE tenant = 'acme' AND n = 1101",
        );
        let damaged = state(&copy);
        for bail in [true, false] {
            let error = run(&copy, &script, bail).1.expect("an error");
            assert!(error.contains("constraint failed"), "{error}");
            assert_eq!(state(&copy), damaged, "{repair:?}");
        }
    }
}
