//! The connections of users (ADR-0046 section 8): what their types take and show, and the table
//! `user_connections` on SQLite: the forms of a row, the triggers that keep whose it is and count
//! its version, and its indexes. SQLite has no roles, so these catch mistakes only; the Postgres
//! tests (`tests/postgres/user_connections.rs`) show the grants. What the store's methods do is
//! in the conformance suite.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_audit::value_seal::testing::TestSealing;
use attenuo_audit::{
    AuditError, ConnectionCredential, ConnectionUser, CredentialKind, SealingFault, SqliteAudit,
    SqliteLeaseStore, UserConnectionsIn, MAX_CONNECTION_DATA, MAX_CONNECTION_DATA_DEPTH,
    MAX_CONNECTION_TOKEN,
};
use common::connections::{
    credential, failed_commits, failed_take_backs, id, insert_sql, nested, refused, taken, user,
    CommitFails, MARK, OTHER_VALUES, REPLACE,
};
use rusqlite::Connection;
use serde_json::{json, Map};
use zeroize::Zeroizing;

/// A new file, opened past the store.
fn file() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("connections.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    (dir, conn)
}

#[track_caller]
fn refused_with(conn: &Connection, sql: &str, text: &str) {
    let err = conn.execute_batch(sql).expect_err(sql).to_string();
    assert!(err.contains(text), "{sql}: {err}");
}

/// The error of a value that is not taken, which names the rule and not the value.
#[track_caller]
fn not_taken<T: std::fmt::Debug>(got: Result<T, AuditError>, value: &str) {
    let e = got.expect_err("it is taken");
    assert!(matches!(e, AuditError::Storage(_)), "{e:?}");
    let text = format!("{e} {e:?}");
    assert!(value.is_empty() || !text.contains(value), "{text}");
}

/// A user is an issuer and a key, each of a form that can be compared: neither is empty, too long
/// or holds a control character. Two users are one only when both parts are the same.
#[test]
fn a_user_is_an_issuer_and_a_key() {
    let issuer = "https://idp.example";
    for key in ["", " someone", "some\none", &"k".repeat(256)] {
        not_taken(ConnectionUser::new(issuer, key), key);
    }
    for bad in ["", "https://idp.example\u{0}", &"i".repeat(2049)] {
        not_taken(ConnectionUser::new(bad, "someone"), bad);
    }
    let user = ConnectionUser::new("i".repeat(2048), "k".repeat(255)).unwrap();
    assert_eq!((user.issuer().len(), user.key().len()), (2048, 255));
    let one = ConnectionUser::new(issuer, "someone").unwrap();
    assert_eq!(one, ConnectionUser::new(issuer, "someone").unwrap());
    assert_ne!(one, ConnectionUser::new(issuer, "Someone").unwrap());
    assert_ne!(
        one,
        ConnectionUser::new("https://idp.example/", "someone").unwrap()
    );
    assert_eq!(format!("{one:?}"), "ConnectionUser([redacted])");
}

/// A credential is a token of printable ASCII and a small JSON object: anything larger or of
/// another form is refused by name of the rule. No `Debug` form shows the token, the data or how
/// long either is.
#[test]
fn a_credential_has_its_limits_and_shows_nothing() {
    let make = |token: &str, data| {
        let kind = CredentialKind::RefreshToken;
        ConnectionCredential::new(kind, Zeroizing::new(token.to_owned()), data)
    };
    let longest = "x".repeat(MAX_CONNECTION_TOKEN);
    for bad in ["", "a\tb", "a\nb", "t\u{f6}ken", "a\u{0}b", "\u{7f}"] {
        not_taken(make(bad, Map::new()), bad);
    }
    not_taken(make(&format!("{longest}x"), Map::new()), &longest);
    let data = |n: usize| {
        let empty = r#"{"d":""}"#.len();
        Map::from_iter([("d".to_owned(), json!("y".repeat(n - empty)))])
    };
    not_taken(make("a token", data(MAX_CONNECTION_DATA + 1)), "yyy");
    // As deep as data may be, and one level deeper, of objects and of lists.
    for inner in [json!({}), json!([]), json!("a text")] {
        let own = usize::from(!inner.is_string());
        let deep = |levels: usize| {
            let value = nested(levels - own, &inner);
            make("a token", Map::from_iter([("d".to_owned(), value)]))
        };
        assert!(deep(MAX_CONNECTION_DATA_DEPTH).is_ok(), "{inner}");
        let deeper = deep(MAX_CONNECTION_DATA_DEPTH + 1);
        let text = deeper.as_ref().map(drop).unwrap_err().to_string();
        assert!(text.contains("levels deep"), "{text}");
        not_taken(deeper, "a text");
    }
    let small = make("a token", Map::new()).unwrap();
    let large = make(&longest, data(MAX_CONNECTION_DATA)).unwrap();
    assert_eq!(small.token(), "a token");
    assert_eq!(large.token(), longest);
    for shown in [&small, &large] {
        assert_eq!(format!("{shown:?}"), "ConnectionCredential([redacted])");
    }
}

/// The schema holds each column to its form. A clear user or token is in no column that is
/// sealed.
#[test]
fn every_check_of_a_row_holds() {
    let (_dir, conn) = file();
    let clean = || conn.execute_batch("DELETE FROM user_connections").unwrap();
    for (column, value) in taken() {
        clean();
        conn.execute_batch(&insert_sql(&[(column, &value)]))
            .unwrap_or_else(|e| panic!("{column}: {e}"));
    }
    clean();
    let bad = refused();
    let hex = "0123456789abcdef".repeat(2);
    let with_nul = |start: &str| format!("'{start}' || char(0) || 'x'");
    // SQLite keeps a value of another type where it cannot convert it, and its functions stop at
    // a NUL, while the text goes on behind it.
    let of_another_type: Vec<(&str, String)> = vec![
        ("tenant", "x'61'".into()),
        ("id", format!("CAST('{hex}' AS BLOB)")),
        ("provider", "x'61'".into()),
        ("user_tag", format!("CAST('t1:{hex}' AS BLOB)")),
        ("user_info", "CAST('{\"ct\":\"AA\"}' AS BLOB)".into()),
        ("credential", "CAST('{\"ct\":\"AA\"}' AS BLOB)".into()),
        ("state", "x'61'".into()),
        ("version", "1.5".into()),
        ("version", "'x'".into()),
        ("created_at", "CAST('2026-12-10T00:00:00Z' AS BLOB)".into()),
        ("tenant", with_nul("acme")),
        ("id", with_nul(&hex)),
        ("provider", with_nul("github")),
        ("user_tag", with_nul(&format!("t1:{hex}"))),
        ("user_info", with_nul("{\"ct\":\"AA\"}")),
        ("credential", with_nul("{\"ct\":\"AA\"}")),
        ("created_at", with_nul("2026-12-10T00:00:00Z")),
        ("updated_at", with_nul("2026-12-10T00:00:00Z")),
    ];
    for (column, value) in bad.iter().chain(&of_another_type) {
        let sql = insert_sql(&[(column, value)]);
        let e = conn.execute_batch(&sql).expect_err(column).to_string();
        assert!(
            e.contains("constraint failed") || e.contains("begins connected and at version 1"),
            "{column}: {e}"
        );
    }
    // The order of the sign-ins begins at 1.
    let at = |position: i64| {
        insert_sql(&[])
            .replace("(tenant,", "(position, tenant,")
            .replace("VALUES (", &format!("VALUES ({position}, "))
    };
    for position in [0, -1, i64::MIN] {
        refused_with(&conn, &at(position), "position > 0");
    }
    let count: i64 = conn
        .query_row("SELECT count(*) FROM user_connections", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    conn.execute_batch(&at(1)).unwrap();
}

/// Whose a row is never changes, each change counts the version up by one, a row whose user has
/// to sign in again is only deleted, and a row is not written over, not even by `REPLACE`, which
/// runs no delete trigger.
#[test]
fn a_connection_changes_by_its_credential_and_version_only() {
    let (_dir, conn) = file();
    conn.execute_batch(&insert_sql(&[])).unwrap();
    let kept = "whose a user connection is never changes";
    for (column, value) in OTHER_VALUES.into_iter().chain([("position", "9")]) {
        for verb in ["UPDATE", "UPDATE OR REPLACE", "UPDATE OR IGNORE"] {
            let sql = format!("{verb} user_connections SET {column} = {value}");
            refused_with(&conn, &sql, kept);
        }
        refused_with(&conn, &format!("{REPLACE}, {column} = {value}"), kept);
    }
    for version in ["version", "version + 2", "version - 1", "1", "NULL"] {
        let sql = format!("UPDATE user_connections SET version = {version}");
        refused_with(&conn, &sql, "goes up by one");
    }
    let once = "a user connection is not written over";
    for other in [
        ("provider", "'gitlab'"),
        ("id", "'00000000000000000000000000000002'"),
    ] {
        let again = insert_sql(&[other]);
        refused_with(&conn, &again, once);
        refused_with(&conn, &again.replacen("INSERT", "REPLACE", 1), once);
    }
    conn.execute_batch(REPLACE).unwrap();
    for half in ["credential = NULL", "state = 'sign_in_needed'"] {
        let sql = format!("UPDATE user_connections SET version = version + 1, {half}");
        refused_with(&conn, &sql, "constraint failed");
    }
    conn.execute_batch(MARK).unwrap();
    let back = format!("{REPLACE}, state = 'connected'");
    for sql in [&back, "UPDATE user_connections SET version = version + 1"] {
        refused_with(&conn, sql, "is only deleted");
    }
    let row: (String, i64) = conn
        .query_row("SELECT state, version FROM user_connections", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(row, ("sign_in_needed".into(), 3));
    // A place in the order of the sign-ins is never given twice, also not that of the last row.
    let position = |conn: &Connection| -> i64 {
        conn.query_row("SELECT position FROM user_connections", [], |r| r.get(0))
            .unwrap()
    };
    let first = position(&conn);
    conn.execute_batch("DELETE FROM user_connections").unwrap();
    conn.execute_batch(&insert_sql(&[])).unwrap();
    assert!(position(&conn) > first);
}

/// The store is asked for a write transaction before it says that it is ready to store a
/// connection: while another process writes to the file, it waits as a write does.
#[test]
fn a_store_is_ready_when_a_write_can_begin() {
    let (dir, conn) = file();
    let store = SqliteLeaseStore::open(dir.path().join("connections.sqlite")).unwrap();
    let store = store.with_value_sealing(Arc::new(TestSealing::default()));
    let ready = move || store.ready_to_store_connection(&common::dt());
    ready().unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    let asked = std::thread::spawn(ready);
    std::thread::sleep(Duration::from_millis(300));
    let waits = !asked.is_finished();
    conn.execute_batch("ROLLBACK").unwrap();
    asked.join().unwrap().unwrap();
    assert!(waits, "it did not ask for a write");
}

/// A store on a new file with `keys`, and a second one.
fn two_stores(path: &std::path::Path, keys: &Arc<TestSealing>) -> [Arc<SqliteLeaseStore>; 2] {
    [(); 2].map(|()| {
        let store = SqliteLeaseStore::open(path).unwrap();
        Arc::new(store.with_value_sealing(keys.clone()))
    })
}

/// A commit that SQLite refuses is told as one that may stand: a deletion says that connections
/// may be gone, and a sign-in is taken back. The commit of a row that names a parent which is not
/// there fails, and a trigger of the test writes such a row in the store's transaction.
#[test]
fn an_error_of_a_commit_does_not_say_that_nothing_was_written() {
    let (dir, conn) = file();
    let keys = Arc::new(TestSealing::default());
    let [store, other] = two_stores(&dir.path().join("connections.sqlite"), &keys);
    conn.execute_batch(
        "CREATE TABLE parent (id INTEGER PRIMARY KEY); \
         CREATE TABLE child (id INTEGER REFERENCES parent (id) DEFERRABLE INITIALLY DEFERRED);",
    )
    .unwrap();
    let conn = Arc::new(Mutex::new(conn));
    let off = "DROP TRIGGER IF EXISTS test_commit;";
    let (armed, disarmed) = (conn.clone(), conn);
    let how = CommitFails {
        stands: false,
        fail: Arc::new(move |event| {
            let on = format!(
                "{off} CREATE TRIGGER test_commit AFTER {event} ON user_connections \
                 BEGIN INSERT INTO child VALUES (1); END;"
            );
            armed.lock().unwrap().execute_batch(&on).unwrap();
        }),
        work: Arc::new(move || disarmed.lock().unwrap().execute_batch(off).unwrap()),
    };
    failed_commits(&*store, &common::dt(), &how);
    failed_take_backs(&*store, other, &keys, &common::dt(), &how);
}

/// A row that someone planted at a place no sign-in ever has is found like any other when an
/// index key is out: it is deleted if it is the user's, and counted if it does not open.
#[test]
fn a_row_before_the_first_place_is_looked_at() {
    let (dir, conn) = file();
    let keys = Arc::new(TestSealing::default());
    let [store, _] = two_stores(&dir.path().join("connections.sqlite"), &keys);
    let t = common::dt();
    let put = || {
        store
            .put_user_connection(
                &t,
                id(),
                "github",
                &user("u"),
                &credential("one"),
                common::t0(),
            )
            .unwrap();
        conn.execute_batch(
            "PRAGMA ignore_check_constraints = ON; DROP TRIGGER IF EXISTS user_connections_update; \
             UPDATE user_connections SET position = -7;",
        )
        .unwrap();
    };
    put();
    let sealer = keys.sealer(t.as_str());
    sealer.rotate_index();
    sealer.break_index("ix-1", Some(SealingFault::Withdrawn));
    let gone = store.delete_user_connections(&t, &user("u")).unwrap();
    assert_eq!(gone.len(), 1);
    sealer.break_index("ix-1", None);
    put();
    conn.execute_batch("UPDATE user_connections SET user_info = '{\"ct\":\"AA\"}'")
        .unwrap();
    sealer.break_index("ix-2", Some(SealingFault::Withdrawn));
    let got = store.delete_user_connections(&t, &user("u"));
    assert!(
        matches!(
            got,
            Err(AuditError::ConnectionsDeletedInPart { left: Some(1), .. })
        ),
        "{got:?}"
    );
}

/// A user's connections and a page of a list are found by an index, not by a read of every row.
#[test]
fn connections_are_found_by_an_index() {
    let (_dir, conn) = file();
    for (sql, index) in [
        (
            "SELECT id FROM user_connections WHERE tenant = 'acme' AND provider = 'p' \
             AND user_tag IN ('a', 'b') ORDER BY position DESC LIMIT 1",
            "(tenant=? AND user_tag=? AND provider=?)",
        ),
        (
            "DELETE FROM user_connections WHERE tenant = 'acme' AND user_tag IN ('a', 'b')",
            "(tenant=? AND user_tag=?)",
        ),
        (
            "SELECT id FROM user_connections WHERE tenant = 'acme' AND id > 'a' ORDER BY id \
             LIMIT 5",
            "(tenant=? AND id>?)",
        ),
        (
            "SELECT id FROM user_connections WHERE tenant = 'acme' AND provider = 'p' \
             ORDER BY id LIMIT 5",
            "COVERING INDEX user_connections_provider_idx (tenant=? AND provider=?)",
        ),
    ] {
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map([], |r| r.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(plan[0].contains(index), "{plan:?}");
        // An order that no index gives is made by a sort of every row that was found.
        let sorts = plan.iter().any(|step| step.contains("TEMP B-TREE"));
        assert_eq!(sorts, sql.contains("DESC"), "{plan:?}");
    }
}
