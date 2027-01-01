//! The mark of a backup copy ([`super::restored`]): what a server ends on a marked file, how
//! often, what a copy of a copy says, and what the offline command changes.

use std::path::Path;

use rusqlite::Connection;
use time::{Duration, OffsetDateTime};

use super::*;

const NOW: OffsetDateTime = time::macros::datetime!(2026-12-25 12:00 UTC);

const LEASES: &str = "SELECT tenant || '/' || id || ' ' || coalesce(revoked_at, 'live') || ' ' \
                      || coalesce(revoke_reason, '-') FROM leases ORDER BY id";

/// A file with leases of two tenants, one of them revoked, a row in every table a revocation
/// deletes from, and connections of users at tools of both tenants, one of them in need of a new
/// sign-in. Their sealed values open under no key.
fn filled(path: &Path) {
    drop(SqliteLeaseStore::open(path).unwrap());
    let c = Connection::open(path).unwrap();
    c.execute_batch(
        "INSERT INTO leases (tenant, id, expires_at, revoked_at, revoke_reason) VALUES \
           ('default', 'a', '2026-12-25T13:00:00Z', NULL, NULL), \
           ('default', 'b', '2026-12-25T13:00:00Z', '2026-12-24T00:00:00Z', 'by hand'), \
           ('acme', 'c', '2026-12-25T13:00:00Z', NULL, NULL); \
         INSERT INTO run_spans (chain_id, hash, seq, tenant) VALUES ('a', x'01', 1, 'default'); \
         INSERT INTO run_span_counts (chain_id, spans, tenant) VALUES ('a', 1, 'default'); \
         INSERT INTO budget_counters (lease, cap, kind, arg, value, used, tenant) VALUES \
           ('a', 0, 'calls', '', '', 3, 'default'), ('a', 0, 'usage_calls', '', '', 3, 'default'), \
           ('c', 0, 'usage_amount', '', '', 3, 'acme'), \
           ('c', 0, 'usage_destination', '', '', 3, 'acme'); \
         INSERT INTO budget_charges (decision_id, lease, cap, kind, arg, value, amount, at, \
           tenant) VALUES ('d', 'a', 0, 'calls', '', '', 1, '2026-12-25T11:00:00Z', 'default'), \
           ('d', 'a', 0, 'usage_calls', '', '', 1, '2026-12-25T11:00:00Z', 'default'); \
         INSERT INTO console_scim_state (id, cancel_counter) VALUES (1, 7); \
         INSERT INTO console_sessions (id_sha256, issuer, subject, display, claims, role, \
           csrf_sha256, created_at, last_seen, expires_at) \
           VALUES (zeroblob(32), 'i', 's', 'd', '{}', 'viewer', zeroblob(32), 1, 1, 2); \
         INSERT INTO console_groups (id, issuer, display_name, display_name_key, created_at, \
           updated_at) VALUES ('g', 'i', 'G', 'g', 1, 1);",
    )
    .unwrap();
    for (tenant, n) in [("default", 1), ("default", 2), ("acme", 3)] {
        connect(path, tenant, n);
    }
    c.execute_batch(
        "UPDATE user_connections SET credential = NULL, state = 'sign_in_needed', version = 2 \
         WHERE tenant = 'acme'",
    )
    .unwrap();
}

/// The `n`th connection of a user at a tool, as a sign-in stores it.
fn connect(path: &Path, tenant: &str, n: u8) {
    let c = Connection::open(path).unwrap();
    c.execute(
        "INSERT INTO user_connections (tenant, id, provider, user_tag, user_info, credential, \
           state, version, created_at, updated_at) VALUES (?1, printf('%032x', ?2), 'github', \
           't1:' || printf('%032x', ?2), '{\"ct\":\"AA\"}', '{\"ct\":\"AB\"}', 'connected', 1, \
           '2026-12-10T00:00:00Z', '2026-12-10T00:00:00Z')",
        rusqlite::params![tenant, n],
    )
    .unwrap();
}

fn rows(path: &Path, sql: &str) -> Vec<String> {
    let c = Connection::open(path).unwrap();
    let mut s = c.prepare(sql).unwrap();
    let out = s.query_map([], |r| r.get(0)).unwrap();
    out.map(Result::unwrap).collect()
}

fn count(path: &Path, table: &str) -> String {
    rows(path, &format!("SELECT CAST(count(*) AS TEXT) FROM {table}")).remove(0)
}

fn mark(path: &Path) -> Option<BackupMark> {
    backup_mark(path, BackupMarkAsk::Show).unwrap().mark
}

/// `filled`, and a backup of it.
fn backed_up(dir: &Path) -> std::path::PathBuf {
    filled(&dir.join("a.sqlite"));
    let copy = dir.join("b.sqlite");
    backup(&dir.join("a.sqlite"), &copy).unwrap();
    copy
}

#[test]
fn a_backup_marks_the_copy_and_not_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let copy = backed_up(dir.path());
    assert_eq!(mark(&dir.path().join("a.sqlite")), None);
    let m = mark(&copy).unwrap();
    assert!(m.ends_access() && m.taken_at.is_some(), "{m:?}");
    // A server on the database itself ends nothing.
    let store = SqliteLeaseStore::open(dir.path().join("a.sqlite")).unwrap();
    assert_eq!(store.end_restored_access(NOW).unwrap(), None);
    assert_eq!(
        rows(&dir.path().join("a.sqlite"), LEASES)[0],
        "default/a live -"
    );
    assert_eq!(count(&dir.path().join("a.sqlite"), "user_connections"), "3");
    assert_eq!(count(&copy, "user_connections"), "3");
}

#[test]
fn a_marked_file_loses_the_access_of_every_tenant_once() {
    let dir = tempfile::tempdir().unwrap();
    let copy = backed_up(dir.path());
    let store = SqliteLeaseStore::open(&copy).unwrap();
    let m = store.end_restored_access(NOW).unwrap().unwrap().mark;
    let ended = EndedAccess {
        at: "2026-12-25T12:00:00Z".into(),
        leases: 2,
        console_sessions: 1,
        user_connections: 3,
    };
    assert_eq!(m.ended.as_ref(), Some(&ended));
    let after = [
        "default/a 2026-12-25T12:00:00Z -",
        "default/b 2026-12-24T00:00:00Z by hand",
        "acme/c 2026-12-25T12:00:00Z -",
    ];
    assert_eq!(rows(&copy, LEASES), after);
    for table in [
        "run_spans",
        "run_span_counts",
        "console_sessions",
        "user_connections",
    ] {
        assert_eq!(count(&copy, table), "0", "{table}");
    }
    // A sign-in in progress is in a browser, with the counter it started at. That can be a
    // higher one than the file's, so the counter goes past any that a server could have been at.
    let counter = "SELECT CAST(cancel_counter AS TEXT) FROM console_scim_state";
    let cancelled = |copy: &Path| rows(copy, counter)[0].parse::<i64>().unwrap();
    assert!(cancelled(&copy) >= 7 + (1_i64 << 32));
    // Another restore of the same backup does not come to the same counter.
    let other = tempfile::tempdir().unwrap();
    let again = backed_up(other.path());
    let second = SqliteLeaseStore::open(&again).unwrap();
    second.end_restored_access(NOW).unwrap().unwrap();
    assert_ne!(cancelled(&again), cancelled(&copy));
    let whole = "SELECT CAST(count(*) AS TEXT) FROM console_groups WHERE incomplete = 0";
    assert_eq!(rows(&copy, whole), ["0"]);
    // The counters of the token's own limits stay, as after a revocation.
    for table in ["budget_counters", "budget_charges"] {
        let kinds = rows(&copy, &format!("SELECT kind FROM {table}"));
        assert_eq!(kinds, ["calls"], "{table}");
    }

    // A start before the record was written: the same mark, and nothing is ended again.
    Connection::open(&copy)
        .unwrap()
        .execute("UPDATE leases SET revoked_at = NULL WHERE id = 'a'", [])
        .unwrap();
    connect(&copy, "acme", 4);
    let later = NOW + Duration::hours(1);
    let again = store.end_restored_access(later).unwrap().unwrap();
    assert_eq!((again.mark, again.ended_now), (m, false));
    assert_eq!(rows(&copy, LEASES)[0], "default/a live -");
    // The sign-in made since stays, and comes after those that went.
    let since = "SELECT tenant || ' ' || position FROM user_connections";
    assert_eq!(rows(&copy, since), ["acme 4"]);
    store.forget_backup_mark().unwrap();
    assert_eq!(store.end_restored_access(later).unwrap(), None);
    drop(store);
    assert_eq!(mark(&copy), None);
}

/// Planted or damaged: the access is ended all the same.
#[test]
fn a_mark_that_does_not_read_ends_the_access() {
    for value in ["'nonsense'", "'{}'", "x'ff'", "7"] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("a.sqlite");
        filled(&db);
        Connection::open(&db)
            .unwrap()
            .execute_batch(&format!(
                "INSERT INTO audit_meta (key, value) VALUES ('{BACKUP_MARK_KEY}', {value})"
            ))
            .unwrap();
        let store = SqliteLeaseStore::open(&db).unwrap();
        let m = store.end_restored_access(NOW).unwrap().unwrap().mark;
        let ended = m.ended.unwrap();
        assert_eq!((ended.leases, ended.user_connections), (2, 3), "{value}");
        assert_eq!(count(&db, "user_connections"), "0", "{value}");
    }
}

/// The ending is one transaction: when its last write fails, everything is as it was.
#[test]
fn an_ending_that_fails_ends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let copy = backed_up(dir.path());
    let was = mark(&copy);
    let store = SqliteLeaseStore::open(&copy).unwrap();
    let c = Connection::open(&copy).unwrap();
    c.execute_batch(
        "CREATE TRIGGER kept BEFORE UPDATE ON audit_meta WHEN NEW.key = 'backup_copy' \
         BEGIN SELECT RAISE(ABORT, 'no new mark'); END;",
    )
    .unwrap();
    assert!(store.end_restored_access(NOW).is_err());
    assert_eq!(rows(&copy, LEASES)[0], "default/a live -");
    for (table, left) in [("run_spans", "1"), ("user_connections", "3")] {
        assert_eq!(count(&copy, table), left, "{table}");
    }
    c.execute_batch("DROP TRIGGER kept").unwrap();
    let start = store.end_restored_access(NOW).unwrap().unwrap();
    assert!(start.ended_now);
    assert_eq!(start.mark.ended.unwrap().user_connections, 3);
    drop(store);
    assert_eq!(mark(&copy).unwrap().taken_at, was.unwrap().taken_at);
}

/// A deletion of the sign-ins that fails, at its statement or at the commit, fails the ending:
/// the leases and the console session are as they were, and the file still says that its access
/// is to be ended. The next start then ends all of it.
#[test]
fn a_deletion_of_the_sign_ins_that_fails_ends_nothing_and_is_tried_again() {
    let at_the_statement = "CREATE TRIGGER kept BEFORE DELETE ON user_connections \
                            BEGIN SELECT RAISE(ABORT, 'no deletion'); END;";
    // A reference to a row that is not there, which SQLite looks at when it commits.
    let at_the_commit = "CREATE TABLE gone (id TEXT PRIMARY KEY); \
                         CREATE TABLE refers (id TEXT REFERENCES gone (id) \
                           DEFERRABLE INITIALLY DEFERRED); \
                         CREATE TRIGGER kept AFTER DELETE ON user_connections \
                         BEGIN INSERT INTO refers VALUES (OLD.id); END;";
    for (fault, told) in [
        (at_the_statement, "no deletion"),
        (at_the_commit, "FOREIGN KEY"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let copy = backed_up(dir.path());
        let was = mark(&copy);
        let store = SqliteLeaseStore::open(&copy).unwrap();
        let conn = store.conn.lock().unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        drop(conn);
        let c = Connection::open(&copy).unwrap();
        c.execute_batch(fault).unwrap();

        let failed = store.end_restored_access(NOW).unwrap_err().to_string();
        assert!(failed.contains(told), "{failed}");
        assert_eq!(rows(&copy, LEASES)[0], "default/a live -", "{told}");
        for (table, left) in [
            ("run_spans", "1"),
            ("console_sessions", "1"),
            ("user_connections", "3"),
        ] {
            assert_eq!(count(&copy, table), left, "{told}: {table}");
        }

        c.execute_batch("DROP TRIGGER kept").unwrap();
        let start = store.end_restored_access(NOW).unwrap().unwrap();
        assert!(start.ended_now, "{told}");
        assert_eq!(start.mark.taken_at, was.unwrap().taken_at);
        let ended = start.mark.ended.unwrap();
        assert_eq!(
            (ended.leases, ended.console_sessions, ended.user_connections),
            (2, 1, 3),
            "{told}"
        );
        assert_eq!(count(&copy, "user_connections"), "0", "{told}");
    }
}

/// The sign-ins go with the mark, and not with a lease or a console session: a file that has no
/// live lease and no session loses them too.
#[test]
fn the_sign_ins_go_from_a_file_with_no_live_lease() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("a.sqlite");
    drop(SqliteLeaseStore::open(&db).unwrap());
    connect(&db, "default", 1);
    connect(&db, "acme", 2);
    let copy = dir.path().join("b.sqlite");
    backup(&db, &copy).unwrap();
    let store = SqliteLeaseStore::open(&copy).unwrap();
    let start = store.end_restored_access(NOW).unwrap().unwrap();
    let ended = start.mark.ended.unwrap();
    assert_eq!(
        (ended.leases, ended.console_sessions, ended.user_connections),
        (0, 0, 2)
    );
    assert_eq!(count(&copy, "user_connections"), "0");
}

/// However many sign-ins there are, and of however many tenants, all go at one start.
#[test]
fn every_sign_in_of_many_goes_at_one_start() {
    let dir = tempfile::tempdir().unwrap();
    let copy = backed_up(dir.path());
    Connection::open(&copy)
        .unwrap()
        .execute_batch(
            "WITH RECURSIVE n (n) AS (SELECT 100 UNION ALL SELECT n + 1 FROM n WHERE n < 1299) \
             INSERT INTO user_connections (tenant, id, provider, user_tag, user_info, \
               credential, state, version, created_at, updated_at) \
             SELECT 't' || (n % 40), printf('%032x', n), 'github', 't1:' || printf('%032x', n), \
               '{\"ct\":\"AA\"}', '{\"ct\":\"AB\"}', 'connected', 1, '2026-12-10T00:00:00Z', \
               '2026-12-10T00:00:00Z' FROM n",
        )
        .unwrap();
    assert_eq!(count(&copy, "user_connections"), "1203");
    let store = SqliteLeaseStore::open(&copy).unwrap();
    let start = store.end_restored_access(NOW).unwrap().unwrap();
    assert_eq!(start.mark.ended.unwrap().user_connections, 1203);
    assert_eq!(count(&copy, "user_connections"), "0");
}

/// A mark that says what was ended and nothing of the connections of users, as one of a file
/// that had no table of them: nothing is ended again.
#[test]
fn an_ending_that_does_not_name_the_connections_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("a.sqlite");
    filled(&db);
    let value =
        r#"{"access":"end","ended":{"at":"2026-12-24T00:00:00Z","leases":5,"console_sessions":4}}"#;
    Connection::open(&db)
        .unwrap()
        .execute(
            "INSERT INTO audit_meta (key, value) VALUES (?1, ?2)",
            [BACKUP_MARK_KEY, value],
        )
        .unwrap();
    let store = SqliteLeaseStore::open(&db).unwrap();
    let start = store.end_restored_access(NOW).unwrap().unwrap();
    assert!(!start.ended_now);
    let ended = start.mark.ended.unwrap();
    assert_eq!((ended.leases, ended.user_connections), (5, 0));
    assert_eq!(rows(&db, LEASES)[0], "default/a live -");
    assert_eq!(count(&db, "user_connections"), "3");
}

/// The copy of a copy no server started on names the older state. Any other mark is replaced:
/// a copy of a file whose access is kept, or was ended, is a new backup.
#[test]
fn a_copy_of_a_copy() {
    let dir = tempfile::tempdir().unwrap();
    let copy = backed_up(dir.path());
    let at = |name: &str| dir.path().join(name);
    let first = mark(&copy).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    backup(&copy, &at("c.sqlite")).unwrap();
    assert_eq!(mark(&at("c.sqlite")).unwrap(), first);

    backup_mark(&copy, BackupMarkAsk::KeepAccess).unwrap();
    backup(&copy, &at("d.sqlite")).unwrap();
    let d = mark(&at("d.sqlite")).unwrap();
    assert!(d.ends_access() && d.taken_at != first.taken_at, "{d:?}");

    let store = SqliteLeaseStore::open(at("d.sqlite")).unwrap();
    store.end_restored_access(NOW).unwrap();
    drop(store);
    backup(&at("d.sqlite"), &at("e.sqlite")).unwrap();
    let e = mark(&at("e.sqlite")).unwrap();
    assert!(e.ends_access() && e.taken_at != d.taken_at, "{e:?}");
}

#[test]
fn the_command_sets_and_changes_the_mark() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("a.sqlite");
    filled(&db);
    let ask = |ask| {
        let r = backup_mark(&db, ask).unwrap();
        (r.changed, r.mark.map(|m| (m.access, m.ended.is_some())))
    };
    use BackupMarkAsk::{EndAccess, KeepAccess, Show};
    use RestoredAccess::{End, Keep};
    // Nothing to keep in a file with no mark.
    assert_eq!(ask(Show), (false, None));
    assert_eq!(ask(KeepAccess), (false, None));
    assert_eq!(ask(EndAccess), (true, Some((End, false))));
    assert_eq!(ask(EndAccess), (false, Some((End, false))));
    assert_eq!(ask(KeepAccess), (true, Some((Keep, false))));
    let store = SqliteLeaseStore::open(&db).unwrap();
    let kept = store.end_restored_access(NOW).unwrap().unwrap();
    assert_eq!((kept.mark.ended, kept.ended_now), (None, false));
    assert_eq!(rows(&db, LEASES)[0], "default/a live -");
    assert_eq!(count(&db, "user_connections"), "3");
    // Changed back, then ended by a server: too late to keep, and it can be asked for again.
    assert_eq!(ask(EndAccess), (true, Some((End, false))));
    store.end_restored_access(NOW).unwrap();
    assert_eq!(ask(KeepAccess), (false, Some((End, true))));
    assert_eq!(ask(EndAccess), (true, Some((End, false))));
}

/// The command holds the server's fence, and makes no file of a path with none.
#[test]
fn the_command_refuses_a_file_in_use_and_a_missing_one() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("a.sqlite");
    let missing = backup_mark(&db, BackupMarkAsk::EndAccess);
    assert!(matches!(missing, Err(crate::AuditError::Storage(_))));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    filled(&db);
    let fence = WriterFence::acquire(&db).unwrap();
    let held = backup_mark(&db, BackupMarkAsk::EndAccess);
    assert!(matches!(held, Err(crate::AuditError::Fenced { .. })));
    drop(fence);
    assert_eq!(mark(&db), None);
}

/// A file older than the record format gate (schema 18) is marked too, as a copy of an old
/// release's file is, and the mark is there after the migration.
#[test]
fn a_file_of_an_old_schema_is_marked_before_it_is_migrated() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old.sqlite");
    let mut c = Connection::open(&old).unwrap();
    migrations::migrate_to_for_tests(&mut c, 5).unwrap();
    c.execute_batch("INSERT INTO leases (id, expires_at) VALUES ('a', '2026-12-25T13:00:00Z')")
        .unwrap();
    drop(c);
    let report = backup_mark(&old, BackupMarkAsk::EndAccess).unwrap();
    assert!(report.changed && report.mark.unwrap().ends_access());
    let store = SqliteLeaseStore::open(&old).unwrap();
    let start = store.end_restored_access(NOW).unwrap().unwrap();
    assert!(start.ended_now);
    assert_eq!(start.mark.ended.unwrap().leases, 1);
    drop(store);
    // From schema 18 on, a file without its version was changed outside attenuo.
    let changed = dir.path().join("changed.sqlite");
    let mut c = Connection::open(&changed).unwrap();
    migrations::migrate_to_for_tests(&mut c, 5).unwrap();
    c.execute_batch("PRAGMA user_version = 18").unwrap();
    drop(c);
    assert!(backup_mark(&changed, BackupMarkAsk::EndAccess).is_err());
}

/// An import reads a backup, and refuses a file whose access an operator wants ended.
#[test]
fn an_import_reads_a_backup_and_refuses_a_file_an_operator_marked() {
    let dir = tempfile::tempdir().unwrap();
    let copy = backed_up(dir.path());
    let read = |p: &Path| import_source::Source::open(p, crate::READER_VERSION);
    // The connections of users are the other refusal: this import takes no keys.
    for file in [&copy, &dir.path().join("a.sqlite")] {
        let c = Connection::open(file).unwrap();
        c.execute_batch("DELETE FROM user_connections").unwrap();
    }
    assert!(read(&copy).unwrap().backup_mark.unwrap().ends_access());
    let other = dir.path().join("a.sqlite");
    assert_eq!(read(&other).unwrap().backup_mark, None);
    backup_mark(&other, BackupMarkAsk::EndAccess).unwrap();
    let refused = read(&other).err().unwrap();
    let restored = |e: &crate::store_copy::ImportError| matches!(e, crate::store_copy::ImportError::Refused { code, .. } if *code == "restored");
    assert!(restored(&refused), "{refused:?}");
    // The same for a backup an operator marks again, also while the record of the ending is
    // not in the log yet; read again once the server has written it.
    assert!(
        backup_mark(&copy, BackupMarkAsk::EndAccess)
            .unwrap()
            .changed
    );
    assert!(
        !backup_mark(&copy, BackupMarkAsk::EndAccess)
            .unwrap()
            .changed
    );
    assert!(restored(&read(&copy).err().unwrap()));
    // A backup of it is refused as well, until the operator says to keep its access.
    let again = dir.path().join("c.sqlite");
    backup(&copy, &again).unwrap();
    assert!(restored(&read(&again).err().unwrap()));
    let kept = backup_mark(&again, BackupMarkAsk::KeepAccess).unwrap().mark;
    assert!(!kept.unwrap().by_operator);
    assert!(!read(&again).unwrap().backup_mark.unwrap().ends_access());
    let store = SqliteLeaseStore::open(&copy).unwrap();
    store.end_restored_access(NOW).unwrap();
    assert!(restored(&read(&copy).err().unwrap()));
    store.forget_backup_mark().unwrap();
    assert_eq!(read(&copy).unwrap().backup_mark, None);
}
