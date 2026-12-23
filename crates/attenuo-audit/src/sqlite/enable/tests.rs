use super::*;
use crate::enable::{TenancyState, TENANT_ROWS_WITHOUT_TENANCY};
use crate::log::AuditSink as _;
use crate::sqlite::tests::record;

fn ask(dry_run: bool) -> EnableCommand {
    EnableCommand {
        operator: "ops".into(),
        dry_run,
        at: time::macros::datetime!(2026-12-01 10:00 UTC),
    }
}

/// A file store at this build's schema with `n` records.
fn store(n: i64) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let log = SqliteAudit::open(&path).unwrap();
    for i in 0..n {
        log.append(record(i)).unwrap();
    }
    drop(log);
    (dir, path)
}

fn raw(path: &Path, sql: &str) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(sql).unwrap();
}

fn meta_of(path: &Path, key: &str) -> Option<String> {
    let conn = Connection::open(path).unwrap();
    meta(&conn, key).unwrap()
}

fn refused(e: EnableCommandError) -> &'static str {
    match e {
        EnableCommandError::Refused { code, .. } => code,
        other => panic!("not a refusal: {other}"),
    }
}

/// The bytes of the database file and of its WAL. A read-only reader of a WAL file may leave
/// an empty WAL behind (SQLite's own), which holds nothing: read as no WAL.
fn bytes(path: &Path) -> (Vec<u8>, Option<Vec<u8>>) {
    let wal = path.with_extension("db-wal");
    let wal = std::fs::read(wal).ok().filter(|w| !w.is_empty());
    (std::fs::read(path).unwrap(), wal)
}

#[test]
fn a_dry_run_writes_nothing() {
    let (_dir, path) = store(5);
    let before = bytes(&path);
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(
        enable_tenancy(&path, &ask(true)).unwrap(),
        EnableReport::DryRun
    );
    assert_eq!(bytes(&path), before);
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        modified
    );
    assert_eq!(meta_of(&path, TENANCY_MARKER_KEY), None);
    assert_eq!(meta_of(&path, "min_reader_version").as_deref(), Some("1"));
    // The fence's lock file is released: a server can open the file.
    drop(SqliteAudit::open(&path).unwrap());
}

/// The command writes the marker and raises `min_reader_version` in one transaction; the
/// shipped reader then refuses the file, a build that reads the tenancy records reads it as
/// pending, and the command run again reports it and writes nothing.
#[test]
fn the_command_marks_the_store_once() {
    let (_dir, path) = store(3);
    let EnableReport::Marked(marker) = enable_tenancy(&path, &ask(false)).unwrap() else {
        panic!("not marked");
    };
    assert_eq!(marker.operator, "ops");
    assert_eq!(marker.reader_before, 1);
    let text = meta_of(&path, TENANCY_MARKER_KEY).unwrap();
    assert_eq!(TenancyMarker::parse(&text).unwrap(), marker);
    assert_eq!(meta_of(&path, "min_reader_version").as_deref(), Some("2"));
    match SqliteAudit::open(&path) {
        Err(e) => assert!(e.to_string().contains("min_reader_version is 2"), "{e}"),
        Ok(_) => panic!("the shipped reader opened a pending store"),
    }
    crate::log::read_as_tenancy_build_for_tests(&path.to_string_lossy());
    let log = SqliteAudit::open(&path).unwrap();
    let TenancyState::Pending(p) = log.tenancy_state().unwrap() else {
        panic!("not pending");
    };
    assert!(!p.platform_done && !p.default_done);
    assert_eq!(p.marker, marker);
    // The server's handle refuses a second marker.
    let other = TenancyMarker::new("ops", ask(false).at).unwrap();
    match log.enable_mark(&other).unwrap_err() {
        AuditError::Tenancy { code, .. } => assert_eq!(code, "tenancy_marked"),
        e => panic!("{e}"),
    }
    drop(log);
    let before = bytes(&path);
    let found = EnableReport::Already(Box::new(TenancyState::Pending(p)));
    assert_eq!(enable_tenancy(&path, &ask(false)).unwrap(), found);
    assert_eq!(enable_tenancy(&path, &ask(true)).unwrap(), found);
    assert_eq!(bytes(&path), before);
    assert_eq!(meta_of(&path, TENANCY_MARKER_KEY).unwrap(), text);
}

#[test]
fn the_command_refuses_while_a_server_holds_the_file() {
    let (_dir, path) = store(1);
    let fence = super::super::WriterFence::acquire(&path).unwrap();
    for dry_run in [true, false] {
        let e = enable_tenancy(&path, &ask(dry_run)).unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert_eq!(refused(e), REFUSED_IN_USE);
    }
    drop(fence);
    assert_eq!(meta_of(&path, TENANCY_MARKER_KEY), None);
    enable_tenancy(&path, &ask(true)).unwrap();
}

#[test]
fn the_command_refuses_a_file_at_another_schema() {
    let (_dir, path) = store(1);
    let older = super::super::SCHEMA_VERSION - 1;
    raw(&path, &format!("PRAGMA user_version = {older};"));
    let before = bytes(&path);
    for dry_run in [true, false] {
        let e = enable_tenancy(&path, &ask(dry_run)).unwrap_err();
        assert_eq!(refused(e), REFUSED_SCHEMA_NOT_CURRENT);
    }
    assert_eq!(bytes(&path), before);
    // A reader version above what the tenancy build reads.
    raw(
        &path,
        &format!(
            "PRAGMA user_version = {};
             UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version';",
            super::super::SCHEMA_VERSION
        ),
    );
    let e = enable_tenancy(&path, &ask(true)).unwrap_err();
    assert!(e.to_string().contains("min_reader_version is 3"), "{e}");
    assert_eq!(refused(e), REFUSED_SCHEMA_NOT_CURRENT);
    assert_eq!(meta_of(&path, TENANCY_MARKER_KEY), None);
}

#[test]
fn the_command_refuses_a_latched_file() {
    for key in [
        super::super::SINGLE_WRITER_MARKER_KEY,
        super::super::SINGLE_WRITER_ACK_KEY,
    ] {
        let (_dir, path) = store(2);
        raw(
            &path,
            &format!("INSERT INTO audit_meta (key, value) VALUES ('{key}', '{{}}');"),
        );
        for dry_run in [true, false] {
            let e = enable_tenancy(&path, &ask(dry_run)).unwrap_err();
            assert_eq!(refused(e), REFUSED_LATCHED, "{key}");
        }
        assert_eq!(meta_of(&path, TENANCY_MARKER_KEY), None);
    }
}

/// A tenant chain on a store without a marker: refused by the command and by the state read.
#[test]
fn the_command_refuses_tenant_rows() {
    let (_dir, path) = store(2);
    let genesis = crate::chain::genesis_v2("acme");
    raw(
        &path,
        &format!(
            "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, genesis_hash) \
             VALUES ('acme', 2, 1, '{genesis}');"
        ),
    );
    for dry_run in [true, false] {
        let e = enable_tenancy(&path, &ask(dry_run)).unwrap_err();
        assert_eq!(refused(e), REFUSED_TENANT_ROWS);
    }
    assert_eq!(meta_of(&path, TENANCY_MARKER_KEY), None);
    let log = SqliteAudit::open(&path).unwrap();
    match log.tenancy_state().unwrap_err() {
        AuditError::Tenancy { code, .. } => assert_eq!(code, TENANT_ROWS_WITHOUT_TENANCY),
        e => panic!("{e}"),
    }
    let marker = TenancyMarker::new("ops", ask(false).at).unwrap();
    match log.enable_mark(&marker).unwrap_err() {
        AuditError::Tenancy { code, .. } => assert_eq!(code, REFUSED_TENANT_ROWS),
        e => panic!("{e}"),
    }
}

#[test]
fn the_command_refuses_a_broken_chain() {
    let (_dir, path) = store(4);
    raw(&path, "UPDATE audit SET reason = 'changed', record_json = replace(record_json, 'policy_allow', 'changed') WHERE seq = 3;");
    for dry_run in [true, false] {
        let e = enable_tenancy(&path, &ask(dry_run)).unwrap_err();
        let detail = e.to_string();
        assert_eq!(refused(e), REFUSED_CHAIN_BROKEN);
        assert!(detail.contains("first bad seq 3"), "{detail}");
    }
    assert_eq!(meta_of(&path, TENANCY_MARKER_KEY), None);
}

/// The chain is walked in pages: a log longer than one page verifies, and a change on the
/// second page is found.
#[test]
fn the_command_walks_a_long_chain_in_pages() {
    let (_dir, path) = store(1_203);
    enable_tenancy(&path, &ask(true)).unwrap();
    raw(
        &path,
        "UPDATE audit SET prev_hash = entry_hash WHERE seq = 1100;",
    );
    let e = enable_tenancy(&path, &ask(true)).unwrap_err();
    assert!(e.to_string().contains("first bad seq 1100"), "{e}");
}

#[test]
fn the_command_refuses_what_is_not_a_store() {
    let dir = tempfile::tempdir().unwrap();
    let e = enable_tenancy(&dir.path().join("missing.db"), &ask(true)).unwrap_err();
    assert_eq!(e.exit_code(), 1);
    let e = enable_tenancy(dir.path(), &ask(true)).unwrap_err();
    assert_eq!(e.exit_code(), 1);
    let (_d, path) = store(0);
    let bad = EnableCommand {
        operator: "Not Allowed".into(),
        ..ask(false)
    };
    let e = enable_tenancy(&path, &bad).unwrap_err();
    assert_eq!(refused(e), "operator_invalid");
    assert_eq!(meta_of(&path, TENANCY_MARKER_KEY), None);
}

/// An empty log (no record yet) is enabled as any other.
#[test]
fn the_command_marks_an_empty_store() {
    let (_dir, path) = store(0);
    assert!(matches!(
        enable_tenancy(&path, &ask(false)).unwrap(),
        EnableReport::Marked(_)
    ));
}

/// The step on SQLite with a commit whose outcome is not known: refused with its own code,
/// and the next run reads the chains again. A record that went in is not written twice; one
/// that did not is written then.
#[test]
fn the_step_reads_back_an_append_whose_outcome_is_not_known() {
    use crate::chains::AuditChainsIn as _;
    use crate::enable::{complete_enable, EnablePoint, TENANCY_ENABLE_UNKNOWN};
    use crate::sqlite::CommitFault;
    for (fault, lands) in [
        (CommitFault::ErrorAfterCommit, true),
        (CommitFault::AutoRolledBack, false),
    ] {
        let log = SqliteAudit::open_in_memory().unwrap();
        for i in 0..3 {
            log.append(record(i)).unwrap();
        }
        let marker = TenancyMarker::new("ops", ask(false).at).unwrap();
        log.enable_mark(&marker).unwrap();
        let key = crate::sqlite::tests::issuer();
        let platform = attenuo_core::TenantId::platform();
        log.chain_set_signer(&platform, Some(key.detached_signer()))
            .unwrap();
        let kid = key.key_id();
        let now = ask(false).at;
        let mut arm = |p: EnablePoint| -> Result<(), AuditError> {
            if p == EnablePoint::AfterPlatform {
                log.fail_next_commit(fault, false);
            }
            Ok(())
        };
        match complete_enable(&log, &kid, now, false, &mut arm).unwrap_err() {
            AuditError::Tenancy { code, .. } => assert_eq!(code, TENANCY_ENABLE_UNKNOWN),
            e => panic!("{e}"),
        }
        let state = log.tenancy_state().unwrap();
        assert_eq!(state.as_str(), if lands { "enabled" } else { "pending" });
        let mut none = |_: EnablePoint| -> Result<(), AuditError> { Ok(()) };
        let out = complete_enable(&log, &kid, now, false, &mut none).unwrap();
        assert_eq!(out.wrote_default, !lands);
        assert!(!out.wrote_platform);
        assert_eq!(log.tenancy_state().unwrap().as_str(), "enabled");
        assert_eq!(
            log.head().unwrap().unwrap().seq,
            4,
            "the record is in the log once"
        );
    }
}

/// The file's own text in a store error (a trigger's message) reaches the command's answer
/// escaped, and nothing is marked.
#[test]
fn a_store_errors_text_is_shown_escaped() {
    let (_dir, path) = store(3);
    raw(
        &path,
        "CREATE TRIGGER planted BEFORE INSERT ON audit_meta WHEN NEW.key = 'tenancy' BEGIN \
         SELECT RAISE(ABORT, 'gone\u{1b}[2J \u{202e}wrong\u{2028}way'); END;",
    );
    let e = enable_tenancy(&path, &ask(false)).unwrap_err();
    assert!(matches!(e, EnableCommandError::Failed(_)), "{e:?}");
    assert!(
        e.to_string()
            .contains("gone\\u{1b}[2J \\u{202e}wrong\\u{2028}way"),
        "{e}"
    );
    assert_eq!(meta_of(&path, "tenancy"), None);
}

/// A file on a network filesystem is refused before its lock is taken, on a dry run too; one
/// whose filesystem cannot be told, or is local, is not.
#[test]
fn a_file_on_a_network_filesystem_is_refused() {
    use crate::sqlite::filesystem::Filesystem;
    let (_dir, path) = store(2);
    let before = bytes(&path);
    for dry_run in [true, false] {
        let e = enable_probed(&path, Some(Filesystem::Network("nfs")), &ask(dry_run)).unwrap_err();
        assert!(e.to_string().contains("nfs"), "{e}");
        assert_eq!(refused(e), "network_filesystem");
    }
    assert_eq!(bytes(&path), before);
    assert_eq!(
        enable_probed(&path, None, &ask(true)).unwrap(),
        EnableReport::DryRun
    );
}

/// A commit that fails is not confirmed: the command run again says what the file holds, and
/// marks it when the marker is not there.
#[test]
fn a_commit_that_fails_is_not_confirmed() {
    let (_dir, path) = store(2);
    // A deferred foreign key is checked at the commit, after every statement passed.
    raw(
        &path,
        "CREATE TABLE parent (id INTEGER PRIMARY KEY); \
         CREATE TABLE child (id INTEGER REFERENCES parent (id) DEFERRABLE INITIALLY DEFERRED); \
         CREATE TRIGGER fail_commit AFTER INSERT ON audit_meta \
         BEGIN INSERT INTO child (id) VALUES (1); END",
    );
    let e = enable_tenancy(&path, &ask(false)).unwrap_err();
    assert_eq!(e.exit_code(), 4, "{e}");
    assert_eq!(meta_of(&path, TENANCY_MARKER_KEY), None);
    raw(&path, "DROP TRIGGER fail_commit");
    assert!(matches!(
        enable_tenancy(&path, &ask(false)).unwrap(),
        EnableReport::Marked(_)
    ));
}
