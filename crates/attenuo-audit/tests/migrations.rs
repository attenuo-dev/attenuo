//! Versioned schema migrations (audit finding C-7): new files, files from before schema versions
//! in the shapes earlier builds wrote (adoption), files from a newer build (refused), and the
//! audit log and the lease store opening one file or two.
//!
//! The pre-versioning shapes are built by hand from the `CREATE TABLE` statements of the commits
//! that introduced them (named on each fixture); entries and approvals are written by the current
//! code into a scratch file and copied row for row into the old tables, so the rows are real.

mod common;
mod logs;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Barrier};

use attenuo_audit::key_history::KEY_HISTORY_SCHEMA;
use attenuo_audit::{
    Approval, ApprovalState, ApprovalStore, AuditChainsIn, AuditError, AuditExportCursors,
    AuditLog, AuditRetention, AuditSink, CheckpointKeys, LeaseCnf, LeaseRegistry, NewNotice,
    NoticeOutbox, ReplayOutcome, ReplayStore, RunState, SqliteAudit, SqliteLeaseStore,
    ENTRY_HASH_VERSION, SCHEMA_VERSION,
};
use attenuo_core::LeaseId;
use attenuo_token::{Confirmation, Issuer, IssuerConfig};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::{chain, record, t0};
use rusqlite::types::ValueRef;
use rusqlite::Connection;
use serde_json::json;
use time::Duration;

const SESSION: &str = "5e55101100000000000000000000000000000000000000000000000000000001";

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

fn keys(issuer: &Issuer) -> CheckpointKeys {
    let keys: Vec<serde_json::Value> = issuer
        .trusted_public_keys()
        .into_iter()
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD.decode(b64).unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                   "kid": kid, "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
        })
        .collect();
    CheckpointKeys::from_jwks(&json!({ "keys": keys })).unwrap()
}

fn user_version(path: &Path) -> i64 {
    Connection::open(path)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

fn set_user_version(path: &Path, v: i64) {
    Connection::open(path)
        .unwrap()
        .pragma_update(None, "user_version", v)
        .unwrap();
}

/// Every table and index name in the file.
fn objects(path: &Path) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT type || ' ' || name FROM sqlite_master \
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        )
        .unwrap();
    let rows = stmt.query_map([], |r| r.get(0)).unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

/// The full `sqlite_master` (type, name, SQL), for "nothing changed" checks.
fn master(path: &Path) -> Vec<(String, String, Option<String>)> {
    let conn = Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")
        .unwrap();
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

fn value_text(v: ValueRef<'_>) -> String {
    match v {
        ValueRef::Null => "NULL".into(),
        ValueRef::Integer(i) => format!("i:{i}"),
        ValueRef::Real(f) => format!("r:{f}"),
        ValueRef::Text(t) => format!("t:{}", hex::encode(t)),
        ValueRef::Blob(b) => format!("b:{}", hex::encode(b)),
    }
}

/// What migration 18 adds to the schema, as [`objects`] names it: the table of the names of
/// tenants, its three guards and the three guards of `audit_meta`'s markers.
const MIGRATION_18_OBJECTS: &[&str] = &[
    "table tenant_names",
    "trigger audit_format_gate",
    "trigger audit_meta_markers_delete",
    "trigger audit_meta_markers_insert",
    "trigger audit_meta_markers_update",
    "trigger audit_meta_rowid_insert",
    "trigger audit_meta_rowid_positive",
    "trigger audit_meta_rowid_update",
    "trigger chain_meta_once",
    "trigger tenant_audit_anchors_prune_once",
    "trigger tenant_audit_entry_hash_once",
    "trigger tenant_audit_format_gate",
    "trigger tenant_checkpoints_once",
    "trigger tenant_names_insert",
    "trigger tenant_names_no_delete",
    "trigger tenant_names_no_rename",
];

/// What migration 21 adds to the schema, as [`objects`] names it: the tables of the
/// customer-held keys, the six guards of the sealing time and the forget marker, and the two
/// guards of a sealed audit row.
const MIGRATION_21_OBJECTS: &[&str] = &[
    "trigger audit_sealed_form",
    "trigger tenant_audit_sealed_form",
    "table encryption_forget",
    "table encryption_keys",
    "table encryption_state",
    "trigger encryption_forget_no_delete",
    "trigger encryption_forget_once",
    "trigger encryption_forget_update",
    "trigger encryption_state_no_delete",
    "trigger encryption_state_once",
    "trigger encryption_state_update",
];

/// What migration 22 adds to the schema, as [`objects`] names it: the tables of the accounts
/// and groups of console operators with their indexes, and the index of the sessions by account.
const MIGRATION_22_OBJECTS: &[&str] = &[
    "index console_accounts_external_idx",
    "index console_accounts_name_idx",
    "index console_group_members_account_idx",
    "index console_groups_external_idx",
    "index console_groups_name_idx",
    "index console_sessions_account_idx",
    "table console_accounts",
    "table console_group_members",
    "table console_groups",
    "table console_scim_state",
];

/// What migration 24 adds to the schema, as [`objects`] names it: one index.
const MIGRATION_24_OBJECTS: &[&str] = &["index tenant_audit_admin_idx"];

/// The tables migration 22 adds.
const ACCOUNT_TABLES: [&str; 4] = [
    "console_accounts",
    "console_group_members",
    "console_groups",
    "console_scim_state",
];

/// What the migration of the delegated token keys adds to the schema, as [`objects`] names it.
const DELEGATED_KEYS_OBJECTS: &[&str] = &[
    "index delegated_keys_in_force_idx",
    "table delegated_keys",
    "trigger delegated_keys_no_delete",
    "trigger delegated_keys_once",
    "trigger delegated_keys_update",
];

/// What the migration of the notes of deliveries adds to the schema, as [`objects`] names it.
const SINK_NOTES_OBJECTS: &[&str] = &["table sink_notes"];

/// What the migration of the key history adds to the schema, as [`objects`] names it.
const KEY_HISTORY_OBJECTS: &[&str] = &[
    "table key_history",
    "trigger key_history_next",
    "trigger key_history_no_delete",
    "trigger key_history_no_update",
];

/// What the migration of the connections of users adds to the schema, as [`objects`] names it.
const USER_CONNECTIONS_OBJECTS: &[&str] = &[
    "index user_connections_provider_idx",
    "table user_connections",
    "trigger user_connections_insert",
    "trigger user_connections_update",
];

/// The number of tables that migration 21 (`encryption_keys`, `encryption_state`,
/// `encryption_forget`), migration 22 ([`ACCOUNT_TABLES`]), the one after it
/// (`delegated_keys`), that of the notes of deliveries (`sink_notes`), that of the key history
/// (`key_history`) and that of the connections of users (`user_connections`) add, new and empty in
/// every migrated file. The step of the sign-ins without a
/// row changes the number of tables by none: `console_logins` goes and `console_used_sign_ins`
/// comes.
const TABLES_SINCE_21: usize = 3 + ACCOUNT_TABLES.len() + 4;

/// What the step of the sign-ins without a row adds to the schema, as [`objects`] names it.
const SIGN_INS_OBJECTS: &[&str] = &[
    "index console_used_sign_ins_until_idx",
    "table console_used_sign_ins",
];

/// What that step takes away.
const SIGN_INS_GONE: &[&str] = &[
    "index console_logins_client_idx",
    "index console_logins_expiry_idx",
    "table console_logins",
];

/// Whether every object of `before` is in `after`, but those of [`SIGN_INS_GONE`], which are not.
fn objects_kept(before: &[String], after: &[String]) -> bool {
    before
        .iter()
        .all(|o| after.contains(o) != SIGN_INS_GONE.contains(&o.as_str()))
}

/// What migrations 18, 21, 22 and those after them add, sorted as [`objects`] sorts them.
fn objects_since_18() -> Vec<&'static str> {
    let mut all: Vec<&str> = MIGRATION_18_OBJECTS
        .iter()
        .chain(MIGRATION_21_OBJECTS)
        .chain(MIGRATION_22_OBJECTS)
        .chain(DELEGATED_KEYS_OBJECTS)
        .chain(MIGRATION_24_OBJECTS)
        .chain(SINK_NOTES_OBJECTS)
        .chain(SIGN_INS_OBJECTS)
        .chain(KEY_HISTORY_OBJECTS)
        .chain(USER_CONNECTIONS_OBJECTS)
        .copied()
        .collect();
    all.sort_unstable();
    all
}

/// The row migration 18 adds to `audit_meta`, as [`dump`] reads it: `min_reader_version` = 1.
const READER_VERSION_ROW: &str = "t:6d696e5f7265616465725f76657273696f6e|t:31";

/// The row migration 21 adds to `audit_meta`, as [`dump`] reads it: `entry_hash_sealed` =
/// `attenuo-audit-entry-v3`.
const SEALED_HASH_ROW: &str = "t:656e7472795f686173685f7365616c6564|\
                               t:617474656e756f2d61756469742d656e7472792d7633";

/// Every row of every table, value for value (text and blobs as hex, so byte for byte), keyed
/// by table and limited to the columns each table has now. Rows are sorted, so `WITHOUT ROWID`
/// tables compare too.
///
/// The one row migration 18 adds, `min_reader_version` = 1 in `audit_meta`, is left out, so
/// the tests of the older migrations compare `audit_meta` as they did; any other value of that
/// key is kept, and so seen. The tests of migration 18 read it themselves. The same holds for
/// the row of migration 21, `entry_hash_sealed`, read by the tests of migration 21.
fn dump(path: &Path) -> BTreeMap<String, (Vec<String>, Vec<String>)> {
    let conn = Connection::open(path).unwrap();
    let tables: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' \
                 AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    };
    let mut out = BTreeMap::new();
    for t in tables {
        let cols: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT name FROM pragma_table_info(?1)")
                .unwrap();
            let rows = stmt.query_map([&t], |r| r.get(0)).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        };
        let mut stmt = conn.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let n = cols.len();
        let mut rows: Vec<String> = stmt
            .query_map([], |r| {
                let mut vals = Vec::with_capacity(n);
                for i in 0..n {
                    vals.push(value_text(r.get_ref(i)?));
                }
                Ok(vals.join("|"))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        if t == "audit_meta" {
            rows.retain(|r| r != READER_VERSION_ROW && r != SEALED_HASH_ROW);
        }
        rows.sort();
        out.insert(t, (cols, rows));
    }
    out
}

/// Columns a migration adds with a value in every existing row, as `(table, column)`:
/// `approvals.position` (migration 2) is each row's rowid, which
/// `a_version_1_file_keeps_its_approvals_in_order` checks value for value;
/// `chain_meta.base_seq` (migration 19) is 0 in every row a chain started natively;
/// `console_scim_state.cancel_counter` (the step of the sign-ins without a row) is 0;
/// `run_labels.left_out` is 1, and `approvals.index_incomplete` and `approvals.args_left_out`
/// are 0 (the step that says what a span index lacks).
const FILLED_COLUMNS: &[(&str, &str)] = &[
    ("approvals", "position"),
    ("chain_meta", "base_seq"),
    ("console_scim_state", "cancel_counter"),
    ("run_labels", "left_out"),
    ("approvals", "index_incomplete"),
    ("approvals", "args_left_out"),
];

/// The `tenant` column migration 11 adds, as [`dump`] reads it in an old row: the text
/// `default`, from the column's default, on every lease-store table.
const DEFAULT_TENANT_TEXT: &str = "t:64656661756c74";

/// Every row of `before` is still in `after`, value for value: every table of `before` is
/// still there, its columns first and in order, any added column NULL in the old rows (set,
/// for the columns of [`FILLED_COLUMNS`]). Rows written after the open may be added. The one
/// table that goes is `console_logins` (ADR-0050).
fn assert_rows_kept(
    before: &BTreeMap<String, (Vec<String>, Vec<String>)>,
    after: &BTreeMap<String, (Vec<String>, Vec<String>)>,
) {
    for (table, (cols, rows)) in before {
        if table == "console_logins" {
            assert!(!after.contains_key(table), "sign-ins have no rows any more");
            continue;
        }
        let (now_cols, now_rows) = after
            .get(table)
            .unwrap_or_else(|| panic!("table {table} is gone"));
        assert_eq!(&now_cols[..cols.len()], &cols[..], "columns of {table}");
        let filled = |c: &str| FILLED_COLUMNS.contains(&(table.as_str(), c));
        let mut now: Vec<(String, bool)> = now_rows
            .iter()
            .map(|r| {
                let vals: Vec<&str> = r.split('|').collect();
                let added_ok =
                    vals[cols.len()..]
                        .iter()
                        .zip(&now_cols[cols.len()..])
                        .all(|(v, c)| {
                            if c == "tenant" {
                                // Migration 11: every old row is the default tenant's.
                                *v == DEFAULT_TENANT_TEXT
                            } else {
                                (*v == "NULL") != filled(c)
                            }
                        });
                (vals[..cols.len()].join("|"), added_ok)
            })
            .collect();
        for row in rows {
            let at = now
                .iter()
                .position(|(r, _)| r == row)
                .unwrap_or_else(|| panic!("a row of {table} changed or is gone: {row}"));
            assert!(
                now[at].1,
                "an added column of {table} is set (or a filled one unset) on an old row"
            );
            now.swap_remove(at);
        }
    }
}

/// `after` (a table's dump once migrated) limited to the columns `before` had, for "no row
/// added, changed or removed" checks on a table a later migration gave a column to.
/// [`assert_rows_kept`] checks that the added columns are NULL in the old rows.
fn kept_columns(
    after: &(Vec<String>, Vec<String>),
    before: &(Vec<String>, Vec<String>),
) -> (Vec<String>, Vec<String>) {
    let n = before.0.len();
    let mut rows: Vec<String> = after
        .1
        .iter()
        .map(|r| r.split('|').take(n).collect::<Vec<_>>().join("|"))
        .collect();
    rows.sort();
    (after.0[..n].to_vec(), rows)
}

/// The audit log's head as stored: `(seq, entry_hash)`.
fn head(path: &Path) -> (i64, String) {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

/// Every table and index of the current schema version, as a new file has them.
fn current_objects() -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v1.db");
    drop(SqliteAudit::open(&path).unwrap());
    objects(&path)
}

/// A log of `n` entries with signed checkpoints every 7, written by the current code.
fn write_log(path: &Path, issuer: &Issuer, n: usize) {
    let log = SqliteAudit::open(path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 7);
    for i in 0..n {
        log.append(record(i)).unwrap();
    }
}

fn approval(n: u32) -> Approval {
    Approval {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        chain_id: id("l1"),
        lease: id("l2"),
        call_hash: "h1".into(),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: "d-gated".into(),
        chain: chain("alice", ("l1", "l2")),
        created_at: t0(),
        expires_at: t0() + Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

/// Leases `l1` -> `l2` with a binding, a subject, a session, an approval and an outbox notice,
/// written by the current code.
fn write_leases(store: &SqliteLeaseStore) {
    let exp = t0() + Duration::hours(1);
    store.register(&id("l1"), None, exp).unwrap();
    store.register(&id("l2"), Some(&id("l1")), exp).unwrap();
    store.bind(&id("l1"), "chain-digest-1").unwrap();
    store.record_subject(&id("l1"), "alice").unwrap();
    store
        .record_session(SESSION, "github", &id("l1"), t0())
        .unwrap();
    store.create_approval(&approval(1)).unwrap();
    store
        .outbox_insert(
            NewNotice {
                event_id: "evt-1",
                kind: "approval.pending",
                approval_id: &approval(1).id,
                body: b"{\"n\":1}",
            },
            t0(),
        )
        .unwrap();
}

// --- new files and the two stores -------------------------------------------------------------

/// A new file is created at the current version by whichever store opens it first; the other
/// store, and every later open, finds it current and migrates nothing.
#[test]
fn a_new_file_is_migrated_once_by_the_first_store_to_open_it() {
    for audit_first in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("attenuo.sqlite");
        let (first, second) = if audit_first {
            let a = SqliteAudit::open(&path).unwrap();
            let l = SqliteLeaseStore::open(&path).unwrap();
            (a.schema(), l.schema())
        } else {
            let l = SqliteLeaseStore::open(&path).unwrap();
            let a = SqliteAudit::open(&path).unwrap();
            a.append(record(0)).unwrap();
            (l.schema(), a.schema())
        };
        assert_eq!(first.version, SCHEMA_VERSION);
        assert_eq!(first.migrated_from, Some(0), "audit_first={audit_first}");
        assert_eq!(second.version, SCHEMA_VERSION);
        assert_eq!(second.migrated_from, None, "audit_first={audit_first}");
        assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
        assert_eq!(objects(&path), current_objects());
        let again = SqliteAudit::open(&path).unwrap();
        assert_eq!(again.schema().migrated_from, None);
        assert!(again.verify_chain().unwrap().ok);
    }
}

/// The two stores on two files: each file is migrated once, by its own store, and each holds
/// the whole schema.
#[test]
fn separate_files_are_each_migrated_once() {
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.sqlite");
    let lease_path = dir.path().join("leases.sqlite");
    {
        let a = SqliteAudit::open(&audit_path).unwrap();
        let l = SqliteLeaseStore::open(&lease_path).unwrap();
        assert_eq!(a.schema().migrated_from, Some(0));
        assert_eq!(l.schema().migrated_from, Some(0));
        a.append(record(0)).unwrap();
        write_leases(&l);
    }
    for p in [&audit_path, &lease_path] {
        assert_eq!(user_version(p), i64::from(SCHEMA_VERSION));
        assert_eq!(objects(p), current_objects());
    }
    let a = SqliteAudit::open(&audit_path).unwrap();
    let l = SqliteLeaseStore::open(&lease_path).unwrap();
    assert_eq!(a.schema().migrated_from, None);
    assert_eq!(l.schema().migrated_from, None);
    assert_eq!(a.len().unwrap(), 1);
    assert_eq!(l.subject(&id("l1")).unwrap().as_deref(), Some("alice"));
}

/// Both stores opening one new file at the same moment, from two threads: neither deadlocks
/// or fails, and exactly one of them migrates it.
#[test]
fn concurrent_opens_of_one_new_file_migrate_it_exactly_once() {
    for round in 0..20 {
        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().join("attenuo.sqlite"));
        let start = Arc::new(Barrier::new(2));
        let audit = {
            let (path, start) = (Arc::clone(&path), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                SqliteAudit::open(path.as_path()).map(|s| s.schema())
            })
        };
        let leases = {
            let (path, start) = (Arc::clone(&path), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                SqliteLeaseStore::open(path.as_path()).map(|s| s.schema())
            })
        };
        let a = audit.join().unwrap().unwrap();
        let l = leases.join().unwrap().unwrap();
        let migrated = [a, l].iter().filter(|s| s.migrated_from.is_some()).count();
        assert_eq!(migrated, 1, "round {round}: {a:?} {l:?}");
        assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    }
}

/// An in-memory store is migrated like a file.
#[test]
fn in_memory_stores_are_at_the_current_version() {
    let a = SqliteAudit::open_in_memory().unwrap();
    assert_eq!(a.schema().version, SCHEMA_VERSION);
    assert_eq!(a.schema().migrated_from, Some(0));
    let l = SqliteLeaseStore::open_in_memory().unwrap();
    assert_eq!(l.schema().migrated_from, Some(0));
}

// --- a newer file ---------------------------------------------------------------------------

/// A file a newer build wrote is refused by both stores, naming both versions, and left
/// exactly as it was.
#[test]
fn a_file_from_a_newer_build_is_refused_and_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.sqlite");
    write_log(&path, &issuer(), 3);
    let newer = i64::from(SCHEMA_VERSION) + 1;
    set_user_version(&path, newer);
    let (rows, schema) = (dump(&path), master(&path));

    let audit_err = SqliteAudit::open(&path).unwrap_err();
    let lease_err = SqliteLeaseStore::open(&path).unwrap_err();
    for err in [audit_err, lease_err] {
        let text = err.to_string();
        assert!(text.contains(&format!("schema version {newer}")), "{text}");
        assert!(text.contains(&format!("up to {SCHEMA_VERSION}")), "{text}");
        assert!(text.contains("no downgrade"), "{text}");
        match err {
            AuditError::SchemaTooNew { found, supported } => {
                assert_eq!(i64::from(found), newer);
                assert_eq!(supported, SCHEMA_VERSION);
            }
            other => panic!("expected SchemaTooNew, got {other:?}"),
        }
    }
    assert_eq!(user_version(&path), newer);
    assert_eq!(dump(&path), rows);
    assert_eq!(master(&path), schema);

    // A newer file with no tables at all is refused too, and nothing is created in it.
    let empty = dir.path().join("empty.sqlite");
    set_user_version(&empty, newer);
    match SqliteLeaseStore::open(&empty) {
        Err(AuditError::SchemaTooNew { found, .. }) => assert_eq!(i64::from(found), newer),
        other => panic!("expected SchemaTooNew, got {other:?}"),
    }
    assert!(objects(&empty).is_empty());
}

// --- adoption: files from before schema versions ---------------------------------------------

/// A file written by the code before schema versions (the same tables as version 1, and
/// `user_version` 0) is adopted, and then migrated to the current version: no table is
/// created and no row changes, except that `approvals` gains `position` from each row's
/// rowid (migration 2); the hash chain reads the same byte for byte, the head is the same,
/// and the signed checkpoints still verify.
#[test]
fn a_file_from_the_pre_versioning_code_is_adopted_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.sqlite");
    let path = dir.path().join("attenuo.sqlite");
    let issuer = issuer();
    write_log(&source, &issuer, 25);
    write_leases(&SqliteLeaseStore::open(&source).unwrap());
    // The pre-versioning code wrote exactly version 1's tables, and never set user_version.
    version_1_copy(&source, &path);
    set_user_version(&path, 0);
    let (rows, before_head) = (dump(&path), head(&path));
    let approvals_before = approval_rowids(&path, "rowid");
    assert_eq!(before_head.0, 25);
    assert_eq!(rows["checkpoints"].1.len(), 3);

    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, Some(0));
    let leases = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(leases.schema().migrated_from, None);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");
    assert_eq!(report.checkpoints, 3);
    assert!(report.bad_checkpoints.is_empty());
    let h = log.head().unwrap().unwrap();
    assert_eq!((h.seq as i64, h.entry_hash), before_head.clone());
    assert_eq!(
        leases.approval(&approval(1).id).unwrap().unwrap(),
        approval(1)
    );
    drop((log, leases));

    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    for (table, content) in &rows {
        if table != "approvals" {
            assert_eq!(
                &kept_columns(&after[table], content),
                content,
                "adoption must not change a row of {table}"
            );
        }
    }
    assert_eq!(approval_rowids(&path, "position"), approvals_before);
    assert_eq!(
        master(&path),
        master(&source),
        "the schema is the current one"
    );
    assert_eq!(head(&path), before_head);
}

/// The `approvals` table as schema version 1 has it (`schema.rs`, migration 1), with its
/// index.
const V1_APPROVALS: &str = "
CREATE TABLE approvals (
    id               TEXT PRIMARY KEY,
    chain_id         TEXT NOT NULL,
    lease            TEXT NOT NULL,
    call_hash        TEXT NOT NULL,
    server           TEXT NOT NULL,
    tool             TEXT NOT NULL,
    arguments        TEXT NOT NULL,
    labels           TEXT NOT NULL,
    decision_id      TEXT NOT NULL,
    chain            TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    expires_at       TEXT NOT NULL,
    state            TEXT NOT NULL,
    approver_subject TEXT NULL,
    approver_method  TEXT NULL,
    decided_at       TEXT NULL,
    consumed_by      TEXT NULL,
    jkt              TEXT NULL,
    untrusted_args   TEXT NULL
);
CREATE INDEX approvals_call_idx ON approvals(chain_id, call_hash, state);
";

/// The columns `approvals` has in both versions.
const APPROVAL_COLUMNS: &str = "id, chain_id, lease, call_hash, server, tool, arguments, labels, \
     decision_id, chain, created_at, expires_at, state, approver_subject, approver_method, \
     decided_at, consumed_by, jkt, untrusted_args";

/// Write `path` as a file at schema version 1 with the content of the current-version file
/// `source`: every table and index as `source` has it (from its own `CREATE` statements),
/// except `approvals`, which has version 1's shape and gets each approval's position as its
/// rowid, `used_credentials` (version 3), `audit_anchors` (version 5), `lease_resources`
/// (version 7), `lease_cnf` (version 8), `audit_export_cursors` (version 9) and
/// `run_span_counts` with its trigger (version 10) and `user_connections`, which are left out,
/// and `lease_subjects`, without the `issuer` of version 4; every row of every other table;
/// and `user_version` 1. No
/// `sqlite_sequence`, as in a real version 1 file.
fn version_1_copy(source: &Path, path: &Path) {
    let conn = Connection::open(path).unwrap();
    let statements: Vec<String> = {
        let src = Connection::open(source).unwrap();
        let mut stmt = src
            .prepare(
                "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL \
                 AND name NOT LIKE 'sqlite_%' \
                 AND type != 'trigger' \
                 AND tbl_name NOT IN ('approvals', 'used_credentials', 'audit_anchors', 'lease_resources', 'lease_cnf', 'audit_export_cursors', 'run_span_counts', 'tenant_names', 'user_connections') \
                 ORDER BY type DESC, name",
            )
            .unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    };
    for sql in statements {
        conn.execute_batch(&sql).unwrap();
    }
    without_subject_issuer(&conn);
    conn.execute_batch(V1_APPROVALS).unwrap();
    let tables: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' \
                 AND name NOT LIKE 'sqlite_%' \
                 AND name NOT IN ('approvals', 'used_credentials', 'audit_anchors', 'lease_resources', 'lease_cnf', 'audit_export_cursors', 'run_span_counts', 'tenant_names', 'user_connections')",
            )
            .unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    };
    for t in tables {
        copy_rows(&conn, source, &t);
    }
    conn.execute(
        "ATTACH DATABASE ?1 AS cur",
        [source.to_string_lossy().as_ref()],
    )
    .unwrap();
    conn.execute_batch(&format!(
        "INSERT INTO main.approvals (rowid, {APPROVAL_COLUMNS}) \
         SELECT position, {APPROVAL_COLUMNS} FROM cur.approvals; DETACH DATABASE cur;"
    ))
    .unwrap();
    conn.pragma_update(None, "user_version", 1).unwrap();
    assert!(
        !master(path)
            .iter()
            .any(|(_, name, _)| name == "sqlite_sequence"),
        "a version 1 file has no AUTOINCREMENT table"
    );
}

/// Take the lease-store tables back to their shape before migration 11: no `tenant` column,
/// and `lease_sessions` keyed by `(session, server)`. Does nothing on a file without it.
fn without_tenant(conn: &Connection) {
    attenuo_audit::sqlite::undo_tenant_column(conn).unwrap();
}

/// Take `lease_subjects` back to its shape before migration 4: no `issuer` column (and the
/// tables before migration 11, [`without_tenant`]).
fn without_subject_issuer(conn: &Connection) {
    without_tenant(conn);
    conn.execute_batch("ALTER TABLE lease_subjects DROP COLUMN issuer;")
        .unwrap();
}

/// Take `approvals` back to its shape before migration 6: no `x5t_s256` column (and the
/// tables before migration 11, [`without_tenant`]).
fn without_approval_certificate(conn: &Connection) {
    without_tenant(conn);
    conn.execute_batch("ALTER TABLE approvals DROP COLUMN x5t_s256;")
        .unwrap();
}

/// `(position, id)` of every approval in the file, in table order, with the position read
/// from `column` (`rowid` in a version 1 file, `position` after migration 2).
fn approval_rowids(path: &Path, column: &str) -> Vec<(i64, String)> {
    let conn = Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {column}, id FROM approvals ORDER BY {column}"
        ))
        .unwrap();
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

/// Migration 2 on a version 1 file with approvals that have gaps in their rowids (removed
/// rows): each approval keeps its rowid as its position and every value, the table keeps its
/// index and the uniqueness of `id`, every other table is untouched, and from then on a
/// position is never given again, even after the newest approval is removed.
#[test]
fn a_version_1_file_keeps_its_approvals_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.sqlite");
    let path = dir.path().join("v1.sqlite");
    {
        let store = SqliteLeaseStore::open(&source).unwrap();
        write_leases(&store);
        for n in 2..=6 {
            let mut a = approval(n);
            a.call_hash = format!("h{n}");
            let (a, _) = store.create_approval(&a).unwrap();
            store
                .decide_approval(
                    &a.id,
                    n % 2 == 0,
                    &attenuo_audit::Approver {
                        subject: "alice".into(),
                        method: attenuo_audit::ApprovalMethod::IdToken,
                    },
                    t0(),
                )
                .unwrap();
        }
        // Gaps: one in the middle, and the newest.
        store.remove_approval(&approval(3).id).unwrap();
        store.remove_approval(&approval(6).id).unwrap();
    }
    version_1_copy(&source, &path);
    let before = approval_rowids(&path, "rowid");
    assert_eq!(
        before.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
        [1, 2, 4, 5]
    );
    let rows = dump(&path);

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().version, SCHEMA_VERSION);
    assert_eq!(store.schema().migrated_from, Some(1));
    // In store order, newest first, with the old rowids as positions and every field kept.
    let listed = store.approvals(None, None, None, 10).unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|(p, a)| (*p as i64, a.id.clone()))
            .collect::<Vec<_>>(),
        before.iter().rev().cloned().collect::<Vec<_>>()
    );
    let old = SqliteLeaseStore::open(&source).unwrap();
    for (_, a) in &listed {
        assert_eq!(Some(a), old.approval(&a.id).unwrap().as_ref());
    }
    drop(old);

    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    for (table, content) in &rows {
        if table != "approvals" {
            assert_eq!(
                &kept_columns(&after[table], content),
                content,
                "{table} is untouched"
            );
        }
    }
    assert_eq!(approval_rowids(&path, "position"), before);
    assert_eq!(
        master(&path),
        master(&source),
        "the schema is the current one"
    );
    assert_eq!(objects(&path), current_objects());
    {
        let conn = Connection::open(&path).unwrap();
        // `id` is still unique, and the call index is there.
        let dup = conn.execute(
            &format!(
                "INSERT INTO approvals ({APPROVAL_COLUMNS}) \
                 SELECT {APPROVAL_COLUMNS} FROM approvals WHERE id = ?1"
            ),
            [&approval(1).id],
        );
        assert!(dup.is_err(), "a second row with the same id: {dup:?}");
        let indexes: Vec<(String, bool)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT name, \"unique\" FROM pragma_index_list('approvals') ORDER BY name",
                )
                .unwrap();
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        };
        assert_eq!(
            indexes,
            [
                ("approvals_call_idx".to_string(), false),
                ("approvals_tenant_pending_idx".to_string(), false),
                ("approvals_tenant_pending_offset_idx".to_string(), false),
                ("sqlite_autoindex_approvals_1".to_string(), true)
            ]
        );
    }

    // Above every kept position; and once given, never again, even when removed at once.
    let mut a = approval(7);
    a.call_hash = "h7".into();
    store.create_approval(&a).unwrap();
    let first = store.approvals(None, None, None, 1).unwrap()[0].0;
    assert_eq!(first, 6);
    store.remove_approval(&a.id).unwrap();
    let mut b = approval(8);
    b.call_hash = "h8".into();
    store.create_approval(&b).unwrap();
    let (second, got) = store.approvals(None, None, None, 1).unwrap().remove(0);
    assert_eq!((second, got.id), (7, b.id));
}

/// Migration 3 on a version 2 file with a log, checkpoints, leases, an approval and an outbox
/// notice: every row is kept, the file gains an empty `used_credentials` table and its expiry
/// index (the schema of a new file), and markers written after it survive a reopen.
#[test]
fn a_version_2_file_gains_the_replay_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v2.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 20);
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_leases(&store);
    }
    {
        // Version 2 is the current schema without migration 3's table and index, without
        // migration 4's column, without migration 5's table, without migration 6's column and
        // without the tables of migrations 7 and 8.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&(attenuo_audit::sqlite::undo_tenant_column_sql() +
            "DROP TABLE used_credentials; DROP TABLE audit_anchors; \
             DROP TABLE lease_resources; DROP TABLE lease_cnf; DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update; PRAGMA user_version = 2;"),
        )
        .unwrap();
        without_subject_issuer(&conn);
        without_approval_certificate(&conn);
    }
    assert!(!objects(&path)
        .iter()
        .any(|o| o.starts_with("used_credentials")));
    let rows = dump(&path);
    let head_before = head(&path);

    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().version, SCHEMA_VERSION);
    assert_eq!(log.schema().migrated_from, Some(2));
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().migrated_from, None);
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    assert_eq!(objects(&path), current_objects());

    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    for (table, content) in &rows {
        assert_eq!(
            &kept_columns(&after[table], content),
            content,
            "{table} is untouched"
        );
    }
    assert_eq!(after["used_credentials"].1, Vec::<String>::new());
    // Migration 4: every subject kept, with no issuer (none is guessed).
    assert_eq!(
        after["lease_subjects"],
        (
            vec![
                "id".into(),
                "subject".into(),
                "issuer".into(),
                "tenant".into()
            ],
            vec![format!(
                "t:{}|t:{}|NULL|{DEFAULT_TENANT_TEXT}",
                hex::encode("l1"),
                hex::encode("alice")
            )]
        )
    );
    assert_eq!(head(&path), head_before);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");

    assert_eq!(
        store
            .use_all_once(&[("iss\njti", 2_000)], 1_000, 10)
            .unwrap(),
        ReplayOutcome::Recorded
    );
    drop((log, store));
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(
        store
            .use_all_once(&[("iss\njti", 2_000)], 1_500, 10)
            .unwrap(),
        ReplayOutcome::Replayed,
        "the marker survives the reopen"
    );
}

/// Migration 4 on a version 3 file with a log, checkpoints, leases with subjects, an approval
/// and an outbox notice: `lease_subjects` gains a NULL `issuer` in every row and nothing else
/// changes (no issuer is filled in), the schema is that of a new file, a lease from before
/// keeps its subject and has no originating user (and cannot be given one later), and a lease
/// recorded after it has both, across a reopen.
#[test]
fn a_version_3_file_gains_the_subject_issuer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v3.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 20);
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_leases(&store);
        store.record_subject(&id("l2"), "alice").unwrap();
    }
    {
        // Version 3 is the current schema without migration 4's column, migration 5's
        // table, migration 6's column and the tables of migrations 7 and 8.
        let conn = Connection::open(&path).unwrap();
        without_subject_issuer(&conn);
        without_approval_certificate(&conn);
        conn.execute_batch(
            "DROP TABLE audit_anchors; DROP TABLE lease_resources; DROP TABLE lease_cnf; DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update;",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 3).unwrap();
    }
    let rows = dump(&path);
    assert_eq!(rows["lease_subjects"].0, ["id", "subject"]);
    let head_before = head(&path);

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().version, SCHEMA_VERSION);
    assert_eq!(store.schema().migrated_from, Some(3));
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, None);
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    assert_eq!(objects(&path), current_objects());
    {
        let fresh = dir.path().join("fresh.sqlite");
        drop(SqliteLeaseStore::open(&fresh).unwrap());
        let table = |p: &Path| {
            master(p)
                .into_iter()
                .find(|(_, name, _)| name == "lease_subjects")
                .unwrap()
        };
        assert_eq!(table(&path), table(&fresh), "the column of a new file");
    }

    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    for (table, content) in &rows {
        assert_eq!(
            &kept_columns(&after[table], content),
            content,
            "{table} is untouched"
        );
    }
    assert_eq!(
        after["lease_subjects"].0,
        ["id", "subject", "issuer", "tenant"]
    );
    let issuer_unset = format!("|NULL|{DEFAULT_TENANT_TEXT}");
    assert!(after["lease_subjects"]
        .1
        .iter()
        .all(|r| r.ends_with(&issuer_unset)));
    assert_eq!(head(&path), head_before);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");

    // The old leases keep their subject and have no originating user, now or later.
    assert_eq!(store.subject(&id("l1")).unwrap().as_deref(), Some("alice"));
    assert_eq!(store.originating_user(&id("l1")).unwrap(), None);
    // Registering one again after the upgrade is accepted and fills nothing in; another
    // subject is still a conflict.
    store
        .record_originating_user(&id("l1"), "https://idp.example", "alice")
        .unwrap();
    assert_eq!(store.originating_user(&id("l1")).unwrap(), None);
    assert!(matches!(
        store.record_originating_user(&id("l1"), "https://idp.example", "bob"),
        Err(AuditError::BindingConflict(_))
    ));
    // A lease issued after it has both.
    store
        .register(&id("l3"), Some(&id("l2")), t0() + Duration::hours(1))
        .unwrap();
    store
        .record_originating_user(&id("l3"), "https://idp.example", "alice")
        .unwrap();
    drop((log, store));
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().migrated_from, None);
    assert_eq!(
        store.originating_user(&id("l3")).unwrap(),
        Some(("https://idp.example".into(), "alice".into()))
    );
}

/// Migration 5 on a version 4 file with a log, checkpoints, leases, an approval and an outbox
/// notice: every row is kept, the chain and its checkpoints verify as before, the head is the
/// same, the file gains an empty `audit_anchors` table (the schema of a new file), and the log
/// still reads from seq 1 with no prune boundary.
#[test]
fn a_version_4_file_gains_the_anchor_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v4.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 30);
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_leases(&store);
    }
    {
        // Version 4 is the current schema without migration 5's table, migration 6's column
        // and the tables of migrations 7 and 8.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&(attenuo_audit::sqlite::undo_tenant_column_sql() +
            "DROP TABLE audit_anchors; DROP TABLE lease_resources; DROP TABLE lease_cnf; DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update; \
             PRAGMA user_version = 4;"),
        )
        .unwrap();
        without_approval_certificate(&conn);
    }
    assert!(!objects(&path).iter().any(|o| o == "audit_anchors"));
    let rows = dump(&path);
    assert_eq!(rows["checkpoints"].1.len(), 4);
    let head_before = head(&path);

    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().version, SCHEMA_VERSION);
    assert_eq!(log.schema().migrated_from, Some(4));
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().migrated_from, None);
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    assert_eq!(objects(&path), current_objects());

    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    for (table, content) in &rows {
        assert_eq!(
            &kept_columns(&after[table], content),
            content,
            "{table} is untouched"
        );
    }
    assert_eq!(after["audit_anchors"].1, Vec::<String>::new());
    assert_eq!(head(&path), head_before);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");
    assert_eq!((report.entries, report.checkpoints), (30, 4));
    assert_eq!(report.pruned_through, None);
    assert_eq!(report.anchors, 0);
    assert_eq!(log.pruned_through().unwrap(), None);
    assert_eq!(log.first_retained_seq().unwrap(), 1);
    assert!(log.anchors_before(u64::MAX, 10).unwrap().is_empty());
}

/// Migration 6 on a version 5 file with a pending and a granted approval: every row is kept,
/// `approvals` gains `x5t_s256` (the shape of a new file) as NULL on both, so neither is bound
/// to a certificate: the granted one is consumed by a retry that proves nothing, as before the
/// upgrade, and the pending one can still be decided. An approval asked for after the upgrade
/// with a certificate keeps it and is refused to a retry without it (ADR-0027).
#[test]
fn a_version_5_file_gains_the_approval_certificate() {
    use attenuo_audit::{ApprovalMethod, ApprovalTake, Approver, Holder};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v5.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 10);
    let operator = Approver {
        subject: "urn:attenuo:admin".into(),
        method: ApprovalMethod::AdminToken,
    };
    let mut granted = approval(2);
    granted.call_hash = "h2".into();
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_leases(&store);
        store.create_approval(&granted).unwrap();
        store
            .decide_approval(&granted.id, true, &operator, t0())
            .unwrap();
    }
    {
        // Version 5 is the current schema without migration 6's column and the tables of
        // migrations 7 and 8.
        let conn = Connection::open(&path).unwrap();
        without_approval_certificate(&conn);
        conn.execute_batch(
            "DROP TABLE lease_resources; DROP TABLE lease_cnf; DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update;",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 5).unwrap();
    }
    let rows = dump(&path);
    assert_eq!(rows["approvals"].1.len(), 2);
    assert!(!rows["approvals"].0.iter().any(|c| c == "x5t_s256"));
    let head_before = head(&path);

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().version, SCHEMA_VERSION);
    assert_eq!(store.schema().migrated_from, Some(5));
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, None);
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    assert_eq!(objects(&path), current_objects());
    {
        let fresh = dir.path().join("fresh.sqlite");
        drop(SqliteLeaseStore::open(&fresh).unwrap());
        let table = |p: &Path| {
            master(p)
                .into_iter()
                .find(|(_, name, _)| name == "approvals")
                .unwrap()
        };
        assert_eq!(table(&path), table(&fresh), "the column of a new file");
    }

    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    for (table, content) in &rows {
        assert_eq!(
            &kept_columns(&after[table], content),
            content,
            "{table} is untouched"
        );
    }
    let cols = &after["approvals"].0;
    assert_eq!(
        &cols[cols.len() - 4..],
        ["x5t_s256", "tenant", "index_incomplete", "args_left_out"]
    );
    let unbound = format!("|NULL|{DEFAULT_TENANT_TEXT}|i:0|i:0");
    assert!(after["approvals"].1.iter().all(|r| r.ends_with(&unbound)));
    assert_eq!(head(&path), head_before);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");

    // Both read back with no binding.
    let pending = store.approval(&approval(1).id).unwrap().unwrap();
    assert_eq!(pending, approval(1));
    assert_eq!(pending.x5t_s256, None);
    let now = t0() + Duration::seconds(5);
    // The granted one is consumed by a retry that proves a certificate, as by any retry
    // before the upgrade: an old row has no binding to check.
    let cert = Holder {
        jkt: None,
        x5t_s256: Some("cert-b"),
    };
    let used = store
        .take_approval(&id("l1"), &id("l2"), "h2", cert, "d1", now)
        .unwrap()
        .consumed()
        .unwrap();
    assert_eq!(used.id, granted.id);
    // The pending one can still be granted and is consumed the same way.
    store
        .decide_approval(&pending.id, true, &operator, now)
        .unwrap();
    assert!(store
        .take_approval(&id("l1"), &id("l2"), "h1", Holder::NONE, "d2", now)
        .unwrap()
        .consumed()
        .is_some());

    // An approval asked for with a certificate after the upgrade keeps it.
    let mut bound = approval(3);
    bound.call_hash = "h3".into();
    bound.x5t_s256 = Some("cert-a".into());
    store.create_approval(&bound).unwrap();
    store
        .decide_approval(&bound.id, true, &operator, now)
        .unwrap();
    drop((log, store));
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().migrated_from, None);
    assert_eq!(
        store
            .approval(&bound.id)
            .unwrap()
            .unwrap()
            .x5t_s256
            .as_deref(),
        Some("cert-a")
    );
    assert_eq!(
        store
            .take_approval(&id("l1"), &id("l2"), "h3", Holder::NONE, "d3", now)
            .unwrap(),
        ApprovalTake::OtherHolder(bound.id.clone())
    );
    let holder = Holder {
        jkt: None,
        x5t_s256: Some("cert-a"),
    };
    assert!(store
        .take_approval(&id("l1"), &id("l2"), "h3", holder, "d3", now)
        .unwrap()
        .consumed()
        .is_some());
}

/// Migration 7 on a version 6 file with a log, checkpoints, leases, an approval and an outbox
/// notice: every row is kept, the file gains an empty `lease_resources` table (the schema of a
/// new file), a lease from before reads as bound to no resource, and resources recorded for a
/// lease after it survive a reopen and cannot be changed (ADR-0032).
#[test]
fn a_version_6_file_gains_the_lease_resources() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v6.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 12);
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_leases(&store);
    }
    {
        // Version 6 is the current schema without the tables of migrations 7 and 8.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&(attenuo_audit::sqlite::undo_tenant_column_sql() +
            "DROP TABLE lease_resources; DROP TABLE lease_cnf; DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update; PRAGMA user_version = 6;"),
        )
        .unwrap();
    }
    assert!(!objects(&path).iter().any(|o| o == "lease_resources"));
    let rows = dump(&path);
    let head_before = head(&path);

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().version, SCHEMA_VERSION);
    assert_eq!(store.schema().migrated_from, Some(6));
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, None);
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    assert_eq!(objects(&path), current_objects());

    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    for (table, content) in &rows {
        assert_eq!(
            &kept_columns(&after[table], content),
            content,
            "{table} is untouched"
        );
    }
    assert_eq!(after["lease_resources"].1, Vec::<String>::new());
    assert_eq!(head(&path), head_before);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");

    // A lease from before the upgrade is bound to no resource.
    assert!(store.resources(&id("l1")).unwrap().is_empty());
    // A lease issued after it keeps the resources it was given, across a reopen.
    let resources = vec!["https://attenuo.test/mcp/github".to_string()];
    store
        .register(&id("l3"), Some(&id("l2")), t0() + Duration::hours(1))
        .unwrap();
    store.record_resources(&id("l3"), &resources).unwrap();
    drop((log, store));
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().migrated_from, None);
    assert_eq!(store.resources(&id("l3")).unwrap(), resources);
    // The same value again is accepted; another one is a conflict.
    store.record_resources(&id("l3"), &resources).unwrap();
    assert!(matches!(
        store.record_resources(&id("l3"), &["https://attenuo.test/mcp/files".to_string()]),
        Err(AuditError::BindingConflict(_))
    ));
}

/// Migration 8 on a version 7 file with a log, checkpoints, leases, resources, an approval and
/// an outbox notice: every row is kept, the file gains an empty `lease_cnf` table (the schema
/// of a new file), a lease from before reads as `Unrecorded` (never as bound to nothing), and a
/// `cnf` recorded for a lease after it survives a reopen and cannot be changed (ADR-0033).
#[test]
fn a_version_7_file_gains_the_lease_cnf() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v7.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 12);
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_leases(&store);
        store
            .record_resources(&id("l2"), &["https://attenuo.test/mcp/github".to_string()])
            .unwrap();
    }
    {
        // Version 7 is the current schema without migration 8's table.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&(attenuo_audit::sqlite::undo_tenant_column_sql() +
            "DROP TABLE lease_cnf; DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update; PRAGMA user_version = 7;"),
        )
        .unwrap();
    }
    assert!(!objects(&path).iter().any(|o| o == "lease_cnf"));
    let rows = dump(&path);
    let head_before = head(&path);

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().version, SCHEMA_VERSION);
    assert_eq!(store.schema().migrated_from, Some(7));
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, None);
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    assert_eq!(objects(&path), current_objects());

    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    for (table, content) in &rows {
        assert_eq!(
            &kept_columns(&after[table], content),
            content,
            "{table} is untouched"
        );
    }
    assert_eq!(after["lease_cnf"].1, Vec::<String>::new());
    assert_eq!(head(&path), head_before);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");

    // A lease from before the upgrade: its token's binding is unknown, not "none".
    for lease in ["l1", "l2"] {
        assert_eq!(
            store.lease_cnf(&id(lease)).unwrap(),
            LeaseCnf::Unrecorded,
            "{lease}"
        );
    }
    // A lease issued after it keeps its token's binding, across a reopen.
    let jkt = Confirmation::Jkt(thumbprint(7));
    store
        .register(&id("l3"), Some(&id("l2")), t0() + Duration::hours(1))
        .unwrap();
    store.record_cnf(&id("l3"), Some(&jkt)).unwrap();
    store
        .register(&id("l4"), Some(&id("l2")), t0() + Duration::hours(1))
        .unwrap();
    store.record_cnf(&id("l4"), None).unwrap();
    drop((log, store));
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().migrated_from, None);
    assert_eq!(
        store.lease_cnf(&id("l3")).unwrap(),
        LeaseCnf::Recorded(Some(jkt.clone()))
    );
    assert_eq!(
        store.lease_cnf(&id("l4")).unwrap(),
        LeaseCnf::Recorded(None)
    );
    // The same value again is accepted; another one is a conflict.
    store.record_cnf(&id("l3"), Some(&jkt)).unwrap();
    assert!(matches!(
        store.record_cnf(&id("l3"), None),
        Err(AuditError::BindingConflict(_))
    ));
}

/// A version 8 file (log, checkpoints, leases): every row is kept, the file gains an empty
/// `audit_export_cursors` table (ADR-0036), the chain still verifies, and a sink registered
/// after the upgrade starts at the beginning of the log and keeps its cursor across a reopen.
#[test]
fn a_version_8_file_gains_the_export_cursors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v8.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 12);
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_leases(&store);
    }
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&(attenuo_audit::sqlite::undo_tenant_column_sql() +"DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update; PRAGMA user_version = 8;"))
            .unwrap();
    }
    assert!(!objects(&path).iter().any(|o| o == "audit_export_cursors"));
    let rows = dump(&path);
    let head_before = head(&path);

    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().version, SCHEMA_VERSION);
    assert_eq!(log.schema().migrated_from, Some(8));
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    assert_eq!(objects(&path), current_objects());
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    assert_eq!(after["audit_export_cursors"].1, Vec::<String>::new());
    assert_eq!(head(&path), head_before);
    assert!(log.verify_chain_signed(&keys(&issuer)).unwrap().ok);

    let spec = attenuo_audit::ExportSinkSpec {
        name: "siem".into(),
        max_lag_records: None,
        start: attenuo_audit::ExportStart::Beginning,
    };
    log.export_register(&[spec], t0()).unwrap();
    drop(log);
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, None);
    let c = log.export_cursor("siem").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.active), (0, true));
}

/// A version 9 file (log, checkpoints, leases, and the span index of two runs, one at the
/// cap), opened as the server opens it (audit store, then lease store): every row is kept, the
/// file gains `run_span_counts` filled by the migration with each run's row count (read before
/// the lease store's repair at open could write it) and the trigger that refuses an update of
/// an index row, the lease store opens with no error logged, the chain still verifies, the run
/// at the cap evicts at the same threshold as before the upgrade, and the counts stay right
/// after that write.
#[test]
fn a_version_9_file_gains_the_span_counts() {
    use attenuo_audit::MAX_SPANS_PER_RUN;
    use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
    let fps = |prefix: &str, n: usize| -> Vec<Fingerprint> {
        (0..n)
            .map(|i| Fingerprint::of(FingerprintKind::Leaf, &format!("{prefix}-{i}")))
            .collect()
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v9.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 12);
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_leases(&store);
        store
            .register(&id("r2"), None, t0() + Duration::hours(1))
            .unwrap();
        store
            .add_spans(&id("l1"), 3, &fps("a", MAX_SPANS_PER_RUN - 10))
            .unwrap();
        store.add_spans(&id("l1"), 5, &fps("b", 10)).unwrap();
        store.add_spans(&id("r2"), 4, &fps("c", 3)).unwrap();
    }
    {
        // Version 9 is the current schema without migration 10's table and trigger.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            &(attenuo_audit::sqlite::undo_tenant_column_sql()
                + "DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update; \
             PRAGMA user_version = 9;"),
        )
        .unwrap();
    }
    assert!(!objects(&path).iter().any(|o| o.contains("run_span")
        && o != "table run_spans"
        && o != "index run_spans_seq_idx"));
    let rows = dump(&path);
    assert_eq!(rows["run_spans"].1.len(), MAX_SPANS_PER_RUN + 3);
    let head_before = head(&path);

    // Opened as the server opens it: the audit store first, which migrates the file.
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().version, SCHEMA_VERSION);
    assert_eq!(log.schema().migrated_from, Some(9));
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    assert_eq!(objects(&path), current_objects());
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    for (table, content) in &rows {
        assert_eq!(
            &kept_columns(&after[table], content),
            content,
            "{table} is untouched"
        );
    }
    // The migration's own fill, read before the lease store opens (whose repair at open would
    // write the same counts, with errors logged).
    let filled = vec![
        format!(
            "t:{}|i:{MAX_SPANS_PER_RUN}|{DEFAULT_TENANT_TEXT}",
            hex::encode("l1")
        ),
        format!("t:{}|i:3|{DEFAULT_TENANT_TEXT}", hex::encode("r2")),
    ];
    assert_eq!(after["run_span_counts"].1, filled);
    // Then the lease store: the file is current and its counts right, so it repairs nothing
    // and logs no error.
    let (store, opened) = logs::logged(|| SqliteLeaseStore::open(&path).unwrap());
    assert!(!opened.contains("ERROR"), "{opened}");
    assert!(!opened.contains("span count"), "{opened}");
    assert_eq!(store.schema().migrated_from, None);
    assert_eq!(dump(&path)["run_span_counts"].1, filled);
    assert_eq!(head(&path), head_before);
    assert!(log.verify_chain_signed(&keys(&issuer)).unwrap().ok);

    // At the cap the next result drops the oldest one, as before the upgrade.
    let seqs = |run: &str| -> Vec<i64> {
        let conn = Connection::open(&path).unwrap();
        let mut stmt = conn
            .prepare("SELECT DISTINCT seq FROM run_spans WHERE chain_id = ?1 ORDER BY seq")
            .unwrap();
        let rows = stmt.query_map([run], |r| r.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    };
    store.add_spans(&id("l1"), 7, &fps("d", 1)).unwrap();
    assert_eq!(seqs("l1"), [5, 7]);
    assert_eq!(seqs("r2"), [4]);
    assert_eq!(store.span_count_mismatches().unwrap(), Vec::new());
}

/// A SHA-256 thumbprint built at run time: 43 base64url characters.
fn thumbprint(seed: u8) -> String {
    URL_SAFE_NO_PAD.encode([seed; 32])
}

/// The tables as of commit 3593549 (`kind` and `chain_id` on records, before the record-id
/// index of 0f817de and before any table after `lease_bindings`), with `audit_meta` naming the
/// current entry hash.
const SHAPE_3593549: &str = "
CREATE TABLE audit (
    seq                 INTEGER PRIMARY KEY,
    prev_hash           TEXT    NOT NULL,
    entry_hash          TEXT    NOT NULL UNIQUE,
    at                  TEXT    NOT NULL,
    decision            TEXT    NOT NULL,
    reason              TEXT    NOT NULL,
    originating_subject TEXT    NOT NULL,
    agents              TEXT    NOT NULL,
    chain_depth         INTEGER NOT NULL,
    chain_digest        TEXT    NOT NULL,
    leases              TEXT    NOT NULL,
    server              TEXT    NOT NULL,
    tool                TEXT    NOT NULL,
    arguments_digest    TEXT    NOT NULL,
    session_id          TEXT    NULL,
    policy_ids          TEXT    NOT NULL,
    record_json         TEXT    NOT NULL,
    kind                TEXT    NOT NULL,
    chain_id            TEXT    NULL
);
CREATE INDEX audit_subject_idx ON audit(originating_subject);
CREATE INDEX audit_chain_idx   ON audit(chain_digest);
CREATE INDEX audit_at_idx      ON audit(at);
CREATE INDEX audit_kind_idx    ON audit(kind);
CREATE INDEX audit_chain_id_idx ON audit(chain_id);
CREATE TABLE checkpoints (
    seq       INTEGER PRIMARY KEY,
    head_hash TEXT NOT NULL,
    at        TEXT NOT NULL,
    kid       TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE TABLE audit_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE leases (
    id            TEXT PRIMARY KEY,
    parent        TEXT NULL,
    expires_at    TEXT NOT NULL,
    revoked_at    TEXT NULL,
    revoke_reason TEXT NULL
);
CREATE INDEX leases_parent_idx ON leases(parent);
CREATE TABLE lease_bindings (
    id      TEXT PRIMARY KEY,
    binding TEXT NOT NULL
);
";

/// Copy every row of `table` from the current-code file `from` into the old-shape file `to`,
/// in the columns `to` has.
fn copy_rows(to: &Connection, from: &Path, table: &str) {
    let cols: Vec<String> = {
        let mut stmt = to
            .prepare("SELECT name FROM pragma_table_info(?1)")
            .unwrap();
        let rows = stmt.query_map([table], |r| r.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    };
    let cols = cols.join(", ");
    to.execute(
        "ATTACH DATABASE ?1 AS cur",
        [from.to_string_lossy().as_ref()],
    )
    .unwrap();
    // A file older than version 18 has no `min_reader_version`, nor one older than version 21
    // `entry_hash_sealed`: migrations 18 and 21 write them.
    let only = if table == "audit_meta" {
        " WHERE key NOT IN ('min_reader_version', 'entry_hash_sealed')"
    } else {
        ""
    };
    to.execute_batch(&format!(
        "INSERT INTO main.{table} ({cols}) SELECT {cols} FROM cur.{table}{only}; \
         DETACH DATABASE cur;"
    ))
    .unwrap();
}

/// An audit file in the 3593549 shape with real entries and checkpoints is adopted: the
/// missing tables, indexes and keys are created, every existing row is kept byte for byte, the
/// head is the same and the signed checkpoints verify; both stores then work on it.
#[test]
fn an_audit_file_from_before_the_lease_tables_is_adopted() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.sqlite");
    let issuer = issuer();
    write_log(&source, &issuer, 20);
    let path = dir.path().join("old.sqlite");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(SHAPE_3593549).unwrap();
        for t in ["audit", "checkpoints", "audit_meta"] {
            copy_rows(&conn, &source, t);
        }
        conn.execute_batch(
            "INSERT INTO leases (id, parent, expires_at) VALUES ('l1', NULL, '2026-10-23T00:00:00Z');
             INSERT INTO lease_bindings (id, binding) VALUES ('l1', 'digest');",
        )
        .unwrap();
    }
    let (rows, before_head) = (dump(&path), head(&path));
    assert_eq!(rows["audit"], dump(&source)["audit"], "the copy is exact");
    assert_eq!(user_version(&path), 0);

    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, Some(0));
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");
    assert_eq!(report.checkpoints, 2);
    assert!(report.bad_checkpoints.is_empty());
    let h = log.head().unwrap().unwrap();
    assert_eq!((h.seq as i64, h.entry_hash), before_head.clone());
    // The record-id index is built and used.
    let rid = log.entry_at(20).unwrap().unwrap().record.id.to_string();
    assert_eq!(log.entry_by_record_id(&rid).unwrap().unwrap().seq, 20);
    log.append(record(20)).unwrap();
    assert!(log.verify_chain().unwrap().ok);

    let leases = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(leases.schema().migrated_from, None);
    assert_eq!(
        leases.binding(&id("l1")).unwrap().as_deref(),
        Some("digest")
    );
    leases
        .register(&id("l2"), Some(&id("l1")), t0() + Duration::hours(1))
        .unwrap();
    leases.record_subject(&id("l2"), "bob").unwrap();
    drop((log, leases));

    assert_eq!(objects(&path), current_objects());
    assert_rows_kept(&rows, &dump(&path));
    let conn = Connection::open(&path).unwrap();
    let old_head: String = conn
        .query_row(
            "SELECT entry_hash FROM audit WHERE seq = ?1",
            [before_head.0],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(old_head, before_head.1);
    let keys_stored: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM budget_meta WHERE key IN ('value_key', 'span_key', 'user_key') \
             AND length(value) = 64",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(keys_stored, 3);
}

/// The lease tables as of commit b87d43e: approvals before `jkt` (f7beb7b) and
/// `untrusted_args` (77ac6a1), and no run-limit tables (1807866).
const LEASE_SHAPE_B87D43E: &str = "
CREATE TABLE leases (
    id            TEXT PRIMARY KEY,
    parent        TEXT NULL,
    expires_at    TEXT NOT NULL,
    revoked_at    TEXT NULL,
    revoke_reason TEXT NULL
);
CREATE INDEX leases_parent_idx ON leases(parent);
CREATE TABLE lease_bindings (
    id      TEXT PRIMARY KEY,
    binding TEXT NOT NULL
);
CREATE TABLE run_labels (
    chain_id    TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    decision_id TEXT    NOT NULL,
    seq         INTEGER NOT NULL,
    at          TEXT    NOT NULL,
    PRIMARY KEY (chain_id, source)
);
CREATE TABLE approvals (
    id               TEXT PRIMARY KEY,
    chain_id         TEXT NOT NULL,
    lease            TEXT NOT NULL,
    call_hash        TEXT NOT NULL,
    server           TEXT NOT NULL,
    tool             TEXT NOT NULL,
    arguments        TEXT NOT NULL,
    labels           TEXT NOT NULL,
    decision_id      TEXT NOT NULL,
    chain            TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    expires_at       TEXT NOT NULL,
    state            TEXT NOT NULL,
    approver_subject TEXT NULL,
    approver_method  TEXT NULL,
    decided_at       TEXT NULL,
    consumed_by      TEXT NULL
);
CREATE INDEX approvals_call_idx ON approvals(chain_id, call_hash, state);
";

/// A lease-store file from before `jkt` and `untrusted_args` (b87d43e) gains both columns, as
/// the ad-hoc `ALTER TABLE` used to add them, and every later table; its approval reads back
/// with no key binding and no matched arguments, and the lease store opens it before any
/// audit log has (a lease file of its own).
#[test]
fn a_lease_file_from_before_the_approval_columns_is_adopted() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.sqlite");
    write_leases(&SqliteLeaseStore::open(&source).unwrap());
    let path = dir.path().join("old-leases.sqlite");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(LEASE_SHAPE_B87D43E).unwrap();
        for t in ["leases", "lease_bindings", "approvals"] {
            copy_rows(&conn, &source, t);
        }
    }
    let rows = dump(&path);
    assert_eq!(rows["approvals"].1.len(), 1);

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().migrated_from, Some(0));
    assert_eq!(
        store.approval(&approval(1).id).unwrap().unwrap(),
        approval(1)
    );
    // The audit side was created empty and records the current entry hash.
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, None);
    assert_eq!(log.len().unwrap(), 0);
    drop((store, log));

    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    let approval_cols = &after["approvals"].0;
    assert_eq!(
        &approval_cols[approval_cols.len() - 7..],
        [
            "jkt",
            "untrusted_args",
            "position",
            "x5t_s256",
            "tenant",
            "index_incomplete",
            "args_left_out",
        ]
    );
    assert_eq!(objects(&path), current_objects());
    assert_eq!(
        after["audit_meta"].1,
        [format!(
            "t:{}|t:{}",
            hex::encode("entry_hash"),
            hex::encode(ENTRY_HASH_VERSION)
        )]
    );
}

/// The lease tables as of commit 4858806: approvals with `jkt` but before `untrusted_args`,
/// run-limit tables with only `value_key`, the span index with `span_key`, and nothing from
/// hop limits (606320f), the counter index (71c246d), subjects (836f6a8), sessions (e5a5bd1),
/// the outbox (0292ba6) or user windows (391bf13).
const LEASE_SHAPE_4858806: &str = "
CREATE TABLE leases (
    id            TEXT PRIMARY KEY,
    parent        TEXT NULL,
    expires_at    TEXT NOT NULL,
    revoked_at    TEXT NULL,
    revoke_reason TEXT NULL
);
CREATE INDEX leases_parent_idx ON leases(parent);
CREATE TABLE lease_bindings (
    id      TEXT PRIMARY KEY,
    binding TEXT NOT NULL
);
CREATE TABLE approvals (
    id               TEXT PRIMARY KEY,
    chain_id         TEXT NOT NULL,
    lease            TEXT NOT NULL,
    call_hash        TEXT NOT NULL,
    server           TEXT NOT NULL,
    tool             TEXT NOT NULL,
    arguments        TEXT NOT NULL,
    labels           TEXT NOT NULL,
    decision_id      TEXT NOT NULL,
    chain            TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    expires_at       TEXT NOT NULL,
    state            TEXT NOT NULL,
    approver_subject TEXT NULL,
    approver_method  TEXT NULL,
    decided_at       TEXT NULL,
    consumed_by      TEXT NULL,
    jkt              TEXT NULL
);
CREATE INDEX approvals_call_idx ON approvals(chain_id, call_hash, state);
CREATE TABLE budget_counters (
    lease TEXT    NOT NULL,
    cap   INTEGER NOT NULL,
    kind  TEXT    NOT NULL,
    arg   TEXT    NOT NULL,
    value TEXT    NOT NULL,
    used  INTEGER NOT NULL,
    PRIMARY KEY (lease, cap, kind, arg, value)
);
CREATE TABLE budget_charges (
    decision_id TEXT    NOT NULL,
    lease       TEXT    NOT NULL,
    cap         INTEGER NOT NULL,
    kind        TEXT    NOT NULL,
    arg         TEXT    NOT NULL,
    value       TEXT    NOT NULL,
    amount      INTEGER NOT NULL,
    at          TEXT    NOT NULL,
    refunded_at TEXT    NULL
);
CREATE INDEX budget_charges_decision_idx ON budget_charges(decision_id);
CREATE TABLE budget_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO budget_meta (key, value) VALUES
    ('value_key', '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff');
CREATE TABLE run_spans (
    chain_id TEXT    NOT NULL,
    hash     BLOB    NOT NULL,
    seq      INTEGER NOT NULL,
    PRIMARY KEY (chain_id, hash, seq)
) WITHOUT ROWID;
CREATE INDEX run_spans_seq_idx ON run_spans(chain_id, seq);
INSERT INTO budget_meta (key, value) VALUES
    ('span_key', 'ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100');
INSERT INTO budget_counters VALUES ('l1', 0, 'calls', '', '', 3);
INSERT INTO budget_charges VALUES ('d1', 'l1', 0, 'calls', '', '', 1, '2026-10-25T00:00:00Z', NULL);
INSERT INTO run_spans VALUES ('l1', x'0102', 4);
";

/// A store in the 4858806 shape keeps its counters, charges, span index and both stored keys
/// (a new `value_key` would orphan every `calls_per` counter), gains `user_key`,
/// `untrusted_args` and every later table, and is then used by both stores.
#[test]
fn a_lease_file_with_run_limits_keeps_its_keys_and_counters() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old-limits.sqlite");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(LEASE_SHAPE_4858806).unwrap();
        conn.execute_batch(
            "INSERT INTO leases (id, parent, expires_at) VALUES ('l1', NULL, '2026-10-23T00:00:00Z');",
        )
        .unwrap();
    }
    let rows = dump(&path);

    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, Some(0));
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().migrated_from, None);
    log.append(record(0)).unwrap();
    store
        .register(&id("l2"), Some(&id("l1")), t0() + Duration::hours(1))
        .unwrap();
    drop((log, store));

    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    let meta = &after["budget_meta"].1;
    assert_eq!(meta.len(), 3);
    for (key, value) in [
        (
            "value_key",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        (
            "span_key",
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
        ),
    ] {
        let row = format!("t:{}|t:{}", hex::encode(key), hex::encode(value));
        assert!(meta.contains(&row), "{key} changed: {meta:?}");
    }
    assert_eq!(objects(&path), current_objects());
}

/// The refusals adoption keeps from the ad-hoc code: a log from before records had `kind`
/// (commits before 3593549), and a log with entries but no `audit_meta` row (the v1 entry hash,
/// before 583c006). Both are refused by both stores, and the file is left exactly as it was:
/// still `user_version` 0, no table added.
#[test]
fn adoption_refuses_logs_this_version_cannot_read_and_leaves_them_alone() {
    let dir = tempfile::tempdir().unwrap();
    // Before `kind` and `chain_id` (the audit table of 521270a, cut to two columns: the
    // check looks at the columns only).
    let pre_kind = dir.path().join("pre-kind.sqlite");
    Connection::open(&pre_kind)
        .unwrap()
        .execute_batch(
            "CREATE TABLE audit (seq INTEGER PRIMARY KEY, record_json TEXT NOT NULL);
             INSERT INTO audit VALUES (1, '{}');",
        )
        .unwrap();
    // Entries but no `audit_meta`: hashed before RFC 8785.
    let v1_hash = dir.path().join("v1-hash.sqlite");
    {
        let source = dir.path().join("source.sqlite");
        write_log(&source, &issuer(), 2);
        let conn = Connection::open(&v1_hash).unwrap();
        conn.execute_batch(SHAPE_3593549).unwrap();
        conn.execute_batch("DROP TABLE audit_meta").unwrap();
        copy_rows(&conn, &source, "audit");
    }
    for (path, expect) in [
        (&pre_kind, "`kind` and `chain_id`"),
        (&v1_hash, "earlier attenuo"),
    ] {
        let (rows, schema) = (dump(path), master(path));
        let audit = SqliteAudit::open(path).unwrap_err().to_string();
        let lease = SqliteLeaseStore::open(path).unwrap_err().to_string();
        for err in [audit, lease] {
            assert!(err.contains(expect), "{}: {err}", path.display());
        }
        assert_eq!(user_version(path), 0);
        assert_eq!(master(path), schema, "a refused file gains no table");
        assert_eq!(dump(path), rows);
    }
    // Another entry hash construction is refused the same way.
    let other = dir.path().join("other-hash.sqlite");
    {
        let conn = Connection::open(&other).unwrap();
        conn.execute_batch(SHAPE_3593549).unwrap();
        conn.execute_batch(
            "INSERT INTO audit_meta VALUES ('entry_hash', 'attenuo-audit-entry-v9');",
        )
        .unwrap();
    }
    let err = SqliteAudit::open(&other).unwrap_err().to_string();
    assert!(err.contains("attenuo-audit-entry-v9"), "{err}");
    assert_eq!(user_version(&other), 0);
}

/// A pre-versioning file whose audit table is empty and has no `audit_meta` row (an
/// `audit_meta` table created, no entries yet) is adopted and records the current entry hash.
#[test]
fn an_empty_pre_versioning_log_records_the_current_entry_hash() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty-old.sqlite");
    Connection::open(&path)
        .unwrap()
        .execute_batch(SHAPE_3593549)
        .unwrap();
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, Some(0));
    log.append(record(0)).unwrap();
    assert!(log.verify_chain().unwrap().ok);
    drop(log);
    let v: String = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT value FROM audit_meta WHERE key = 'entry_hash'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(v, ENTRY_HASH_VERSION);
}

// --- migration 11: the tenant column ----------------------------------------------------------

/// `answers` as the step that says what a span index lacks leaves them: every label there is
/// counts as one that left something out, and nothing else changes.
fn after_the_left_out(answers: &str) -> String {
    assert!(answers.contains("left_out: false"));
    answers.replace("left_out: false", "left_out: true")
}

/// Everything of the default tenant that the stores answer about the leases of
/// [`write_tenant_rows`], read through the store (the scoped traits answer for the default
/// tenant in a test build).
fn tenant_answers(store: &SqliteLeaseStore) -> String {
    use attenuo_audit::{LeaseTree, RunLimits};
    let (l1, l2) = (id("l1"), id("l2"));
    let charge = calls_charge("l1");
    format!(
        "{:?} {:?} {:?}",
        (
            store.check_all(&[&l1, &l2], t0()).unwrap(),
            store.binding(&l1).unwrap(),
            store.subjects(&[&l1, &l2]).unwrap(),
            store.originating_user(&l2).unwrap(),
            store.sessions(SESSION).unwrap(),
            store.labels(&l1).unwrap(),
        ),
        (
            store.approval(&approval(1).id).unwrap(),
            store.approvals(None, None, None, 10).unwrap(),
            store.budget_used(std::slice::from_ref(&charge)).unwrap(),
            store.window_used(&user_windows()).unwrap(),
            store.hop_limits(&l2).unwrap(),
            store.budget_summary(&l1).unwrap(),
        ),
        (
            LeaseTree::get(store, &l2).unwrap(),
            store.subtree(&l1, 10).unwrap(),
            store.find_spans(&l1, &[span("s-1"), span("s-2")]).unwrap(),
            store.span_count_mismatches().unwrap(),
        )
    )
}

fn span(s: &str) -> attenuo_core::fingerprint::Fingerprint {
    attenuo_core::fingerprint::Fingerprint::of(attenuo_core::fingerprint::FingerprintKind::Leaf, s)
}

fn calls_charge(lease: &str) -> attenuo_core::Charge {
    attenuo_core::Charge {
        hop: 0,
        cap: 0,
        lease: id(lease),
        kind: attenuo_core::LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 10,
        usage: false,
    }
}

fn user_windows() -> Vec<attenuo_core::WindowCharge> {
    attenuo_core::windows::window_charges(
        &common::user("alice"),
        &attenuo_core::ToolCall::new("bank", "send_money", json!({"amount": 7})),
        Some("amount"),
        &attenuo_core::WindowKind::ALL,
        t0(),
    )
}

/// [`write_leases`], and a row in every other table migration 11 gives the column to.
fn write_tenant_rows(store: &SqliteLeaseStore) {
    use attenuo_audit::RunLimits;
    write_leases(store);
    store
        .record_originating_user(&id("l2"), "https://idp.example", "alice")
        .unwrap();
    store
        .record_resources(&id("l2"), &["https://api.example/".to_string()])
        .unwrap();
    store.record_cnf(&id("l2"), None).unwrap();
    store
        .add_label(
            &id("l1"),
            &attenuo_audit::RunLabel {
                source: "github/read_web".into(),
                decision_id: "d-label".into(),
                seq: 1,
                at: t0(),
                left_out: false,
            },
        )
        .unwrap();
    store
        .add_spans(&id("l1"), 3, &[span("s-1"), span("s-2")])
        .unwrap();
    store
        .charge_windowed("d-1", &[calls_charge("l1")], &user_windows(), t0(), false)
        .unwrap();
    store
        .record_hop_limits(
            &id("l2"),
            &[attenuo_audit::HopLimit {
                cap: 0,
                server: "github".into(),
                tool: "create_issue".into(),
                limits: attenuo_core::Limits::default().with_calls(3),
            }],
        )
        .unwrap();
}

/// A version 10 file (the current schema taken back before migration 11, from rows the
/// current code wrote) is migrated: every row of the lease-store tables is the default
/// tenant's, no row is otherwise changed, the store answers as it did before, and the
/// per-user window digests are the ones stored (the windows keep counting).
#[test]
fn a_version_10_file_gains_the_tenant_column_and_answers_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v10.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    let answers = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_tenant_rows(&store);
        tenant_answers(&store)
    };
    {
        let conn = Connection::open(&path).unwrap();
        without_tenant(&conn);
        conn.pragma_update(None, "user_version", 10).unwrap();
    }
    let rows = dump(&path);
    let windows_before = rows["user_windows"].clone();
    assert_eq!(
        rows["lease_sessions"].0,
        ["session", "server", "chain_id", "bound_at"]
    );
    let head_before = head(&path);

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().version, SCHEMA_VERSION);
    // The step of the connections of users, the last one, comes right after the key history.
    assert_eq!(SCHEMA_VERSION, KEY_HISTORY_SCHEMA + 1);
    assert_eq!(store.schema().migrated_from, Some(10));
    assert_eq!(objects(&path), current_objects());
    let after = dump(&path);
    // Every old row kept, its `tenant` the text `default` (assert_rows_kept checks it).
    assert_rows_kept(&rows, &after);
    for table in [
        "leases",
        "lease_bindings",
        "lease_subjects",
        "lease_resources",
        "lease_cnf",
        "hop_limits",
        "run_labels",
        "run_spans",
        "run_span_counts",
        "approvals",
        "budget_counters",
        "budget_charges",
        "user_windows",
        "user_window_charges",
        "lease_sessions",
    ] {
        let (cols, table_rows) = &after[table];
        // What a later step adds stands behind the tenant.
        let (later, values) = match table {
            "run_labels" => (1, "|i:1"),
            "approvals" => (2, "|i:0|i:0"),
            _ => (0, ""),
        };
        assert_eq!(cols[cols.len() - 1 - later], "tenant", "{table}");
        assert!(!table_rows.is_empty(), "{table} has a row to migrate");
        let end = format!("{DEFAULT_TENANT_TEXT}{values}");
        assert!(
            table_rows.iter().all(|r| r.ends_with(&end)),
            "{table}: every row is the default tenant's"
        );
    }
    // The window digests stay as stored: the default tenant digests `[issuer, subject]`.
    assert_eq!(
        kept_columns(&after["user_windows"], &windows_before),
        windows_before
    );
    assert_eq!(tenant_answers(&store), after_the_left_out(&answers));
    assert_eq!(head(&path), head_before);
    // A binary of version 10 refuses the file now: its version is newer than it knows.
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
}

/// A version 11 file (the current schema taken back before migration 12) is migrated: it gains
/// the two empty console tables and nothing else, every row is kept as it was, and the store
/// takes sign-ins and sessions at once. A binary of version 11 refuses the file then.
#[test]
fn a_version_11_file_gains_the_console_tables() {
    use attenuo_audit::{
        ConsoleLimits, ConsoleSession, ConsoleSessionStore, ConsoleSignIn, SessionPut,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v11.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    let answers = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_tenant_rows(&store);
        tenant_answers(&store)
    };
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_console_tables_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 11).unwrap();
    }
    let rows = dump(&path);
    assert!(!rows.contains_key("console_sessions"));
    let head_before = head(&path);
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().version, SCHEMA_VERSION);
    assert_eq!(store.schema().migrated_from, Some(11));
    assert_eq!(objects(&path), current_objects());
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    assert_eq!(
        after.len(),
        rows.len() + 8 + TABLES_SINCE_21,
        "only the two console tables, the four tenant chain tables, the tenants' export \
         cursors, the names of tenants, the three tables of the customer-held keys, the four \
         tables of the console's accounts and groups, the one of the delegated keys, that of the \
         notes of deliveries, that of the key history and that of the connections of users are new"
    );
    for table in [
        "console_used_sign_ins",
        "console_sessions",
        "chain_meta",
        "tenant_audit",
        "tenant_checkpoints",
        "tenant_audit_anchors",
    ] {
        assert!(after[table].1.is_empty(), "{table} starts empty");
    }
    assert_eq!(tenant_answers(&store), after_the_left_out(&answers));
    assert_eq!(head(&path), head_before);
    let limits = ConsoleLimits {
        idle_seconds: 900,
        touch_every_seconds: 60,
        clock_step_seconds: 60,
        max_sessions: 4,
        max_sessions_per_subject: 2,
    };
    let session = ConsoleSession {
        id_sha256: [3; 32],
        issuer: "https://idp.example".into(),
        subject: "s".into(),
        display: "S".into(),
        claims: serde_json::Map::new(),
        role: "viewer".into(),
        csrf_sha256: [4; 32],
        auth_time: None,
        acr: None,
        created_at: 1_000,
        last_seen: 1_000,
        expires_at: 9_000,
        external_id: None,
        client_id: None,
    };
    let sign_in = ConsoleSignIn {
        state_sha256: [1; 32],
        started_at: 1_000,
        counters: store.console_sign_in_counters().unwrap(),
    };
    let finish = || {
        store
            .console_finish_sign_in(&sign_in, &session, None, &limits, 1_001)
            .unwrap()
    };
    assert_eq!(finish(), SessionPut::Created { ended: 0 });
    assert_eq!(finish(), SessionPut::SignInUsed);
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
}

/// A version 12 file (the current schema taken back before migration 14) is migrated to 13,
/// which on SQLite changes nothing but `user_version` (version 13 is row-level security on
/// Postgres), then to 14, which adds the four empty tenant chain tables and their triggers and
/// nothing else, then to 15, which changes only their triggers and adds an index on one of
/// them, then to 16, which adds the quota indexes (their names hold `tenant_`) and a column
/// with a default: every other table, index and row is as it was.
#[test]
fn a_version_12_file_gains_only_the_tenant_chain_tables() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v12.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    let answers = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_tenant_rows(&store);
        tenant_answers(&store)
    };
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_tenant_chains_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 12).unwrap();
    }
    let rows = dump(&path);
    let objects_before = objects(&path);
    let head_before = head(&path);
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(SCHEMA_VERSION, KEY_HISTORY_SCHEMA + 1);
    assert_eq!(store.schema().version, SCHEMA_VERSION);
    assert_eq!(store.schema().migrated_from, Some(12));
    let objects_after = objects(&path);
    assert_eq!(objects_after, current_objects());
    let added: Vec<&String> = objects_after
        .iter()
        .filter(|o| !objects_before.contains(o))
        .collect();
    assert!(
        added.iter().all(|o| o.contains("chain_meta")
            || o.contains("tenant_")
            || MIGRATION_18_OBJECTS.contains(&o.as_str())
            || MIGRATION_21_OBJECTS.contains(&o.as_str())
            || MIGRATION_22_OBJECTS.contains(&o.as_str())
            || DELEGATED_KEYS_OBJECTS.contains(&o.as_str())
            || SINK_NOTES_OBJECTS.contains(&o.as_str())
            || SIGN_INS_OBJECTS.contains(&o.as_str())
            || KEY_HISTORY_OBJECTS.contains(&o.as_str())
            || USER_CONNECTIONS_OBJECTS.contains(&o.as_str())),
        "{added:?}"
    );
    assert!(objects_kept(&objects_before, &objects_after));
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    assert_eq!(after.len(), rows.len() + 6 + TABLES_SINCE_21);
    for table in [
        "chain_meta",
        "tenant_audit",
        "tenant_checkpoints",
        "tenant_audit_anchors",
        "tenant_export_cursors",
        "tenant_names",
    ] {
        assert!(after[table].1.is_empty(), "{table} starts empty");
    }
    assert_eq!(tenant_answers(&store), after_the_left_out(&answers));
    assert_eq!(head(&path), head_before);
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    let log = SqliteAudit::open(&path).unwrap();
    assert!(log.verify_chain().unwrap().ok);
}

/// A version 13 file is migrated to 14 the same way, and the new tables take a tenant's chain
/// at once while the default chain goes on from its head.
#[test]
fn a_version_13_file_gains_the_tenant_chain_tables_and_keeps_every_row() {
    use attenuo_audit::AuditChainsIn;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v13.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_tenant_chains_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 13).unwrap();
    }
    let rows = dump(&path);
    let head_before = head(&path);
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, Some(13));
    assert_eq!(objects(&path), current_objects());
    assert_rows_kept(&rows, &dump(&path));
    assert_eq!(head(&path), head_before);
    let tenant = attenuo_core::TenantId::parse("tenant-b").unwrap();
    let e = log
        .chain_append(&tenant, record(0), attenuo_audit::ChainOptions::default())
        .unwrap();
    assert_eq!(e.seq, 1);
    assert!(log.chain_verify(&tenant).unwrap().ok);
    assert_eq!(log.append(record(9)).unwrap().seq, 9);
    assert!(log.verify_chain().unwrap().ok);
}

/// A version 14 file (the current schema taken back before migration 15) is migrated to 15,
/// which changes only the guards of the tenant tables and adds `tenant_audit_chain_id_idx`
/// (multi-tenancy plan PR 5, part 5c): every row is kept, a tenant's rows written at version 14
/// stay, its chain verifies, and its delete guard now asks for an anchor instead of refusing
/// every delete.
#[test]
fn a_version_14_file_gains_only_the_prune_guards_of_the_tenant_chains() {
    use attenuo_audit::AuditChainsIn;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v14.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    let tenant = attenuo_core::TenantId::parse("tenant-b").unwrap();
    {
        let log = SqliteAudit::open(&path).unwrap();
        for i in 0..3 {
            log.chain_append(&tenant, record(i), attenuo_audit::ChainOptions::default())
                .unwrap();
        }
    }
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_tenant_prune_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 14).unwrap();
    }
    let rows = dump(&path);
    let objects_before = objects(&path);
    let head_before = head(&path);
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, Some(14));
    let objects_after = objects(&path);
    assert_eq!(objects_after, current_objects());
    let changed: Vec<&String> = objects_after
        .iter()
        .filter(|o| !objects_before.contains(o))
        .chain(objects_before.iter().filter(|o| !objects_after.contains(o)))
        .collect();
    assert!(
        changed.iter().all(|o| o.contains("tenant_")
            || objects_since_18().contains(&o.as_str())
            || SIGN_INS_GONE.contains(&o.as_str())),
        "{changed:?}"
    );
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    // Migration 17's table of the tenants' export cursors and migration 18's of the names of
    // tenants are new, and empty.
    assert_eq!(after.len(), rows.len() + 2 + TABLES_SINCE_21);
    assert!(after["tenant_export_cursors"].1.is_empty());
    assert!(after["tenant_names"].1.is_empty());
    assert_eq!(after["tenant_audit"].1.len(), 3);
    assert_eq!(head(&path), head_before);
    assert!(log.chain_verify(&tenant).unwrap().ok);
    assert!(log.verify_chain().unwrap().ok);
    let err = Connection::open(&path)
        .unwrap()
        .execute_batch("DELETE FROM tenant_audit WHERE tenant = 'tenant-b' AND seq = 1")
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("not covered by its tenant's prune anchor"),
        "{err}"
    );
}

/// A version 15 file (the current schema taken back before migration 16) is migrated to 16,
/// which adds the quota indexes and the `tenant` of `used_credentials`: every row is kept, each
/// single-use marker written before is the default tenant's (none is rewritten), the indexes
/// are there, and the store answers as before.
#[test]
fn migration_16_keeps_every_row() {
    use attenuo_audit::ReplayStore;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v15.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    let now = t0().unix_timestamp();
    let answers = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_tenant_rows(&store);
        store
            .use_all_once(&[("marker-a", now + 60), ("marker-b", now + 120)], now, 100)
            .unwrap();
        tenant_answers(&store)
    };
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_tenant_quotas_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 15).unwrap();
        // Another tenant's rows at version 15 (the column is there since migration 11): live
        // leases, one with an expiry written ten hours behind UTC, an expired and a revoked
        // one; pending approvals, one with an expiry ten hours ahead, and an expired one.
        let west = (t0() + Duration::minutes(30))
            .to_offset(time::UtcOffset::from_hms(-10, 0, 0).unwrap())
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let east = (t0() + Duration::minutes(30))
            .to_offset(time::UtcOffset::from_hms(10, 0, 0).unwrap())
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        conn.execute_batch(&format!(
            "INSERT INTO leases (tenant, id, parent, expires_at) VALUES \
                 ('team-a', 'ta-1', NULL, '2100-01-01T00:00:00Z'), \
                 ('team-a', 'ta-2', 'ta-1', '{west}'), \
                 ('team-a', 'ta-old', NULL, '2000-01-01T00:00:00Z');
             INSERT INTO leases (tenant, id, expires_at, revoked_at, revoke_reason) VALUES \
                 ('team-a', 'ta-gone', '2100-01-01T00:00:00Z', '2000-01-01T00:00:00Z', 'r');
             INSERT INTO approvals (tenant, id, chain_id, lease, call_hash, server, tool, \
                 arguments, labels, decision_id, chain, created_at, expires_at, state) VALUES \
                 ('team-a', 'ta-a1', 'ta-1', 'ta-2', 'h1', 's', 't', '{{}}', '[]', 'd', '[]', \
                  '2000-01-01T00:00:00Z', '2100-01-01T00:00:00Z', 'pending'), \
                 ('team-a', 'ta-a2', 'ta-1', 'ta-2', 'h2', 's', 't', '{{}}', '[]', 'd', '[]', \
                  '2000-01-01T00:00:00Z', '{east}', 'pending'), \
                 ('team-a', 'ta-a3', 'ta-1', 'ta-2', 'h3', 's', 't', '{{}}', '[]', 'd', '[]', \
                  '2000-01-01T00:00:00Z', '2000-01-02T00:00:00Z', 'pending');"
        ))
        .unwrap();
    }
    let rows = dump(&path);
    assert_eq!(rows["used_credentials"].0, ["key", "expires_at"]);
    assert_eq!(rows["used_credentials"].1.len(), 2);
    let objects_before = objects(&path);
    let head_before = head(&path);
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().migrated_from, Some(15));
    let objects_after = objects(&path);
    assert_eq!(objects_after, current_objects());
    let added: Vec<String> = objects_after
        .iter()
        .filter(|o| !objects_before.contains(o))
        .cloned()
        .collect();
    // Each index with its columns and its condition, as the counts' statements need them.
    let master = master(&path);
    for (index, sql) in [
        (
            "leases_tenant_expiry_idx",
            "CREATE INDEX leases_tenant_expiry_idx ON leases(tenant, expires_at) \
             WHERE revoked_at IS NULL",
        ),
        (
            "leases_tenant_offset_idx",
            "CREATE INDEX leases_tenant_offset_idx ON leases(tenant) \
             WHERE substr(expires_at, -1) <> 'Z' AND revoked_at IS NULL",
        ),
        (
            "approvals_tenant_pending_idx",
            "CREATE INDEX approvals_tenant_pending_idx ON approvals(tenant, expires_at) \
             WHERE state = 'pending'",
        ),
        (
            "approvals_tenant_pending_offset_idx",
            "CREATE INDEX approvals_tenant_pending_offset_idx ON approvals(tenant) \
             WHERE state = 'pending' AND substr(expires_at, -1) <> 'Z'",
        ),
        (
            "used_credentials_tenant_idx",
            "CREATE INDEX used_credentials_tenant_idx ON used_credentials(tenant, expires_at)",
        ),
    ] {
        assert!(
            added.contains(&format!("index {index}")),
            "{index}: {added:?}"
        );
        assert!(
            master
                .iter()
                .any(|(_, name, s)| name == index && s.as_deref() == Some(sql)),
            "{index}: {master:?}"
        );
    }
    // With migration 17's table of the tenants' export cursors, and what migrations 18, 21,
    // 22 and those after them add.
    assert!(added.contains(&"table tenant_export_cursors".to_owned()));
    assert!(objects_since_18()
        .iter()
        .all(|o| added.contains(&(*o).to_owned())));
    assert_eq!(added.len(), 6 + objects_since_18().len(), "{added:?}");
    assert!(objects_kept(&objects_before, &objects_after));
    let after = dump(&path);
    // Every old row kept; the added `tenant` of a marker is the text `default`.
    assert_rows_kept(&rows, &after);
    assert_eq!(after["used_credentials"].0, ["key", "expires_at", "tenant"]);
    assert_eq!(after.len(), rows.len() + 2 + TABLES_SINCE_21);
    assert_eq!(tenant_answers(&store), after_the_left_out(&answers));
    let default = attenuo_core::TenantId::default_tenant();
    let mut live = store.live_markers_of(&default, now).unwrap();
    live.sort_unstable();
    assert_eq!(live, [(now + 60, 1), (now + 120, 1)]);
    assert!(store
        .live_markers_of(&attenuo_core::TenantId::parse("tenant-b").unwrap(), now)
        .unwrap()
        .is_empty());
    assert_eq!(head(&path), head_before);
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    // The counts read the rows written before: two live leases and two pending approvals of
    // `team-a` (the expired, the revoked and the expired approval hold no place).
    let team = attenuo_core::TenantId::parse("team-a").unwrap();
    attenuo_audit::LeaseRegistryIn::tenant_quotas(&store).serve(
        &[(
            team.clone(),
            attenuo_audit::TenantQuota::new(Some(3), Some(2)),
        )],
        attenuo_audit::TenantQuota::none(),
    );
    let issued = |lease: &str| {
        attenuo_audit::IssuedLease::new(
            id(lease),
            None,
            t0() + Duration::days(1),
            format!("binding-{lease}"),
            "https://idp.example",
            "alice",
        )
        .with_issued_at(t0())
    };
    attenuo_audit::LeaseRegistryIn::register_issued(&store, &team, &issued("ta-3")).unwrap();
    let over = attenuo_audit::LeaseRegistryIn::register_issued(&store, &team, &issued("ta-4"));
    assert!(
        matches!(
            over,
            Err(AuditError::TenantQuotaExceeded {
                quota: attenuo_audit::QuotaKind::LiveLeases,
                ..
            })
        ),
        "{over:?}"
    );
    let mut more = approval(9);
    more.chain_id = id("ta-1");
    more.lease = id("ta-2");
    more.chain = chain("alice", ("ta-1", "ta-2"));
    more.call_hash = "h9".into();
    let over = attenuo_audit::ApprovalStoreIn::create_approval(&store, &team, &more);
    assert!(
        matches!(
            over,
            Err(AuditError::TenantQuotaExceeded {
                quota: attenuo_audit::QuotaKind::PendingApprovals,
                ..
            })
        ),
        "{over:?}"
    );
}

/// Migration 16 rewrites no row and writes, besides the schema change, only the entries of its
/// indexes, which are partial: a file with twenty times the revoked leases and the decided
/// approvals (rows that no index of the step holds) has the step write the same WAL frames.
#[test]
fn migration_16_writes_only_what_its_indexes_hold() {
    let dir = tempfile::tempdir().unwrap();
    let frames = |n: usize| {
        let path = dir.path().join(format!("v15-{n}.sqlite"));
        {
            let store = SqliteLeaseStore::open(&path).unwrap();
            write_tenant_rows(&store);
        }
        let mut conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_tenant_quotas_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 15).unwrap();
        conn.execute_batch(&format!(
            "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < {n})
             INSERT INTO leases (tenant, id, expires_at, revoked_at, revoke_reason)
                 SELECT 'team-' || (i % 7), 'gone-' || i, '2100-01-01T00:00:00Z',
                 '2000-01-01T00:00:00Z', 'r' FROM k;
             WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < {n})
             INSERT INTO approvals (tenant, id, chain_id, lease, call_hash, server, tool,
                 arguments, labels, decision_id, chain, created_at, expires_at, state)
                 SELECT 'team-' || (i % 7), 'decided-' || i, 'gone-' || i, 'gone-' || i,
                 'h' || i, 's', 't', '{{}}', '[]', 'd', '[]', '2000-01-01T00:00:00Z',
                 '2100-01-01T00:00:00Z', 'denied' FROM k;"
        ))
        .unwrap();
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        let state = attenuo_audit::sqlite::migrate_to_for_tests(&mut conn, 16).unwrap();
        assert_eq!((state.version, state.migrated_from), (16, Some(15)));
        let frames = wal_frames(&path);
        drop(conn);
        (size, frames)
    };
    let (small_size, small) = frames(500);
    let (big_size, big) = frames(10_000);
    assert!(
        big_size > 5 * small_size,
        "the big file holds far more pages: {small_size} and {big_size} bytes"
    );
    assert!(small > 0, "the migration writes the schema change");
    assert!(
        big <= small + 4,
        "the frames written stay flat as rows outside the indexes grow: {small} for 500, \
         {big} for 10000"
    );
}

/// Open notices of the default tenant, as `(event_id, kind, attempts)`, oldest first.
fn open_notices(
    store: &SqliteLeaseStore,
    tenant: &attenuo_core::TenantId,
) -> Vec<(String, String, u32)> {
    let mut out = Vec::new();
    for prefix in ["approval.", "lease."] {
        out.extend(
            attenuo_audit::NoticeOutboxIn::outbox_open_between_of(
                store,
                tenant,
                prefix,
                0,
                i64::MAX,
                100,
            )
            .unwrap()
            .into_iter()
            .map(|n| (n.event_id, n.kind, n.attempts)),
        );
    }
    out
}

/// A version 16 file (the default tenant's notices in the outbox, open, retried and
/// delivered, and an export cursor of the default chain) gains the `tenant` column of
/// `notice_outbox` and the empty `tenant_export_cursors`: every row is kept, each notice reads
/// as the default tenant's and is delivered as before, no other tenant sees one, and the
/// default chain's cursor is where it was.
#[test]
fn migration_17_keeps_every_notice_as_the_default_tenants() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v16.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 6);
    {
        let log = SqliteAudit::open(&path).unwrap();
        let spec = attenuo_audit::ExportSinkSpec {
            name: "siem".into(),
            max_lag_records: None,
            start: attenuo_audit::ExportStart::Beginning,
        };
        log.export_register(&[spec], t0()).unwrap();
        let store = SqliteLeaseStore::open(&path).unwrap();
        for (i, kind) in ["approval.pending", "approval.decided", "lease.revoked"]
            .into_iter()
            .enumerate()
        {
            let event = format!("event-{i}");
            let row = store
                .outbox_insert(
                    NewNotice {
                        event_id: &event,
                        kind,
                        approval_id: &format!("about-{i}"),
                        body: b"{}",
                    },
                    t0(),
                )
                .unwrap()
                .unwrap();
            match i {
                1 => store.outbox_retry(row, 2, t0()).unwrap(),
                2 => assert!(store.outbox_delivered(row, t0()).unwrap()),
                _ => {}
            }
        }
    }
    let default = attenuo_core::TenantId::default_tenant();
    let notices_before = open_notices(&SqliteLeaseStore::open(&path).unwrap(), &default);
    assert_eq!(notices_before.len(), 2);
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_tenant_notify_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 16).unwrap();
    }
    let rows = dump(&path);
    assert!(!rows.contains_key("tenant_export_cursors"));
    assert!(!rows["notice_outbox"].0.contains(&"tenant".to_owned()));
    assert_eq!(rows["notice_outbox"].1.len(), 3);
    let objects_before = objects(&path);
    let head_before = head(&path);

    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, Some(16));
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    let objects_after = objects(&path);
    assert_eq!(objects_after, current_objects());
    let added: Vec<&String> = objects_after
        .iter()
        .filter(|o| !objects_before.contains(o))
        .collect();
    let mut want: Vec<&str> = objects_since_18();
    want.push("table tenant_export_cursors");
    want.sort_unstable();
    assert_eq!(added, want);
    assert!(objects_kept(&objects_before, &objects_after));
    let after = dump(&path);
    // Every old row kept, the added `tenant` of each notice the text `default`.
    assert_rows_kept(&rows, &after);
    assert_eq!(after.len(), rows.len() + 2 + TABLES_SINCE_21);
    assert!(after["tenant_export_cursors"].1.is_empty());
    assert_eq!(head(&path), head_before);
    let c = log.export_cursor("siem").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.active), (0, true));
    assert!(log.verify_chain_signed(&keys(&issuer)).unwrap().ok);

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(open_notices(&store, &default), notices_before);
    let other = attenuo_core::TenantId::parse("team-a").unwrap();
    assert!(open_notices(&store, &other).is_empty());
    assert_eq!(
        attenuo_audit::NoticeOutboxIn::outbox_open_count_of(&store, &other, "approval.").unwrap(),
        0
    );
    // A new notice of the default tenant takes the next row after the old ones.
    let row = store
        .outbox_insert(
            NewNotice {
                event_id: "event-new",
                kind: "approval.expired",
                approval_id: "about-new",
                body: b"{}",
            },
            t0(),
        )
        .unwrap()
        .unwrap();
    assert!(row > 3);
}

/// Migration 17 rewrites no row of the outbox: adding a column with a constant default writes
/// the schema only, so a file with twenty times the notices has the step write the same WAL
/// frames.
#[test]
fn migration_17_rewrites_no_notice() {
    let dir = tempfile::tempdir().unwrap();
    let frames = |n: usize| {
        let path = dir.path().join(format!("v16-{n}.sqlite"));
        drop(SqliteLeaseStore::open(&path).unwrap());
        let mut conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_tenant_notify_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 16).unwrap();
        conn.execute_batch(&format!(
            "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < {n})
             INSERT INTO notice_outbox (event_id, kind, approval_id, body, created_at)
                 SELECT 'event-' || i, 'approval.pending', 'about-' || i,
                 zeroblob(200), 0 FROM k;"
        ))
        .unwrap();
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        let state = attenuo_audit::sqlite::migrate_to_for_tests(&mut conn, 17).unwrap();
        assert_eq!((state.version, state.migrated_from), (17, Some(16)));
        let frames = wal_frames(&path);
        drop(conn);
        (size, frames)
    };
    let (small_size, small) = frames(500);
    let (big_size, big) = frames(10_000);
    assert!(
        big_size > 5 * small_size,
        "the big file holds far more pages: {small_size} and {big_size} bytes"
    );
    assert!(small > 0, "the migration writes the schema change");
    assert!(
        big <= small + 4,
        "the frames written stay flat as the notices grow: {small} for 500, {big} for 10000"
    );
}

/// `min_reader_version` of `audit_meta`, read straight from the file.
fn reader_version_row(path: &Path) -> Option<String> {
    use rusqlite::OptionalExtension;
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT CAST(value AS TEXT) FROM audit_meta WHERE key = 'min_reader_version'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}

/// A version 17 file with rows in every table migration 18 touches (`audit_meta`, a signed
/// log, the lease-store tables and a notice) gains `min_reader_version` = 1, the empty
/// `tenant_names` and the guards of the markers, and nothing else: every row is kept, the
/// head is where it was, the signed chain verifies, and the log appends as before.
#[test]
fn migration_18_keeps_every_row_and_adds_the_gate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v17.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 9);
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_tenant_rows(&store);
        store
            .outbox_insert(
                NewNotice {
                    event_id: "event-0",
                    kind: "approval.pending",
                    approval_id: "about-0",
                    body: b"{}",
                },
                t0(),
            )
            .unwrap()
            .unwrap();
    }
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_tenancy_gate_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 17).unwrap();
    }
    assert_eq!(reader_version_row(&path), None);
    let rows = dump(&path);
    assert!(!rows.contains_key("tenant_names"));
    assert!(!rows["audit_meta"].1.is_empty());
    assert!(!rows["audit"].1.is_empty());
    assert!(!rows["checkpoints"].1.is_empty());
    assert!(!rows["leases"].1.is_empty());
    assert!(!rows["notice_outbox"].1.is_empty());
    let objects_before = objects(&path);
    let head_before = head(&path);

    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 7);
    assert_eq!(log.schema().migrated_from, Some(17));
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    assert_eq!(reader_version_row(&path).as_deref(), Some("1"));
    let objects_after = objects(&path);
    assert_eq!(objects_after, current_objects());
    let added: Vec<&String> = objects_after
        .iter()
        .filter(|o| !objects_before.contains(o))
        .collect();
    assert_eq!(added, objects_since_18());
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    assert_eq!(after.len(), rows.len() + 1 + TABLES_SINCE_21);
    assert!(after["tenant_names"].1.is_empty());
    assert_eq!(head(&path), head_before);
    assert!(log.verify_chain_signed(&keys(&issuer)).unwrap().ok);
    let next = log.append(record(9)).unwrap();
    assert_eq!(next.seq as i64, head_before.0 + 1);
    assert!(log.verify_chain_signed(&keys(&issuer)).unwrap().ok);
}

/// Migration 18 rewrites no row: it inserts one row of `audit_meta` and makes a table and
/// triggers, so a file with twenty times the log entries and notices has the step write the
/// same WAL frames.
#[test]
fn migration_18_rewrites_no_row() {
    let dir = tempfile::tempdir().unwrap();
    let frames = |n: usize| {
        let path = dir.path().join(format!("v17-{n}.sqlite"));
        drop(SqliteLeaseStore::open(&path).unwrap());
        let mut conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_tenancy_gate_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 17).unwrap();
        conn.execute_batch(&format!(
            "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < {n})
             INSERT INTO notice_outbox (event_id, kind, approval_id, body, created_at)
                 SELECT 'event-' || i, 'approval.pending', 'about-' || i,
                 zeroblob(200), 0 FROM k;
             WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < {n})
             INSERT INTO leases (id, parent, expires_at)
                 SELECT 'bulk-' || i, NULL, '2030-01-01T00:00:00Z' FROM k;"
        ))
        .unwrap();
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        let state = attenuo_audit::sqlite::migrate_to_for_tests(&mut conn, 18).unwrap();
        assert_eq!((state.version, state.migrated_from), (18, Some(17)));
        let frames = wal_frames(&path);
        drop(conn);
        (size, frames)
    };
    let (small_size, small) = frames(500);
    let (big_size, big) = frames(10_000);
    assert!(
        big_size > 5 * small_size,
        "the big file holds far more pages: {small_size} and {big_size} bytes"
    );
    assert!(small > 0, "the migration writes the schema change");
    assert!(
        big <= small + 4,
        "the frames written stay flat as the rows grow: {small} for 500, {big} for 10000"
    );
}

/// A version 18 file with the chains of two tenants, signed every two entries, one of them
/// pruned through 2, and the default chain: what migration 19 finds.
fn v18_file_with_chains(path: &Path, issuer: &Issuer) {
    let (a, b) = (
        attenuo_core::TenantId::parse("chain-a").unwrap(),
        attenuo_core::TenantId::parse("chain-b").unwrap(),
    );
    {
        let log = SqliteAudit::open(path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 2);
        let plain = attenuo_audit::ChainOptions::default();
        for i in 0..6 {
            log.chain_append(&a, record(i), plain).unwrap();
            log.chain_append(&b, record(10 + i), plain).unwrap();
            log.append(record(20 + i)).unwrap();
        }
        log.chain_settle_checkpoints(&a).unwrap();
        log.chain_settle_checkpoints(&b).unwrap();
        log.settle_checkpoints().unwrap();
        let rb = log.chain_retention(&b).unwrap();
        rb.prune_through_expecting(
            2,
            None,
            &attenuo_audit::PruneExpect::default(),
            &attenuo_audit::PruneLimits {
                min_age: Duration::ZERO,
                sink: None,
                now: time::OffsetDateTime::now_utc() + Duration::days(365),
            },
            &|args: &serde_json::Value| {
                let mut r = record(99);
                r.tool = attenuo_audit::PRUNE_TOOL.into();
                r.server = "attenuo".into();
                r.kind = attenuo_core::RecordKind::Admin;
                r.decision = attenuo_core::Decision::Allow;
                r.originating_subject = "urn:attenuo:admin".into();
                r.arguments_digest =
                    attenuo_core::ToolCall::new("attenuo", attenuo_audit::PRUNE_TOOL, args.clone())
                        .arguments_digest();
                r
            },
        )
        .unwrap();
        while !rb.prune_step(100).unwrap().done {}
    }
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(attenuo_audit::sqlite::undo_imported_chains_sql())
        .unwrap();
    conn.pragma_update(None, "user_version", 18).unwrap();
}

/// Migration 19 on a version 18 file with tenant chains: every row kept, `chain_meta` given
/// `base_seq` 0 in each row (every chain there was started by the store), the same objects by
/// name, and each chain verifying and going on as before.
#[test]
fn migration_19_keeps_every_row_and_each_chain_native() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v18.sqlite");
    let issuer = issuer();
    v18_file_with_chains(&path, &issuer);
    let rows = dump(&path);
    assert_eq!(
        rows["chain_meta"].0,
        ["tenant", "genesis_version", "v2_from_seq", "genesis_hash"]
    );
    assert_eq!(rows["chain_meta"].1.len(), 2);
    assert!(!rows["tenant_audit_anchors"].1.is_empty());
    let objects_before = objects(&path);
    let head_before = head(&path);

    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2);
    assert_eq!(log.schema().migrated_from, Some(18));
    assert_eq!(user_version(&path), i64::from(SCHEMA_VERSION));
    assert_eq!(objects(&path), current_objects());
    let mut and_newer: Vec<String> = objects_before
        .iter()
        .filter(|o| !SIGN_INS_GONE.contains(&o.as_str()))
        .cloned()
        .chain(
            MIGRATION_21_OBJECTS
                .iter()
                .chain(MIGRATION_22_OBJECTS)
                .chain(DELEGATED_KEYS_OBJECTS)
                .chain(MIGRATION_24_OBJECTS)
                .chain(SINK_NOTES_OBJECTS)
                .chain(SIGN_INS_OBJECTS)
                .chain(KEY_HISTORY_OBJECTS)
                .chain(USER_CONNECTIONS_OBJECTS)
                .map(|o| (*o).to_owned()),
        )
        .collect();
    and_newer.sort_unstable();
    assert_eq!(
        objects(&path),
        and_newer,
        "the same objects by name, but for what the migrations since 21 add and drop"
    );
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    assert_eq!(after.len(), rows.len() + TABLES_SINCE_21);
    assert_eq!(
        after["chain_meta"].0.last().map(String::as_str),
        Some("base_seq")
    );
    assert!(after["chain_meta"].1.iter().all(|r| r.ends_with("|i:0")));
    for table in [
        "tenant_audit",
        "tenant_checkpoints",
        "tenant_audit_anchors",
        "audit",
    ] {
        assert_eq!(after[table], rows[table], "{table}");
    }
    assert_eq!(head(&path), head_before);
    let keys = keys(&issuer);
    for name in ["chain-a", "chain-b"] {
        let t = attenuo_core::TenantId::parse(name).unwrap();
        assert_eq!(
            log.chain_meta(&t).unwrap(),
            Some(attenuo_audit::ChainMeta::NATIVE)
        );
        let report = log.chain_verify_signed(&t, &keys).unwrap();
        assert!(report.ok, "{name}: {report:?}");
        let next = log
            .chain_append(&t, record(50), attenuo_audit::ChainOptions::default())
            .unwrap();
        assert_eq!(next.record.tenant.as_deref(), Some(name));
        log.chain_settle_checkpoints(&t).unwrap();
        assert!(log.chain_verify_signed(&t, &keys).unwrap().ok, "{name}");
    }
    assert!(log.verify_chain_signed(&keys).unwrap().ok);
}

/// Migration 19 rewrites no row but those of `chain_meta` (one per tenant chain): a file with
/// ten times the rows of a tenant's chain has the step write the same WAL frames.
#[test]
fn migration_19_rewrites_no_row_of_a_chain() {
    let dir = tempfile::tempdir().unwrap();
    let frames = |n: usize| {
        let path = dir.path().join(format!("v18-{n}.sqlite"));
        {
            let log = SqliteAudit::open(&path).unwrap();
            let t = attenuo_core::TenantId::parse("chain-a").unwrap();
            let rows: Vec<_> = (0..n).map(record).collect();
            for chunk in rows.chunks(500) {
                for r in chunk {
                    log.chain_append(&t, r.clone(), attenuo_audit::ChainOptions::default())
                        .unwrap();
                }
            }
        }
        let mut conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_imported_chains_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 18).unwrap();
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        let state = attenuo_audit::sqlite::migrate_to_for_tests(&mut conn, 19).unwrap();
        assert_eq!((state.version, state.migrated_from), (19, Some(18)));
        let frames = wal_frames(&path);
        drop(conn);
        (size, frames)
    };
    let (small_size, small) = frames(300);
    let (big_size, big) = frames(4_000);
    assert!(
        big_size > 5 * small_size,
        "the big file holds far more pages: {small_size} and {big_size} bytes"
    );
    assert!(small > 0, "the migration writes the schema change");
    assert!(
        big <= small + 4,
        "the frames written stay flat as the rows grow: {small} for 300, {big} for 4000"
    );
}

/// The triggers of `conn`, by table and by the event they run on (`BEFORE INSERT` and so on),
/// each group in the order SQLite keeps them (`rowid`, the order they were made in, which sets
/// the order the group runs in), each with its SQL with the white space folded.
fn triggers_in_order(conn: &Connection) -> Vec<(String, String, String, String)> {
    let mut stmt = conn
        .prepare(
            "SELECT tbl_name, name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY rowid",
        )
        .unwrap();
    let mut all: Vec<(String, String, String, String)> = stmt
        .query_map([], |r| {
            let sql: String = r.get(2)?;
            let sql = sql.split_whitespace().collect::<Vec<_>>().join(" ");
            let event = ["BEFORE", "AFTER"]
                .iter()
                .flat_map(|w| ["INSERT", "UPDATE", "DELETE"].map(|e| format!("{w} {e}")))
                .find(|e| sql.contains(&format!(" {e} ON ")))
                .unwrap_or_default();
            Ok((r.get(0)?, event, r.get(1)?, sql))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    // A stable sort: each group keeps the order of its rowids.
    all.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    all
}

/// The undo of migration 19 that the tests make a version 18 file with gives every table the
/// triggers of a file migrated to 18 and no further, with the same SQL, each table's triggers
/// of one event in the same order: two guards of one table can depend on which runs first.
#[test]
fn the_undo_of_migration_19_gives_the_triggers_of_version_18_in_order() {
    let mut eighteen = Connection::open_in_memory().unwrap();
    attenuo_audit::sqlite::migrate_to_for_tests(&mut eighteen, 18).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("undone.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let undone = Connection::open(&path).unwrap();
    undone
        .execute_batch(attenuo_audit::sqlite::undo_imported_chains_sql())
        .unwrap();
    assert_eq!(triggers_in_order(&undone), triggers_in_order(&eighteen));
}

/// Frames the WAL holds now, read on another connection.
fn wal_frames(path: &Path) -> i64 {
    let conn = Connection::open(path).unwrap();
    conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| r.get::<_, i64>(1))
        .unwrap()
}

/// A version 10 file with `n` rows in the big lease-store tables (leases, subjects, bindings,
/// approvals, run-limit charges), and a fixed handful in `lease_sessions` and `run_spans`,
/// checkpointed, so that its WAL is empty.
fn v10_file_with(path: &Path, n: usize) {
    {
        let store = SqliteLeaseStore::open(path).unwrap();
        write_tenant_rows(&store);
    }
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(&format!(
        "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < {n})
         INSERT INTO leases (id, parent, expires_at)
             SELECT 'bulk-' || i, NULL, '2030-01-01T00:00:00Z' FROM k;
         INSERT INTO lease_subjects (id, subject) SELECT id, 'subject-' || id FROM leases
             WHERE id LIKE 'bulk-%';
         INSERT INTO lease_bindings (id, binding) SELECT id, 'binding-of-' || id FROM leases
             WHERE id LIKE 'bulk-%';
         INSERT INTO budget_charges (decision_id, lease, cap, kind, arg, value, amount, at)
             SELECT 'd-' || id, id, 0, 'calls', '', '', 1, '2026-10-22T21:00:00Z' FROM leases
             WHERE id LIKE 'bulk-%';"
    ))
    .unwrap();
    without_tenant(&conn);
    conn.pragma_update(None, "user_version", 10).unwrap();
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
}

/// ADR-0039 fact 1, on SQLite: migration 11 adds the column without rewriting a table. The
/// WAL frames the migrations up to version 15 write (and nothing else)
/// are the same for a file with twenty times the rows in the big tables; a migration that
/// wrote every row would write frames in proportion. `lease_sessions` (rebuilt for its new
/// key) and the span index (its index made again) are kept the same size in both files: those
/// two are rewritten, by design, and are bounded by retention.
#[test]
fn migration_11_rewrites_no_big_table() {
    let dir = tempfile::tempdir().unwrap();
    let frames = |n: usize| {
        let path = dir.path().join(format!("rows-{n}.sqlite"));
        v10_file_with(&path, n);
        let size = std::fs::metadata(&path).unwrap().len();
        // Up to version 15: migration 16 builds indexes on the big tables, which writes pages
        // in proportion to their rows by design (`migration_16_keeps_every_row`).
        let mut conn = Connection::open(&path).unwrap();
        let state = attenuo_audit::sqlite::migrate_to_for_tests(&mut conn, 15).unwrap();
        assert_eq!((state.version, state.migrated_from), (15, Some(10)));
        let frames = wal_frames(&path);
        drop(conn);
        (size, frames)
    };
    let (small_size, small) = frames(500);
    let (big_size, big) = frames(10_000);
    assert!(
        big_size > 5 * small_size,
        "the big file holds far more pages: {small_size} and {big_size} bytes"
    );
    assert!(small > 0, "the migration writes the schema change");
    assert!(
        big <= small + 4,
        "the frames written stay flat as rows grow: {small} for 500 rows, {big} for 10000"
    );
}

/// Migration 20 (key ceilings per chain, a Postgres table) moves `user_version` only on
/// SQLite: a current file taken back to 19 is brought to 20 with the same objects and rows and
/// the same audit head; it opens (at the current version), answers as before, and its log
/// still verifies.
#[test]
fn migration_20_moves_only_the_version_on_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v19.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    let answers = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_tenant_rows(&store);
        tenant_answers(&store)
    };
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_customer_keys_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 19).unwrap();
    }
    let (rows, objects_before, head_before) = (dump(&path), objects(&path), head(&path));
    let state =
        attenuo_audit::sqlite::migrate_to_for_tests(&mut Connection::open(&path).unwrap(), 20)
            .unwrap();
    assert_eq!((state.version, state.migrated_from), (20, Some(19)));
    assert_eq!(objects(&path), objects_before);
    assert_eq!(dump(&path), rows);
    assert_eq!(head(&path), head_before);
    assert_eq!(user_version(&path), 20);
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(
        (store.schema().version, store.schema().migrated_from),
        (SCHEMA_VERSION, Some(20))
    );
    assert_eq!(tenant_answers(&store), after_the_left_out(&answers));
    assert!(SqliteAudit::open(&path).unwrap().verify_chain().unwrap().ok);
}

/// A version 20 file with the default chain, the chains of two tenants, and an export cursor
/// of each kind: what migration 21 finds.
fn v20_file_with_cursors(path: &Path, issuer: &Issuer) {
    let (a, b) = (
        attenuo_core::TenantId::parse("chain-a").unwrap(),
        attenuo_core::TenantId::parse("chain-b").unwrap(),
    );
    {
        let log = SqliteAudit::open(path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 2);
        let plain = attenuo_audit::ChainOptions::default();
        for i in 0..6 {
            log.chain_append(&a, record(i), plain).unwrap();
            // The same record id in two chains: a record id is unique per chain only.
            log.chain_append(&b, record(i), plain).unwrap();
            log.append(record(20 + i)).unwrap();
        }
        let store = SqliteLeaseStore::open(path).unwrap();
        write_tenant_rows(&store);
    }
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(attenuo_audit::sqlite::undo_customer_keys_sql())
        .unwrap();
    conn.execute_batch(
        "INSERT INTO audit_export_cursors (name, delivered_seq, created_at, blind_key)
             VALUES ('siem', 3, '2026-10-22T21:00:00Z', zeroblob(32));
         INSERT INTO tenant_export_cursors (tenant, name, delivered_seq, created_at, blind_key)
             VALUES ('chain-a', 'siem', 2, '2026-10-22T21:00:00Z', zeroblob(32));",
    )
    .unwrap();
    conn.pragma_update(None, "user_version", 20).unwrap();
}

/// Migration 21 on a version 20 file: every row kept (the cursors' `blind_key_wrapped` NULL,
/// `entry_hash_sealed` added to `audit_meta`), the objects of a new file, both record id
/// indexes unique, the same head, and every chain verifying and going on.
#[test]
fn migration_21_keeps_every_row_and_makes_record_ids_unique() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v20.sqlite");
    let issuer = issuer();
    v20_file_with_cursors(&path, &issuer);
    let rows = dump(&path);
    assert_eq!(rows["audit_export_cursors"].1.len(), 1);
    assert_eq!(rows["tenant_export_cursors"].1.len(), 1);
    assert!(!rows.contains_key("encryption_keys"));
    let head_before = head(&path);
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(
        (store.schema().version, store.schema().migrated_from),
        (SCHEMA_VERSION, Some(20))
    );
    drop(store);
    assert_eq!(objects(&path), current_objects());
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    for t in ["audit_export_cursors", "tenant_export_cursors"] {
        assert_eq!(
            after[t].0.last().map(String::as_str),
            Some("blind_key_wrapped")
        );
        assert_eq!(after[t].1.len(), 1, "{t}");
    }
    for t in ["encryption_keys", "encryption_state", "encryption_forget"] {
        assert!(after[t].1.is_empty(), "{t}");
    }
    let sealed: String = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT value FROM audit_meta WHERE key = 'entry_hash_sealed'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(sealed, attenuo_audit::seal::ENTRY_HASH_SEALED_VERSION);
    for index in ["audit_record_id_idx", "tenant_audit_record_id_idx"] {
        let sql: String = Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1",
                [index],
                |r| r.get(0),
            )
            .unwrap();
        assert!(sql.starts_with("CREATE UNIQUE INDEX"), "{sql}");
    }
    assert_eq!(head(&path), head_before);
    let keys = keys(&issuer);
    let log = SqliteAudit::open(&path).unwrap();
    assert!(log.verify_chain_signed(&keys).unwrap().ok);
    for name in ["chain-a", "chain-b"] {
        let t = attenuo_core::TenantId::parse(name).unwrap();
        assert!(log.chain_verify_signed(&t, &keys).unwrap().ok, "{name}");
        log.chain_append(&t, record(50), attenuo_audit::ChainOptions::default())
            .unwrap();
    }
    log.append(record(50)).unwrap();
}

/// A version 20 file whose default chain or tenant chain holds a record id twice (a file
/// changed outside attenuo) is refused by migration 21, which names the chain and the id,
/// and is left at version 20 with nothing changed.
#[test]
fn migration_21_refuses_a_record_id_twice_in_a_chain() {
    use rusqlite::OptionalExtension;
    let dir = tempfile::tempdir().unwrap();
    let issuer = issuer();
    for (table, chain) in [
        ("audit", "the default chain"),
        ("tenant_audit", "tenant chain-a"),
    ] {
        let path = dir.path().join(format!("{table}.sqlite"));
        v20_file_with_cursors(&path, &issuer);
        let conn = Connection::open(&path).unwrap();
        let filter = if table == "audit" {
            ""
        } else {
            "AND tenant = 'chain-a'"
        };
        // The guard of the tenants' rows is put aside for the change, then made again as it
        // was.
        let guard: Option<String> = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'trigger' \
                 AND name = 'tenant_audit_no_update' AND tbl_name = ?1",
                [table],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        if guard.is_some() {
            conn.execute_batch("DROP TRIGGER tenant_audit_no_update")
                .unwrap();
        }
        conn.execute_batch(&format!(
            "UPDATE {table} SET record_json = (SELECT record_json FROM {table} WHERE seq = 1 \
             {filter}) WHERE seq = 2 {filter};"
        ))
        .unwrap();
        if let Some(guard) = guard {
            conn.execute_batch(&guard).unwrap();
        }
        drop(conn);
        let before = master(&path);
        let err = SqliteAudit::open(&path).unwrap_err().to_string();
        assert!(err.contains(chain), "{err}");
        assert!(err.contains("more than once"), "{err}");
        assert_eq!(user_version(&path), 20);
        assert_eq!(master(&path), before);
    }
}

/// The shape of every table of `conn`: its columns (name, type, not null, default, key), its
/// indexes (name, unique, columns or expression), and its `CHECK`s as written.
fn shape(conn: &Connection) -> Vec<String> {
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'              ORDER BY name",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut out = Vec::new();
    for t in tables {
        let cols: Vec<String> = conn
            .prepare("SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info(?1)")
            .unwrap()
            .query_map([&t], |r| {
                Ok(format!(
                    "{}:{}:{}:{:?}:{}",
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)?
                ))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        out.push(format!("table {t} {}", cols.join(" ")));
        let sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [&t],
                |r| r.get(0),
            )
            .unwrap();
        let body = sql.split_whitespace().collect::<Vec<_>>().join(" ");
        let body = &body[body.find('(').unwrap()..];
        out.push(format!("body {t} {body}"));
    }
    let indexes: Vec<(String, Option<String>)> = conn
        .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'index' ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for (name, sql) in indexes {
        let sql = sql.map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "));
        out.push(format!("index {name} {sql:?}"));
    }
    out
}

/// The undo of migration 21 that the tests make a version 20 file with gives the tables,
/// columns, checks, indexes and triggers (in order) of a file migrated to 20 and no further.
#[test]
fn the_undo_of_migration_21_gives_the_schema_of_version_20() {
    let mut twenty = Connection::open_in_memory().unwrap();
    attenuo_audit::sqlite::migrate_to_for_tests(&mut twenty, 20).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("undone.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let undone = Connection::open(&path).unwrap();
    assert_ne!(shape(&undone), shape(&twenty));
    undone
        .execute_batch(attenuo_audit::sqlite::undo_customer_keys_sql())
        .unwrap();
    assert_eq!(shape(&undone), shape(&twenty));
    assert_eq!(triggers_in_order(&undone), triggers_in_order(&twenty));
}

/// The bounds of the console's tables in the tests of migration 22.
fn console_limits() -> attenuo_audit::ConsoleLimits {
    attenuo_audit::ConsoleLimits {
        idle_seconds: 900,
        touch_every_seconds: 60,
        clock_step_seconds: 60,
        max_sessions: 10,
        max_sessions_per_subject: 5,
    }
}

/// Migration 22 on a version 21 file with a session: it stays, belongs to no account and names
/// no client id, the new tables are empty, and a person blocked after the migration cannot
/// finish a sign-in that was started before the block.
#[test]
fn migration_22_keeps_sessions_and_adds_empty_account_tables() {
    use attenuo_audit::{
        AccountBounds, AccountCreate, AccountRule, ConsoleAccountStore, ConsoleSession,
        ConsoleSessionStore, ConsoleSignIn, NewAccount, SessionPut, UnknownAccounts,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v21.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    let limits = console_limits();
    let session = ConsoleSession {
        id_sha256: [3; 32],
        issuer: "https://idp.example".into(),
        subject: "s".into(),
        display: "S".into(),
        claims: serde_json::Map::new(),
        role: "viewer".into(),
        csrf_sha256: [4; 32],
        auth_time: None,
        acr: None,
        created_at: 1_000,
        last_seen: 1_000,
        expires_at: 9_000,
        external_id: None,
        client_id: None,
    };
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        store
            .console_create_session(&session, &limits, 1_000)
            .unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_console_accounts_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 21).unwrap();
    }
    let rows = dump(&path);
    let (objects_before, head_before) = (objects(&path), head(&path));
    assert!(!rows.contains_key("console_accounts"));

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(
        (store.schema().version, store.schema().migrated_from),
        (SCHEMA_VERSION, Some(21))
    );
    assert_eq!(objects(&path), current_objects());
    let added: Vec<String> = objects(&path)
        .into_iter()
        .filter(|o| !objects_before.contains(o))
        .collect();
    // The steps after it ran too: from version 21 the open goes through all of them.
    let mut want = [
        MIGRATION_22_OBJECTS,
        DELEGATED_KEYS_OBJECTS,
        MIGRATION_24_OBJECTS,
        SINK_NOTES_OBJECTS,
        SIGN_INS_OBJECTS,
        KEY_HISTORY_OBJECTS,
        USER_CONNECTIONS_OBJECTS,
    ]
    .concat();
    want.sort_unstable();
    assert_eq!(added, want);
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    assert_eq!(after.len(), rows.len() + ACCOUNT_TABLES.len() + 4);
    for t in ACCOUNT_TABLES.into_iter().chain([
        "delegated_keys",
        "sink_notes",
        "key_history",
        "user_connections",
    ]) {
        assert!(after[t].1.is_empty(), "{t} starts empty");
    }
    assert_eq!(head(&path), head_before);
    assert_eq!(
        store
            .console_peek_session(&[3; 32], &limits, 1_000)
            .unwrap(),
        Some(session.clone())
    );

    // Two sign-ins in progress: one finishes, and one is too old after a block of the person.
    let started = |state: u8| ConsoleSignIn {
        state_sha256: [state; 32],
        started_at: 1_000,
        counters: store.console_sign_in_counters().unwrap(),
    };
    let (first, second) = (started(1), started(2));
    let bounds = AccountBounds {
        sessions: limits,
        max_accounts: 5,
        max_groups: 5,
        max_members: 5,
    };
    let rule = AccountRule {
        external_id: "e",
        unknown: UnknownAccounts::Refuse,
    };
    let finish = |sign_in: &ConsoleSignIn, id: u8| {
        let session = ConsoleSession {
            id_sha256: [id; 32],
            ..session.clone()
        };
        store
            .console_finish_sign_in(sign_in, &session, Some(&rule), &limits, 1_000)
            .unwrap()
    };
    let new = NewAccount {
        external_id: "e".into(),
        user_name: Some("s@corp.example".into()),
        active: true,
        refused: false,
        seen_last_change: None,
    };
    let made = store
        .console_create_account(&session.issuer, &new, &bounds, 1_000)
        .unwrap();
    let AccountCreate::Created { account, .. } = made else {
        panic!("{made:?}");
    };
    assert_eq!(finish(&first, 5), SessionPut::Created { ended: 0 });
    for active in [false, true] {
        let update = attenuo_audit::AccountUpdate {
            active: vec![active],
            ..Default::default()
        };
        store
            .console_update_account(&session.issuer, &account.id, &update, &bounds, 1_000)
            .unwrap()
            .unwrap();
    }
    assert_eq!(finish(&second, 6), SessionPut::SignInAgain);
}

/// The undo of migration 22 gives the schema of a file migrated to 21 and no further.
#[test]
fn the_undo_of_migration_22_gives_the_schema_of_version_21() {
    let mut before = Connection::open_in_memory().unwrap();
    attenuo_audit::sqlite::migrate_to_for_tests(&mut before, 21).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("undone.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let undone = Connection::open(&path).unwrap();
    assert_ne!(shape(&undone), shape(&before));
    undone
        .execute_batch(attenuo_audit::sqlite::undo_console_accounts_sql())
        .unwrap();
    assert_eq!(shape(&undone), shape(&before));
    assert_eq!(triggers_in_order(&undone), triggers_in_order(&before));
}

/// What the tables of migration 22 refuse, whoever writes.
#[test]
fn the_account_tables_refuse_what_no_store_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("checks.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    let account = |id: &str, external: &str, key: &str, state: &str| {
        conn.execute(
            "INSERT INTO console_accounts (id, issuer, external_id, user_name, user_name_key, \
             state, created_at, updated_at) VALUES (?1, 'i', ?2, ?3, ?3, ?4, 1, 1)",
            [id, external, key, state],
        )
    };
    account("a", "e1", "ann", "active").unwrap();
    account("b", "e2", "ann", "deleted").unwrap();
    for (id, external, key, state) in [
        ("c", "e1", "cat", "active"),
        ("c", "e3", "ann", "inactive"),
        ("c", "e3", "cat", "gone"),
    ] {
        assert!(account(id, external, key, state).is_err(), "{state} {key}");
    }
    let refused = [
        "UPDATE console_accounts SET last_change = -1",
        "UPDATE console_accounts SET held = 2",
        "INSERT INTO console_scim_state (id) VALUES (2)",
        "INSERT INTO console_scim_state (id, issuer) VALUES (1, 'i')",
        "INSERT INTO console_scim_state (id, issuer, client_id, join_claim, unknown_accounts) \
         VALUES (1, 'i', 'c', 'oid', 'maybe')",
        "INSERT INTO console_groups (id, issuer, display_name, display_name_key, created_at, \
         updated_at) VALUES ('g', 'i', 'G', 'g', 1, 1), ('h', 'i', 'G', 'g', 1, 1)",
        "INSERT INTO console_groups (id, issuer, display_name, display_name_key, external_id, \
         created_at, updated_at) VALUES ('g', 'i', 'G', 'g', 'e', 1, 1), \
         ('h', 'i', 'H', 'h', 'e', 1, 1)",
    ];
    for sql in refused {
        assert!(conn.execute_batch(sql).is_err(), "{sql}");
    }
    conn.execute_batch(
        "INSERT INTO console_scim_state (id, issuer, client_id, join_claim, unknown_accounts) \
         VALUES (1, 'i', 'c', 'oid', 'allow');
         INSERT INTO console_groups (id, issuer, display_name, display_name_key, external_id, \
         created_at, updated_at) VALUES ('g', 'i', 'G', 'g', NULL, 1, 1), \
         ('h', 'i', 'G', 'g', 'e', 1, 1);",
    )
    .unwrap();
}

/// The migration of the delegated token keys on a file of the version before: every row kept,
/// those of the console's accounts and groups too, the one new table empty with its index and
/// triggers, the same answers and the same head, and a key can be written.
#[test]
fn the_delegated_keys_migration_keeps_every_row_and_adds_an_empty_table() {
    use attenuo_audit::{
        AccountBounds, AccountCreate, ConsoleAccountStore, DelegatedKeyRow, DelegatedKeysIn,
        GroupCreate, NewAccount, NewGroup,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("before.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    let answers = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_tenant_rows(&store);
        let bounds = AccountBounds {
            sessions: console_limits(),
            max_accounts: 5,
            max_groups: 5,
            max_members: 5,
        };
        let idp = "https://idp.example";
        let blocked = NewAccount {
            external_id: "e".into(),
            user_name: Some("s@corp.example".into()),
            active: false,
            refused: false,
            seen_last_change: None,
        };
        let made = store
            .console_create_account(idp, &blocked, &bounds, 1_000)
            .unwrap();
        let AccountCreate::Created { account, .. } = made else {
            panic!("{made:?}");
        };
        let group = NewGroup {
            display_name: "Admins".into(),
            external_id: None,
            members: vec![account.id],
            refused: false,
            unread_members: false,
        };
        let made = store
            .console_create_group(idp, &group, &bounds, 1_000)
            .unwrap();
        assert!(matches!(made, GroupCreate::Created { .. }), "{made:?}");
        tenant_answers(&store)
    };
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_delegated_keys_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 22).unwrap();
    }
    let (rows, objects_before, head_before) = (dump(&path), objects(&path), head(&path));
    assert!(!rows.contains_key("delegated_keys"));
    for t in ACCOUNT_TABLES {
        assert_eq!(rows[t].1.len(), 1, "{t} holds a row");
    }

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(
        (store.schema().version, store.schema().migrated_from),
        (SCHEMA_VERSION, Some(22))
    );
    assert_eq!(objects(&path), current_objects());
    let added: Vec<String> = objects(&path)
        .into_iter()
        .filter(|o| !objects_before.contains(o))
        .collect();
    let mut want = [
        DELEGATED_KEYS_OBJECTS,
        MIGRATION_24_OBJECTS,
        SINK_NOTES_OBJECTS,
        SIGN_INS_OBJECTS,
        KEY_HISTORY_OBJECTS,
        USER_CONNECTIONS_OBJECTS,
    ]
    .concat();
    want.sort_unstable();
    assert_eq!(added, want, "the steps after it ran too");
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    assert_eq!(after.len(), rows.len() + 4);
    for t in [
        "delegated_keys",
        "sink_notes",
        "key_history",
        "user_connections",
    ] {
        assert!(after[t].1.is_empty(), "{t}");
    }
    assert_eq!(head(&path), head_before);
    assert_eq!(tenant_answers(&store), after_the_left_out(&answers));
    assert!(SqliteAudit::open(&path).unwrap().verify_chain().unwrap().ok);

    let now = time::macros::datetime!(2026-12-23 10:00 UTC);
    let tenant = attenuo_core::TenantId::default_tenant();
    let certificate = issuer
        .certify(
            &attenuo_token::DelegatedKey::generate().unwrap(),
            tenant.as_str(),
            "node-a",
            now,
            now + time::Duration::hours(1),
            now + time::Duration::hours(2),
        )
        .unwrap();
    let row = DelegatedKeyRow::new(&tenant, &certificate, None, now).unwrap();
    assert!(store.insert_delegated_key(&tenant, &row).unwrap());
    assert_eq!(store.delegated_keys_in_force(&tenant, now).unwrap(), [row]);
}

/// The undo that the tests make a file of the version before with gives the schema of a file
/// migrated to that version and no further.
#[test]
fn the_undo_of_the_delegated_keys_gives_the_schema_of_the_version_before() {
    let mut before = Connection::open_in_memory().unwrap();
    attenuo_audit::sqlite::migrate_to_for_tests(&mut before, 22).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("undone.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let undone = Connection::open(&path).unwrap();
    assert_ne!(shape(&undone), shape(&before));
    undone
        .execute_batch(attenuo_audit::sqlite::undo_delegated_keys_sql())
        .unwrap();
    assert_eq!(shape(&undone), shape(&before));
    assert_eq!(triggers_in_order(&undone), triggers_in_order(&before));
}

/// The step of the notes of deliveries, and those after it, on a file of the version before:
/// every row kept, the new tables empty, and the newest checkpoint owed until a delivery of it is
/// noted.
#[test]
fn the_step_of_the_sink_notes_adds_an_empty_table() {
    use attenuo_audit::AuditChainsIn;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("before.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_sign_ins_sql())
            .unwrap();
        conn.execute_batch("DROP TABLE sink_notes").unwrap();
        conn.pragma_update(None, "user_version", 26).unwrap();
    }
    let (rows, objects_before, head_before) = (dump(&path), objects(&path), head(&path));
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_delivery_sink("a-sink");
    assert_eq!(log.schema().migrated_from, Some(26));
    assert_eq!(objects(&path), current_objects());
    let added: Vec<String> = objects(&path)
        .into_iter()
        .filter(|o| !objects_before.contains(o))
        .collect();
    let mut want = [
        SINK_NOTES_OBJECTS,
        SIGN_INS_OBJECTS,
        KEY_HISTORY_OBJECTS,
        USER_CONNECTIONS_OBJECTS,
    ]
    .concat();
    want.sort_unstable();
    assert_eq!(added, want, "the steps after it ran too");
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    assert_eq!(after.len(), rows.len() + 3);
    assert!(after["sink_notes"].1.is_empty());
    assert_eq!(head(&path), head_before);
    let tenant = attenuo_core::TenantId::default_tenant();
    let owed = || {
        let read = log.chains_owed(std::slice::from_ref(&tenant), &keys(&issuer));
        read.unwrap().remove(0).unwrap().checkpoint
    };
    let newest = owed().expect("no delivery is noted yet");
    let now = time::OffsetDateTime::now_utc();
    log.chain_note_delivered(&tenant, newest.seq, &newest.head_hash, now)
        .unwrap();
    assert!(owed().is_none());
}

/// The step of the sign-ins without a row (ADR-0050) on a file of the version before with a
/// session, an account, a sign-in in progress and the counters of a store in use: the row of the
/// sign-in goes with its table, everything else stays, the marks start empty and the cancel
/// counter at 0.
#[test]
fn the_step_of_the_sign_ins_without_a_row_keeps_everything_else() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("before.sqlite");
    write_log(&path, &issuer(), 8);
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_sign_ins_sql())
            .unwrap();
        conn.execute_batch(
            "INSERT INTO console_logins (state_sha256, binding_sha256, client, created_at, \
             expires_at) VALUES (zeroblob(32), zeroblob(32), '192.0.2.1', 1, 601);
             INSERT INTO console_scim_state (id, change_counter, unknown_change) VALUES (1, 7, 3);
             INSERT INTO console_sessions (id_sha256, issuer, subject, display, claims, role, \
             csrf_sha256, created_at, last_seen, expires_at) VALUES (zeroblob(32), 'i', 's', 'S', \
             '{}', 'viewer', zeroblob(32), 1, 1, 9000);",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 28).unwrap();
    }
    let (rows, objects_before, head_before) = (dump(&path), objects(&path), head(&path));
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, Some(28));
    let objects_after = objects(&path);
    assert_eq!(objects_after, current_objects());
    assert!(objects_kept(&objects_before, &objects_after));
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    assert!(after["console_used_sign_ins"].1.is_empty());
    assert_eq!(after["console_sessions"].1.len(), 1);
    assert_eq!(after["console_scim_state"].1.len(), 1);
    assert_eq!(head(&path), head_before);
    let store = SqliteLeaseStore::open(&path).unwrap();
    let counters = attenuo_audit::ConsoleSessionStore::console_sign_in_counters(&store).unwrap();
    assert_eq!((counters.cancelled, counters.changes), (0, 7));
}

/// The undo of that step gives the schema of a file migrated to the version before.
#[test]
fn the_undo_of_the_sign_ins_step_gives_the_schema_of_the_version_before() {
    let mut before = Connection::open_in_memory().unwrap();
    attenuo_audit::sqlite::migrate_to_for_tests(&mut before, 28).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("undone.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let undone = Connection::open(&path).unwrap();
    assert_ne!(shape(&undone), shape(&before));
    undone
        .execute_batch(attenuo_audit::sqlite::undo_sign_ins_sql())
        .unwrap();
    assert_eq!(shape(&undone), shape(&before));
    assert_eq!(triggers_in_order(&undone), triggers_in_order(&before));
}

/// The step that says what a span index lacks, on a file of the version before with a run that
/// has read a result and an approval that waits: every row kept, the run counts as one whose
/// index may lack something, since nothing is noted of it, and the approval shows
/// nothing. A run that starts after the step is not marked.
#[test]
fn the_step_of_the_left_out_marks_every_run_there_is() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("before.sqlite");
    let now = t0();
    let label = |source: &str| attenuo_audit::RunLabel {
        source: source.into(),
        decision_id: "d".into(),
        seq: 1,
        at: now,
        left_out: false,
    };
    let (old, new) = (LeaseId::new("old-run"), LeaseId::new("new-run"));
    let pending = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_leases(&store);
        store
            .register(&old, None, now + Duration::hours(1))
            .unwrap();
        store.add_label(&old, &label("mail/read")).unwrap();
        assert!(!store.labels(&old).unwrap()[0].left_out);
        approval(1)
    };
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_left_out_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", 29).unwrap();
    }
    let (rows, objects_before) = (dump(&path), objects(&path));
    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(store.schema().migrated_from, Some(29));
    let added: Vec<String> = objects(&path)
        .into_iter()
        .filter(|o| !objects_before.contains(o))
        .collect();
    let mut want = [KEY_HISTORY_OBJECTS, USER_CONNECTIONS_OBJECTS].concat();
    want.sort_unstable();
    assert_eq!(added, want, "the steps after it ran too");
    assert!(objects_kept(&objects_before, &objects(&path)));
    assert_rows_kept(&rows, &dump(&path));
    assert!(store.labels(&old).unwrap()[0].left_out);
    let read = store.approval(&pending.id).unwrap().unwrap();
    assert_eq!(
        (read.index_incomplete, read.untrusted_args_left_out),
        (false, 0)
    );
    store
        .register(&new, None, now + Duration::hours(1))
        .unwrap();
    store.add_label(&new, &label("mail/read")).unwrap();
    assert!(!store.labels(&new).unwrap()[0].left_out);
}

/// The undo of that step gives the schema of a file migrated to the version before.
#[test]
fn the_undo_of_the_left_out_step_gives_the_schema_of_the_version_before() {
    let mut before = Connection::open_in_memory().unwrap();
    attenuo_audit::sqlite::migrate_to_for_tests(&mut before, 29).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("undone.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let undone = Connection::open(&path).unwrap();
    assert_ne!(shape(&undone), shape(&before));
    undone
        .execute_batch(attenuo_audit::sqlite::undo_left_out_sql())
        .unwrap();
    assert_eq!(shape(&undone), shape(&before));
    assert_eq!(triggers_in_order(&undone), triggers_in_order(&before));
}

/// The migration of the key history on a file of the version before: every row kept, those of
/// the delegated keys too, its new table empty with its triggers, the same answers and the
/// same head, and a history can be written.
#[test]
fn the_key_history_migration_keeps_every_row_and_adds_an_empty_table() {
    use attenuo_audit::{DelegatedKeysIn, KeyHistoryIn};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("before.sqlite");
    let issuer = issuer();
    write_log(&path, &issuer, 8);
    let tenant = attenuo_core::TenantId::default_tenant();
    let now = time::macros::datetime!(2026-12-23 10:00 UTC);
    let answers = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        write_tenant_rows(&store);
        let row = common::delegated::row(&issuer, &tenant, now);
        assert!(store.insert_delegated_key(&tenant, &row).unwrap());
        tenant_answers(&store)
    };
    let before = KEY_HISTORY_SCHEMA - 1;
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(attenuo_audit::sqlite::undo_key_history_sql())
            .unwrap();
        conn.pragma_update(None, "user_version", before).unwrap();
    }
    let (rows, objects_before, head_before) = (dump(&path), objects(&path), head(&path));
    assert!(!rows.contains_key("key_history"));
    assert_eq!(rows["delegated_keys"].1.len(), 1);

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(
        (store.schema().version, store.schema().migrated_from),
        (SCHEMA_VERSION, Some(before))
    );
    assert_eq!(objects(&path), current_objects());
    let added: Vec<String> = objects(&path)
        .into_iter()
        .filter(|o| !objects_before.contains(o))
        .collect();
    let mut want = [KEY_HISTORY_OBJECTS, USER_CONNECTIONS_OBJECTS].concat();
    want.sort_unstable();
    assert_eq!(added, want, "the step after it ran too");
    let after = dump(&path);
    assert_rows_kept(&rows, &after);
    assert_eq!(after.len(), rows.len() + 2);
    assert!(after["key_history"].1.is_empty());
    assert_eq!(head(&path), head_before);
    assert_eq!(tenant_answers(&store), answers);
    let log = SqliteAudit::open(&path).unwrap();
    assert!(log.verify_chain().unwrap().ok);
    let history = [
        common::history::row(1, 1),
        common::history::tokens_row(2, 2),
    ];
    log.add_key_history(&tenant, &history).unwrap();
    assert_eq!(log.key_history(&tenant).unwrap(), history);
}

/// The migration of the connections of users from every earlier version, each a file with a lease
/// and an audit record in it: the rows are kept, the one new table is there and empty, and a user
/// can sign in. A file of a version after this one is refused and left as it is.
#[test]
fn the_user_connections_migration_runs_from_every_version_and_keeps_every_row() {
    use attenuo_audit::value_seal::testing::TestSealing;
    use attenuo_audit::UserConnectionsIn;
    let now = time::macros::datetime!(2026-12-23 10:00 UTC);
    let tenant = attenuo_core::TenantId::default_tenant();
    let user = common::connections::user("someone");
    let dir = tempfile::tempdir().unwrap();
    let issuer = issuer();
    for before in 1..SCHEMA_VERSION {
        let path = dir.path().join(format!("v{before}.sqlite"));
        {
            let mut conn = Connection::open(&path).unwrap();
            attenuo_audit::sqlite::migrate_to_for_tests(&mut conn, before).unwrap();
            assert_eq!(user_version(&path), i64::from(before));
            conn.execute_batch(
                "INSERT INTO leases (id, expires_at) VALUES ('l', '2030-01-01T00:00:00Z'); \
                 INSERT INTO lease_bindings (id, binding) VALUES ('l', 'b')",
            )
            .unwrap_or_else(|e| panic!("{before}: {e}"));
        }
        let (rows, objects_before) = (dump(&path), objects(&path));
        assert!(!rows.contains_key("user_connections"));
        let store = SqliteLeaseStore::open(&path).unwrap();
        assert_eq!(
            (store.schema().version, store.schema().migrated_from),
            (SCHEMA_VERSION, Some(before))
        );
        assert_eq!(objects(&path), current_objects(), "{before}");
        let after = dump(&path);
        assert_rows_kept(&rows, &after);
        assert!(after["user_connections"].1.is_empty(), "{before}");
        if before + 1 == SCHEMA_VERSION {
            let added: Vec<String> = objects(&path)
                .into_iter()
                .filter(|o| !objects_before.contains(o))
                .collect();
            assert_eq!(added, USER_CONNECTIONS_OBJECTS);
            assert_eq!(after.len(), rows.len() + 1);
        }
        let store = store.with_value_sealing(std::sync::Arc::new(TestSealing::default()));
        let credential = common::connections::credential("one");
        store
            .put_user_connection(
                &tenant,
                common::connections::id(),
                "github",
                &user,
                &credential,
                now,
            )
            .unwrap();
        assert!(store
            .user_connection(&tenant, "github", &user)
            .unwrap()
            .is_some());
    }

    let path = dir.path().join("newer.sqlite");
    write_log(&path, &issuer, 1);
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
        .unwrap();
    let before = dump(&path);
    let e = SqliteLeaseStore::open(&path).unwrap_err();
    assert!(
        matches!(e, attenuo_audit::AuditError::SchemaTooNew { found, .. } if found == SCHEMA_VERSION + 1),
        "{e:?}"
    );
    assert_eq!(dump(&path), before);
}

/// The undo that the tests make a file of the version before with gives the schema of a file
/// migrated to that version and no further.
#[test]
fn the_undo_of_the_key_history_gives_the_schema_of_the_version_before() {
    let mut before = Connection::open_in_memory().unwrap();
    attenuo_audit::sqlite::migrate_to_for_tests(&mut before, KEY_HISTORY_SCHEMA - 1).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("undone.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let undone = Connection::open(&path).unwrap();
    assert_ne!(shape(&undone), shape(&before));
    undone
        .execute_batch(attenuo_audit::sqlite::undo_key_history_sql())
        .unwrap();
    assert_eq!(shape(&undone), shape(&before));
    assert_eq!(triggers_in_order(&undone), triggers_in_order(&before));
}

/// The same for the migration after that one.
#[test]
fn the_undo_of_the_user_connections_gives_the_schema_of_the_version_before() {
    let mut before = Connection::open_in_memory().unwrap();
    attenuo_audit::sqlite::migrate_to_for_tests(&mut before, SCHEMA_VERSION - 1).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("undone.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let undone = Connection::open(&path).unwrap();
    assert_ne!(shape(&undone), shape(&before));
    undone
        .execute_batch(attenuo_audit::sqlite::undo_user_connections_sql())
        .unwrap();
    assert_eq!(shape(&undone), shape(&before));
    assert_eq!(triggers_in_order(&undone), triggers_in_order(&before));
}
