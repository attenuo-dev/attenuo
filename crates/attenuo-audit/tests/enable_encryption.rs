//! Turning customer-held keys on for a SQLite file (ADR-0040 section 8): the state each write
//! of the step leaves (`common/enabling.rs`).

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use attenuo_audit::value_seal::testing::TestSealer;
use attenuo_audit::{
    enable_encryption_record, AuditError, AuditRetention, AuditSink, EnableCommandError,
    EncryptionState, PruneLimits, SqliteAudit, SqliteEncryptionStep, SqliteLeaseStore, PRUNE_TOOL,
};
use attenuo_core::{DecisionRecord, RecordKind, ToolCall};
use attenuo_token::{Issuer, IssuerConfig};
use common::enabling::{
    a_raised_gate_alone_is_not_the_step, a_sealed_entry_is_looked_for_after_the_steps_record,
    rows_no_step_leaves_are_refused, sealed_keys_need_a_sealing,
    the_state_follows_the_writes_of_the_step, Raw,
};
use common::record;
use rusqlite::Connection;

fn on_file(check: impl FnOnce(&Raw<'_>, &SqliteAudit)) {
    at_path(|_, raw, log| check(raw, log));
}

fn at_path(check: impl FnOnce(&Path, &Raw<'_>, &SqliteAudit)) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let issuer = Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 1);
    let rows = SqliteLeaseStore::open(&path).unwrap();
    let raw = Raw {
        log: &log,
        rows: &rows,
        state: &|| log.encryption_state(),
        sql: &|text| {
            Connection::open(&path)
                .unwrap()
                .execute_batch(text)
                .unwrap()
        },
        budget_meta: &|| {
            rows.with_connection(|c| {
                Ok(c.prepare("SELECT key, value FROM budget_meta")?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<_, _>>()?)
            })
            .unwrap()
        },
    };
    check(&path, &raw, &log);
}

#[test]
fn the_state_is_read_back_after_every_write() {
    on_file(|s, _| the_state_follows_the_writes_of_the_step(s));
}

#[test]
fn rows_the_step_never_leaves_are_not_a_state() {
    on_file(|s, _| rows_no_step_leaves_are_refused(s));
}

#[test]
fn a_raised_reader_version_is_not_encryption() {
    on_file(|s, _| a_raised_gate_alone_is_not_the_step(s));
}

#[test]
fn no_row_before_the_record_is_searched_for_a_sealed_entry() {
    on_file(|s, _| a_sealed_entry_is_looked_for_after_the_steps_record(s));
}

/// The record of the step pruned from the chain still counts, by the anchor.
#[test]
fn a_pruned_record_still_counts() {
    on_file(|s, log| {
        the_state_follows_the_writes_of_the_step(s);
        for i in 1..4 {
            log.append(record(i)).unwrap();
        }
        log.settle_checkpoints().unwrap();
        let limits = PruneLimits {
            min_age: time::Duration::ZERO,
            sink: None,
            now: time::OffsetDateTime::now_utc(),
        };
        let by = |arguments: &serde_json::Value| {
            let call = ToolCall::new("attenuo", PRUNE_TOOL, arguments.clone());
            let mut r = record(8);
            r.kind = RecordKind::Admin;
            r.server = call.server.clone();
            r.tool = call.tool.clone();
            r.arguments_digest = call.arguments_digest();
            r
        };
        log.prune_through_expecting(3, None, &Default::default(), &limits, &by)
            .unwrap();
        s.is(EncryptionState::Enabled);
        while !log.prune_step(3).unwrap().done {}
        s.is(EncryptionState::Enabled);
        assert!(log.range(1, 9).unwrap()[0].seq > 3);
    });
}

#[test]
fn a_store_given_no_sealing_does_not_open_over_sealed_keys() {
    at_path(|path, s, _| {
        attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
        sealed_keys_need_a_sealing(s, &|| SqliteLeaseStore::open(path), &|| {
            SqliteLeaseStore::open_for_key_rows(path, Default::default())
        });
        let e = SqliteLeaseStore::from_connection(Connection::open(path).unwrap()).unwrap_err();
        assert!(matches!(e, AuditError::Sealing { .. }), "{e:?}");
        assert!(SqliteAudit::open(path).unwrap().verify_chain().unwrap().ok);
    });
}

/// Rows between the step's two writes, made as the key ring makes them.
fn key_rows(path: &Path) {
    let log = SqliteAudit::open(path).unwrap();
    let rows = SqliteLeaseStore::open_for_key_rows(path, Default::default()).unwrap();
    Raw {
        log: &log,
        rows: &rows,
        state: &|| log.encryption_state(),
        sql: &|_| {},
        budget_meta: &BTreeMap::new,
    }
    .keys();
}

fn step_record() -> DecisionRecord {
    let id = uuid::Uuid::new_v4();
    enable_encryption_record("ops", "file", "kek", id, common::t0()).unwrap()
}

/// A store with a record and its run-limit keys, closed.
fn closed_store() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let log = SqliteAudit::open(&path).unwrap();
    log.append(record(0)).unwrap();
    SqliteLeaseStore::open(&path).unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
    (dir, path)
}

fn rows_of(path: &Path, sql: &str) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let mut read = conn.prepare(sql).unwrap();
    let rows = read.query_map([], |r| r.get(0)).unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

fn clear_keys(path: &Path) -> Vec<String> {
    rows_of(path, "SELECT value FROM budget_meta ORDER BY key")
}

fn code(e: EnableCommandError) -> String {
    match e {
        EnableCommandError::Refused { code, .. } => code.into(),
        other => panic!("not a refusal: {other:?}"),
    }
}

#[test]
fn the_step_writes_its_record_and_then_its_sealed_keys_once() {
    let (_dir, path) = closed_store();
    let sealer = TestSealer::new("default");
    let clear = clear_keys(&path);
    let step = SqliteEncryptionStep::begin(&path).unwrap();
    assert_eq!(step.state(), Some(EncryptionState::NotEnabled));
    step.passed().unwrap();
    // The keys do not go before the record, nor before the key rows.
    assert!(step.seal_hmac_keys(&sealer).is_err());
    assert!(step.record(record(1)).is_err());
    assert!(step.record(step_record()).unwrap());
    assert!(step.seal_hmac_keys(&sealer).is_err());
    assert!(!step.record(step_record()).unwrap());
    assert_eq!(clear_keys(&path), clear);
    drop(step);

    key_rows(&path);
    // A run after one that stopped goes on from what is stored.
    let step = SqliteEncryptionStep::begin(&path).unwrap();
    assert_eq!(step.state(), Some(EncryptionState::Unfinished));
    assert!(!step.record(step_record()).unwrap());
    assert!(step.seal_hmac_keys(&sealer).unwrap());
    assert!(!step.seal_hmac_keys(&sealer).unwrap());
    drop(step);
    let step = SqliteEncryptionStep::begin(&path).unwrap();
    assert_eq!(step.state(), Some(EncryptionState::Enabled));
    drop(step);

    let gate = "SELECT CAST(value AS TEXT) FROM audit_meta WHERE key = 'min_reader_version'";
    assert_eq!(rows_of(&path, gate), ["3"]);
    let log = SqliteAudit::open(&path).unwrap();
    assert!(log.verify_chain().unwrap().ok);
    assert_eq!(log.range(1, 9).unwrap().len(), 2);
    drop(log);
    // The old texts are in neither the file nor its WAL.
    for file in [path.clone(), path.with_extension("sqlite-wal")] {
        let bytes = std::fs::read(&file).unwrap_or_default();
        for key in &clear {
            let found = bytes.windows(key.len()).any(|w| w == key.as_bytes());
            assert!(!found, "a clear key is left in {}", file.display());
        }
    }
}

#[test]
fn a_check_that_refuses_is_listed_and_stops_every_write() {
    let marker = attenuo_audit::enable::TENANCY_MARKER_KEY;
    for (want, sql) in [
        (
            "tenancy",
            format!("INSERT INTO audit_meta (key, value) VALUES ('{marker}', 'x')"),
        ),
        (
            "console_accounts",
            "INSERT INTO console_group_members (group_id, account_id) VALUES ('g', 'a')".into(),
        ),
        (
            "chain_broken",
            "UPDATE audit SET record_json = replace(record_json, 'allow', 'alloy')".into(),
        ),
        ("schema_not_current", "PRAGMA user_version = 1".into()),
        (
            "latched",
            "INSERT INTO audit_meta (key, value) VALUES ('single_writer_latch', '{}')".into(),
        ),
        (
            "prune_unfinished",
            "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, prune_entry_hash, \
             at, kid, signature, state) \
             SELECT 1, entry_hash, 1, entry_hash, '2026-01-01T00:00:00Z', 'k', 's', 'deleting' \
             FROM audit"
                .into(),
        ),
        (
            "run_limit_keys",
            "UPDATE budget_meta SET value = upper(value) || 'g' WHERE key = 'span_key'".into(),
        ),
        (
            "run_limit_keys",
            "DELETE FROM budget_meta WHERE key = 'user_key'".into(),
        ),
    ] {
        let (_dir, path) = closed_store();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&format!("PRAGMA foreign_keys = OFF; {sql}"))
            .unwrap();
        drop(conn);
        let step = SqliteEncryptionStep::begin(&path).unwrap();
        let refused = step.checks().iter().filter(|c| c.refused.is_some());
        assert_eq!(refused.map(|c| c.code).collect::<Vec<_>>(), [want]);
        assert_eq!(code(step.passed().unwrap_err()), want);
        assert_eq!(code(step.record(step_record()).unwrap_err()), want);
        let sealed = step.seal_hmac_keys(&TestSealer::new("default"));
        assert_eq!(code(sealed.unwrap_err()), want);
        assert_eq!(rows_of(&path, "SELECT prev_hash FROM audit").len(), 1);
    }
}

/// What another program wrote into the file after the checks is found by each write.
#[test]
fn each_write_makes_the_checks_of_the_rows_again() {
    let marker = attenuo_audit::enable::TENANCY_MARKER_KEY;
    for (want, sql) in [
        (
            "tenancy",
            format!("INSERT INTO audit_meta (key, value) VALUES ('{marker}', 'x')"),
        ),
        (
            "console_accounts",
            "INSERT INTO console_group_members (group_id, account_id) VALUES ('g', 'a')".into(),
        ),
        (
            "latched",
            "INSERT INTO audit_meta (key, value) VALUES ('single_writer_latch', '{}')".into(),
        ),
        (
            "schema_not_current",
            "UPDATE audit_meta SET value = '9' WHERE key = 'min_reader_version'".into(),
        ),
    ] {
        for recorded in [false, true] {
            let (_dir, path) = closed_store();
            let step = SqliteEncryptionStep::begin(&path).unwrap();
            if recorded {
                assert!(step.record(step_record()).unwrap());
                key_rows(&path);
            }
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(&format!("PRAGMA foreign_keys = OFF; {sql}"))
                .unwrap();
            drop(conn);
            let before = clear_keys(&path);
            let refused = if recorded {
                step.seal_hmac_keys(&TestSealer::new("default"))
            } else {
                step.record(step_record())
            };
            assert_eq!(code(refused.unwrap_err()), want, "{recorded}");
            assert_eq!(clear_keys(&path), before);
            let entries = rows_of(&path, "SELECT prev_hash FROM audit").len();
            assert_eq!(entries, 1 + usize::from(recorded), "{want}");
        }
    }
}

#[test]
fn one_program_at_a_time_makes_the_step() {
    let (_dir, path) = closed_store();
    let step = SqliteEncryptionStep::begin(&path).unwrap();
    assert_eq!(
        code(SqliteEncryptionStep::begin(&path).unwrap_err()),
        "in_use"
    );
    drop(step);
    SqliteEncryptionStep::begin(&path).unwrap();
}

/// A key that would not be read back is not sealed, and one of another tenant seals none.
#[test]
fn only_run_limit_keys_are_sealed_and_only_for_the_default_tenant() {
    let (_dir, path) = closed_store();
    let step = SqliteEncryptionStep::begin(&path).unwrap();
    assert!(step.record(step_record()).unwrap());
    drop(step);
    key_rows(&path);
    let step = SqliteEncryptionStep::begin(&path).unwrap();
    assert!(step.seal_hmac_keys(&TestSealer::new("acme")).is_err());
    let set = |to: &str| {
        let sql = "UPDATE budget_meta SET value = ?1 WHERE key = 'span_key'";
        let conn = Connection::open(&path).unwrap();
        conn.execute(sql, [to]).unwrap();
    };
    set("abc");
    let sealed = step.seal_hmac_keys(&TestSealer::new("default"));
    assert_eq!(code(sealed.unwrap_err()), "run_limit_keys");
    assert_eq!(step.state(), Some(EncryptionState::Unfinished));
    assert!(clear_keys(&path).contains(&"abc".to_string()));
}
