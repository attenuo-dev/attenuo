//! The schema of customer-held encryption keys on SQLite (ADR-0040 section 8; schema 21): a
//! record id once in each chain, the triggers that keep a tenant's sealing time and forget
//! marker, and the one blind key of an export cursor. SQLite has no roles, so these catch
//! mistakes only; the Postgres tests (`tests/postgres/customer_keys.rs`) show the grants.

mod common;

use attenuo_audit::{AuditChainsIn, AuditSink, ChainOptions, SqliteAudit};
use attenuo_core::TenantId;
use common::record;
use rusqlite::Connection;

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

#[track_caller]
fn refused(conn: &Connection, sql: &str, text: &str) {
    let err = conn.execute_batch(sql).expect_err(sql).to_string();
    assert!(err.contains(text), "{sql}: {err}");
}

/// The store does not append a record whose id its chain holds, in the default chain or a
/// tenant's; the same record in another chain is appended. Nothing of the refused append is
/// written.
#[test]
fn a_record_id_is_in_each_chain_once() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let r = record(1);
    log.append(r.clone()).unwrap();
    let err = log.append(r.clone()).unwrap_err().to_string();
    assert!(err.contains("audit_record_id_idx"), "{err}");
    let (a, b) = (tenant("chain-a"), tenant("chain-b"));
    let plain = ChainOptions::default();
    log.chain_append(&a, r.clone(), plain).unwrap();
    log.chain_append(&b, r.clone(), plain).unwrap();
    let err = log
        .chain_append(&a, r.clone(), plain)
        .unwrap_err()
        .to_string();
    assert!(err.contains("tenant_audit_record_id_idx"), "{err}");
    assert!(log.verify_chain().unwrap().ok);
    for t in [&a, &b] {
        assert!(log.chain_verify(t).unwrap().ok);
    }
    log.with_connection(|c| {
        let n: i64 = c.query_row("SELECT count(*) FROM tenant_audit", [], |r| r.get(0))?;
        assert_eq!(n, 2);
        let n: i64 = c.query_row("SELECT count(*) FROM audit", [], |r| r.get(0))?;
        assert_eq!(n, 1);
        Ok(())
    })
    .unwrap();
}

/// A tenant's sealing time is set once and then never changed, and its row is never deleted,
/// renamed or written a second time (not even by `REPLACE`); its forget marker only grows,
/// is never deleted, renamed or written a second time.
#[test]
fn the_sealing_time_and_the_forget_marker_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "INSERT INTO encryption_state (tenant, values_sealed_at) VALUES ('acme', NULL);
         INSERT INTO encryption_forget (tenant, generation) VALUES ('acme', 1);
         UPDATE encryption_state SET values_sealed_at = '2026-12-10T00:00:00Z';
         UPDATE encryption_forget SET generation = 3;",
    )
    .unwrap();
    for (sql, text) in [
        (
            "UPDATE encryption_state SET values_sealed_at = '2026-12-11T00:00:00Z'",
            "values_sealed_at never changes",
        ),
        (
            "UPDATE encryption_state SET values_sealed_at = NULL",
            "values_sealed_at never changes",
        ),
        (
            "UPDATE encryption_state SET tenant = 'zeta'",
            "never renamed",
        ),
        ("DELETE FROM encryption_state", "never deleted"),
        (
            "INSERT INTO encryption_state VALUES ('acme', NULL)",
            "written once",
        ),
        (
            "INSERT OR REPLACE INTO encryption_state VALUES ('acme', NULL)",
            "written once",
        ),
        (
            "REPLACE INTO encryption_state VALUES ('acme', '2026-12-12T00:00:00Z')",
            "written once",
        ),
        ("UPDATE encryption_forget SET generation = 2", "only grows"),
        (
            "UPDATE encryption_forget SET tenant = 'zeta'",
            "never renamed",
        ),
        ("DELETE FROM encryption_forget", "never deleted"),
        (
            "INSERT OR REPLACE INTO encryption_forget VALUES ('acme', 1)",
            "written once",
        ),
        (
            "INSERT INTO encryption_forget VALUES ('acme', 9)",
            "written once",
        ),
    ] {
        refused(&conn, sql, text);
    }
    let kept: String = conn
        .query_row(
            "SELECT s.values_sealed_at || ' ' || f.generation FROM encryption_state s \
             JOIN encryption_forget f USING (tenant)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, "2026-12-10T00:00:00Z 3");
    // Another tenant's rows are written as the first ones were.
    conn.execute_batch(
        "INSERT INTO encryption_state VALUES ('zeta', NULL);
         INSERT INTO encryption_forget VALUES ('zeta', 1);",
    )
    .unwrap();
}

/// A key row holds what the store writes: a known purpose and state, a commitment of 64 hex
/// digits, a spare key claimed, a retired key with its time and no other; one row per tenant
/// and DEK id.
#[test]
fn a_key_row_holds_what_the_store_writes() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let row = |dek: &str, purpose: &str, state: &str, claim: &str, retired: &str, c: &str| {
        format!(
            "INSERT INTO encryption_keys VALUES ('acme', '{dek}', '{purpose}', 'file', 'keys/kek', \
             1, randomblob(60), {c}, '{state}', {claim}, '2026-12-10T00:00:00Z', {retired})"
        )
    };
    let hex = "lower(hex(randomblob(32)))";
    log.with_connection(|conn| {
        conn.execute_batch(&row("d1", "dek", "active", "NULL, NULL", "NULL", hex))?;
        conn.execute_batch(&row("d2", "dek", "spare", "'node-a', 1", "NULL", hex))?;
        conn.execute_batch(&row(
            "i1",
            "index",
            "retired",
            "NULL, NULL",
            "'2026-12-10T01:00:00Z'",
            hex,
        ))?;
        for sql in [
            row("d1", "dek", "active", "NULL, NULL", "NULL", hex),
            row("d3", "aead", "active", "NULL, NULL", "NULL", hex),
            row("d3", "dek", "lost", "NULL, NULL", "NULL", hex),
            row("d3", "dek", "spare", "NULL, NULL", "NULL", hex),
            row("d3", "dek", "retired", "NULL, NULL", "NULL", hex),
            row(
                "d3",
                "dek",
                "active",
                "NULL, NULL",
                "'2026-12-10T01:00:00Z'",
                hex,
            ),
            row(
                "d3",
                "dek",
                "active",
                "NULL, NULL",
                "NULL",
                "upper(hex(randomblob(32)))",
            ),
            row(
                "d3",
                "dek",
                "active",
                "NULL, NULL",
                "NULL",
                "lower(hex(randomblob(31)))",
            ),
            row("d 3", "dek", "active", "NULL, NULL", "NULL", hex),
        ] {
            assert!(conn.execute_batch(&sql).is_err(), "{sql}");
        }
        let n: i64 = conn.query_row("SELECT count(*) FROM encryption_keys", [], |r| r.get(0))?;
        assert_eq!(n, 3);
        Ok(())
    })
    .unwrap();
}

/// An export cursor of either table holds exactly one blind key, clear or wrapped.
#[test]
fn a_cursor_holds_one_blind_key() {
    let log = SqliteAudit::open_in_memory().unwrap();
    log.with_connection(|conn| {
        for (table, cols, vals) in [
            ("audit_export_cursors", "", ""),
            ("tenant_export_cursors", "tenant, ", "'acme', "),
        ] {
            let insert = |name: &str, key: &str, wrapped: &str| {
                format!(
                    "INSERT INTO {table} ({cols}name, delivered_seq, created_at, blind_key, \
                     blind_key_wrapped) VALUES ({vals}'{name}', 0, '2026-12-10T00:00:00Z', \
                     {key}, {wrapped})"
                )
            };
            conn.execute_batch(&insert("plain", "zeroblob(32)", "NULL"))?;
            conn.execute_batch(&insert("sealed", "NULL", "randomblob(60)"))?;
            for (key, wrapped) in [
                ("NULL", "NULL"),
                ("zeroblob(32)", "randomblob(60)"),
                ("zeroblob(31)", "NULL"),
                ("NULL", "randomblob(1025)"),
            ] {
                let sql = insert("bad", key, wrapped);
                let err = conn.execute_batch(&sql).expect_err(&sql).to_string();
                assert!(err.contains("CHECK constraint failed"), "{sql}: {err}");
            }
        }
        Ok(())
    })
    .unwrap();
}
