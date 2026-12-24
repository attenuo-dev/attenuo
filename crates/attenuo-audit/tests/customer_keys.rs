//! The schema of customer-held encryption keys on SQLite (ADR-0040 section 8; schema 21): a
//! record id once in each chain, the triggers that keep a tenant's sealing time and forget
//! marker, the forms of a key row, the triggers that refuse a sealed audit row of an unknown
//! form or under a key the file does not hold, and the one blind key of an export cursor. SQLite has no roles, so these catch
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
/// renamed or written a second time (not even by `REPLACE`); its forget marker starts at 1,
/// moves up by exactly one, and is never deleted, renamed or written a second time. A sealing
/// time is an RFC 3339 time.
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
         UPDATE encryption_forget SET generation = generation + 1;
         UPDATE encryption_forget SET generation = generation + 1;",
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
        (
            "UPDATE encryption_forget SET generation = 2",
            "moves up by one",
        ),
        (
            "UPDATE encryption_forget SET generation = 3",
            "moves up by one",
        ),
        (
            "UPDATE encryption_forget SET generation = 9223372036854775807",
            "moves up by one",
        ),
        (
            "INSERT INTO encryption_forget VALUES ('beta', 2)",
            "starts at 1",
        ),
        (
            "INSERT INTO encryption_state VALUES ('beta', 'yesterday')",
            "CHECK constraint failed",
        ),
        (
            "INSERT INTO encryption_state VALUES ('beta', '2026-12-10T24:00:00Z')",
            "CHECK constraint failed",
        ),
        (
            "INSERT INTO encryption_state VALUES ('beta', '2026-12-10T00:00:00')",
            "CHECK constraint failed",
        ),
        (
            "INSERT INTO encryption_state VALUES ('beta', '2026-12-10T00:00:00.Z')",
            "CHECK constraint failed",
        ),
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
    // A time of the right form that is no time is refused as Postgres's cast refuses it: no
    // such month or day, the year 0, an offset past 15:59.
    for at in [
        "9999-99-99T00:00:00Z",
        "2026-12-10T00:00:00+99:99",
        "2026-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "0000-01-01T00:00:00Z",
        "2026-12-10T00:00:00+16:00",
        "2026-12-10T00:00:00.5-16:00",
        "2026-12-10T00:00:00+01:60",
    ] {
        refused(
            &conn,
            &format!("INSERT INTO encryption_state VALUES ('gamma', '{at}')"),
            "CHECK constraint failed",
        );
    }
    // Another tenant's rows are written as the first ones were, at times that are.
    conn.execute_batch(
        "INSERT INTO encryption_state VALUES ('zeta', NULL);
         INSERT INTO encryption_forget VALUES ('zeta', 1);
         INSERT INTO encryption_state VALUES ('beta', '2026-12-10T00:00:00.123456789+01:00');
         INSERT INTO encryption_state VALUES ('gamma', '2024-02-29T23:59:59-15:59');
         INSERT INTO encryption_state VALUES ('delta', '2026-12-10T00:00:00.5+15:59');",
    )
    .unwrap();
}

/// A key row holds what the store writes: a known purpose and state, a commitment of 64 hex
/// digits, a spare key claimed by a node id, a retired key with its time and no other, its
/// times in RFC 3339; one row per tenant and DEK id.
#[test]
fn a_key_row_holds_what_the_store_writes() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let row = |dek: &str, purpose: &str, state: &str, claim: &str, retired: &str, c: &str| {
        format!(
            "INSERT INTO encryption_keys VALUES ('acme', '{dek}', '{purpose}', 'file', 'keys/kek', \
             1, randomblob(60), {c}, '{state}', {claim}, '2026-12-10T00:00:00Z', {retired})"
        )
    };
    let node = "'node-a/' || lower(hex(zeroblob(16))), 1";
    let hex = "lower(hex(randomblob(32)))";
    log.with_connection(|conn| {
        conn.execute_batch(&row("d1", "dek", "active", "NULL, NULL", "NULL", hex))?;
        conn.execute_batch(&row("d2", "dek", "spare", node, "NULL", hex))?;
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
            row("d3", "dek", "spare", "'node-a', 1", "NULL", hex),
            row(
                "d3",
                "dek",
                "spare",
                "'node a/' || lower(hex(zeroblob(16))), 1",
                "NULL",
                hex,
            ),
            row(
                "d3",
                "dek",
                "spare",
                "'node-a-' || lower(hex(zeroblob(16))), 1",
                "NULL",
                hex,
            ),
            row(
                "d3",
                "dek",
                "spare",
                "'node-a/' || upper(hex(randomblob(16))) || 'g', 1",
                "NULL",
                hex,
            ),
            row("d3", "dek", "retired", "NULL, NULL", "'2026-12-10'", hex),
            row(
                "d3",
                "dek",
                "retired",
                "NULL, NULL",
                "'9999-99-99T00:00:00Z'",
                hex,
            ),
            row("d3", "dek", "active", "NULL, NULL", "NULL", hex)
                .replace("'2026-12-10T00:00:00Z'", "'2026-12-10T00:00:00+99:99'"),
            row("d3", "dek", "active", "NULL, NULL", "NULL", hex)
                .replace("'2026-12-10T00:00:00Z'", "'yesterday'"),
        ] {
            assert!(conn.execute_batch(&sql).is_err(), "{sql}");
        }
        let n: i64 = conn.query_row("SELECT count(*) FROM encryption_keys", [], |r| r.get(0))?;
        assert_eq!(n, 3);
        Ok(())
    })
    .unwrap();
}

/// A sealed audit row is taken only in the one form this schema knows and only under a `dek`
/// key row of its own tenant (`default` for the default chain): `{"sealed":null}`, a sealed
/// member that is not a string, an unknown form, a key the file does not hold, an index key
/// and another tenant's key are each refused, in both chains. A row without `sealed` is not
/// looked at.
#[test]
fn a_sealed_row_needs_the_known_form_and_a_held_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sealed.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    // Each chain's insert of a record, with the other columns of a row as SQLite takes them;
    // the triggers under test read only `record_json` (and `tenant`).
    let cols = |table: &str| -> Vec<(String, String)> {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT name, type, \"notnull\" FROM pragma_table_info('{table}')"
            ))
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .map(|(n, t, nn): (String, String, i64)| {
                let v = if nn == 0 {
                    "NULL".to_string()
                } else if t.eq_ignore_ascii_case("INTEGER") {
                    "1".to_string()
                } else {
                    "'x'".to_string()
                };
                (n, v)
            })
            .collect()
    };
    let insert = |table: &str, tenant: &str, json: &str| {
        let (names, vals): (Vec<String>, Vec<String>) = cols(table)
            .into_iter()
            .map(|(n, v)| {
                let v = match n.as_str() {
                    "record_json" => format!("'{}'", json.replace('\'', "''")),
                    "tenant" => format!("'{tenant}'"),
                    _ => v,
                };
                (n, v)
            })
            .unzip();
        // The other guards of the table are off for the moment: only the two under test run.
        let others: Vec<String> = conn
            .prepare(&format!(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = '{table}' \
                 AND name NOT LIKE '%sealed_form'"
            ))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        // Dropped in a transaction that is rolled back: the file keeps them.
        conn.execute_batch("BEGIN").unwrap();
        for t in &others {
            conn.execute_batch(&format!("DROP TRIGGER \"{t}\""))
                .unwrap();
        }
        let r = conn.execute_batch(&format!(
            "INSERT INTO {table} ({}) VALUES ({})",
            names.join(", "),
            vals.join(", ")
        ));
        conn.execute_batch("ROLLBACK").unwrap();
        r.map_err(|e| e.to_string())
    };
    let key = |tenant: &str, dek: &str, purpose: &str| {
        conn.execute_batch(&format!(
            "INSERT INTO encryption_keys VALUES ('{tenant}', '{dek}', '{purpose}', 'file', \
             'keys/kek', 1, randomblob(60), lower(hex(randomblob(32))), 'active', NULL, NULL, \
             '2026-12-10T00:00:00Z', NULL)"
        ))
        .unwrap();
    };
    let sealed = |form: &str, dek: &str| {
        format!(r#"{{"at":"2026-12-10T00:00:00Z","dek":"{dek}","id":"r1","sealed":{form}}}"#)
    };
    let v1 = r#""attenuo-sealed-record-v1""#;
    let gate = || -> i64 {
        conn.query_row(
            "SELECT CAST(value AS INTEGER) FROM audit_meta WHERE key = 'min_reader_version'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    // Neither chain takes a sealed row before `min_reader_version` is raised to 3, the format
    // of sealed records, even under a key row of its tenant.
    assert_eq!(gate(), 1);
    for (table, tenant) in [("audit", "default"), ("tenant_audit", "acme")] {
        key(tenant, "d1", "dek");
        let err = insert(table, tenant, &sealed(v1, "d1")).unwrap_err();
        assert!(
            err.contains("a sealed record needs min_reader_version 3"),
            "{table}: {err}"
        );
    }
    conn.execute_batch(
        "DELETE FROM encryption_keys;
         UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version';",
    )
    .unwrap();
    for (table, tenant) in [("audit", "default"), ("tenant_audit", "acme")] {
        for form in [
            "null",
            "1",
            "true",
            r#"["attenuo-sealed-record-v1"]"#,
            r#""attenuo-sealed-record-v2""#,
        ] {
            let err = insert(table, tenant, &sealed(form, "d1")).unwrap_err();
            assert!(
                err.contains("sealed in a form this schema does not know"),
                "{table} {form}: {err}"
            );
        }
        for dek in ["7", "true"] {
            let json = sealed(v1, "d1").replace(r#""dek":"d1""#, &format!(r#""dek":{dek}"#));
            let err = insert(table, tenant, &json).unwrap_err();
            assert!(
                err.contains("sealed in a form this schema does not know"),
                "{table} {dek}: {err}"
            );
        }
        let unheld = "sealed under a key the store does not hold";
        let err = insert(table, tenant, &sealed(v1, "d1")).unwrap_err();
        assert!(err.contains(unheld), "{table}: {err}");
        key(tenant, "i1", "index");
        let err = insert(table, tenant, &sealed(v1, "i1")).unwrap_err();
        assert!(err.contains(unheld), "{table}: {err}");
        key("other", "d1", "dek");
        let err = insert(table, tenant, &sealed(v1, "d1")).unwrap_err();
        assert!(err.contains(unheld), "{table}: {err}");
        key(tenant, "d1", "dek");
        insert(table, tenant, &sealed(v1, "d1")).unwrap_or_else(|e| panic!("{table}: {e}"));
        conn.execute_batch("DELETE FROM encryption_keys").unwrap();
        // A clear record is not looked at.
        insert(table, tenant, r#"{"at":"2026-12-10T00:00:00Z","id":"r1"}"#)
            .unwrap_or_else(|e| panic!("{table}: {e}"));
    }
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

/// A key row of `t`, of the stored form.
fn key_row_sql(t: &str) -> String {
    format!(
        "INSERT INTO encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, kek_version, \
         wrapped, commitment, state, created_at) VALUES ('{t}', 'd1', 'dek', 'file', 'kek', 1, \
         randomblob(60), '{}', 'active', '2026-12-10T00:00:00Z')",
        "c".repeat(64)
    )
}

/// A row in any of the three key tables says that a store is, or was, encrypted, and whose
/// row it is. A new store, a store just migrated from a version before the tables, and one
/// with clear records in every chain have none, whatever `min_reader_version` says.
#[test]
fn a_store_says_whether_anything_in_it_was_sealed() {
    let log = SqliteAudit::open_in_memory().unwrap();
    assert_eq!(log.encryption_row().unwrap(), None);
    log.append(record(1)).unwrap();
    log.chain_append(&tenant("acme"), record(2), ChainOptions::default())
        .unwrap();
    log.with_connection(|c| {
        c.execute_batch("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")?;
        Ok(())
    })
    .unwrap();
    assert_eq!(log.encryption_row().unwrap(), None);

    let state = |t: &str| format!("INSERT INTO encryption_state VALUES ('{t}', NULL)");
    let forget = |t: &str| format!("INSERT INTO encryption_forget VALUES ('{t}', 1)");
    for (table, sql) in [
        ("encryption_keys", key_row_sql("zeta")),
        ("encryption_state", state("zeta")),
        ("encryption_forget", forget("zeta")),
    ] {
        let log = SqliteAudit::open_in_memory().unwrap();
        log.with_connection(|c| Ok(c.execute_batch(&sql)?)).unwrap();
        let found = log.encryption_row().unwrap().expect(table);
        assert_eq!((found.table, &*found.tenant), (table, "zeta"));
        // Of several, the first by name.
        let first = sql.replace("zeta", "default");
        log.with_connection(|c| Ok(c.execute_batch(&first)?))
            .unwrap();
        assert_eq!(log.encryption_row().unwrap().unwrap().tenant, "default");
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(attenuo_audit::sqlite::undo_customer_keys_sql())
        .unwrap();
    conn.pragma_update(None, "user_version", 20).unwrap();
    drop(conn);
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(log.schema().migrated_from, Some(20));
    assert_eq!(log.encryption_row().unwrap(), None);
}

/// The first table of the console's accounts and groups that has a row.
#[test]
fn a_store_says_whether_it_holds_console_accounts() {
    let account = "INSERT INTO console_accounts (id, issuer, external_id, user_name, \
        user_name_key, state, created_at, updated_at) \
        VALUES ('a', 'https://idp.example', 'x', 'amy', 'amy', 'active', 1, 1)";
    let group = "INSERT INTO console_groups (id, issuer, display_name, display_name_key, \
        created_at, updated_at) VALUES ('g', 'https://idp.example', 'ops', 'ops', 1, 1)";
    let member = "INSERT INTO console_group_members (group_id, account_id) VALUES ('g', 'a')";
    for (table, sql) in [
        ("console_accounts", account),
        ("console_groups", group),
        ("console_group_members", member),
    ] {
        let log = SqliteAudit::open_in_memory().unwrap();
        assert_eq!(log.console_account_rows().unwrap(), None);
        log.with_connection(|c| {
            c.execute_batch("PRAGMA foreign_keys = OFF")?;
            Ok(c.execute_batch(sql)?)
        })
        .unwrap();
        assert_eq!(log.console_account_rows().unwrap(), Some(table));
    }
}
