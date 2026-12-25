//! The schema of customer-held encryption keys on Postgres (ADR-0040 section 8; schema 21),
//! against a real server: the v3 entry hash of a sealed record in both chain checks, checked
//! against the published vectors (`tests/vectors/sealed-v1.json`); a record id once in each
//! chain; `audit_meta.entry_hash_sealed` written by a migration only; key rows deleted only
//! through `encryption_shred`, and only the columns the runtime role may change changed; the
//! guards of the sealing time and the forget markers; a cursor's blind key, clear or wrapped,
//! kept as written; and migration 21, which rewrites no table.
//!
//! The statements of the runtime role run as the group roles of `roles.sql`, so most tests
//! need `ATTENUO_TEST_POSTGRES_THROWAWAY=1` (a cluster made for the tests). The test login
//! itself is a superuser: the triggers hold it too, row-level security and grants do not.

use attenuo_audit::{AuditSink, PostgresConfig, PostgresLeaseStore};
use serde_json::Value;

use crate::audit::{copy_row, fresh_id_rows, log, refused_with, sql};
use crate::common::record;
use crate::tenant_chain::ready;
use crate::{base, Schema};

/// The leader epoch now.
pub(crate) const EPOCH: &str = "(SELECT epoch FROM cluster_epoch WHERE id = 1)";

/// One sealed record of the vectors: its seq, the hash before it, its envelope, its entry
/// hash, its record id and its tenant (none for the default chain).
struct Vector {
    seq: u64,
    prev_hash: String,
    envelope: String,
    entry_hash: String,
    id: String,
    tenant: Option<String>,
    dek: String,
}

/// The sealed records of the vectors, read from the file.
fn vectors() -> Vec<Vector> {
    let path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/sealed-v1.json");
    let file: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("the vectors")).unwrap();
    file["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let envelope = r["envelope"].as_str().unwrap().to_string();
            let parsed: Value = serde_json::from_str(&envelope).unwrap();
            Vector {
                seq: r["seq"].as_u64().unwrap(),
                prev_hash: r["prev_hash"].as_str().unwrap().to_string(),
                entry_hash: r["entry_hash"].as_str().unwrap().to_string(),
                id: parsed["id"].as_str().unwrap().to_string(),
                tenant: parsed["tenant"].as_str().map(str::to_string),
                dek: parsed["dek"].as_str().unwrap().to_string(),
                envelope,
            }
        })
        .collect()
}

/// Times of the right form that are no time: no such month and day, and an offset past what
/// a time zone can be.
const IMPOSSIBLE_TIMES: [&str; 2] = ["9999-99-99T00:00:00Z", "2026-12-10T00:00:00+99:99"];

/// Raise the schema's `min_reader_version` to 3, the format of sealed records, as the schema's
/// owner does when encryption is turned on.
fn raise_gate(schema: &Schema) {
    sql(
        schema,
        "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'",
    )
    .unwrap();
}

/// The schema's `min_reader_version`.
fn gate(schema: &Schema) -> String {
    schema
        .admin
        .with_raw_tx(|tx| {
            tx.value_text("SELECT value FROM audit_meta WHERE key = 'min_reader_version'")
        })
        .unwrap()
}

/// `envelope` with its `dek` member set to `dek` (JSON).
fn with_dek(envelope: &str, dek: Value) -> String {
    let mut e: serde_json::Map<String, Value> = serde_json::from_str(envelope).unwrap();
    e.insert("dek".into(), dek);
    serde_json::to_string(&e).unwrap()
}

/// `text` as an SQL string literal.
pub(crate) fn lit(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// A row of `chain` (`None`: the default chain) at `seq`, linked to `prev` and hashed as
/// `hash` (SQL expressions; in `hash`, `x.s` is the seq, `x.p` the hash before and `x.j` the
/// record), holding `json` under the record id `id`, at the leader epoch. The record's `at`
/// is the row's.
fn row(chain: Option<&str>, seq: &str, prev: &str, hash: &str, id: &str, json: &str) -> String {
    let (table, tenant_col, tenant_val) = match chain {
        None => ("audit", "", String::new()),
        Some(t) => ("tenant_audit", "tenant, ", format!("{}, ", lit(t))),
    };
    format!(
        "INSERT INTO {table} ({tenant_col}seq, prev_hash, entry_hash, record_id, at, decision, \
         reason, originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
         SELECT {tenant_val}x.s, x.p, {hash}, {id}, x.j::json ->> 'at', 'allow', 'r', 's', \
         '[]', 0, 'd', '[]', 'srv', 'tool', 'ad', NULL, '[]', x.j, 'decision', NULL, {EPOCH} \
         FROM (SELECT ({seq})::bigint AS s, ({prev})::text AS p, {json}::text AS j) x",
        id = lit(id),
        json = lit(json),
    )
}

/// The head of `chain` moved over its row at `seq`.
fn head_to(chain: Option<&str>, seq: u64) -> String {
    match chain {
        None => crate::audit::head_to(seq),
        Some(t) => format!(
            "UPDATE tenant_audit_heads SET seq = a.seq, entry_hash = a.entry_hash, \
             epoch = a.epoch FROM (SELECT seq, entry_hash, epoch FROM tenant_audit \
             WHERE tenant = {t} AND seq = {seq}) a WHERE tenant = {t}",
            t = lit(t)
        ),
    }
}

/// The head of `chain` placed at `seq` and `hash` with the triggers off, as if the chain had
/// that many rows before (the vectors' rows link to a hash no row here has); a tenant's chain
/// is started first.
fn head_at(chain: Option<&str>, seq: u64, hash: &str) -> String {
    let set = match chain {
        None => format!(
            "UPDATE audit_head SET seq = {seq}, entry_hash = {h}, epoch = {EPOCH} WHERE id = 1",
            h = lit(hash)
        ),
        Some(t) => format!(
            "INSERT INTO chain_meta VALUES ({t}, 2, 1); \
             INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
             VALUES ({t}, {seq}, {h}, {EPOCH})",
            t = lit(t),
            h = lit(hash)
        ),
    };
    format!(
        "SET LOCAL session_replication_role = replica; {set}; \
         SET LOCAL session_replication_role = origin;"
    )
}

/// Run `stmts` as the runtime role with the tenant of `chain` set (`default` for the default
/// chain, as the store appends to it in the default tenant's scope), in one transaction.
fn runtime(
    schema: &Schema,
    chain: Option<&str>,
    stmts: &str,
) -> Result<(), attenuo_audit::AuditError> {
    let tenant = format!(
        "SET LOCAL attenuo.tenant = {};",
        lit(chain.unwrap_or("default"))
    );
    sql(
        schema,
        &format!("SET LOCAL ROLE attenuo_runtime; {tenant} {stmts}"),
    )
}

/// Both chain checks hash a sealed record with v3, as the vectors give it (the default chain's
/// record in `audit`, the tenant's in `tenant_audit`), and append it with the runtime role;
/// `audit_entry_hash_sealed` gives the vectors' hashes. A byte of the envelope changed, an
/// envelope hashed with v2, a clear record hashed with v3, and an envelope of a form the
/// schema does not know are each refused, and a copy of the envelope at the next seq,
/// hashed right, is refused as a record id the chain holds.
#[test]
fn both_chain_checks_hash_a_sealed_record_as_the_vectors() {
    let Some(schema) = ready("both_chain_checks_hash_a_sealed_record_as_the_vectors") else {
        return;
    };
    let vectors = vectors();
    assert_eq!(vectors.len(), 2);
    assert!(vectors.iter().any(|v| v.tenant.is_none()));
    assert!(vectors.iter().any(|v| v.tenant.is_some()));
    for v in &vectors {
        let hashed = schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_text(&format!(
                    "SELECT audit_entry_hash_sealed({}, {}, {})",
                    v.seq,
                    lit(&v.prev_hash),
                    lit(&v.envelope)
                ))
            })
            .unwrap();
        assert_eq!(hashed, v.entry_hash, "seq {}", v.seq);
    }
    for v in &vectors {
        let chain = v.tenant.as_deref();
        let what = chain.unwrap_or("default");
        sql(&schema, &head_at(chain, v.seq - 1, &v.prev_hash)).unwrap();
        let prev = lit(&v.prev_hash);
        let seq = v.seq.to_string();
        let append = |json: &str, hash: &str| {
            runtime(
                &schema,
                chain,
                &format!(
                    "{}; {}",
                    row(chain, &seq, &prev, hash, &v.id, json),
                    head_to(chain, v.seq)
                ),
            )
        };
        // One byte of the ciphertext changed: the stored hash no longer matches.
        let changed = v.envelope.replacen("\"ct\":\"", "\"ct\":\"A", 1);
        assert_ne!(changed, v.envelope);
        refused_with(
            append(&changed, &lit(&v.entry_hash)),
            "P0001",
            "does not hash to its entry_hash",
        );
        // The envelope hashed as a clear record (v2).
        refused_with(
            append(&v.envelope, "audit_entry_hash(x.s, x.p, x.j)"),
            "P0001",
            "does not hash to its entry_hash",
        );
        // A form of sealing the schema does not know, whatever its hash.
        let unknown =
            v.envelope
                .replacen("attenuo-sealed-record-v1", "attenuo-sealed-record-v2", 1);
        assert_ne!(unknown, v.envelope);
        refused_with(
            append(&unknown, "audit_entry_hash_sealed(x.s, x.p, x.j)"),
            "P0001",
            "sealed in a form this schema does not know",
        );
        // A clear record (the envelope without its `sealed` member) hashed with v3.
        let mut clear: serde_json::Map<String, Value> = serde_json::from_str(&v.envelope).unwrap();
        clear.remove("sealed");
        let clear = serde_json::to_string(&clear).unwrap();
        refused_with(
            append(&clear, "audit_entry_hash_sealed(x.s, x.p, x.j)"),
            "P0001",
            "does not hash to its entry_hash",
        );
        // A key id that is not a JSON string.
        for dek in [serde_json::json!(7), serde_json::json!(true)] {
            refused_with(
                append(
                    &with_dek(&v.envelope, dek),
                    "audit_entry_hash_sealed(x.s, x.p, x.j)",
                ),
                "P0001",
                "sealed in a form this schema does not know",
            );
        }
        // Before the schema's owner raises `min_reader_version` to 3, no sealed row goes in,
        // even under a key row the runtime role wrote itself; the runtime role cannot raise it.
        if gate(&schema) == "1" {
            let needs = "a sealed record needs min_reader_version 3";
            refused_with(append(&v.envelope, &lit(&v.entry_hash)), "P0001", needs);
            runtime(&schema, chain, &key_row(what, &v.dek, "active")).unwrap();
            refused_with(append(&v.envelope, &lit(&v.entry_hash)), "P0001", needs);
            for (raise, text) in [
                (
                    "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'",
                    "min_reader_version is changed by a migration",
                ),
                (
                    "INSERT INTO audit_meta (key, value) VALUES ('min_reader_version', '3') \
                     ON CONFLICT (key) DO UPDATE SET value = '3'",
                    "min_reader_version is written by a migration",
                ),
            ] {
                refused_with(runtime(&schema, chain, raise), "P0001", text);
            }
            assert!(runtime(
                &schema,
                chain,
                "DELETE FROM audit_meta WHERE key = 'min_reader_version'"
            )
            .is_err());
            assert_eq!(gate(&schema), "1");
            sql(
                &schema,
                &format!(
                    "DELETE FROM encryption_keys WHERE tenant = {} AND dek_id = {}",
                    lit(what),
                    lit(&v.dek)
                ),
            )
            .unwrap();
            raise_gate(&schema);
        }
        // The vector's row as published, before its tenant holds the key it names: refused,
        // and refused under an index key or another tenant's key of that id.
        let unheld = "sealed under a key the store does not hold";
        refused_with(append(&v.envelope, &lit(&v.entry_hash)), "P0001", unheld);
        let other = if what == "default" { "zz" } else { "default" };
        sql(
            &schema,
            &format!(
                "{}; {}",
                key_row(what, &v.dek, "active").replace("'dek', 'file'", "'index', 'file'"),
                key_row(other, &v.dek, "active")
            ),
        )
        .unwrap();
        refused_with(append(&v.envelope, &lit(&v.entry_hash)), "P0001", unheld);
        if chain.is_none() {
            // In the platform scope the policy reads every tenant's key rows but locks none,
            // so the runtime role's row is refused there.
            refused_with(
                sql(
                    &schema,
                    &format!(
                        "SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.scope = 'platform'; \
                         {}; {}",
                        row(chain, &seq, &prev, &lit(&v.entry_hash), &v.id, &v.envelope),
                        head_to(chain, v.seq)
                    ),
                ),
                "P0001",
                unheld,
            );
            // The schema's owner reads and locks every tenant's key rows: the default chain
            // still takes only a key row of `default`.
            refused_with(
                sql(
                    &schema,
                    &format!(
                        "{}; {}",
                        row(chain, &seq, &prev, &lit(&v.entry_hash), &v.id, &v.envelope),
                        head_to(chain, v.seq)
                    ),
                ),
                "P0001",
                unheld,
            );
        }
        sql(
            &schema,
            &format!(
                "DELETE FROM encryption_keys WHERE tenant = {} AND dek_id = {}; {}",
                lit(what),
                lit(&v.dek),
                key_row(what, &v.dek, "active")
            ),
        )
        .unwrap();
        if chain.is_none() {
            // Outside the default tenant's scope the runtime role sees no key row of it, so
            // the default chain's sealed row is refused (it fails closed).
            refused_with(
                sql(
                    &schema,
                    &format!(
                        "SET LOCAL ROLE attenuo_runtime; {}; {}",
                        row(chain, &seq, &prev, &lit(&v.entry_hash), &v.id, &v.envelope),
                        head_to(chain, v.seq)
                    ),
                ),
                "P0001",
                unheld,
            );
        }
        append(&v.envelope, &lit(&v.entry_hash)).unwrap_or_else(|e| panic!("{what}: {e}"));
        let stored = schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_text(&match chain {
                    None => format!("SELECT entry_hash FROM audit WHERE seq = {}", v.seq),
                    Some(t) => format!(
                        "SELECT entry_hash FROM tenant_audit WHERE tenant = {} AND seq = {}",
                        lit(t),
                        v.seq
                    ),
                })
            })
            .unwrap();
        assert_eq!(stored, v.entry_hash, "{what}");
        // The same envelope again at the next seq, linked and hashed right.
        let next = v.seq + 1;
        refused_with(
            runtime(
                &schema,
                chain,
                &format!(
                    "{}; {}",
                    row(
                        chain,
                        &next.to_string(),
                        &lit(&v.entry_hash),
                        "audit_entry_hash_sealed(x.s, x.p, x.j)",
                        &v.id,
                        &v.envelope
                    ),
                    head_to(chain, next)
                ),
            ),
            "23505",
            "record_id_idx",
        );
    }
}

/// The pending insert check reads a sealed record's envelope as it reads a clear record: the
/// vectors' envelopes go in as pending records of their tenants (as the runtime role); an
/// envelope of a form the schema does not know, one under another record id, and one of
/// another tenant are refused.
#[test]
fn a_pending_record_is_checked_in_its_envelope() {
    let Some(schema) = ready("a_pending_record_is_checked_in_its_envelope") else {
        return;
    };
    for v in vectors() {
        let chain = v.tenant.as_deref();
        let tenant = chain.unwrap_or("default");
        let pending = |tenant: &str, id: &str, json: &str| {
            runtime(
                &schema,
                Some(tenant),
                &format!(
                    "INSERT INTO audit_pending (tenant, record_id, record_json, slack, \
                     created_at) VALUES ({}, {}, {}, false, 'now')",
                    lit(tenant),
                    lit(id),
                    lit(json)
                ),
            )
        };
        let unknown =
            v.envelope
                .replacen("attenuo-sealed-record-v1", "attenuo-sealed-record-v2", 1);
        assert_ne!(unknown, v.envelope);
        refused_with(
            pending(tenant, &v.id, &unknown),
            "P0001",
            "a pending record is sealed in a form this schema does not know",
        );
        refused_with(
            pending(tenant, "another-id", &v.envelope),
            "P0001",
            "a pending record names another record id",
        );
        let other = if tenant == "default" { "zz" } else { "default" };
        refused_with(
            pending(other, &v.id, &v.envelope),
            "P0001",
            "names another tenant",
        );
        for dek in [serde_json::json!(7), serde_json::json!(true)] {
            refused_with(
                pending(tenant, &v.id, &with_dek(&v.envelope, dek)),
                "P0001",
                "a pending record is sealed in a form this schema does not know",
            );
        }
        // Before the schema's owner raises `min_reader_version` to 3, then after.
        if gate(&schema) == "1" {
            refused_with(
                pending(tenant, &v.id, &v.envelope),
                "P0001",
                "a sealed record needs min_reader_version 3",
            );
            raise_gate(&schema);
        }
        // Before the tenant holds the key the envelope names, then after.
        refused_with(
            pending(tenant, &v.id, &v.envelope),
            "P0001",
            "a pending record is sealed under a key the store does not hold",
        );
        sql(&schema, &key_row(tenant, &v.dek, "active")).unwrap();
        pending(tenant, &v.id, &v.envelope).unwrap_or_else(|e| panic!("{tenant}: {e}"));
    }
}

/// A record id is in each chain once: a second row of the default chain, or of a tenant's
/// chain, with a record id that chain holds is refused, whoever writes it (a copy of a row
/// the store appended, the runtime role, the superuser); the same record id in another chain
/// is not.
#[test]
fn a_record_id_is_in_each_chain_once() {
    let Some(schema) = ready("a_record_id_is_in_each_chain_once") else {
        return;
    };
    let log = log(&schema);
    log.append(record(0)).unwrap();
    // A copy of the store's own row with its record id, linked and hashed right after it.
    let copy = format!(
        "{}; {}",
        copy_row(1, 2).replace(&fresh_id_rows("audit", 2), "SELECT * FROM audit"),
        crate::audit::head_to(2)
    );
    refused_with(
        runtime(&schema, None, &copy),
        "23505",
        "audit_record_id_idx",
    );
    refused_with(sql(&schema, &copy), "23505", "audit_record_id_idx");
    let json = |chain: Option<&str>, n: u64| match chain {
        None => format!(r#"{{"at":"2026-10-22T21:00:00Z","id":"dup","n":{n}}}"#),
        Some(t) => format!(r#"{{"at":"2026-10-22T21:00:00Z","id":"dup","n":{n},"tenant":"{t}"}}"#),
    };
    let next = |chain: Option<&str>, n: u64| {
        let (prev, seq, head) = match chain {
            None => (
                "SELECT entry_hash FROM audit_head WHERE id = 1".to_string(),
                "SELECT seq + 1 FROM audit_head WHERE id = 1".to_string(),
                "UPDATE audit_head SET seq = a.seq, entry_hash = a.entry_hash FROM \
                 (SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1) a WHERE id = 1"
                    .to_string(),
            ),
            Some(t) => (
                format!(
                    "SELECT entry_hash FROM tenant_audit_heads WHERE tenant = {}",
                    lit(t)
                ),
                format!(
                    "SELECT seq + 1 FROM tenant_audit_heads WHERE tenant = {}",
                    lit(t)
                ),
                format!(
                    "UPDATE tenant_audit_heads SET seq = a.seq, entry_hash = a.entry_hash, \
                     epoch = a.epoch FROM (SELECT seq, entry_hash, epoch FROM tenant_audit \
                     WHERE tenant = {t} ORDER BY seq DESC LIMIT 1) a WHERE tenant = {t}",
                    t = lit(t)
                ),
            ),
        };
        let insert = row(
            chain,
            &seq,
            &prev,
            "audit_entry_hash(x.s, x.p, x.j)",
            "dup",
            &json(chain, n),
        );
        runtime(&schema, chain, &format!("{insert}; {head}"))
    };
    for t in ["aa", "bb"] {
        sql(
            &schema,
            &format!(
                "INSERT INTO chain_meta VALUES ('{t}', 2, 1); \
                 INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
                 VALUES ('{t}', 0, tenant_genesis('{t}'), {EPOCH});"
            ),
        )
        .unwrap();
    }
    // The first `dup` of each chain goes in; a second one in the same chain does not.
    for chain in [None, Some("aa"), Some("bb")] {
        next(chain, 1).unwrap_or_else(|e| panic!("{chain:?}: {e}"));
    }
    for (chain, index) in [
        (None, "audit_record_id_idx"),
        (Some("aa"), "tenant_audit_record_id_idx"),
        (Some("bb"), "tenant_audit_record_id_idx"),
    ] {
        refused_with(next(chain, 2), "23505", index);
    }
    assert_eq!(
        schema
            .admin
            .with_raw_tx(|tx| tx.value_i64(
                "SELECT (SELECT count(*) FROM audit WHERE record_id = 'dup') \
                 + (SELECT count(*) FROM tenant_audit WHERE record_id = 'dup')"
            ))
            .unwrap(),
        3
    );
}

/// `entry_hash_sealed` is there after the migration, `attenuo-audit-entry-v3`; no role changes
/// it or deletes it (the runtime role has no grant to delete, the superuser is held by the
/// guard), and only the schema's owner inserts it.
#[test]
fn entry_hash_sealed_is_written_by_a_migration_only() {
    let Some(schema) = ready("entry_hash_sealed_is_written_by_a_migration_only") else {
        return;
    };
    let value = schema
        .admin
        .with_raw_tx(|tx| {
            tx.value_text("SELECT value FROM audit_meta WHERE key = 'entry_hash_sealed'")
        })
        .unwrap();
    assert_eq!(value, attenuo_audit::seal::ENTRY_HASH_SEALED_VERSION);
    let change = "UPDATE audit_meta SET value = 'attenuo-audit-entry-v4' \
                  WHERE key = 'entry_hash_sealed'";
    refused_with(
        runtime(&schema, None, change),
        "P0001",
        "the entry hash construction never changes",
    );
    refused_with(
        sql(&schema, change),
        "P0001",
        "the entry hash construction never changes",
    );
    refused_with(
        runtime(
            &schema,
            None,
            "UPDATE audit_meta SET key = 'x' WHERE key = 'entry_hash_sealed'",
        ),
        "P0001",
        "never deleted or renamed",
    );
    refused_with(
        runtime(
            &schema,
            None,
            "DELETE FROM audit_meta WHERE key = 'entry_hash_sealed'",
        ),
        "42501",
        "permission denied",
    );
    refused_with(
        sql(
            &schema,
            "DELETE FROM audit_meta WHERE key = 'entry_hash_sealed'",
        ),
        "P0001",
        "never deleted or renamed",
    );
    // With the row gone (the guard off), the runtime role cannot put one in; the owner can.
    let insert = "INSERT INTO audit_meta (key, value) \
                  VALUES ('entry_hash_sealed', 'attenuo-audit-entry-v3')";
    let gone = "SET LOCAL session_replication_role = replica; \
                DELETE FROM audit_meta WHERE key = 'entry_hash_sealed'; \
                SET LOCAL session_replication_role = origin;";
    refused_with(
        sql(
            &schema,
            &format!("{gone} SET LOCAL ROLE attenuo_runtime; {insert}"),
        ),
        "P0001",
        "audit_meta entry_hash_sealed is written by a migration",
    );
    sql(&schema, &format!("{gone} {insert}")).unwrap();
}

/// A key row of the tenant `t` as the runtime role writes it.
fn key_row(t: &str, dek_id: &str, state: &str) -> String {
    let claim = if state == "spare" {
        "'node-a/' || pg_catalog.repeat('0', 32), 1"
    } else {
        "NULL, NULL"
    };
    let retired = if state == "retired" {
        "'2026-12-10T00:00:00Z'"
    } else {
        "NULL"
    };
    format!(
        "INSERT INTO encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, \
         kek_version, wrapped, commitment, state, claimed_by, claimed_epoch, created_at, \
         retired_at) VALUES ({}, {}, 'dek', 'file', 'keys/kek', 1, \
         pg_catalog.decode(pg_catalog.repeat('ab', 60), 'hex'), pg_catalog.repeat('c', 64), \
         {}, {claim}, '2026-12-10T00:00:00Z', {retired})",
        lit(t),
        lit(dek_id),
        lit(state)
    )
}

/// The runtime role inserts key rows of its tenant, changes only their state, claim and
/// retirement, and deletes none, not even by `TRUNCATE`; it reads no other tenant's rows and
/// writes none. `encryption_shred` deletes every key row of the transaction's tenant and
/// advances its forget marker, and refuses another tenant's, the default tenant's, the
/// platform's, and a call in the platform scope; a role it was not granted to cannot run it.
#[test]
fn key_rows_are_deleted_only_through_the_shred() {
    let Some(schema) = ready("key_rows_are_deleted_only_through_the_shred") else {
        return;
    };
    let acme = Some("acme");
    runtime(
        &schema,
        acme,
        &format!(
            "{}; {}; {}",
            key_row("acme", "d1", "active"),
            key_row("acme", "d2", "spare"),
            key_row("acme", "i1", "active").replace("'dek', 'file'", "'index', 'file'")
        ),
    )
    .unwrap();
    runtime(&schema, Some("other"), &key_row("other", "d1", "active")).unwrap();
    // The columns it may change.
    runtime(
        &schema,
        acme,
        "UPDATE encryption_keys SET state = 'active', claimed_by = NULL, claimed_epoch = NULL \
         WHERE dek_id = 'd2'; \
         UPDATE encryption_keys SET state = 'retired', retired_at = '2026-12-10T01:00:00Z' \
         WHERE dek_id = 'd1'",
    )
    .unwrap();
    // Every other column, a delete and a truncate: no grant.
    for stmt in [
        "UPDATE encryption_keys SET wrapped = '\\x00' WHERE dek_id = 'd1'",
        "UPDATE encryption_keys SET kek_version = 2 WHERE dek_id = 'd1'",
        "UPDATE encryption_keys SET kek_ref = 'other' WHERE dek_id = 'd1'",
        "UPDATE encryption_keys SET kek_backend = 'vault' WHERE dek_id = 'd1'",
        "UPDATE encryption_keys SET commitment = pg_catalog.repeat('d', 64) WHERE dek_id = 'd1'",
        "UPDATE encryption_keys SET dek_id = 'd9' WHERE dek_id = 'd1'",
        "UPDATE encryption_keys SET tenant = 'acme' WHERE dek_id = 'd1'",
        "UPDATE encryption_keys SET purpose = 'index' WHERE dek_id = 'd1'",
        "UPDATE encryption_keys SET created_at = 'x' WHERE dek_id = 'd1'",
        "DELETE FROM encryption_keys WHERE dek_id = 'd1'",
        "DELETE FROM encryption_keys",
        "TRUNCATE encryption_keys",
    ] {
        refused_with(runtime(&schema, acme, stmt), "42501", "permission denied");
    }
    let count = |t: &str| {
        schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_i64(&format!(
                    "SELECT count(*) FROM encryption_keys WHERE tenant = {}",
                    lit(t)
                ))
            })
            .unwrap()
    };
    assert_eq!((count("acme"), count("other")), (3, 1));
    // Row-level security: another tenant's rows are not seen, and none is written for it.
    let seen = schema
        .admin
        .with_raw_tx(|tx| {
            tx.batch("SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = 'acme'")?;
            tx.value_i64("SELECT count(*) FROM encryption_keys")
        })
        .unwrap();
    assert_eq!(seen, 3);
    refused_with(
        runtime(&schema, acme, &key_row("other", "d7", "active")),
        "42501",
        "row-level security",
    );
    // The shred: only in a transaction of the tenant it shreds, never the default or the
    // platform's keys, never in the platform scope.
    let shred = |scope: &str, t: &str| {
        schema.admin.with_raw_tx(|tx| {
            tx.batch(&format!("SET LOCAL ROLE attenuo_runtime; {scope}"))?;
            tx.value_i64(&format!("SELECT encryption_shred({})", lit(t)))
        })
    };
    let tenant = |t: &str| format!("SET LOCAL attenuo.tenant = {};", lit(t));
    for (scope, t, text) in [
        (tenant("other"), "acme", "in a transaction of that tenant"),
        (String::new(), "acme", "in a transaction of that tenant"),
        (
            "SET LOCAL attenuo.scope = 'platform';".to_string(),
            "acme",
            "in a transaction of that tenant",
        ),
        (tenant("default"), "default", "other than the default"),
        (tenant("platform"), "platform", "other than the default"),
        (tenant("acme"), "Acme", "other than the default"),
        (tenant("Acme"), "Acme", "other than the default"),
        (tenant(""), "", "other than the default"),
        (tenant("a b"), "a b", "other than the default"),
    ] {
        let err = shred(&scope, t).unwrap_err();
        assert_eq!(
            crate::sqlstate(&err).as_deref(),
            Some("P0001"),
            "{scope} {t}: {err}"
        );
        assert!(err.to_string().contains(text), "{scope} {t}: {err}");
    }
    // A tenant that is no name at all.
    let err = schema
        .admin
        .with_raw_tx(|tx| {
            tx.batch("SET LOCAL ROLE attenuo_runtime")?;
            tx.value_i64("SELECT encryption_shred(NULL)")
        })
        .unwrap_err();
    assert!(err.to_string().contains("other than the default"), "{err}");
    assert_eq!((count("acme"), count("other")), (3, 1));
    let generation = |t: &str| {
        schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_i64(&format!(
                    "SELECT coalesce((SELECT generation FROM encryption_forget \
                     WHERE tenant = {}), 0)",
                    lit(t)
                ))
            })
            .unwrap()
    };
    assert_eq!(generation("acme"), 0);
    assert_eq!(shred(&tenant("acme"), "acme").unwrap(), 3);
    assert_eq!((count("acme"), count("other")), (0, 1));
    assert_eq!(generation("acme"), 1);
    assert_eq!(shred(&tenant("acme"), "acme").unwrap(), 0);
    assert_eq!(generation("acme"), 2);
    assert_eq!(generation("other"), 0);
    // Not run by a role it was not granted to.
    let err = schema
        .admin
        .with_raw_tx(|tx| {
            tx.batch("SET LOCAL ROLE attenuo_prune; SET LOCAL attenuo.tenant = 'other'")?;
            tx.value_i64("SELECT encryption_shred('other')")
        })
        .unwrap_err();
    assert_eq!(crate::sqlstate(&err).as_deref(), Some("42501"), "{err}");
    assert_eq!(count("other"), 1);
}

/// `encryption_shred` and the functions that replace a key are checked at open, as the fence's
/// function is: `SECURITY DEFINER`, their `search_path` fixed, not executable by `PUBLIC`. Each
/// change is refused, and the schema opens again once it is put back.
#[test]
fn the_functions_that_write_key_rows_are_checked_at_open() {
    let Some(schema) = ready("the_functions_that_write_key_rows_are_checked_at_open") else {
        return;
    };
    for f in [
        "encryption_shred(text)",
        "encryption_replace_wrapped(text, bytea, text, text, bigint, bytea)",
        "encryption_replace_run_limit_keys(text[], text[])",
    ] {
        is_checked_at_open(&schema, f);
    }
}

fn is_checked_at_open(schema: &Schema, f: &str) {
    let s = schema.config.schema.clone();
    let open = || PostgresLeaseStore::open(&schema.config, &schema.fence).map(|_| ());
    open().unwrap();
    let fixed = format!("ALTER FUNCTION {f} SET search_path = pg_catalog, {s}, pg_temp");
    for (change, undo) in [
        (
            format!("GRANT EXECUTE ON FUNCTION {f} TO PUBLIC"),
            format!("REVOKE EXECUTE ON FUNCTION {f} FROM PUBLIC"),
        ),
        (
            format!("ALTER FUNCTION {f} SECURITY INVOKER"),
            format!("ALTER FUNCTION {f} SECURITY DEFINER"),
        ),
        (
            format!("ALTER FUNCTION {f} SET search_path = public"),
            fixed.clone(),
        ),
        (
            format!("ALTER FUNCTION {f} RESET search_path"),
            fixed.clone(),
        ),
    ] {
        schema.admin.execute_batch(&change).unwrap();
        let err = open().unwrap_err();
        assert!(
            err.to_string().contains(f.split('(').next().unwrap()),
            "{change}: {err}"
        );
        schema.admin.execute_batch(&undo).unwrap();
        open().unwrap_or_else(|e| panic!("put back after {change}: {e}"));
    }
}

/// A tenant's sealing time is set once and never changed, and its row never deleted; its forget
/// marker only grows and is never deleted; neither table is truncated. The runtime role has no
/// grant to delete either; the superuser is held by the guards.
#[test]
fn the_sealing_time_and_the_forget_marker_are_kept() {
    let Some(schema) = ready("the_sealing_time_and_the_forget_marker_are_kept") else {
        return;
    };
    let acme = Some("acme");
    runtime(
        &schema,
        acme,
        "INSERT INTO encryption_state (tenant, values_sealed_at) VALUES ('acme', NULL); \
         INSERT INTO encryption_forget (tenant, generation) VALUES ('acme', 1)",
    )
    .unwrap();
    runtime(
        &schema,
        acme,
        "UPDATE encryption_state SET values_sealed_at = '2026-12-10T00:00:00Z'; \
         UPDATE encryption_forget SET generation = generation + 1; \
         UPDATE encryption_forget SET generation = generation + 1",
    )
    .unwrap();
    for (stmt, text) in [
        (
            "UPDATE encryption_state SET values_sealed_at = '2026-12-11T00:00:00Z'",
            "values_sealed_at never changes",
        ),
        (
            "UPDATE encryption_state SET values_sealed_at = NULL",
            "values_sealed_at never changes",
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
            "UPDATE encryption_forget SET generation = generation + 2",
            "moves up by one",
        ),
    ] {
        refused_with(runtime(&schema, acme, stmt), "P0001", text);
        refused_with(sql(&schema, stmt), "P0001", text);
    }
    for stmt in [
        "DELETE FROM encryption_state",
        "DELETE FROM encryption_forget",
        "TRUNCATE encryption_state",
        "TRUNCATE encryption_forget",
        "UPDATE encryption_state SET tenant = 'acme'",
        "UPDATE encryption_forget SET tenant = 'acme'",
    ] {
        refused_with(runtime(&schema, acme, stmt), "42501", "permission denied");
    }
    for (stmt, text) in [
        ("DELETE FROM encryption_state", "never deleted"),
        ("DELETE FROM encryption_forget", "never deleted"),
        (
            "UPDATE encryption_state SET tenant = 'zeta'",
            "never renamed",
        ),
        (
            "UPDATE encryption_forget SET tenant = 'zeta'",
            "never renamed",
        ),
        ("TRUNCATE encryption_state", "attenuo"),
        ("TRUNCATE encryption_forget", "attenuo"),
    ] {
        refused_with(sql(&schema, stmt), "P0001", text);
    }
    let kept = schema
        .admin
        .with_raw_tx(|tx| {
            tx.value_text(
                "SELECT s.values_sealed_at || ' ' || f.generation FROM encryption_state s \
                 JOIN encryption_forget f USING (tenant) WHERE tenant = 'acme'",
            )
        })
        .unwrap();
    assert_eq!(kept, "2026-12-10T00:00:00Z 3");
    // A new marker starts at 1, even from the schema's owner: a marker set near the largest
    // generation would leave the shred no room.
    for g in ["2", "9223372036854775807"] {
        let insert =
            format!("INSERT INTO encryption_forget (tenant, generation) VALUES ('beta', {g})");
        refused_with(
            runtime(&schema, Some("beta"), &insert),
            "P0001",
            "starts at 1",
        );
        refused_with(sql(&schema, &insert), "P0001", "starts at 1");
    }
    // A sealing time is an RFC 3339 time, as a record's.
    for at in [
        "yesterday",
        "2026-12-10",
        "2026-12-10T24:00:00Z",
        "2026-12-10T00:00:00",
    ] {
        refused_with(
            runtime(
                &schema,
                Some("beta"),
                &format!(
                    "INSERT INTO encryption_state (tenant, values_sealed_at) VALUES ('beta', {})",
                    lit(at)
                ),
            ),
            "23514",
            "encryption_state_values_sealed_at_check",
        );
    }
    for at in IMPOSSIBLE_TIMES {
        refused_with(
            runtime(
                &schema,
                Some("beta"),
                &format!(
                    "INSERT INTO encryption_state (tenant, values_sealed_at) VALUES ('beta', {})",
                    lit(at)
                ),
            ),
            "P0001",
            "values_sealed_at of tenant beta is not a time",
        );
    }
    runtime(
        &schema,
        Some("beta"),
        "INSERT INTO encryption_state (tenant, values_sealed_at) \
         VALUES ('beta', '2026-12-10T00:00:00.123456789+01:00')",
    )
    .unwrap();
}

/// Every check of `encryption_keys` refuses a row that breaks it, whoever writes it, and a
/// row that keeps them all goes in.
#[test]
fn every_check_of_a_key_row_holds() {
    let Some(schema) = ready("every_check_of_a_key_row_holds") else {
        return;
    };
    // The columns of a good row, each as SQL.
    let good: Vec<(&str, String)> = vec![
        ("tenant", "'acme'".into()),
        ("dek_id", "'d1'".into()),
        ("purpose", "'dek'".into()),
        ("kek_backend", "'file'".into()),
        ("kek_ref", "'keys/kek'".into()),
        ("kek_version", "1".into()),
        (
            "wrapped",
            "pg_catalog.decode(pg_catalog.repeat('ab', 60), 'hex')".into(),
        ),
        ("commitment", "pg_catalog.repeat('c', 64)".into()),
        ("state", "'active'".into()),
        ("claimed_by", "NULL".into()),
        ("claimed_epoch", "NULL".into()),
        ("created_at", "'2026-12-10T00:00:00Z'".into()),
        ("retired_at", "NULL".into()),
    ];
    let row = |with: &[(&str, &str)]| {
        let (cols, vals): (Vec<&str>, Vec<String>) = good
            .iter()
            .map(|(c, v)| {
                let v = with
                    .iter()
                    .find(|(w, _)| w == c)
                    .map_or(v.clone(), |(_, w)| (*w).to_string());
                (*c, v)
            })
            .unzip();
        format!(
            "INSERT INTO encryption_keys ({}) VALUES ({})",
            cols.join(", "),
            vals.join(", ")
        )
    };
    let node = "'node-a/' || pg_catalog.repeat('0', 32)";
    let cases: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (vec![("tenant", "'Acme'")], "encryption_keys_tenant_check"),
        (vec![("dek_id", "'d 1'")], "encryption_keys_dek_id_check"),
        (
            vec![("dek_id", "pg_catalog.repeat('d', 65)")],
            "encryption_keys_dek_id_check",
        ),
        (vec![("dek_id", "''")], "encryption_keys_dek_id_check"),
        (
            vec![("purpose", "'other'")],
            "encryption_keys_purpose_check",
        ),
        (
            vec![("kek_backend", "'Vault'")],
            "encryption_keys_kek_backend_check",
        ),
        (vec![("kek_ref", "''")], "encryption_keys_kek_ref_check"),
        (
            vec![("kek_version", "0")],
            "encryption_keys_kek_version_check",
        ),
        (
            vec![("wrapped", "'\\x'::bytea")],
            "encryption_keys_wrapped_check",
        ),
        (
            vec![(
                "wrapped",
                "pg_catalog.decode(pg_catalog.repeat('ab', 8193), 'hex')",
            )],
            "encryption_keys_wrapped_check",
        ),
        (
            vec![("commitment", "pg_catalog.repeat('C', 64)")],
            "encryption_keys_commitment_check",
        ),
        (
            vec![("commitment", "pg_catalog.repeat('c', 63)")],
            "encryption_keys_commitment_check",
        ),
        (vec![("state", "'gone'")], "encryption_keys_state_check"),
        (
            vec![("claimed_by", "'node-a'")],
            "encryption_keys_claimed_by_check",
        ),
        (
            vec![("claimed_by", "'node-a-' || pg_catalog.repeat('0', 32)")],
            "encryption_keys_claimed_by_check",
        ),
        (
            vec![("claimed_epoch", "-1")],
            "encryption_keys_claimed_epoch_check",
        ),
        (
            vec![("created_at", "'yesterday'")],
            "encryption_keys_created_at_check",
        ),
        (
            vec![
                ("state", "'retired'"),
                ("retired_at", "'2026-12-10 00:00:00'"),
            ],
            "encryption_keys_retired_at_check",
        ),
        (vec![("state", "'spare'")], "encryption_keys_spare_claimed"),
        (
            vec![("state", "'spare'"), ("claimed_by", node)],
            "encryption_keys_spare_claimed",
        ),
        (
            vec![("state", "'retired'")],
            "\"encryption_keys_retired_at\"",
        ),
        (
            vec![("retired_at", "'2026-12-10T00:00:00Z'")],
            "\"encryption_keys_retired_at\"",
        ),
    ];
    for (with, check) in &cases {
        let insert = row(with);
        // A row for another tenant is the policy's to refuse first, as the runtime role.
        if !with.iter().any(|(c, _)| *c == "tenant") {
            refused_with(runtime(&schema, Some("acme"), &insert), "23514", check);
        }
        refused_with(sql(&schema, &insert), "23514", check);
    }
    // A time of the right form that is no time (no such month, an offset past 15:59) passes
    // the check and is refused by the row's trigger, as `audit.at` is.
    for at in IMPOSSIBLE_TIMES {
        for with in [
            vec![("created_at", lit(at))],
            vec![("state", "'retired'".to_string()), ("retired_at", lit(at))],
        ] {
            let with: Vec<(&str, &str)> = with.iter().map(|(c, v)| (*c, v.as_str())).collect();
            let insert = row(&with);
            let text = "a key row of tenant acme holds a time that is not a time";
            refused_with(runtime(&schema, Some("acme"), &insert), "P0001", text);
            refused_with(sql(&schema, &insert), "P0001", text);
        }
    }
    runtime(
        &schema,
        Some("acme"),
        &format!(
            "{}; {}; {}",
            row(&[]),
            row(&[
                ("dek_id", "'d2'"),
                ("state", "'spare'"),
                ("claimed_by", node),
                ("claimed_epoch", "3")
            ]),
            row(&[
                ("dek_id", "'d3'"),
                ("state", "'retired'"),
                ("retired_at", "'2026-12-10T00:00:00.5-05:00'")
            ]),
        ),
    )
    .unwrap();
}

/// A cursor of either table holds exactly one blind key, clear or wrapped, and keeps the one
/// it was written with: changing it, replacing it by the other form, or dropping it is
/// refused, for the runtime role and the superuser.
#[test]
fn a_cursor_keeps_its_blind_key_clear_or_wrapped() {
    let Some(schema) = ready("a_cursor_keeps_its_blind_key_clear_or_wrapped") else {
        return;
    };
    let clear = "pg_catalog.decode(pg_catalog.repeat('11', 32), 'hex')";
    let wrapped = "pg_catalog.decode(pg_catalog.repeat('22', 60), 'hex')";
    let other = "pg_catalog.decode(pg_catalog.repeat('33', 32), 'hex')";
    for (table, chain, cols, vals) in [
        ("audit_export_cursors", None, "", ""),
        (
            "tenant_export_cursors",
            Some("acme"),
            "tenant, ",
            "'acme', ",
        ),
    ] {
        let insert = |name: &str, key: &str, wrap: &str| {
            format!(
                "INSERT INTO {table} ({cols}name, delivered_seq, created_at, blind_key, \
                 blind_key_wrapped) VALUES ({vals}{}, 0, '2026-12-10T00:00:00Z', {key}, {wrap})",
                lit(name)
            )
        };
        runtime(&schema, chain, &insert("plain", clear, "NULL")).unwrap();
        runtime(&schema, chain, &insert("sealed", "NULL", wrapped)).unwrap();
        for (key, wrap) in [("NULL", "NULL"), (clear, wrapped)] {
            refused_with(
                runtime(&schema, chain, &insert("bad", key, wrap)),
                "23514",
                "one_blind_key",
            );
        }
        for (name, set) in [
            ("plain", format!("blind_key = {other}")),
            (
                "plain",
                format!("blind_key = NULL, blind_key_wrapped = {wrapped}"),
            ),
            ("sealed", format!("blind_key_wrapped = {other}")),
            (
                "sealed",
                format!("blind_key = {clear}, blind_key_wrapped = NULL"),
            ),
        ] {
            let stmt = format!("UPDATE {table} SET {set} WHERE name = {}", lit(name));
            refused_with(
                runtime(&schema, chain, &stmt),
                "P0001",
                "only moves forward",
            );
            refused_with(sql(&schema, &stmt), "P0001", "only moves forward");
        }
        // The cursor still moves.
        runtime(
            &schema,
            chain,
            &format!("UPDATE {table} SET active = false WHERE name IN ('plain', 'sealed')"),
        )
        .unwrap();
    }
}

/// A schema at version 20 with rows in both chains, both cursor tables and `audit_meta`,
/// many of them: migration 21 rewrites none of those tables (their files are the same), keeps
/// every row, makes both record id indexes unique, and the store opens on it. A schema whose
/// tenant chain holds a record id twice stops the migration, which names the index, and stays
/// at version 20, its record id index as it was.
#[test]
fn migration_21_rewrites_no_table() {
    let Some(base) = base("migration_21_rewrites_no_table") else {
        return;
    };
    let schema = Schema::new(base.clone());
    let admin = &schema.admin;
    let make = |rows: u64, twice: bool| -> PostgresConfig {
        let mut config = base.clone();
        config.schema = crate::fresh("pgkeys");
        let at = PostgresLeaseStore::migrate_to_for_tests(&config, 20).unwrap();
        assert_eq!(at.version, 20);
        let s = config.schema.clone();
        // Rows written with the triggers off: the test is about the files, not the chain.
        let dup = if twice { "1" } else { "g" };
        admin
            .execute_batch(&format!(
                "SET search_path TO {s};
                 SET LOCAL session_replication_role = replica;
                 INSERT INTO audit (seq, prev_hash, entry_hash, record_id, at, decision, reason,
                     originating_subject, agents, chain_depth, chain_digest, leases, server, tool,
                     arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch)
                 SELECT g, pg_catalog.repeat('0', 64), pg_catalog.md5(g::text)
                     || pg_catalog.md5(g::text), 'r' || g,
                     '2026-10-22T21:00:00Z', 'allow', 'r', 's', '[]', 0, 'd', '[]', 'srv', 'tool',
                     'ad', NULL, '[]', '{{}}', 'decision', NULL, 0
                 FROM pg_catalog.generate_series(1, {rows}) g;
                 INSERT INTO chain_meta VALUES ('aa', 2, 1);
                 INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, record_id, at,
                     decision, reason, originating_subject, agents, chain_depth, chain_digest,
                     leases, server, tool, arguments_digest, session_id, policy_ids, record_json,
                     kind, chain_id, epoch)
                 SELECT 'aa', g, pg_catalog.repeat('0', 64), pg_catalog.md5(g::text)
                     || pg_catalog.md5(g::text), 'r' || {dup}, '2026-10-22T21:00:00Z', 'allow',
                     'r', 's', '[]', 0, 'd', '[]', 'srv', 'tool', 'ad', NULL, '[]', '{{}}',
                     'decision', NULL, 0
                 FROM pg_catalog.generate_series(1, {rows}) g;
                 INSERT INTO audit_export_cursors (name, delivered_seq, created_at, blind_key)
                 VALUES ('sink', 0, '2026-10-22T21:00:00Z',
                     pg_catalog.decode(pg_catalog.repeat('11', 32), 'hex'));
                 INSERT INTO tenant_export_cursors (tenant, name, delivered_seq, created_at,
                     blind_key)
                 VALUES ('aa', 'sink', 0, '2026-10-22T21:00:00Z',
                     pg_catalog.decode(pg_catalog.repeat('11', 32), 'hex'));
                 SET LOCAL session_replication_role = origin;
                 RESET search_path;"
            ))
            .unwrap();
        config
    };
    let config = make(20_000, false);
    let s = config.schema.clone();
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    let tables = [
        "audit",
        "tenant_audit",
        "audit_export_cursors",
        "tenant_export_cursors",
        "audit_meta",
        "chain_meta",
    ];
    let filenodes = || -> Vec<i64> {
        tables
            .iter()
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
            .collect()
    };
    let counts = || -> Vec<i64> {
        tables
            .iter()
            .map(|t| int(&format!("SELECT count(*) FROM {s}.{t}")))
            .collect()
    };
    let (nodes, rows) = (filenodes(), counts());
    let done = PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(
        (done.version, done.migrated_from),
        (attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION, Some(20))
    );
    assert_eq!(filenodes(), nodes, "migration 21 rewrote a table");
    let mut want = rows.clone();
    want[4] += 1; // `entry_hash_sealed`
    assert_eq!(counts(), want);
    for index in ["audit_record_id_idx", "tenant_audit_record_id_idx"] {
        let def = admin
            .with_raw_tx(|tx| {
                tx.value_text(&format!("SELECT pg_get_indexdef('{s}.{index}'::regclass)"))
            })
            .unwrap();
        assert!(def.starts_with("CREATE UNIQUE INDEX"), "{def}");
    }
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.audit_export_cursors WHERE blind_key IS NOT NULL \
             AND blind_key_wrapped IS NULL"
        )),
        1
    );
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    PostgresLeaseStore::open(&config, &fence).expect("the store opens after the migration");
    crate::drop_schema(admin, &config);

    // A record id twice in a tenant's chain: the step stops, naming the index, and changes
    // nothing.
    let config = make(3, true);
    let s = config.schema.clone();
    let err = PostgresLeaseStore::migrate(&config).unwrap_err();
    assert_eq!(crate::sqlstate(&err).as_deref(), Some("23505"), "{err}");
    assert!(
        err.to_string().contains("tenant_audit_record_id_idx"),
        "{err}"
    );
    assert_eq!(
        int(&format!("SELECT max(version) FROM {s}.schema_migrations")),
        20
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.audit_meta WHERE key = 'entry_hash_sealed'"
        )),
        0
    );
    let def = admin
        .with_raw_tx(|tx| {
            tx.value_text(&format!(
                "SELECT pg_get_indexdef('{s}.tenant_audit_record_id_idx'::regclass)"
            ))
        })
        .unwrap();
    assert!(def.starts_with("CREATE INDEX"), "{def}");
    crate::drop_schema(admin, &config);
}

/// The Rust construction of the v3 entry hash (`seal::entry_hash_sealed`, over the envelope
/// as the store writes it) and the SQL one agree, and give the vectors' hashes.
#[test]
fn rust_and_sql_hash_sealed_entries_alike() {
    let Some(schema) = ready("rust_and_sql_hash_sealed_entries_alike") else {
        return;
    };
    for v in vectors() {
        let envelope = attenuo_audit::seal::RecordEnvelope::parse(&v.envelope).unwrap();
        let rust = attenuo_audit::seal::entry_hash_sealed(v.seq, &v.prev_hash, &envelope);
        let sql_hash = schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_text(&format!(
                    "SELECT audit_entry_hash_sealed({}, {}, {})",
                    v.seq,
                    lit(&v.prev_hash),
                    lit(&envelope.to_json())
                ))
            })
            .unwrap();
        assert_eq!(rust, sql_hash);
        assert_eq!(rust, v.entry_hash);
    }
}

/// The lookup of a sealed row's key row locks that row (`FOR KEY SHARE`), so a shred and a
/// sealed insert of the same key wait for each other: a shred waits for an insert that read
/// the key, and deletes it once the row is in (the row stays, as every row written before a
/// shred); an insert, or a pending record, that finds the key row being shredded waits, and
/// is refused once the shred commits. The default chain's key rows are never shredded.
#[test]
fn a_shred_and_a_sealed_insert_of_its_key_wait_for_each_other() {
    let Some(schema) = ready("a_shred_and_a_sealed_insert_of_its_key_wait_for_each_other") else {
        return;
    };
    let v = vectors().into_iter().find(|v| v.tenant.is_some()).unwrap();
    let t = v.tenant.clone().unwrap();
    let chain = Some(t.as_str());
    // Opened before the gate is raised: this build refuses to open a schema at 3.
    let (holder, watcher) = (schema.open(|_| {}), schema.open(|_| {}));
    sql(
        &schema,
        &format!(
            "{}; {}",
            head_at(chain, v.seq - 1, &v.prev_hash),
            key_row(&t, &v.dek, "active")
        ),
    )
    .unwrap();
    let as_tenant = format!(
        "SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = {};",
        lit(&t)
    );
    let insert_at = |seq: u64, prev: &str, hash: &str| {
        format!(
            "{as_tenant} {}; {}",
            row(chain, &seq.to_string(), prev, hash, &v.id, &v.envelope),
            head_to(chain, seq)
        )
    };
    let shred = format!("{as_tenant} SELECT encryption_shred({})", lit(&t));
    // A tenant's chain takes no sealed row before the schema's owner raises the format.
    refused_with(
        sql(
            &schema,
            &insert_at(v.seq, &lit(&v.prev_hash), &lit(&v.entry_hash)),
        ),
        "P0001",
        "a sealed record needs min_reader_version 3",
    );
    raise_gate(&schema);
    let count = |table: &str| {
        schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_text(&format!(
                    "SELECT count(*)::text FROM {table} WHERE tenant = {}",
                    lit(&t)
                ))
            })
            .unwrap()
    };
    // The insert first: the shred waits for it.
    std::thread::scope(|scope| {
        let insert = insert_at(v.seq, &lit(&v.prev_hash), &lit(&v.entry_hash));
        let held = crate::hold(scope, &holder, insert, true);
        let shredding = scope.spawn(|| sql(&schema, &shred));
        assert!(
            crate::wait_blocked(&watcher, held.pid, 1, || shredding.is_finished()),
            "the shred did not wait for the insert that read its key row"
        );
        held.finish();
        shredding.join().unwrap().unwrap();
    });
    assert_eq!(count("tenant_audit"), "1");
    assert_eq!(count("encryption_keys"), "0");
    // The shred first: an insert under the key it deletes waits, then is refused.
    sql(&schema, &key_row(&t, &v.dek, "active")).unwrap();
    let next = insert_at(
        v.seq + 1,
        &lit(&v.entry_hash),
        "audit_entry_hash_sealed(x.s, x.p, x.j)",
    );
    std::thread::scope(|scope| {
        let held = crate::hold(scope, &holder, shred.clone(), true);
        let inserting = scope.spawn(|| sql(&schema, &next));
        assert!(
            crate::wait_blocked(&watcher, held.pid, 1, || inserting.is_finished()),
            "the insert did not wait for the shred of its key row"
        );
        held.finish();
        refused_with(
            inserting.join().unwrap(),
            "P0001",
            "sealed under a key the store does not hold",
        );
    });
    assert_eq!(count("tenant_audit"), "1");
    // A pending record under a key being shredded waits the same way, then is refused.
    sql(&schema, &key_row(&t, &v.dek, "active")).unwrap();
    let pending = format!(
        "{as_tenant} INSERT INTO audit_pending (tenant, record_id, record_json, slack, \
         created_at) VALUES ({}, {}, {}, false, 'now')",
        lit(&t),
        lit(&v.id),
        lit(&v.envelope)
    );
    std::thread::scope(|scope| {
        let held = crate::hold(scope, &holder, shred.clone(), true);
        let inserting = scope.spawn(|| sql(&schema, &pending));
        assert!(
            crate::wait_blocked(&watcher, held.pid, 1, || inserting.is_finished()),
            "the pending insert did not wait for the shred of its key row"
        );
        held.finish();
        refused_with(
            inserting.join().unwrap(),
            "P0001",
            "a pending record is sealed under a key the store does not hold",
        );
    });
    assert_eq!(count("audit_pending"), "0");
}

/// The insert of `e` into `chain`, each column as the store writes it.
pub(crate) fn entry_row(chain: Option<&str>, e: &attenuo_audit::AuditEntry) -> String {
    let r = &e.record;
    let json = e.stored_json();
    let (table, tenant_col, tenant_val) = match chain {
        None => ("audit", "", String::new()),
        Some(t) => ("tenant_audit", "tenant, ", format!("{}, ", lit(t))),
    };
    let list = |v: Result<String, serde_json::Error>| lit(&v.unwrap());
    let opt = |v: &Option<String>| v.as_deref().map_or("NULL".to_string(), lit);
    let policy_ids = if e.is_sealed() {
        "''".to_string()
    } else {
        list(serde_json::to_string(&r.policy_ids))
    };
    let values = [
        e.seq.to_string(),
        lit(&e.prev_hash),
        lit(&e.entry_hash),
        lit(&r.id.to_string()),
        format!("{}::json ->> 'at'", lit(&json)),
        lit(r.decision.as_str()),
        lit(&r.reason),
        lit(&r.originating_subject),
        list(serde_json::to_string(&r.agents)),
        r.chain_depth.to_string(),
        lit(&r.chain_digest),
        list(serde_json::to_string(&r.leases)),
        lit(&r.server),
        lit(&r.tool),
        lit(&r.arguments_digest),
        opt(&r.session_id),
        policy_ids,
        lit(&json),
        lit(r.kind.as_str()),
        opt(&r.chain_id),
        EPOCH.to_string(),
    ];
    format!(
        "INSERT INTO {table} ({tenant_col}seq, prev_hash, entry_hash, record_id, at, decision, \
         reason, originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
         VALUES ({tenant_val}{})",
        values.join(", ")
    )
}

/// Append `e` to `chain` as the runtime role, and move the head over it.
fn append_entry(schema: &Schema, chain: Option<&str>, e: &attenuo_audit::AuditEntry) {
    let insert = entry_row(chain, e);
    runtime(
        schema,
        chain,
        &format!("{insert}; {}", head_to(chain, e.seq)),
    )
    .unwrap_or_else(|err| panic!("{chain:?} seq {}: {err}", e.seq));
}

/// The two golden sealed logs, put in `schema` as its default chain and as `acme`'s: each up to
/// its last sealed entry, or with `clear_above` up to its first clear entry above a sealed one,
/// so that a checkpoint is owed there. The gate is raised.
fn golden_sealed_logs(
    schema: &Schema,
    clear_above: bool,
) -> [(Option<&'static str>, Vec<attenuo_audit::AuditEntry>); 2] {
    let golden = |name: &str| {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let path = dir.join("../../testdata/sealed-logs").join(name);
        attenuo_audit::parse_export(&std::fs::read_to_string(path).unwrap())
            .unwrap()
            .entries
    };
    let logs = [
        (None, "sealed.jsonl"),
        (Some("acme"), "tenant-sealed.jsonl"),
    ]
    .map(|(c, f)| {
        let mut entries = golden(f);
        let last = if clear_above {
            let sealed = entries.iter().position(|e| e.is_sealed()).unwrap();
            let clear = entries[sealed..].iter().position(|e| !e.is_sealed());
            sealed + clear.unwrap()
        } else {
            entries.iter().rposition(|e| e.is_sealed()).unwrap()
        };
        entries.truncate(last + 1);
        (c, entries)
    });
    raise_gate(schema);
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let genesis = attenuo_audit::ChainRef::of(&acme).genesis_hash();
    sql(schema, &head_at(None, 0, attenuo_audit::GENESIS_HASH)).unwrap();
    sql(schema, &head_at(Some("acme"), 0, &genesis)).unwrap();
    for (chain, entries) in &logs {
        let deks: std::collections::BTreeSet<&str> = entries
            .iter()
            .filter_map(|e| e.envelope())
            .map(|e| e.header().dek.as_str())
            .collect();
        for dek in deks {
            let row = key_row(chain.unwrap_or("default"), dek, "retired");
            runtime(schema, *chain, &row).unwrap();
        }
        for e in entries {
            append_entry(schema, *chain, e);
        }
    }
    logs
}

/// Sealed rows of both chains, those of the golden sealed logs, read and verify without a key
/// as the entries of the files. A column that is not its envelope's header is a corrupt entry,
/// and no checkpoint is signed at a sealed entry, which nothing opens yet. The shipped reader
/// opens no such schema.
#[test]
fn sealed_rows_read_and_verify_without_a_key() {
    use attenuo_audit::{AuditChainsIn, AuditError, AuditLog, PostgresAudit};
    let Some(schema) = ready("sealed_rows_read_and_verify_without_a_key") else {
        return;
    };
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let logs = golden_sealed_logs(&schema, false);
    let Err(shipped) = PostgresAudit::open(&schema.config, &schema.fence) else {
        panic!("the shipped reader opened a schema of sealed records");
    };
    assert!(shipped.to_string().contains("min_reader_version"));
    attenuo_audit::read_as_sealed_build_for_tests(&schema.config.schema);
    let log = crate::audit::signed(&schema, &crate::audit::issuer(), 1000);
    for (chain, entries) in &logs {
        let read = || match chain {
            None => log.range(1, 100),
            Some(_) => log.chain_range(&acme, 1, 100),
        };
        let verify = || match chain {
            None => log.verify_chain().unwrap(),
            Some(_) => log.chain_verify(&acme).unwrap(),
        };
        assert_eq!(&read().unwrap(), entries, "{chain:?}");
        let report = verify();
        assert!(report.ok, "{chain:?}: {report:?}");
        assert_eq!(report.entries, entries.len() as u64);
        let signed = match chain {
            None => log.checkpoint_signed(crate::t0()),
            Some(_) => log.chain_checkpoint_signed(&acme, crate::t0()),
        };
        let err = signed.unwrap_err().to_string();
        assert!(err.contains("sealed"), "{chain:?}: {err}");
        // The tag columns are the header's; past the triggers, as the owner of the database
        // can, one is put in the clear.
        let seq = entries.iter().find(|e| e.is_sealed()).unwrap().seq;
        let table = chain.map_or("audit", |_| "tenant_audit");
        for (column, value) in [("tool", "'get_issue'"), ("policy_ids", "'[]'")] {
            let set = |value: &str| {
                sql(
                    &schema,
                    &format!(
                        "SET LOCAL session_replication_role = replica; \
                         UPDATE {table} SET {column} = {value} WHERE seq = {seq}; \
                         SET LOCAL session_replication_role = origin;"
                    ),
                )
                .unwrap();
            };
            set(value);
            let err = read().expect_err(column);
            assert!(
                matches!(&err, AuditError::Corrupt { seq: s, detail }
                    if *s == seq && detail.contains(&format!("column `{column}`"))),
                "{chain:?} {column}: {err}"
            );
            assert_eq!(verify().first_bad_seq, Some(seq), "{chain:?} {column}");
            let e = &entries[seq as usize - 1];
            set(&if column == "tool" {
                lit(&e.record.tool)
            } else {
                "''".into()
            });
        }
        assert_eq!(&read().unwrap(), entries, "{chain:?}");
    }
}

/// No checkpoint is signed at a clear entry above a sealed one that no checkpoint covers, and a
/// chain that holds a sealed entry is not pruned, its last entry sealed or not. A row below that
/// is not JSON, which the verify reports, hides no sealed entry.
#[test]
fn a_chain_with_sealed_rows_is_not_signed_above_them_or_pruned() {
    use attenuo_audit::{AuditChainsIn, AuditLog, AuditRetention, PruneLimits};
    for (clear_above, not_json) in [(true, false), (true, true), (false, false)] {
        let Some(schema) = ready("a_chain_with_sealed_rows_is_not_signed_above_them_or_pruned")
        else {
            return;
        };
        let acme = attenuo_core::TenantId::parse("acme").unwrap();
        golden_sealed_logs(&schema, clear_above);
        if not_json {
            sql(
                &schema,
                "SET LOCAL session_replication_role = replica; \
                 UPDATE audit SET record_json = 'not json' WHERE seq = 1; \
                 UPDATE tenant_audit SET record_json = 'not json' WHERE seq = 1; \
                 SET LOCAL session_replication_role = origin;",
            )
            .unwrap();
        }
        attenuo_audit::read_as_sealed_build_for_tests(&schema.config.schema);
        let log = crate::audit::signed(&schema, &crate::audit::issuer(), 1000);
        let limits = PruneLimits {
            min_age: time::Duration::ZERO,
            sink: None,
            now: crate::t0() + time::Duration::days(3650),
        };
        let tenant = log.chain_retention(&acme).unwrap();
        let chains: [&dyn AuditRetention; 2] = [&log, &*tenant];
        for chain in chains {
            let none = Default::default();
            let pruned =
                chain.prune_through_expecting(1, None, &none, &limits, &|_| unreachable!());
            let err = pruned.unwrap_err().to_string();
            assert!(err.contains("holds a sealed record"), "{err}");
        }
        for err in [
            log.checkpoint_signed(crate::t0()).unwrap_err(),
            log.chain_checkpoint_signed(&acme, crate::t0()).unwrap_err(),
        ] {
            assert!(err.to_string().contains("is sealed"), "{err}");
        }
    }
}

/// A row in any of the three key tables says that a store is, or was, encrypted, and whose
/// row it is. The server's own login reads it, under row-level security, for every tenant and
/// without the leader lease; so does it read whether the console's accounts have a row.
#[test]
fn a_store_says_whether_anything_in_it_was_sealed() {
    for (table, insert) in [
        ("encryption_keys", key_row("zeta", "d1", "active")),
        (
            "encryption_state",
            "INSERT INTO encryption_state VALUES ('zeta', NULL)".into(),
        ),
        (
            "encryption_forget",
            "INSERT INTO encryption_forget VALUES ('zeta', 1)".into(),
        ),
    ] {
        let Some(schema) = ready("a_store_says_whether_anything_in_it_was_sealed") else {
            return;
        };
        let mut config = schema.config.clone();
        config.session_role = Some("attenuo_runtime".into());
        // Nobody leads: a fence whose epoch no node holds.
        let log =
            attenuo_audit::PostgresAudit::open(&config, &attenuo_audit::Fence::new()).unwrap();
        assert_eq!(log.encryption_row().unwrap(), None);
        sql(&schema, &insert).unwrap();
        let found = log.encryption_row().unwrap().expect(table);
        assert_eq!((found.table, &*found.tenant), (table, "zeta"));
        sql(&schema, &insert.replace("zeta", "default")).unwrap();
        assert_eq!(log.encryption_row().unwrap().unwrap().tenant, "default");

        assert_eq!(log.console_account_rows().unwrap(), None);
        sql(
            &schema,
            "INSERT INTO console_group_members (group_id, account_id) VALUES ('g', 'a')",
        )
        .unwrap();
        assert_eq!(
            log.console_account_rows().unwrap(),
            Some("console_group_members")
        );
    }
}
