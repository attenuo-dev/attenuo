//! A SQLite store that holds sealed audit rows, read without any key (ADR-0040 section 2): the
//! rows of the golden sealed logs (`testdata/sealed-logs/`), in the default chain and in a
//! tenant's. They read, verify and export as the files say; a column that is not its
//! envelope's header is a corrupt entry; and the signer signs over no sealed entry, which
//! nothing opens yet, nor is a chain that holds one pruned. The rows are put in with plain SQL, as no store writes a sealed row yet.

mod common;

use std::path::{Path, PathBuf};

use attenuo_audit::{
    entry_line, parse_export, AuditChainsIn, AuditEntry, AuditError, AuditLog, AuditRetention,
    AuditSink, ChainRef, CheckpointKeys, Export, PruneLimits, SqliteAudit,
};
use attenuo_core::TenantId;
use attenuo_token::{Issuer, IssuerConfig};
use common::{record, t0};
use rusqlite::{params, Connection};
use time::Duration;

fn golden(name: &str) -> String {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/sealed-logs");
    std::fs::read_to_string(dir.join(name)).unwrap()
}

fn keys() -> CheckpointKeys {
    CheckpointKeys::from_jwks(&serde_json::from_str(&golden("jwks.json")).unwrap()).unwrap()
}

fn acme() -> TenantId {
    TenantId::parse("acme").unwrap()
}

/// The two chains under test: the default chain and a tenant's.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Chain {
    Default,
    Acme,
}

impl Chain {
    fn export(self) -> Export {
        parse_export(&golden(match self {
            Chain::Default => "sealed.jsonl",
            Chain::Acme => "tenant-sealed.jsonl",
        }))
        .unwrap()
    }

    fn table(self) -> &'static str {
        match self {
            Chain::Default => "audit",
            Chain::Acme => "tenant_audit",
        }
    }
}

/// Put `e` into the table of `chain` with every column as a store writes it.
fn insert(c: &Connection, chain: Chain, e: &AuditEntry) -> rusqlite::Result<usize> {
    let r = &e.record;
    let stored: serde_json::Value = serde_json::from_str(&e.stored_json()).unwrap();
    let at = stored["at"].as_str().unwrap();
    let policy_ids = if e.is_sealed() {
        String::new()
    } else {
        serde_json::to_string(&r.policy_ids).unwrap()
    };
    let (columns, tenant) = match chain {
        Chain::Default => ("", ""),
        Chain::Acme => ("tenant, ", "'acme', "),
    };
    c.execute(
        &format!(
            "INSERT INTO {} ({columns}seq, prev_hash, entry_hash, at, decision, reason, \
             originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
             arguments_digest, session_id, policy_ids, record_json, kind, chain_id) \
             VALUES ({tenant}?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, \
             ?16, ?17, ?18, ?19)",
            chain.table()
        ),
        params![
            e.seq as i64,
            e.prev_hash,
            e.entry_hash,
            at,
            r.decision.as_str(),
            r.reason,
            r.originating_subject,
            serde_json::to_string(&r.agents).unwrap(),
            r.chain_depth as i64,
            r.chain_digest,
            serde_json::to_string(&r.leases).unwrap(),
            r.server,
            r.tool,
            r.arguments_digest,
            r.session_id,
            policy_ids,
            e.stored_json(),
            r.kind.as_str(),
            r.chain_id,
        ],
    )
}

/// Where each chain of a store ends.
#[derive(Clone, Copy, PartialEq, Debug)]
enum End {
    /// Where the golden file ends, with its checkpoint there.
    Signed,
    /// At its last sealed entry, with no checkpoint there.
    Sealed,
    /// At a clear entry above sealed ones that no checkpoint covers.
    ClearAbove,
    /// The same, with the checkpoint the golden file has at the sealed entry below it.
    ClearCovered,
}

/// A store file that holds the rows of both golden logs, their checkpoints and the key rows
/// they need, each chain up to `end`.
fn store(dir: &Path, end: End) -> PathBuf {
    let path = dir.join("sealed.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    let c = Connection::open(&path).unwrap();
    c.execute_batch("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")
        .unwrap();
    c.execute(
        "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, genesis_hash) \
         VALUES ('acme', 2, 1, ?1)",
        [ChainRef::of(&acme()).genesis_hash()],
    )
    .unwrap();
    for (chain, tenant) in [(Chain::Default, "default"), (Chain::Acme, "acme")] {
        let mut export = chain.export();
        if end != End::Signed {
            let sealed = export.entries.iter().position(|e| e.is_sealed()).unwrap();
            let head = match end {
                End::ClearAbove | End::ClearCovered => {
                    sealed
                        + export.entries[sealed..]
                            .iter()
                            .position(|e| !e.is_sealed())
                            .unwrap()
                }
                _ => export.entries.iter().rposition(|e| e.is_sealed()).unwrap(),
            };
            export.entries.truncate(head + 1);
            let (first, head) = (export.entries[sealed].seq, export.entries[head].seq);
            let above = if end == End::ClearAbove { first } else { head };
            export.checkpoints.retain(|c| c.seq < above);
        }
        let mut held = std::collections::BTreeSet::new();
        for e in &export.entries {
            if let Some(envelope) = e.envelope() {
                let dek = envelope.header().dek.clone();
                if held.insert(dek.clone()) {
                    c.execute(
                        "INSERT INTO encryption_keys VALUES (?1, ?2, 'dek', 'file', 'keys/kek', \
                         1, randomblob(60), lower(hex(randomblob(32))), 'active', NULL, NULL, \
                         '2026-12-10T00:00:00Z', NULL)",
                        [tenant, &dek],
                    )
                    .unwrap();
                }
            }
            insert(&c, chain, e).unwrap();
        }
        for cp in &export.checkpoints {
            let (table, value) = match chain {
                Chain::Default => ("checkpoints", ""),
                Chain::Acme => ("tenant_checkpoints", "'acme', "),
            };
            c.execute(
                &format!("INSERT INTO {table} VALUES ({value}?1, ?2, ?3, ?4, ?5)"),
                params![cp.seq as i64, cp.head_hash, cp.at, cp.kid, cp.signature],
            )
            .unwrap();
        }
    }
    path
}

/// The store at `path`, opened as a build that reads sealed records would.
fn open(path: &Path) -> SqliteAudit {
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
    SqliteAudit::open(path).unwrap()
}

/// The entries of `chain`, read in pages of two.
fn read(log: &SqliteAudit, chain: Chain) -> Result<Vec<AuditEntry>, AuditError> {
    let mut out: Vec<AuditEntry> = Vec::new();
    loop {
        let from = out.last().map_or(1, |e| e.seq + 1);
        let page = match chain {
            Chain::Default => log.range(from, 2)?,
            Chain::Acme => log.chain_range(&acme(), from, 2)?,
        };
        if page.is_empty() {
            return Ok(out);
        }
        out.extend(page);
    }
}

/// A prune of either chain is refused because it holds a sealed entry.
fn refuses_every_prune(log: &SqliteAudit) {
    let limits = PruneLimits {
        min_age: Duration::ZERO,
        sink: None,
        now: t0() + Duration::days(3650),
    };
    let tenant = log.chain_retention(&acme()).unwrap();
    let chains: [&dyn AuditRetention; 2] = [log, &*tenant];
    for chain in chains {
        let none = Default::default();
        let err = chain
            .prune_through_expecting(1, None, &none, &limits, &|_| record(91))
            .unwrap_err();
        assert!(err.to_string().contains("holds a sealed record"), "{err}");
    }
}

/// Drop the triggers of the audit tables, as someone who holds the file could.
fn drop_triggers(log: &SqliteAudit) {
    log.with_connection(|c| {
        let mut names = c.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' \
             AND tbl_name IN ('audit', 'tenant_audit', 'audit_meta')",
        )?;
        let names: Vec<String> = names
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for name in names {
            c.execute_batch(&format!("DROP TRIGGER \"{name}\""))?;
        }
        Ok(())
    })
    .unwrap();
}

/// A build that does not read sealed records opens no store that holds them.
#[test]
fn the_shipped_reader_refuses_a_store_of_sealed_records() {
    let dir = tempfile::tempdir().unwrap();
    let err = SqliteAudit::open(store(dir.path(), End::Signed))
        .err()
        .unwrap();
    assert!(err.to_string().contains("min_reader_version"), "{err}");
}

/// Sealed rows of both chains read back as the entries of the golden files, and the store's own
/// verify, which holds no key, finds every hash, link and checkpoint good and counts them.
#[test]
fn sealed_rows_read_and_verify_without_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let log = open(&store(dir.path(), End::Signed));
    for chain in [Chain::Default, Chain::Acme] {
        let export = chain.export();
        let entries = read(&log, chain).unwrap();
        assert_eq!(entries, export.entries, "{chain:?}");
        let lines = |v: &[AuditEntry]| v.iter().map(entry_line).collect::<Vec<_>>();
        assert_eq!(lines(&entries), lines(&export.entries), "{chain:?}");
        let sealed = entries.iter().filter(|e| e.is_sealed()).count() as u64;
        assert!(sealed > 1, "{chain:?}");
        let (plain, signed) = match chain {
            Chain::Default => (
                log.verify_chain().unwrap(),
                log.verify_chain_signed(&keys()).unwrap(),
            ),
            Chain::Acme => (
                log.chain_verify(&acme()).unwrap(),
                log.chain_verify_signed(&acme(), &keys()).unwrap(),
            ),
        };
        assert!(plain.ok, "{chain:?}: {plain:?}");
        assert!(signed.ok, "{chain:?}: {signed:?}");
        assert_eq!(signed.last_signed_seq, Some(entries.len() as u64));
        assert_eq!(signed.sealed_entries, sealed, "{chain:?}");
    }
}

/// Each column of a sealed row is its envelope's clear header, or empty where the header has
/// nothing: any other value there is a corrupt entry, as it is on a clear row.
#[test]
fn a_column_of_a_sealed_row_that_is_not_its_header_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let log = open(&store(dir.path(), End::Signed));
    let edits = [
        (
            "decision",
            "CASE decision WHEN 'allow' THEN 'deny' ELSE 'allow' END",
        ),
        ("reason", "'other'"),
        ("originating_subject", "'alice@example.com'"),
        ("agents", "'[\"a\"]'"),
        ("chain_depth", "1"),
        ("chain_digest", "'x'"),
        ("leases", "'[\"l9\"]'"),
        ("server", "'github'"),
        ("tool", "'get_issue'"),
        ("arguments_digest", "'x'"),
        ("session_id", "'s'"),
        ("policy_ids", "'[]'"),
        ("kind", "'search'"),
        ("chain_id", "'other'"),
    ];
    // The columns of a stored row are edited, as someone who holds the file could: without the
    // triggers that keep the tables append-only.
    drop_triggers(&log);
    for chain in [Chain::Default, Chain::Acme] {
        let sealed = chain.export().entries;
        let seq = sealed.iter().find(|e| e.is_sealed()).unwrap().seq;
        for (column, value) in edits {
            let set = |value: rusqlite::types::Value, expr: &str| {
                log.with_connection(|c| {
                    let table = chain.table();
                    let row = format!("FROM {table} WHERE seq = {seq}");
                    let before =
                        c.query_row(&format!("SELECT {column} {row}"), [], |r| r.get(0))?;
                    let sql = format!("UPDATE {table} SET {column} = {expr} WHERE seq = {seq}");
                    assert_eq!(c.execute(&sql, [value])?, 1);
                    Ok::<rusqlite::types::Value, AuditError>(before)
                })
                .unwrap()
            };
            // `?1` is not used by the edit itself, only by the step that puts the value back.
            let before = set(
                rusqlite::types::Value::Null,
                &format!("coalesce(?1, {value})"),
            );
            let err = read(&log, chain).expect_err(column);
            assert!(
                matches!(&err, AuditError::Corrupt { seq: s, detail }
                    if *s == seq && detail.contains(&format!("column `{column}`"))),
                "{chain:?} {column}: {err}"
            );
            let report = match chain {
                Chain::Default => log.verify_chain().unwrap(),
                Chain::Acme => log.chain_verify(&acme()).unwrap(),
            };
            assert_eq!(report.first_bad_seq, Some(seq), "{chain:?} {column}");
            set(before, "?1");
        }
        assert_eq!(read(&log, chain).unwrap(), sealed, "{chain:?}");
    }
}

/// A clear record put after the sealed ones, linked and hashed right, is the first break.
#[test]
fn a_clear_row_after_the_sealed_ones_is_a_break() {
    let dir = tempfile::tempdir().unwrap();
    let path = store(dir.path(), End::Signed);
    let c = Connection::open(&path).unwrap();
    let mut next = [0; 2];
    for (i, chain) in [Chain::Default, Chain::Acme].into_iter().enumerate() {
        let entries = chain.export().entries;
        let mut r = record(90);
        let of = match chain {
            Chain::Default => ChainRef::default_chain(),
            Chain::Acme => {
                r.tenant = Some("acme".into());
                ChainRef::of(&acme())
            }
        };
        let e = AuditEntry::next_in(&of, entries.last(), r);
        next[i] = e.seq;
        insert(&c, chain, &e).unwrap();
    }
    drop(c);
    let log = open(&path);
    assert_eq!(log.verify_chain().unwrap().first_bad_seq, Some(next[0]));
    let signed = log.verify_chain_signed(&keys()).unwrap();
    assert_eq!(signed.first_bad_seq, Some(next[0]));
    let tenant = log.chain_verify(&acme()).unwrap();
    assert_eq!(tenant.first_bad_seq, Some(next[1]));
}

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

/// How many entries and checkpoints the two chains hold.
fn count(log: &SqliteAudit) -> [usize; 4] {
    [
        read(log, Chain::Default).unwrap().len(),
        read(log, Chain::Acme).unwrap().len(),
        log.checkpoints_between(0, u64::MAX).unwrap().len(),
        log.chain_checkpoints_between(&acme(), 0, u64::MAX)
            .unwrap()
            .len(),
    ]
}

/// No checkpoint is signed at a sealed entry, or at a clear one above a sealed entry that no
/// checkpoint covers: a signature would say the server opened it, and nothing opens one yet.
/// Nothing is stored for it.
#[test]
fn the_signer_signs_over_no_sealed_entry() {
    for end in [End::Sealed, End::ClearAbove] {
        let dir = tempfile::tempdir().unwrap();
        let path = store(dir.path(), end);
        let log = open(&path).with_checkpointing(issuer().detached_signer(), 1000);
        for chain in [Chain::Default, Chain::Acme] {
            let head = read(&log, chain).unwrap().pop().unwrap();
            assert_eq!(head.is_sealed(), end == End::Sealed, "{chain:?}");
        }
        let before = count(&log);
        for err in [
            log.checkpoint_signed(t0()).unwrap_err(),
            log.chain_checkpoint_signed(&acme(), t0()).unwrap_err(),
        ] {
            assert!(err.to_string().contains("is sealed"), "{end:?}: {err}");
        }
        assert_eq!(count(&log), before, "{end:?}");
    }
}

/// A sealed entry at the head is not signed, and its chain not pruned, also when the store's
/// `min_reader_version` says that it can hold none.
#[test]
fn no_sealed_head_is_signed_or_pruned_whatever_the_reader_version_says() {
    let dir = tempfile::tempdir().unwrap();
    let path = store(dir.path(), End::Sealed);
    let log = open(&path).with_checkpointing(issuer().detached_signer(), 1000);
    drop_triggers(&log);
    log.with_connection(|c| {
        let sql = "UPDATE audit_meta SET value = '1' WHERE key = 'min_reader_version'";
        assert_eq!(c.execute(sql, [])?, 1);
        Ok(())
    })
    .unwrap();
    for err in [
        log.checkpoint_signed(t0()).unwrap_err(),
        log.chain_checkpoint_signed(&acme(), t0()).unwrap_err(),
    ] {
        assert!(err.to_string().contains("is sealed"), "{err}");
    }
    refuses_every_prune(&log);
}

/// A clear entry above sealed ones that a checkpoint covers already is signed.
#[test]
fn the_signer_goes_on_above_covered_sealed_entries() {
    let dir = tempfile::tempdir().unwrap();
    let path = store(dir.path(), End::ClearCovered);
    let log = open(&path).with_checkpointing(issuer().detached_signer(), 1000);
    let before = read(&log, Chain::Default).unwrap();
    let head = before.last().unwrap();
    assert!(!head.is_sealed() && before[head.seq as usize - 2].is_sealed());
    log.checkpoint_signed(t0()).unwrap();
    let signed = log.checkpoints_between(head.seq, head.seq).unwrap();
    assert_eq!(signed.len(), 1);
}

/// The log of a chain that holds a sealed entry is not pruned: the record of the prune would
/// stand in the clear after it. No "before" checkpoint is signed and nothing is stored.
#[test]
fn a_chain_with_a_sealed_entry_is_not_pruned() {
    for end in [End::Signed, End::Sealed, End::ClearAbove] {
        let dir = tempfile::tempdir().unwrap();
        let path = store(dir.path(), end);
        let log = open(&path).with_checkpointing(issuer().detached_signer(), 1000);
        let before = count(&log);
        refuses_every_prune(&log);
        assert_eq!(count(&log), before, "{end:?}");
    }
}
