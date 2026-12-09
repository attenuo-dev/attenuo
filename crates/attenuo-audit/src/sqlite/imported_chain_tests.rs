//! An imported tenant chain on SQLite (schema 19): the store writes it as its source held it,
//! and the file holds it to its form. Each guard of migration 19 refuses what it is there for,
//! for a writer of the file as much as for the store: a `chain_meta` row changed or replaced,
//! a row of the imported section that names a tenant, a row of the tenant's own section that
//! does not, a first row that does not link to the genesis or to the boundary anchor, a version
//! 1 checkpoint once the tenant has a row of its own, an imported anchor out of its rules.

use attenuo_core::TenantId;

use super::log::SqliteAudit;
use super::signer_tests::{limits, prune_record};
use super::tests::{checkpoint_keys, issuer, record, settle, switched_log, SwitchMode};
use crate::audit_store::{AuditLog, AuditRetention};
use crate::chain::ChainMeta;
use crate::chain_engine::ordinary_tail_limit;
use crate::chains::{AuditChainsIn, ChainImport};
use crate::error::AuditError;
use crate::log::AuditSink;
use crate::pending::ChainOptions;

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn t(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

fn exec(log: &SqliteAudit, sql: &str) -> Result<(), String> {
    log.with_connection(|c| Ok(c.execute_batch(sql)?))
        .map_err(|e| e.to_string())
}

fn refused(log: &SqliteAudit, sql: &str, text: &str) {
    let err = exec(log, sql).expect_err(sql);
    assert!(err.contains(text), "{sql}: {err}");
}

fn one(log: &SqliteAudit, sql: &str) -> String {
    log.with_connection(|c| Ok(c.query_row(sql, [], |r| r.get::<_, String>(0))?))
        .unwrap()
}

fn zeros() -> String {
    "0".repeat(64)
}

/// A single-tenant log signing every two entries, with six entries; pruned through 4 when
/// `prune` (so it keeps seqs 5 to 7, the prune record at 7). What it retains, as an import.
fn source(prune: bool) -> (attenuo_token::Issuer, ChainImport) {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2);
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    settle(&log);
    if prune {
        log.prune_through_expecting(
            4,
            Some("aa".into()),
            &Default::default(),
            &limits(),
            &prune_record,
        )
        .unwrap();
        while !log.prune_step(100).unwrap().done {}
        settle(&log);
    }
    let mut anchors = log.anchors_before(u64::MAX, 100).unwrap();
    anchors.sort_by_key(|a| a.anchor.through_seq);
    let import = ChainImport {
        entries: log.range(1, 100).unwrap(),
        checkpoints: log.checkpoints_between(0, u64::MAX).unwrap(),
        anchors,
    };
    (issuer, import)
}

/// A row of tenant `to` at `seq` made from the row of `from` at `from_seq`, linking to `prev`
/// (an SQL expression), as a writer of the file can add it.
fn copy_row(from: &str, from_seq: u64, to: &str, seq: u64, prev: &str) -> String {
    format!(
        "INSERT INTO tenant_audit SELECT '{to}', {seq}, {prev}, entry_hash, at, decision, \
         reason, originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id \
         FROM tenant_audit WHERE tenant = '{from}' AND seq = {from_seq}"
    )
}

fn meta_row(tenant: &str, version: i64, v2_from: u64, base: u64, genesis: &str) -> String {
    format!(
        "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, genesis_hash, base_seq) \
         VALUES ('{tenant}', {version}, {v2_from}, '{genesis}', {base})"
    )
}

/// The store writes an imported chain as it was stored and reads it back; the file refuses
/// what would change its form or put a row, a checkpoint or an anchor out of it.
#[test]
fn an_imported_chain_is_held_to_its_form_by_the_file() {
    let (source_issuer, import) = source(true);
    assert_eq!(
        import.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![5, 6, 7]
    );
    let target = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 2);
    let keys = checkpoint_keys(&[&source_issuer, &target]);
    let a = t("chain-a");
    let meta = log.chain_import(&a, &import, &keys).unwrap();
    assert_eq!(meta, ChainMeta::imported(4, 8).unwrap());
    assert_eq!(
        one(
            &log,
            "SELECT genesis_version || ' ' || base_seq || ' ' || v2_from_seq || ' ' || \
             genesis_hash FROM chain_meta WHERE tenant = 'chain-a'"
        ),
        format!("1 4 8 {}", zeros())
    );
    assert!(log.chain_verify_signed(&a, &keys).unwrap().ok);

    // chain_meta: written once; a replace by the same row is a no-op, by another refused.
    refused(&log, "UPDATE chain_meta SET base_seq = 0", "never changed");
    refused(
        &log,
        "UPDATE OR REPLACE chain_meta SET v2_from_seq = 9",
        "never changed",
    );
    refused(&log, "DELETE FROM chain_meta", "never deleted");
    let replace = |base: u64| {
        meta_row("chain-a", 1, 8, base, &zeros()).replace("INSERT INTO", "INSERT OR REPLACE INTO")
    };
    refused(&log, &replace(3), "written once");
    exec(&log, &replace(4)).unwrap();
    assert_eq!(log.chain_meta(&a).unwrap(), Some(meta));

    // The tenant's own rows go on at seq 8, naming it; a version 1 checkpoint is refused from
    // then on, and an imported anchor too.
    let eight = log.chain_append(&a, record(9), PLAIN).unwrap();
    assert_eq!(eight.seq, 8);
    refused(
        &log,
        "INSERT INTO tenant_checkpoints SELECT tenant, 5, \
         (SELECT entry_hash FROM tenant_audit WHERE tenant = 'chain-a' AND seq = 5), at, kid, \
         signature FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 6",
        "below v2_from_seq is written before",
    );
    refused(
        &log,
        "INSERT INTO tenant_audit_anchors SELECT tenant, 6, through_hash, 7, prune_entry_hash, \
         4, archive_sha256, at, kid, signature, 'done', shipped_at FROM tenant_audit_anchors \
         WHERE tenant = 'chain-a'",
        "an imported one",
    );
    assert!(log.chain_verify_signed(&a, &keys).unwrap().ok);
}

/// Rows of a version 1 chain, written by hand: below `v2_from_seq` they name no tenant, at
/// or past it they name theirs; the first row links to the genesis, or to the anchor at
/// `base_seq`, and to nothing else.
#[test]
fn the_rows_of_an_imported_chain_keep_its_form() {
    let (source_issuer, import) = source(true);
    let target = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 2);
    let keys = checkpoint_keys(&[&source_issuer, &target]);
    let a = t("chain-a");
    log.chain_import(&a, &import, &keys).unwrap();
    log.chain_append(&a, record(9), PLAIN).unwrap();

    // The form, by the table's checks: a version 1 chain's genesis is the default chain's.
    refused(
        &log,
        &meta_row("chain-x", 1, 3, 0, &"1".repeat(64)),
        "CHECK",
    );
    refused(&log, &meta_row("chain-x", 1, 3, 3, &zeros()), "CHECK");
    refused(&log, &meta_row("chain-x", 2, 3, 0, &zeros()), "CHECK");

    // An imported section from the genesis: seq 1 links to it; a row naming a tenant is
    // refused below v2_from_seq, and a row naming none at it.
    exec(&log, &meta_row("chain-i", 1, 3, 0, &zeros())).unwrap();
    refused(
        &log,
        &copy_row("chain-a", 5, "chain-i", 1, &format!("'{}'", "1".repeat(64))),
        "does not link",
    );
    exec(
        &log,
        &copy_row("chain-a", 5, "chain-i", 1, &format!("'{}'", zeros())),
    )
    .unwrap();
    let prev = |seq: u64| {
        format!("(SELECT entry_hash FROM tenant_audit WHERE tenant = 'chain-i' AND seq = {seq})")
    };
    refused(
        &log,
        &copy_row("chain-a", 8, "chain-i", 2, &prev(1)),
        "imported section names a tenant",
    );
    exec(&log, &copy_row("chain-a", 6, "chain-i", 2, &prev(1))).unwrap();
    refused(
        &log,
        &copy_row("chain-a", 7, "chain-i", 3, &prev(2)),
        "names another tenant in its record",
    );
    // A checkpoint at seq 0 of the imported section is of the genesis.
    exec(
        &log,
        &format!(
            "INSERT INTO tenant_checkpoints SELECT 'chain-i', 0, '{}', at, kid, signature \
             FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 6",
            zeros()
        ),
    )
    .unwrap();

    // An imported section after a prune: its first row links to the anchor at base_seq, so
    // not before the anchor is there.
    exec(&log, &meta_row("chain-j", 1, 7, 4, &zeros())).unwrap();
    let anchor_hash = one(
        &log,
        "SELECT through_hash FROM tenant_audit_anchors WHERE tenant = 'chain-a'",
    );
    refused(
        &log,
        &copy_row("chain-a", 5, "chain-j", 5, &format!("'{anchor_hash}'")),
        "does not link",
    );
    let anchor = |tenant: &str, through: u64, state: &str, previous: &str| {
        format!(
            "INSERT INTO tenant_audit_anchors SELECT '{tenant}', {through}, through_hash, \
             prune_seq, prune_entry_hash, {previous}, archive_sha256, at, kid, signature, \
             '{state}', shipped_at FROM tenant_audit_anchors WHERE tenant = 'chain-a'"
        )
    };
    // Past base_seq, still deleting, or naming a previous anchor there is none of: refused.
    refused(
        &log,
        &anchor("chain-j", 5, "done", "NULL"),
        "an imported one",
    );
    refused(
        &log,
        &anchor("chain-j", 4, "deleting", "NULL"),
        "an imported anchor is done",
    );
    refused(
        &log,
        &anchor("chain-j", 4, "done", "2"),
        "an imported anchor is done",
    );
    // On a native chain every anchor is a prune's: an imported one is refused as one.
    exec(
        &log,
        &meta_row("chain-n", 2, 1, 0, &crate::chain::genesis_v2("chain-n")),
    )
    .unwrap();
    refused(
        &log,
        &anchor("chain-n", 4, "done", "NULL"),
        "stored as deleting",
    );
    exec(&log, &anchor("chain-j", 4, "done", "NULL")).unwrap();
    exec(
        &log,
        &copy_row("chain-a", 5, "chain-j", 5, &format!("'{anchor_hash}'")),
    )
    .unwrap();
    // Once the chain has a row, no imported anchor is taken.
    refused(
        &log,
        &anchor("chain-j", 3, "done", "NULL"),
        "an imported one",
    );
    // A checkpoint at base_seq of an imported section names the boundary anchor's hash.
    refused(
        &log,
        &format!(
            "INSERT INTO tenant_checkpoints SELECT 'chain-j', 4, '{}', at, kid, signature \
             FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 6",
            zeros()
        ),
        "another hash",
    );
    exec(
        &log,
        &format!(
            "INSERT INTO tenant_checkpoints SELECT 'chain-j', 4, '{anchor_hash}', at, kid, \
             signature FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 6"
        ),
    )
    .unwrap();
}

/// The store refuses an import of a tenant that holds a chain, and a source that does not
/// verify: nothing is written.
#[test]
fn an_import_is_refused_whole() {
    let (source_issuer, import) = source(false);
    let target = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 2);
    let a = t("chain-a");
    let r = log.chain_import(&a, &import, &checkpoint_keys(&[&target]));
    assert!(matches!(r, Err(AuditError::ChainNotServed(_))), "{r:?}");
    assert_eq!(log.chain_meta(&a).unwrap(), None);
    assert_eq!(
        one(&log, "SELECT count(*) || '' FROM tenant_audit"),
        "0".to_string()
    );
    let keys = checkpoint_keys(&[&source_issuer, &target]);
    let meta = log.chain_import(&a, &import, &keys).unwrap();
    assert_eq!(meta, ChainMeta::imported(0, 7).unwrap());
    let r = log.chain_import(&a, &import, &keys);
    assert!(matches!(r, Err(AuditError::ChainNotServed(_))), "{r:?}");
    assert_eq!(log.chain_range(&a, 1, 100).unwrap(), import.entries);
}

/// The bound of an append counts from the imported head: the store signs nothing of the
/// imported section, so the imported head stands for the newest checkpoint, and a tenant's
/// own records may run as far past it as past a checkpoint, with the signer down, and no
/// further. Once the signer is back, the first checkpoint of the tenant's own is a version 2
/// checkpoint that covers the imported section.
#[test]
fn the_bound_of_an_append_counts_from_the_imported_head() {
    // A source of five entries signed every two: its head, 5, has no checkpoint.
    let source_issuer = issuer();
    let source = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(source_issuer.detached_signer(), 2);
    for i in 0..5 {
        source.append(record(i)).unwrap();
    }
    settle(&source);
    let import = ChainImport {
        entries: source.range(1, 100).unwrap(),
        checkpoints: source.checkpoints_between(0, u64::MAX).unwrap(),
        anchors: Vec::new(),
    };
    assert_eq!(import.entries.last().map(|e| e.seq), Some(5));
    assert_eq!(import.checkpoints.last().map(|c| c.seq), Some(4));
    let every = 3;
    let (switch, target, log) = switched_log(every);
    let keys = checkpoint_keys(&[&source_issuer, &target]);
    let a = t("chain-a");
    log.chain_import(&a, &import, &keys).unwrap();
    switch.set(SwitchMode::Down);
    // The most entries an ordinary append leaves past the newest checkpoint.
    let bound = ordinary_tail_limit(every) - 1;
    let mut written = 0;
    let refused = loop {
        assert!(written < 50, "no bound");
        match log.chain_append(&a, record(100 + i64::try_from(written).unwrap()), PLAIN) {
            Ok(_) => written += 1,
            Err(e) => break e,
        }
    };
    assert_eq!(written, bound, "the tail counts from the imported head, 5");
    assert!(matches!(refused, AuditError::Signer(_)), "{refused:?}");
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, 5 + bound);

    switch.set(SwitchMode::Good);
    let next = log.chain_append(&a, record(99), PLAIN).unwrap();
    assert_eq!(next.seq, 6 + bound);
    let first = log.chain_checkpoint_covering(&a, 6).unwrap().unwrap();
    assert_eq!(first.tenant.as_deref(), Some("chain-a"));
    assert!(first.seq >= 6);
    log.chain_settle_checkpoints(&a).unwrap();
    assert!(log.chain_verify_signed(&a, &keys).unwrap().ok);
}
