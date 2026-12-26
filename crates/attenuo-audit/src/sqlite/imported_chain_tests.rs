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
/// `prune` (so it keeps seqs 5 to 7, the prune record at 7); its head signed. What it
/// retains, as an import.
fn source(prune: bool) -> (attenuo_token::Issuer, ChainImport) {
    source_of(prune, false)
}

/// [`source`]; with `sign_empty`, its log was signed before its first entry too (a checkpoint
/// at seq 0, which names the genesis).
fn source_of(prune: bool, sign_empty: bool) -> (attenuo_token::Issuer, ChainImport) {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2);
    if sign_empty {
        log.checkpoint_signed(time::OffsetDateTime::now_utc())
            .unwrap();
    }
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
    log.checkpoint_signed(time::OffsetDateTime::now_utc())
        .unwrap();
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
    let eight = log
        .chain_append(&a, the_import_record(&log, &a, &source_issuer), PLAIN)
        .unwrap();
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

/// A backup of a store that holds an imported chain checks the imported anchors and
/// checkpoints against the imported entries: each fits, of a source that was pruned and of
/// one that was not (whose first checkpoint names the version 1 genesis), and one that was
/// changed is named.
#[test]
fn a_backup_holds_an_imported_chain_to_its_own_rows() {
    let hash = "ab".repeat(32);
    for (pruned, change, problem) in [
        (
            true,
            format!("UPDATE tenant_audit_anchors SET prune_entry_hash = '{hash}'"),
            "tenant `chain-a`: the newest anchor's prune record at seq 7 is not the entry the \
             anchor names",
        ),
        (
            true,
            format!("UPDATE tenant_checkpoints SET head_hash = '{hash}' WHERE seq = 6"),
            "tenant `chain-a`: the stored checkpoint at seq 6 names another hash than the entry \
             at that seq",
        ),
        (
            false,
            format!("UPDATE tenant_checkpoints SET head_hash = '{hash}' WHERE seq = 0"),
            "tenant `chain-a`: the stored checkpoint at seq 0 names another hash than the entry \
             at that seq",
        ),
        (
            false,
            "UPDATE tenant_checkpoints SET head_hash = CAST(head_hash AS BLOB) WHERE seq = 2"
                .into(),
            "tenant `chain-a`: the hash of the stored checkpoint at seq 2 is no text",
        ),
        (
            true,
            "UPDATE tenant_checkpoints SET head_hash = CAST(head_hash AS BLOB) WHERE seq = 4"
                .into(),
            "tenant `chain-a`: the hash of the stored checkpoint at seq 4 is no text",
        ),
        (
            false,
            "UPDATE tenant_checkpoints SET seq = 'two' WHERE seq = 2".into(),
            "tenant `chain-a`: the seq of a stored checkpoint is no number",
        ),
        (
            false,
            "UPDATE tenant_checkpoints SET tenant = CAST(tenant AS BLOB) WHERE seq = 2".into(),
            "a stored checkpoint or anchor of a tenant names no chain",
        ),
    ] {
        let (source_issuer, import) = source_of(pruned, !pruned);
        let target = issuer();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.sqlite");
        let a = t("chain-a");
        let log = SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(target.detached_signer(), 2);
        let keys = checkpoint_keys(&[&source_issuer, &target]);
        log.chain_import(&a, &import, &keys).unwrap();
        log.chain_append(&a, the_import_record(&log, &a, &source_issuer), PLAIN)
            .unwrap();
        log.chain_checkpoint_signed(&a, time::OffsetDateTime::now_utc())
            .unwrap();
        drop(log);
        let report = super::backup(&path, &dir.path().join("copy.sqlite")).unwrap();
        assert!(report.consistent(), "{pruned}: {report:?}");
        assert_eq!(report.state.tenant_chains.len(), 1);

        // Changed by someone who dropped the file's guards first.
        let c = rusqlite::Connection::open(&path).unwrap();
        let guards: Vec<String> = c
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' \
                 AND tbl_name IN ('tenant_checkpoints', 'tenant_audit_anchors')",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for g in guards {
            c.execute_batch(&format!("DROP TRIGGER {g}")).unwrap();
        }
        assert_eq!(c.execute(&change, []).unwrap(), 1, "{change}");
        drop(c);
        let report = super::backup(&path, &dir.path().join("changed.sqlite")).unwrap();
        assert_eq!(report.checkpoint_problems, [problem]);
        assert!(!report.consistent());
    }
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
    log.chain_append(&a, the_import_record(&log, &a, &source_issuer), PLAIN)
        .unwrap();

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
    // A source of five entries signed every two, and its head, 5.
    let source_issuer = issuer();
    let source = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(source_issuer.detached_signer(), 2);
    for i in 0..5 {
        source.append(record(i)).unwrap();
    }
    settle(&source);
    source
        .checkpoint_signed(time::OffsetDateTime::now_utc())
        .unwrap();
    let import = ChainImport {
        entries: source.range(1, 100).unwrap(),
        checkpoints: source.checkpoints_between(0, u64::MAX).unwrap(),
        anchors: Vec::new(),
    };
    assert_eq!(import.entries.last().map(|e| e.seq), Some(5));
    assert_eq!(import.checkpoints.last().map(|c| c.seq), Some(5));
    let every = 3;
    let (switch, target, log) = switched_log(every);
    let keys = checkpoint_keys(&[&source_issuer, &target]);
    let a = t("chain-a");
    log.chain_import(&a, &import, &keys).unwrap();
    switch.set(SwitchMode::Down);
    // The most entries an ordinary append leaves past the newest checkpoint.
    let bound = ordinary_tail_limit(every) - 1;
    log.chain_append(&a, the_import_record(&log, &a, &source_issuer), PLAIN)
        .unwrap();
    let mut written = 1;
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

/// The table's checks keep `chain_meta` to the two forms: an imported chain has at least one
/// imported row and an imported head of at most `IMPORTED_HEAD_MAX`, and the platform chain
/// is never imported. A row the checks refuse cannot be pre-seeded to hold a tenant's seqs.
#[test]
fn chain_meta_keeps_an_imported_chain_in_range() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let max = crate::chain::IMPORTED_HEAD_MAX;
    for (tenant, v2_from, base) in [
        // The empty imported form.
        ("chain-e", 1, 0),
        ("chain-e", 5, 4),
        // Past the highest imported head, as far as the reach of a seq.
        ("chain-g", max + 2, 0),
        ("chain-g", 1 << 62, 0),
        ("chain-g", i64::MAX.unsigned_abs(), 0),
        // The platform chain, in the imported form.
        ("platform", 3, 0),
    ] {
        refused(&log, &meta_row(tenant, 1, v2_from, base, &zeros()), "CHECK");
    }
    exec(&log, &meta_row("chain-g", 1, max + 1, 0, &zeros())).unwrap();
    exec(&log, &meta_row("chain-e", 1, 6, 4, &zeros())).unwrap();
    exec(
        &log,
        &meta_row("platform", 2, 1, 0, &crate::chain::genesis_v2("platform")),
    )
    .unwrap();
    assert_eq!(
        log.chain_meta(&t("chain-g")).unwrap(),
        Some(ChainMeta::imported(0, max + 1).unwrap())
    );
}

/// A history forged into a never-written tenant by a writer of the file, with the triggers in
/// place: a `chain_meta` row of the imported form and rows that name no tenant, then the
/// store's first append. The append, and a row added by hand at `v2_from_seq`, are refused
/// until the imported head has a checkpoint; one added by hand is then what a verify judges,
/// under the keys the store trusts.
#[test]
fn a_forged_imported_section_holds_up_the_tenants_first_row() {
    let target = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 2);
    let keys = checkpoint_keys(&[&target]);
    let (source_issuer, import) = source(false);
    // Rows to copy from: an imported chain of another tenant.
    log.chain_import(
        &t("chain-a"),
        &import,
        &checkpoint_keys(&[&source_issuer, &target]),
    )
    .unwrap();
    let victim = t("victim");
    exec(&log, &meta_row("victim", 1, 3, 0, &zeros())).unwrap();
    exec(
        &log,
        &copy_row("chain-a", 1, "victim", 1, &format!("'{}'", zeros())),
    )
    .unwrap();
    exec(
        &log,
        &copy_row(
            "chain-a",
            2,
            "victim",
            2,
            "(SELECT entry_hash FROM tenant_audit WHERE tenant = 'victim' AND seq = 1)",
        ),
    )
    .unwrap();
    // With no import marker the store takes nothing.
    let r = log.chain_append(&victim, record(9), PLAIN);
    assert!(
        matches!(&r, Err(AuditError::Tenancy { code, .. })
            if *code == crate::tenant_import::TENANT_IMPORT_UNRECORDED),
        "{r:?}"
    );
    // With a marker forged too, the file still refuses the first own row.
    let first = the_import_record(&log, &victim, &source_issuer);
    let r = log.chain_append(&victim, first.clone(), PLAIN);
    assert!(
        matches!(&r, Err(e) if e.to_string().contains("needs the checkpoint of its head")),
        "{r:?}"
    );
    assert_eq!(log.chain_head(&victim).unwrap().unwrap().seq, 2);
    // A checkpoint of the head added by hand, signed by a key the store does not trust: the
    // store's rows then go on, and the verify reports the forged signature.
    exec(
        &log,
        "INSERT INTO tenant_checkpoints SELECT 'victim', 2, \
         (SELECT entry_hash FROM tenant_audit WHERE tenant = 'victim' AND seq = 2), at, kid, \
         signature FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 2",
    )
    .unwrap();
    log.chain_append(&victim, first, PLAIN).unwrap();
    let report = log.chain_verify_signed(&victim, &keys).unwrap();
    assert!(!report.ok, "{report:?}");
    assert!(
        report.bad_checkpoints.iter().any(|b| b.seq == 2),
        "{report:?}"
    );
    // The store signs over the forged section from its first own checkpoint on, but neither
    // prunes it nor exports it: the checkpoint added by hand does not verify under the keys
    // it trusts for the chain, so the prune that would delete it, and any export that reaches
    // below the tenant's own section, are refused. The tenant's own section exports.
    log.chain_apply_trust(&victim, crate::CheckpointTrust::of_keys(&keys))
        .unwrap();
    let cp = log
        .chain_checkpoint_signed(&victim, time::OffsetDateTime::now_utc())
        .unwrap();
    assert_eq!((cp.seq, cp.tenant.as_deref()), (3, Some("victim")));
    let ra = log.chain_retention(&victim).unwrap();
    let cannot = "of its imported section is missing or does not verify under the keys trusted";
    let r = ra.prune_through_expecting(3, None, &Default::default(), &limits(), &prune_record);
    assert!(
        matches!(&r, Err(AuditError::ChainNotServed(m)) if m.contains(cannot)),
        "{r:?}"
    );
    let mut out = Vec::new();
    let r = ra.write_export(1, 3, "2026-01-01T00:00:00Z".into(), &mut out);
    assert!(
        matches!(&r, Err(AuditError::ChainNotServed(m)) if m.contains(cannot)),
        "{r:?}"
    );
    assert!(out.is_empty());
    assert_eq!(
        ra.write_export(3, 3, "2026-01-01T00:00:00Z".into(), &mut out)
            .unwrap(),
        1
    );
    assert_eq!(log.chain_range(&victim, 1, 1).unwrap()[0].seq, 1);
    // A planted imported anchor that does not verify refuses a prune the same, while it
    // starts the chain.
    let planted = t("planted");
    exec(&log, &meta_row("planted", 1, 4, 2, &zeros())).unwrap();
    exec(
        &log,
        "INSERT INTO tenant_audit_anchors SELECT 'planted', 2, entry_hash, 3, entry_hash, NULL, \
         NULL, at, 'k', 's', 'done', NULL FROM tenant_audit WHERE tenant = 'chain-a' AND seq = 2",
    )
    .unwrap();
    log.chain_apply_trust(&planted, crate::CheckpointTrust::of_keys(&keys))
        .unwrap();
    let r = log
        .chain_retention(&planted)
        .unwrap()
        .prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record);
    assert!(
        matches!(&r, Err(AuditError::ChainNotServed(m)) if m.contains("at seq 2 of its imported")),
        "{r:?}"
    );
}

/// A source's key vouches for the imported section only: a version 2 checkpoint of the
/// tenant's own section that it signed, added by hand with a good signature, is reported by a
/// verify under what the chain trusts, and counts only under keys that trust the source's key
/// for every row.
#[test]
fn a_source_key_vouches_for_the_imported_section_only() {
    let (source_issuer, import) = source(false);
    let target = issuer();
    // A wide interval: the store's signer signs seq 8 only when asked, so the row added by
    // hand is the one stored there.
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 100);
    let a = t("chain-a");
    let source_keys = checkpoint_keys(&[&source_issuer]);
    log.chain_import(&a, &import, &source_keys).unwrap();
    let trust = crate::CheckpointTrust::of_keys(&checkpoint_keys(&[&target]))
        .with_source_keys(&source_keys);
    log.chain_apply_trust(&a, trust.clone()).unwrap();
    let first = the_import_record(&log, &a, &source_issuer);
    assert_eq!(log.chain_append(&a, first, PLAIN).unwrap().seq, 7);
    log.chain_checkpoint_signed(&a, time::OffsetDateTime::now_utc())
        .unwrap();
    let eight = log.chain_append(&a, record(10), PLAIN).unwrap();
    let chain =
        crate::chain::ChainRef::with_meta(&a, log.chain_meta(&a).unwrap().unwrap()).unwrap();
    let forged = crate::checkpoint::Checkpoint::sign_in(
        &source_issuer.detached_signer(),
        &chain,
        8,
        &eight.entry_hash,
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();
    assert_eq!(forged.tenant.as_deref(), Some("chain-a"));
    exec(
        &log,
        &format!(
            "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             VALUES ('chain-a', 8, '{}', '{}', '{}', '{}')",
            forged.head_hash, forged.at, forged.kid, forged.signature
        ),
    )
    .unwrap();
    let stored: String = one(
        &log,
        "SELECT kid FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 8",
    );
    assert_eq!(
        stored, forged.kid,
        "the row added by hand is the one stored at seq 8"
    );
    let report = log
        .chain_verify_signed(&a, &log.chain_trust(&a).uncapped_keys())
        .unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(
        report
            .bad_checkpoints
            .iter()
            .map(|b| (b.seq, b.reason.contains("for the imported section only")))
            .collect::<Vec<_>>(),
        vec![(8, true)],
        "{report:?}"
    );
    // As the newest checkpoint it is not one of the tenant's keys either.
    let newest = |keys| log.chain_newest_checkpoint(&a, keys).unwrap().unwrap();
    let seen = newest(&log.chain_trust(&a).uncapped_keys());
    assert_eq!((seen.seq, seen.kid), (8, source_issuer.key_id()));
    let why = seen.refused.expect("refused");
    assert_eq!(why.matches("for the imported section only").count(), 1);
    // Under keys that trust the source's key for every row, the same row counts.
    assert!(
        log.chain_verify_signed(&a, &checkpoint_keys(&[&source_issuer, &target]))
            .unwrap()
            .ok
    );
}

/// The newest checkpoint of a chain that was only imported is one of its source: it passes under
/// the source's key, as the key of the imported section, and under no other.
#[test]
fn the_newest_checkpoint_of_an_import_is_judged_under_its_sources_keys() {
    let (source_issuer, import) = source(true);
    let target = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 100);
    let a = t("chain-a");
    let source_keys = checkpoint_keys(&[&source_issuer]);
    log.chain_import(&a, &import, &source_keys).unwrap();
    let own = checkpoint_keys(&[&target]);
    let with_source = crate::CheckpointTrust::of_keys(&own).with_source_keys(&source_keys);
    let trusted = with_source.uncapped_keys();
    let newest = |keys| log.chain_newest_checkpoint(&a, keys).unwrap().unwrap();
    let seen = newest(&trusted);
    assert_eq!(
        (seen.seq, seen.kid, seen.refused),
        (7, source_issuer.key_id(), None)
    );
    assert!(newest(&own).refused.is_some());
}

/// A checkpoint at a seq that has one: ignored when it names the same hash, refused when it
/// names another, whichever trigger SQLite fires first. A version 1 checkpoint of the imported
/// section sent again after the tenant's own rows is the same row: ignored, not refused.
#[test]
fn a_repeated_checkpoint_is_ignored_only_when_it_is_the_same() {
    let (source_issuer, import) = source(true);
    let target = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 2);
    let keys = checkpoint_keys(&[&source_issuer, &target]);
    let a = t("chain-a");
    log.chain_import(&a, &import, &keys).unwrap();
    log.chain_append(&a, the_import_record(&log, &a, &source_issuer), PLAIN)
        .unwrap();
    let again = |hash: &str| {
        format!(
            "INSERT INTO tenant_checkpoints SELECT tenant, seq, {hash}, at, kid, signature \
             FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 6"
        )
    };
    let check = || {
        exec(&log, &again("head_hash")).unwrap();
        exec(
            &log,
            &again("head_hash").replace("INSERT INTO", "INSERT OR IGNORE INTO"),
        )
        .unwrap();
        refused(
            &log,
            &again(&format!("'{}'", "1".repeat(64))),
            "another hash",
        );
        refused(
            &log,
            &again(&format!("'{}'", "1".repeat(64)))
                .replace("INSERT INTO", "INSERT OR IGNORE INTO"),
            "another hash",
        );
    };
    check();
    // Each trigger made again as it is stored, the other way round: the outcome is the same.
    for name in ["tenant_checkpoints_once", "tenant_checkpoints_insert"] {
        let sql = one(
            &log,
            &format!("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = '{name}'"),
        );
        exec(&log, &format!("DROP TRIGGER {name}; {sql};")).unwrap();
        check();
    }
    assert_eq!(
        one(
            &log,
            "SELECT count(*) || '' FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 6"
        ),
        "1"
    );
    assert!(log.chain_verify_signed(&a, &keys).unwrap().ok);
}

/// An anchor needs its tenant's `chain_meta` row; a checkpoint at seq 0 is of the genesis of
/// a chain with no row yet, and of nothing once it has one.
#[test]
fn an_anchor_needs_its_chain_and_seq_zero_is_the_genesis() {
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer().detached_signer(), 2);
    let n = t("chain-n");
    log.chain_append(&n, record(1), PLAIN).unwrap();
    log.chain_checkpoint_signed(&n, time::OffsetDateTime::now_utc())
        .unwrap();
    refused(
        &log,
        "INSERT INTO tenant_audit_anchors SELECT 'chain-none', 1, entry_hash, 2, entry_hash, \
         NULL, NULL, at, 'k', 's', 'deleting', NULL FROM tenant_audit WHERE tenant = 'chain-n'",
        "needs its chain_meta row",
    );
    let genesis = crate::chain::genesis_v2("chain-m");
    exec(&log, &meta_row("chain-m", 2, 1, 0, &genesis)).unwrap();
    let at_zero = |tenant: &str, hash: &str| {
        format!(
            "INSERT INTO tenant_checkpoints SELECT '{tenant}', 0, '{hash}', at, kid, signature \
             FROM tenant_checkpoints WHERE tenant = 'chain-n' LIMIT 1"
        )
    };
    refused(&log, &at_zero("chain-m", &zeros()), "another hash");
    exec(&log, &at_zero("chain-m", &genesis)).unwrap();
    // chain-n has a row: seq 0 names nothing there.
    refused(
        &log,
        &at_zero("chain-n", &crate::chain::genesis_v2("chain-n")),
        "another hash",
    );
}

/// An imported chain's export (format v3): the header names the chain and its form, and the
/// export verifies offline as that chain under the tenant's own keys with the source store's
/// keys given as source keys. The same keys with the source's key given as an ordinary key
/// fail it at each checkpoint of the imported section; the export read as another chain, as
/// the default chain or as a native chain of the same name is refused; and a header whose form
/// was changed is refused.
#[test]
fn an_imported_chains_export_names_its_form_and_needs_the_source_keys() {
    let (source_issuer, import) = source(false);
    let target = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 100);
    let a = t("chain-a");
    let source_keys = checkpoint_keys(&[&source_issuer]);
    log.chain_import(&a, &import, &source_keys).unwrap();
    let trust = crate::CheckpointTrust::of_keys(&checkpoint_keys(&[&target]))
        .with_source_keys(&source_keys);
    log.chain_apply_trust(&a, trust.clone()).unwrap();
    log.chain_append(&a, the_import_record(&log, &a, &source_issuer), PLAIN)
        .unwrap();
    log.chain_append(&a, record(9), PLAIN).unwrap();
    log.chain_checkpoint_signed(&a, time::OffsetDateTime::now_utc())
        .unwrap();
    let chain =
        crate::chain::ChainRef::with_meta(&a, log.chain_meta(&a).unwrap().unwrap()).unwrap();
    let entries = log.chain_range(&a, 1, 100).unwrap();
    let head = entries.last().unwrap().seq;
    let header = crate::ExportHeader::new_in(&chain, 1, head, "2026-12-01T00:00:00Z".into());
    assert_eq!(header.format, crate::EXPORT_FORMAT_V3);
    let named = header.chain.clone().unwrap();
    assert_eq!(
        (
            named.tenant.as_str(),
            named.genesis_version,
            named.base_seq,
            named.v2_from_seq
        ),
        ("chain-a", 1, 0, 7)
    );
    let mut text = crate::header_line(&header);
    for e in &entries {
        text.push_str(&crate::entry_line(e));
    }
    let checkpoints = log.chain_checkpoints_between(&a, 0, u64::MAX).unwrap();
    assert!(checkpoints.iter().any(|c| c.seq < 7));
    for c in &checkpoints {
        text.push_str(&crate::checkpoint_line(c));
    }
    let export = crate::parse_export(&text).unwrap();
    // The chain the reader expects: the export gives the form of it.
    let read = crate::chain_of_export(&export, Some(&a)).unwrap();
    assert_eq!(read, chain);
    let options = crate::VerifyOptions::default();
    // The source's keys count only where the operator says the import ended: not without
    // the statement, nor with another seq than the chain's.
    let unpinned = trust.uncapped_keys();
    let report = crate::verify_export_in(&read, &export, &unpinned, options).unwrap();
    assert!(!report.report.ok, "{report:?}");
    assert!(
        report
            .report
            .bad_checkpoints
            .iter()
            .any(|b| b.reason.contains("--imported-through")),
        "{report:?}"
    );
    for wrong in [5, 7] {
        let keys = trust.uncapped_keys().with_imported_through(wrong);
        let report = crate::verify_export_in(&read, &export, &keys, options).unwrap();
        assert!(!report.report.ok, "{wrong}: {report:?}");
    }
    let pinned = trust.uncapped_keys().with_imported_through(6);
    let report = crate::verify_export_in(&read, &export, &pinned, options).unwrap();
    assert!(report.report.ok, "{report:?}");
    // The source's key as an ordinary key: every checkpoint of the imported section fails.
    let flat = checkpoint_keys(&[&source_issuer, &target]).with_imported_through(6);
    let report = crate::verify_export_in(&read, &export, &flat, options).unwrap();
    assert!(!report.report.ok, "{report:?}");
    let imported: Vec<u64> = checkpoints
        .iter()
        .filter(|c| c.seq < 7)
        .map(|c| c.seq)
        .collect();
    let failed: Vec<u64> = report
        .report
        .bad_checkpoints
        .iter()
        .filter(|b| b.reason.contains("imported section"))
        .map(|b| b.seq)
        .collect();
    assert_eq!(failed, imported, "{report:?}");
    // Read as another chain: refused before any check.
    assert!(crate::chain_of_export(&export, Some(&t("chain-b"))).is_err());
    assert!(crate::chain_of_export(&export, None).is_err());
    assert!(crate::verify_export(&export, &pinned).is_err());
    let native = crate::chain::ChainRef::of(&a);
    assert!(crate::verify_export_in(&native, &export, &pinned, options).is_err());
    // A header whose form was changed (the imported section made to end earlier, or later,
    // or the chain made native): refused as the chain it is, and in the form it claims the
    // rows do not verify.
    for (from, to) in [
        ("\"v2_from_seq\":7", "\"v2_from_seq\":2"),
        ("\"v2_from_seq\":7", "\"v2_from_seq\":8"),
        ("\"genesis_version\":1", "\"genesis_version\":2"),
    ] {
        let changed = text.replacen(from, to, 1);
        assert_ne!(changed, text);
        // A form no chain has is refused as the file is read.
        let Ok(changed) = crate::parse_export(&changed) else {
            continue;
        };
        assert!(
            crate::verify_export_in(&chain, &changed, &pinned, options).is_err(),
            "{to}"
        );
        let Ok(read) = crate::chain_of_export(&changed, Some(&a)) else {
            continue;
        };
        assert_ne!(read, chain);
        let claimed = crate::verify_export_in(&read, &changed, &pinned, options);
        assert!(
            claimed.as_ref().map_or(true, |r| !r.report.ok),
            "{to}: {claimed:?}"
        );
    }
}

/// The tenant chain's `tenant.import` record of the import into `tenant` from `source`, whose
/// import marker is written into the file as the import writes it: the first record the store
/// takes at `v2_from_seq`.
fn the_import_record(
    log: &SqliteAudit,
    tenant: &TenantId,
    source: &attenuo_token::Issuer,
) -> attenuo_core::DecisionRecord {
    use crate::tenant_import::{import_record, marker_for_tests, ImportRecord};
    let marker = marker_for_tests(&log.chain_head(tenant).unwrap().unwrap(), source);
    exec(
        log,
        &format!(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:{tenant}', '{}')",
            marker.to_text()
        ),
    )
    .unwrap();
    import_record(&marker, tenant, ImportRecord::Tenant, marker.at)
}

/// The single-writer latch closed on an imported chain whose own section is still empty, and
/// acknowledged: the next store writes the chain's `tenant.import` record first and the
/// record of the acknowledgement after it, and every chain is written again.
#[test]
fn an_acknowledged_latch_writes_the_import_record_first() {
    use super::{Acknowledged, SingleWriterAck};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.sqlite");
    let (source_issuer, import) = source(false);
    let a = t("chain-a");
    let head = import.entries.last().unwrap().seq;
    let first = {
        let ours = SqliteAudit::open(&path)
            .unwrap()
            .with_single_writer()
            .unwrap();
        ours.append(record(0)).unwrap();
        // Another process imports the chain while this one runs.
        let theirs = SqliteAudit::open(&path).unwrap();
        theirs
            .chain_import(&a, &import, &checkpoint_keys(&[&source_issuer]))
            .unwrap();
        let first = the_import_record(&theirs, &a, &source_issuer);
        assert!(matches!(
            ours.chain_append(&a, first.clone(), PLAIN),
            Err(AuditError::SingleWriterLatched { .. })
        ));
        first
    };
    let r = super::single_writer_latch(&path, SingleWriterAck::Head(head)).unwrap();
    assert_eq!(r.outcome, Acknowledged::Acknowledged);
    let again = SqliteAudit::open(&path)
        .unwrap()
        .with_single_writer()
        .unwrap();
    let own = again.chain_range(&a, head + 1, 10).unwrap();
    assert_eq!(own.len(), 2, "{own:?}");
    assert_eq!(own[0].record.id, first.id);
    assert_eq!(own[1].record.tool, super::ACKNOWLEDGE_TOOL);
    again.chain_append(&a, record(1), PLAIN).unwrap();
    again.append(record(2)).unwrap();
    assert!(again.chain_verify(&a).unwrap().ok);
}

/// The same in a store of sealed records, which writes no acknowledgement when it opens: the
/// chain takes its `tenant.import` record, in the clear, while the acknowledgement waits, and
/// after it the records of its keys and the acknowledgement, sealed. Nothing else could go
/// first: the acknowledgement needs the keys, and no key's record starts an imported chain.
#[test]
fn an_imported_chain_takes_its_import_record_before_an_acknowledgement() {
    use super::{Acknowledged, SingleWriterAck};
    use crate::record_seal::testing::TestRecordSealing;
    use crate::record_seal::ChainKeyRecords;
    use crate::sealed_log::{DEK_CREATED_TOOL, INDEX_KEY_CREATED_TOOL};
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.sqlite");
    let (source_issuer, import) = source(false);
    let a = t("chain-a");
    let head = import.entries.last().unwrap().seq;
    let first = {
        let log = SqliteAudit::open(&path).unwrap();
        log.chain_import(&a, &import, &checkpoint_keys(&[&source_issuer]))
            .unwrap();
        exec(
            &log,
            "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'",
        )
        .unwrap();
        the_import_record(&log, &a, &source_issuer)
    };
    crate::read_as_sealed_build_for_tests(&path.to_string_lossy());
    plant_latch(&path, &a, head);
    let r = super::single_writer_latch(&path, SingleWriterAck::Head(head)).unwrap();
    assert_eq!(r.outcome, Acknowledged::Acknowledged);
    let log = Arc::new(
        SqliteAudit::open(&path)
            .unwrap()
            .with_single_writer()
            .unwrap(),
    );
    let rows = crate::SqliteLeaseStore::open(&path).unwrap();
    let of: Arc<dyn ChainKeyRecords> = log.clone();
    let keys = TestRecordSealing::new(std::slice::from_ref(&a), &rows, Arc::downgrade(&of));
    log.set_record_sealing(keys).unwrap();
    let own = || log.chain_range(&a, head + 1, 10).unwrap();

    let e = log.chain_append(&a, record(1), PLAIN).unwrap_err();
    assert!(matches!(e, AuditError::Tenancy { .. }), "{e:?}");
    assert!(own().is_empty());
    assert_eq!(log.inner.single.ack_keys_kept(), 0);
    let e = log.chain_append(&a, first.clone(), PLAIN).unwrap();
    assert_eq!((e.is_sealed(), e.record.id), (false, first.id));
    log.chain_append(&a, record(2), PLAIN).unwrap();
    let own = own();
    let sealed: Vec<bool> = own.iter().map(|e| e.is_sealed()).collect();
    assert_eq!(sealed, [false, false, false, true, true]);
    assert_eq!(own[1].record.tool, INDEX_KEY_CREATED_TOOL);
    assert_eq!(own[2].record.tool, DEK_CREATED_TOOL);
    let r = super::single_writer_latch(&path, SingleWriterAck::Show).unwrap();
    assert_eq!(r.pending_acknowledgements, 0);
    assert!(log.chain_verify(&a).unwrap().ok);
}

/// An acknowledgement that names an imported chain with no import marker, whose own section
/// takes no record: the other chains go on, their acknowledgements written, their records and
/// checkpoints too. That chain takes nothing, its acknowledgement stays pending, and it is
/// written after the import record once the store finds the marker again.
#[test]
fn one_imports_acknowledgement_stops_no_other_chain() {
    use super::{Acknowledged, SingleWriterAck};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.sqlite");
    let (source_issuer, import) = source(false);
    let (a, b) = (t("chain-a"), t("chain-b"));
    let head = import.entries.last().unwrap().seq;
    let open = || {
        SqliteAudit::open(&path)
            .unwrap()
            .with_single_writer()
            .unwrap()
            .with_checkpointing(issuer().detached_signer(), 0)
    };
    let acks = |r: &super::SingleWriterReport| (r.outcome, r.pending_acknowledgements);
    {
        let ours = open();
        ours.append(record(0)).unwrap();
        ours.chain_append(&b, record(0), PLAIN).unwrap();
        let theirs = SqliteAudit::open(&path).unwrap();
        theirs
            .chain_import(&a, &import, &checkpoint_keys(&[&source_issuer]))
            .unwrap();
        assert!(matches!(
            ours.chain_append(&a, record(1), PLAIN),
            Err(AuditError::SingleWriterLatched { .. }) | Err(AuditError::Tenancy { .. })
        ));
    }
    let latched = super::single_writer_latch(&path, SingleWriterAck::Show).unwrap();
    if latched.marker.is_none() {
        // The import's own rule refused the append before the latch looked: plant the latch
        // the other process's write would have closed.
        plant_latch(&path, &a, head);
    }
    let r = super::single_writer_latch(&path, SingleWriterAck::Head(head)).unwrap();
    assert_eq!(acks(&r), (Acknowledged::Acknowledged, 1));
    let own = |log: &SqliteAudit| log.chain_range(&a, head + 1, 10).unwrap();
    let pending = || {
        super::single_writer_latch(&path, SingleWriterAck::Show)
            .unwrap()
            .pending_acknowledgements
    };
    let default_head = {
        // The default chain moves under this store too, so both chains are acknowledged.
        let ours = open();
        ours.append(record(1)).expect("the default chain goes on");
        ours.chain_append(&b, record(1), PLAIN)
            .expect("another tenant's chain goes on");
        let e = ours.chain_append(&a, record(2), PLAIN).unwrap_err();
        assert!(matches!(e, AuditError::Tenancy { .. }), "{e}");
        let cp = ours.checkpoint_signed(time::OffsetDateTime::now_utc());
        cp.expect("the default chain is signed");
        // One batch with all three chains: only the imported one's record is refused.
        let batch = [None, Some(&a), Some(&b)].map(|t| {
            let chain = t.map_or_else(crate::ChainRef::default_chain, crate::ChainRef::of);
            let stamped = chain.stamp(record(7)).unwrap();
            (chain, vec![stamped.into()], vec![false])
        });
        let conn = ours.inner.conn.lock().unwrap();
        let out = ours.inner.append_chains(conn, batch.into(), false);
        assert_eq!(
            out.iter().map(|r| r[0].is_ok()).collect::<Vec<_>>(),
            [true, false, true],
            "{out:?}"
        );
        let theirs = SqliteAudit::open(&path).unwrap();
        theirs.append(record(3)).unwrap();
        assert!(matches!(
            ours.append(record(4)),
            Err(AuditError::SingleWriterLatched { .. })
        ));
        assert!(own(&ours).is_empty());
        theirs.head().unwrap().unwrap().seq
    };
    let r = super::single_writer_latch(&path, SingleWriterAck::Head(default_head)).unwrap();
    assert_eq!(acks(&r), (Acknowledged::Acknowledged, 2));
    {
        let ours = open();
        let newest = ours.head().unwrap().unwrap();
        assert_eq!(newest.record.tool, super::ACKNOWLEDGE_TOOL);
        ours.append(record(5)).unwrap();
        assert!(own(&ours).is_empty());
    }
    assert_eq!(pending(), 1, "the imported chain's stays");
    // The marker is back: the store's next open writes the record, after the import's.
    let first = the_import_record(&SqliteAudit::open(&path).unwrap(), &a, &source_issuer);
    let ours = open();
    let own = own(&ours);
    assert_eq!(own.len(), 2, "{own:?}");
    assert_eq!(own[0].record.id, first.id);
    assert_eq!(own[1].record.tool, super::ACKNOWLEDGE_TOOL);
    assert_eq!(pending(), 0);
    ours.chain_append(&a, record(6), PLAIN).unwrap();
    assert!(ours.chain_verify(&a).unwrap().ok);
    assert!(ours.chain_verify(&b).unwrap().ok);
}

/// A tenant's chain that cannot take its acknowledgement for another reason takes no other
/// record either, and the default chain goes on; its next append writes the acknowledgement
/// first once the store takes it.
#[test]
fn a_chain_whose_acknowledgement_waits_takes_no_other_record() {
    use super::SingleWriterAck;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.sqlite");
    let b = t("chain-b");
    let theirs = SqliteAudit::open(&path).unwrap();
    theirs.append(record(0)).unwrap();
    theirs.chain_append(&b, record(0), PLAIN).unwrap();
    plant_latch(&path, &b, 1);
    super::single_writer_latch(&path, SingleWriterAck::Head(1)).unwrap();
    exec(
        &theirs,
        &format!(
            "CREATE TRIGGER no_ack BEFORE INSERT ON tenant_audit \
             WHEN json_extract(NEW.record_json, '$.tool') = '{}' \
             BEGIN SELECT RAISE(ABORT, 'not now'); END",
            super::ACKNOWLEDGE_TOOL
        ),
    )
    .unwrap();
    let ours = SqliteAudit::open(&path)
        .unwrap()
        .with_single_writer()
        .unwrap();
    ours.append(record(1)).unwrap();
    let e = ours.chain_append(&b, record(2), PLAIN).unwrap_err();
    assert!(e.to_string().contains("not now"), "{e}");
    assert_eq!(ours.chain_range(&b, 2, 10).unwrap().len(), 0);
    exec(&theirs, "DROP TRIGGER no_ack").unwrap();
    ours.chain_append(&b, record(3), PLAIN).unwrap();
    let own = ours.chain_range(&b, 2, 10).unwrap();
    assert_eq!(own.len(), 2, "{own:?}");
    assert_eq!(own[0].record.tool, super::ACKNOWLEDGE_TOOL);
}

/// The marker a latch on `chain`'s head leaves in the file.
fn plant_latch(path: &std::path::Path, chain: &TenantId, found: u64) {
    let marker = serde_json::json!({
        "expected_seq": 0, "expected_hash": zeros(), "found_seq": found,
        "found_hash": zeros(), "at": "2026-12-01T00:00:00Z", "chain": chain.as_str(),
    });
    exec(
        &SqliteAudit::open(path).unwrap(),
        &format!("INSERT INTO audit_meta (key, value) VALUES ('single_writer_latch', '{marker}')"),
    )
    .unwrap();
}

/// An export file's text: `header`, then `entries`, then `checkpoints`.
fn export_text(
    header: &crate::ExportHeader,
    entries: &[crate::AuditEntry],
    checkpoints: &[crate::Checkpoint],
) -> crate::Export {
    let mut text = crate::header_line(header);
    for e in entries {
        text.push_str(&crate::entry_line(e));
    }
    for c in checkpoints {
        text.push_str(&crate::checkpoint_line(c));
    }
    crate::parse_export(&text).unwrap()
}

/// A source store `S` that keeps running after a tenant imported its first six rows: the
/// tenant `chain-a` holds seq 1 to 6 from `S`, its `tenant.import` record at 7 and a record
/// of its own at 8, under its own checkpoints at 7 and 8; `S` goes on to seq 10 under its own.
struct Moved {
    source: attenuo_token::Issuer,
    source_log: SqliteAudit,
    log: SqliteAudit,
    a: TenantId,
    chain: crate::chain::ChainRef,
    keys: crate::CheckpointKeys,
}

fn moved() -> Moved {
    let source = issuer();
    let source_log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(source.detached_signer(), 2);
    for i in 0..6 {
        source_log.append(record(i)).unwrap();
    }
    settle(&source_log);
    let import = ChainImport {
        entries: source_log.range(1, 100).unwrap(),
        checkpoints: source_log.checkpoints_between(0, u64::MAX).unwrap(),
        anchors: Vec::new(),
    };
    let target = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 100);
    let a = t("chain-a");
    let source_keys = checkpoint_keys(&[&source]);
    log.chain_import(&a, &import, &source_keys).unwrap();
    let trust = crate::CheckpointTrust::of_keys(&checkpoint_keys(&[&target]))
        .with_source_keys(&source_keys);
    log.chain_apply_trust(&a, trust.clone()).unwrap();
    log.chain_append(&a, the_import_record(&log, &a, &source), PLAIN)
        .unwrap();
    log.chain_checkpoint_signed(&a, time::OffsetDateTime::now_utc())
        .unwrap();
    log.chain_append(&a, record(9), PLAIN).unwrap();
    log.chain_checkpoint_signed(&a, time::OffsetDateTime::now_utc())
        .unwrap();
    for i in 6..10 {
        source_log.append(record(i)).unwrap();
    }
    settle(&source_log);
    let chain =
        crate::chain::ChainRef::with_meta(&a, log.chain_meta(&a).unwrap().unwrap()).unwrap();
    assert_eq!(chain.meta().v2_from_seq(), 7);
    Moved {
        source,
        source_log,
        log,
        a,
        chain,
        keys: trust.uncapped_keys(),
    }
}

impl Moved {
    /// The tenant's export of `from..=to`, as the server writes it.
    fn tenants(&self, from: u64, to: u64) -> crate::Export {
        let header =
            crate::ExportHeader::new_in(&self.chain, from, to, "2026-12-01T00:00:00Z".into());
        let entries = self.log.chain_range(&self.a, from, 100).unwrap();
        let entries: Vec<_> = entries.into_iter().filter(|e| e.seq <= to).collect();
        let checkpoints = self
            .log
            .chain_checkpoints_between(&self.a, from, to)
            .unwrap();
        export_text(&header, &entries, &checkpoints)
    }

    /// The source's export of seq 1 to 10 under a header relabelled as the tenant's chain in
    /// the imported form whose `v2_from_seq` is `v2_from`.
    fn relabelled(&self, v2_from: u64) -> crate::Export {
        let mut header = crate::ExportHeader::new(1, 10, "2026-12-01T00:00:00Z".into());
        header.format = crate::EXPORT_FORMAT_V3.into();
        header.chain = Some(crate::ExportChain {
            tenant: self.a.as_str().into(),
            genesis_version: 1,
            base_seq: 0,
            v2_from_seq: v2_from,
        });
        let entries = self.source_log.range(1, 100).unwrap();
        let checkpoints = self.source_log.checkpoints_between(0, u64::MAX).unwrap();
        export_text(&header, &entries, &checkpoints)
    }
}

fn verifies(
    chain: &crate::chain::ChainRef,
    e: &crate::Export,
    keys: &crate::CheckpointKeys,
) -> bool {
    crate::verify_export_in(chain, e, keys, crate::VerifyOptions::default())
        .is_ok_and(|r| r.report.ok)
}

/// A source store's export whose header is relabelled as a tenant's
/// chain, with `v2_from_seq` moved past the rows the source went on to write, does not pass
/// as the tenant's chain under the source's keys: the operator states where the import ended
/// and the header's form must agree. Moved so that the file holds the boundary, the entry
/// there is not the tenant's `tenant.import` record and the file is refused.
#[test]
fn a_relabelled_source_export_does_not_pass_as_the_tenants_chain() {
    let m = moved();
    let export = m.relabelled(11);
    let read = crate::chain_of_export(&export, Some(&m.a)).unwrap();
    assert_eq!(read.meta().v2_from_seq(), 11);
    // Without the operator's statement, and with the true one: not ok.
    assert!(!verifies(&read, &export, &m.keys));
    assert!(!verifies(
        &read,
        &export,
        &m.keys.clone().with_imported_through(6)
    ));
    // The source's own rows do pass under the statement the header needs, which is why it
    // must come from the operator and never from the header.
    assert!(verifies(
        &read,
        &export,
        &m.keys.clone().with_imported_through(10)
    ));
    // The boundary in the file: the entry at seq 8 is the source's, not the import record.
    let export = m.relabelled(8);
    let read = crate::chain_of_export(&export, Some(&m.a)).unwrap();
    let err = crate::verify_export_in(
        &read,
        &export,
        &m.keys.clone().with_imported_through(7),
        crate::VerifyOptions::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("tenant.import"), "{err}");
}

/// A holder of the source's key who writes the tenant's own rows: a `tenant.import`-shaped
/// record at the boundary signed by the source's key, as a version 2 or a version 1
/// checkpoint, fails, since only a checkpoint of the tenant's own keys covers its own rows.
#[test]
fn a_file_forged_with_the_source_key_fails_at_the_boundary() {
    let m = moved();
    let honest = m.tenants(1, 7);
    let keys = m.keys.clone().with_imported_through(6);
    assert!(verifies(&m.chain, &honest, &keys));
    let mut entries = honest.entries.clone();
    let prev = entries[5].clone();
    let marker = crate::tenant_import::marker_for_tests(&prev, &m.source);
    let mut forged = crate::tenant_import::import_record(
        &marker,
        &m.a,
        crate::tenant_import::ImportRecord::Tenant,
        marker.at,
    );
    forged.tenant = Some(m.a.as_str().into());
    let row = crate::AuditEntry::next_in(&m.chain, Some(&prev), forged);
    entries[6] = row.clone();
    let signer = m.source.detached_signer();
    let at = time::OffsetDateTime::now_utc();
    let imported: Vec<crate::Checkpoint> = honest
        .checkpoints
        .iter()
        .filter(|c| c.seq < 7)
        .cloned()
        .collect();
    let header = honest.header.clone().unwrap();
    for cp in [
        crate::Checkpoint::sign_in(&signer, &m.chain, 7, &row.entry_hash, at).unwrap(),
        crate::Checkpoint::sign(&signer, 7, &row.entry_hash, at).unwrap(),
    ] {
        let mut checkpoints = imported.clone();
        checkpoints.push(cp);
        let export = export_text(&header, &entries, &checkpoints);
        let report =
            crate::verify_export_in(&m.chain, &export, &keys, crate::VerifyOptions::default())
                .unwrap();
        assert!(!report.report.ok, "{report:?}");
        assert!(
            report
                .report
                .bad_checkpoints
                .iter()
                .any(|b| b.seq == 7 && b.reason.contains("tenant's own")),
            "{report:?}"
        );
    }
    // Even with the tail let through: the boundary needs the tenant's own key.
    let export = export_text(&header, &entries, &imported);
    let lenient = crate::VerifyOptions {
        allow_unsigned_tail: true,
        ..Default::default()
    };
    let report = crate::verify_export_in(&m.chain, &export, &keys, lenient).unwrap();
    assert!(!report.report.ok, "{report:?}");
}

/// An honest export of the imported rows alone passes only with the import's end stated as
/// it is; an honest export of the whole chain passes with it too, and the source's keys count
/// in no chain that is not imported.
#[test]
fn an_honest_imported_export_passes_only_with_the_true_end() {
    let m = moved();
    let only = m.tenants(1, 6);
    assert!(!verifies(&m.chain, &only, &m.keys));
    for wrong in [5, 7, 10] {
        assert!(
            !verifies(
                &m.chain,
                &only,
                &m.keys.clone().with_imported_through(wrong)
            ),
            "{wrong}"
        );
    }
    assert!(verifies(
        &m.chain,
        &only,
        &m.keys.clone().with_imported_through(6)
    ));
    let whole = m.tenants(1, 8);
    assert!(verifies(
        &m.chain,
        &whole,
        &m.keys.clone().with_imported_through(6)
    ));
    // The source's export as the default chain's, with its keys given as a source's: they
    // vouch for nothing there.
    let header = crate::ExportHeader::new(1, 10, "2026-12-01T00:00:00Z".into());
    let source = export_text(
        &header,
        &m.source_log.range(1, 100).unwrap(),
        &m.source_log.checkpoints_between(0, u64::MAX).unwrap(),
    );
    let as_source = checkpoint_keys(&[&m.source])
        .as_source()
        .with_imported_through(10);
    assert!(!verifies(
        &crate::chain::ChainRef::default_chain(),
        &source,
        &as_source
    ));
    // Even with an end stated that a native form agrees with (no imported row at all).
    let at_zero = checkpoint_keys(&[&m.source])
        .as_source()
        .with_imported_through(0);
    let default = crate::chain::ChainRef::default_chain();
    assert!(!verifies(&default, &source, &at_zero));
    assert!(verifies(
        &crate::chain::ChainRef::default_chain(),
        &source,
        &checkpoint_keys(&[&m.source])
    ));
}

/// Files given in a row must name one chain in one form.
#[test]
fn linked_exports_must_name_one_chain_in_one_form() {
    let m = moved();
    let first = m.tenants(1, 6);
    let second = m.tenants(7, 8);
    assert!(crate::link_exports(&[&first, &second]).is_empty());
    let mut other = second.clone();
    if let Some(c) = other.header.as_mut().and_then(|h| h.chain.as_mut()) {
        c.v2_from_seq = 8;
    }
    let problems = crate::link_exports(&[&first, &other]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].reason.contains("different chains or forms"),
        "{problems:?}"
    );
}

/// The file check holds the header to the chain it is verified as: a tenant's export file read
/// as another tenant's chain is refused before any entry is read.
#[test]
fn an_export_file_read_as_another_chain_is_refused() {
    let m = moved();
    let export = m.tenants(1, 8);
    let mut text = crate::header_line(export.header.as_ref().unwrap());
    for e in &export.entries {
        text.push_str(&crate::entry_line(e));
    }
    for c in &export.checkpoints {
        text.push_str(&crate::checkpoint_line(c));
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chain-a.jsonl");
    std::fs::write(&path, text).unwrap();
    let keys = m.keys.clone().with_imported_through(6);
    let options = crate::VerifyOptions::default();
    let ok = crate::verify_export_file_in(&m.chain, &path, &keys, options).unwrap();
    assert!(ok.report.report.ok, "{ok:?}");
    let other = crate::chain::ChainRef::of(&t("chain-b"));
    let err = crate::verify_export_file_in(&other, &path, &keys, options).unwrap_err();
    assert!(err.to_string().contains("chain-a"), "{err}");
    // The source's export relabelled so that the boundary falls on one of its own rows: the
    // file check refuses it as the in-memory one does.
    let relabelled = m.relabelled(8);
    let mut text = crate::header_line(relabelled.header.as_ref().unwrap());
    for e in &relabelled.entries {
        text.push_str(&crate::entry_line(e));
    }
    for c in &relabelled.checkpoints {
        text.push_str(&crate::checkpoint_line(c));
    }
    std::fs::write(&path, text).unwrap();
    let read = crate::chain_of_export(&relabelled, Some(&m.a)).unwrap();
    let keys = m.keys.clone().with_imported_through(7);
    let err = crate::verify_export_file_in(&read, &path, &keys, options).unwrap_err();
    assert!(err.to_string().contains("tenant.import"), "{err}");
}

/// The header's anchor of an imported chain's export, in its imported section, counts only
/// when a source store's key signed it: the source's key given as an ordinary key fails it.
#[test]
fn an_imported_anchor_signed_by_an_ordinary_key_fails() {
    let (source_issuer, import) = source(true);
    let target = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(target.detached_signer(), 100);
    let a = t("chain-a");
    let source_keys = checkpoint_keys(&[&source_issuer]);
    log.chain_import(&a, &import, &source_keys).unwrap();
    let trust = crate::CheckpointTrust::of_keys(&checkpoint_keys(&[&target]))
        .with_source_keys(&source_keys);
    log.chain_apply_trust(&a, trust.clone()).unwrap();
    log.chain_append(&a, the_import_record(&log, &a, &source_issuer), PLAIN)
        .unwrap();
    log.chain_checkpoint_signed(&a, time::OffsetDateTime::now_utc())
        .unwrap();
    let chain =
        crate::chain::ChainRef::with_meta(&a, log.chain_meta(&a).unwrap().unwrap()).unwrap();
    assert_eq!(
        (chain.meta().base_seq(), chain.meta().v2_from_seq()),
        (4, 8)
    );
    let anchor = import.anchors.last().unwrap().anchor.clone();
    assert_eq!(anchor.through_seq, 4);
    let header = crate::ExportHeader::new_in(&chain, 5, 8, "2026-12-01T00:00:00Z".into())
        .with_anchor(Some(anchor));
    let entries = log.chain_range(&a, 5, 100).unwrap();
    let checkpoints = log.chain_checkpoints_between(&a, 5, 8).unwrap();
    let export = export_text(&header, &entries, &checkpoints);
    let options = crate::VerifyOptions::default();
    let honest = trust.uncapped_keys().with_imported_through(7);
    let report = crate::verify_export_in(&chain, &export, &honest, options).unwrap();
    assert!(report.report.ok && report.from_anchor, "{report:?}");
    let flat = checkpoint_keys(&[&source_issuer, &target]).with_imported_through(7);
    let report = crate::verify_export_in(&chain, &export, &flat, options).unwrap();
    assert!(!report.report.ok, "{report:?}");
    assert!(
        report
            .report
            .bad_anchors
            .iter()
            .any(|b| b.through_seq == 4 && b.reason.contains("imported section")),
        "{report:?}"
    );
}

/// A note that names a checkpoint of the imported section counts for nothing, though the chain
/// holds it and trusts the key that signed it: the sink was sent none of that section.
#[test]
fn a_note_of_the_imported_section_counts_for_nothing() {
    let (source, import) = source(false);
    let head = import.checkpoints.last().unwrap().clone();
    let own = issuer();
    let a = t("chain-a");
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_delivery_sink("one");
    log.chain_import(&a, &import, &checkpoint_keys(&[&source]))
        .unwrap();
    log.chain_apply_trust(
        &a,
        crate::CheckpointTrust::of_keys(&checkpoint_keys(&[&own]))
            .with_source_keys(&checkpoint_keys(&[&source])),
    )
    .unwrap();
    let delivered = || {
        let mut owed = log
            .chains_owed(std::slice::from_ref(&a), &checkpoint_keys(&[&own]))
            .unwrap();
        let owed = owed.remove(0).unwrap();
        assert!(owed.checkpoint.is_none(), "{owed:?}");
        owed.delivered
    };
    assert_eq!(delivered(), None);
    let now = time::OffsetDateTime::now_utc();
    log.chain_note_delivered(&a, head.seq, &head.head_hash, now)
        .unwrap();
    assert_eq!(one(&log, "SELECT tenant FROM sink_notes"), "chain-a");
    assert_eq!(delivered(), None);
}
