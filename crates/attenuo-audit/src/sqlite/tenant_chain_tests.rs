//! One audit chain per tenant on SQLite (ADR-0039 section 6; plan PR 5, part 5a): the default
//! chain as it was, each guard of migration 14 refusing what it is there for, verify finding
//! a copied entry and a relabelled chain at their first seq, the version of a checkpoint held
//! to its chain, the wait at a chain's bound, and an anchor found by verify. Writing and
//! signing per chain (part 5b) are tested in `tenant_signer_tests.rs`.

use attenuo_core::TenantId;
use time::macros::datetime;

use super::log::SqliteAudit;
use super::tests::{checkpoint_keys, issuer, record};
use crate::audit_store::AuditLog;
use crate::chain::{genesis_v2, ChainRef};
use crate::chain_engine::ordinary_tail_limit;
use crate::chains::AuditChainsIn;
use crate::checkpoint::Checkpoint;
use crate::enable::AuditTenancy as _;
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

fn now() -> time::OffsetDateTime {
    datetime!(2026-10-24 12:00 UTC)
}

/// Run `sql` on the store's connection; the error text when it fails.
fn exec(log: &SqliteAudit, sql: &str) -> Result<(), String> {
    log.with_connection(|c| Ok(c.execute_batch(sql)?))
        .map_err(|e| e.to_string())
}

/// `sql` must be refused with a message that contains `text`.
fn refused(log: &SqliteAudit, sql: &str, text: &str) {
    let err = exec(log, sql).expect_err(sql);
    assert!(err.contains(text), "{sql}: {err}");
}

fn one(log: &SqliteAudit, sql: &str) -> String {
    log.with_connection(|c| Ok(c.query_row(sql, [], |r| r.get::<_, String>(0))?))
        .unwrap()
}

fn is_not_served<T: std::fmt::Debug>(r: &Result<T, AuditError>) -> bool {
    matches!(r, Err(AuditError::ChainNotServed(_)))
}

/// A row of tenant `to` at `seq` made from the row of `from` at `from_seq`, linking to `prev`
/// (an SQL expression), its hash and record as stored: what a writer of the file can add.
fn copy_row(from: &str, from_seq: u64, to: &str, seq: u64, prev: &str) -> String {
    format!(
        "INSERT INTO tenant_audit SELECT '{to}', {seq}, {prev}, entry_hash, at, decision, \
         reason, originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id \
         FROM tenant_audit WHERE tenant = '{from}' AND seq = {from_seq}"
    )
}

/// Test 1 of the plan: a default record is stored and hashed as before, with no `tenant`
/// field; a tenant's record carries its tenant, and the default chain does not see it.
#[test]
fn a_default_record_has_no_tenant_field_and_a_tenant_record_does() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let d = log.append(record(0)).unwrap();
    let a = log.chain_append(&t("chain-a"), record(1), PLAIN).unwrap();
    let stored = one(&log, "SELECT record_json FROM audit WHERE seq = 1");
    assert!(!stored.contains("tenant"), "{stored}");
    assert_eq!(d.prev_hash, crate::log::GENESIS_HASH);
    assert_eq!(
        d.entry_hash,
        crate::log::compute_entry_hash(1, crate::log::GENESIS_HASH, &d.record)
    );
    let theirs = one(
        &log,
        "SELECT record_json FROM tenant_audit WHERE tenant = 'chain-a' AND seq = 1",
    );
    assert!(theirs.contains(r#""tenant":"chain-a""#), "{theirs}");
    assert_eq!(a.prev_hash, genesis_v2("chain-a"));
    assert_eq!(log.range(1, usize::MAX).unwrap(), vec![d]);
    assert_eq!(
        one(
            &log,
            "SELECT genesis_hash FROM chain_meta WHERE tenant = 'chain-a'"
        ),
        genesis_v2("chain-a")
    );
}

/// Test 2 of the plan: an entry of A copied into B is refused by the guard, whether it keeps
/// its link or takes B's genesis; with the guard dropped, verify finds it at its seq.
#[test]
fn an_entry_copied_to_another_chain_is_refused_and_verify_finds_it() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let (a, b) = (t("chain-a"), t("chain-b"));
    log.chain_append(&a, record(0), PLAIN).unwrap();
    log.chain_append(&a, record(1), PLAIN).unwrap();
    log.chain_append(&b, record(2), PLAIN).unwrap();
    // As stored: linked to A's row 1, which is not B's row 1.
    refused(
        &log,
        &copy_row("chain-a", 2, "chain-b", 2, "prev_hash"),
        "does not link",
    );
    // Linked to B's row 1: still A's record.
    let b1 = log.chain_head(&b).unwrap().unwrap().entry_hash;
    refused(
        &log,
        &copy_row("chain-a", 2, "chain-b", 2, &format!("'{b1}'")),
        "names another tenant",
    );
    assert_eq!(log.chain_head(&b).unwrap().unwrap().seq, 1);

    exec(&log, "DROP TRIGGER tenant_audit_chain").unwrap();
    exec(
        &log,
        &copy_row("chain-a", 2, "chain-b", 2, &format!("'{b1}'")),
    )
    .unwrap();
    let report = log.chain_verify(&b).unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.first_bad_seq, Some(2));
    assert!(log.chain_verify(&a).unwrap().ok);
}

/// Test 3 of the plan: A's chain relabelled as B's fails at seq 1 (B's genesis, B's name).
#[test]
fn a_chain_relabelled_to_another_tenant_fails_at_seq_1() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let (a, b) = (t("chain-a"), t("chain-b"));
    for i in 0..3 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    refused(
        &log,
        "UPDATE tenant_audit SET tenant = 'chain-b' WHERE tenant = 'chain-a'",
        "append-only",
    );
    exec(
        &log,
        &format!(
            "DROP TRIGGER tenant_audit_no_update; \
             INSERT INTO chain_meta VALUES ('chain-b', 2, 1, '{}', 0); \
             UPDATE tenant_audit SET tenant = 'chain-b' WHERE tenant = 'chain-a';",
            genesis_v2("chain-b")
        ),
    )
    .unwrap();
    let report = log.chain_verify(&b).unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.first_bad_seq, Some(1));
    let empty = log.chain_verify(&a).unwrap();
    assert!(empty.ok && empty.entries == 0, "{empty:?}");
}

/// Test 4 of the plan: a version 1 checkpoint is no checkpoint of a tenant's chain, and a
/// version 2 one is none of the default chain: the store refuses to keep either, and a
/// signed verify reports one put there by a writer of the file.
#[test]
fn a_checkpoint_of_the_wrong_version_is_refused_and_reported() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 1000);
    let keys = checkpoint_keys(&[&issuer]);
    let a = t("chain-a");
    let chain = ChainRef::of(&a);
    let e = log.chain_append(&a, record(0), PLAIN).unwrap();
    let d = log.append(record(1)).unwrap();
    let v1 = Checkpoint::sign(&issuer.detached_signer(), 1, &e.entry_hash, now()).unwrap();
    let v2 =
        Checkpoint::sign_in(&issuer.detached_signer(), &chain, 1, &d.entry_hash, now()).unwrap();

    // The store keeps neither (the chain engine's insert checks the version first).
    let r = log.with_connection(|c| {
        let tx = c.transaction()?;
        let mut ttx = super::tenant_chain::TenantTx::new(&tx, &chain).unwrap();
        crate::chain_engine::ChainTx::insert_checkpoint_if_absent(&mut ttx, &v1)
    });
    assert!(is_not_served(&r), "{r:?}");
    let r = log.with_connection(|c| super::log::insert_checkpoint_if_absent(c, &v2));
    assert!(is_not_served(&r), "{r:?}");

    // Put there behind the store's back, each is reported.
    exec(
        &log,
        &format!(
            "INSERT INTO tenant_checkpoints VALUES ('chain-a', 1, '{}', '{}', '{}', '{}')",
            v1.head_hash, v1.at, v1.kid, v1.signature
        ),
    )
    .unwrap();
    // A row of `tenant_checkpoints` is read as a checkpoint of its tenant, so the version 1
    // signature does not verify for it.
    let report = log.chain_verify_signed(&a, &keys).unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.bad_checkpoints.len(), 1, "{report:?}");
    assert_eq!(report.last_signed_seq, None, "{report:?}");
    exec(
        &log,
        &format!(
            "INSERT INTO checkpoints VALUES (1, '{}', '{}', '{}', '{}')",
            v2.head_hash, v2.at, v2.kid, v2.signature
        ),
    )
    .unwrap();
    let report = log.verify_chain_signed(&keys).unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.bad_checkpoints.len(), 1, "{report:?}");
}

/// Test 5 of the plan: a checkpoint of A put in B's chain at the same seq does not verify
/// there, even when the head hashes were the same (the tenant is in what was signed).
#[test]
fn a_checkpoint_of_one_chain_does_not_verify_for_another() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 1000);
    let keys = checkpoint_keys(&[&issuer]);
    let (a, b) = (t("chain-a"), t("chain-b"));
    log.chain_append(&a, record(0), PLAIN).unwrap();
    log.chain_append(&b, record(0), PLAIN).unwrap();
    let cp = log.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!(cp.tenant.as_deref(), Some("chain-a"));
    // The guard refuses it in B's chain: B's row 1 has another hash.
    let copy = "INSERT INTO tenant_checkpoints SELECT 'chain-b', seq, head_hash, at, kid, \
                signature FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 1";
    refused(&log, copy, "another hash");
    exec(&log, "DROP TRIGGER tenant_checkpoints_insert").unwrap();
    exec(&log, copy).unwrap();
    let report = log.chain_verify_signed(&b, &keys).unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.bad_checkpoints.len(), 1, "{report:?}");
    assert!(log.chain_verify_signed(&a, &keys).unwrap().ok);
}

/// Every guard of migration 14, each refusing what it is there for.
#[test]
fn the_guards_refuse_each_change_they_are_for() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let a = t("chain-a");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    log.chain_append(&a, record(1), PLAIN).unwrap();
    let a1 = log.chain_range(&a, 1, 1).unwrap().remove(0).entry_hash;
    let a2 = log.chain_head(&a).unwrap().unwrap().entry_hash;

    // chain_meta: no second version, no change, no delete; a name that is no tenant's.
    refused(
        &log,
        "UPDATE chain_meta SET genesis_hash = genesis_hash",
        "never changed",
    );
    refused(&log, "DELETE FROM chain_meta", "never deleted");
    refused(
        &log,
        &format!(
            "INSERT INTO chain_meta VALUES ('default', 2, 1, '{}', 0)",
            "0".repeat(64)
        ),
        "CHECK",
    );
    // A version 1 chain whose imported section ends at or past its first version 2 seq,
    // a version 2 chain with an imported section, a version 1 chain whose genesis is not the
    // default chain's, a base below 0, a version not 1 or 2.
    for (version, v2_from, base, genesis) in [
        (1, 1, 1, "0".repeat(64)),
        (1, 3, 5, "0".repeat(64)),
        (2, 4, 3, "0".repeat(64)),
        (2, 1, 1, "0".repeat(64)),
        (1, 4, 3, "1".repeat(64)),
        (1, 4, -1, "0".repeat(64)),
        (3, 1, 0, "0".repeat(64)),
        (1, 0, 0, "0".repeat(64)),
    ] {
        refused(
            &log,
            &format!(
                "INSERT INTO chain_meta VALUES ('chain-x', {version}, {v2_from}, '{genesis}', \
                 {base})"
            ),
            "CHECK",
        );
    }
    // tenant_audit: a chain with no chain_meta row, a seq that is not next, a row past the
    // head that links to the head (seq 4), no update, no delete.
    refused(
        &log,
        &copy_row("chain-a", 1, "chain-z", 1, "prev_hash"),
        "needs its chain_meta row",
    );
    // A copy at the next seq that links to the head repeats an entry hash of the chain,
    // which migration 18's guard refuses. The copies below, at a seq that is not next or
    // linking to another row, are refused by the chain guard of migration 19 before it; with
    // migration 18's guards dropped for the check, they are refused all the same.
    refused(
        &log,
        &copy_row("chain-a", 2, "chain-a", 3, &format!("'{a2}'")),
        "repeats an entry hash",
    );
    for (seq, prev, text) in [(4, &a2, "not the next seq"), (3, &a1, "does not link")] {
        refused(
            &log,
            &copy_row("chain-a", 2, "chain-a", seq, &format!("'{prev}'")),
            text,
        );
    }
    // Migration 18's guards of the chain tables are dropped for the check and made again
    // from the migration's own SQL.
    exec(
        &log,
        "DROP TRIGGER chain_meta_once; DROP TRIGGER tenant_audit_entry_hash_once; \
         DROP TRIGGER tenant_checkpoints_once; DROP TRIGGER tenant_audit_anchors_prune_once;",
    )
    .unwrap();
    refused(
        &log,
        &copy_row("chain-a", 2, "chain-a", 4, &format!("'{a2}'")),
        "not the next seq",
    );
    refused(
        &log,
        &copy_row("chain-a", 2, "chain-a", 3, &format!("'{a1}'")),
        "does not link",
    );
    exec(&log, super::migrations::TENANT_CHAIN_REPLACE_GUARDS).unwrap();
    refused(
        &log,
        "UPDATE tenant_audit SET tool = 'x' WHERE tenant = 'chain-a'",
        "append-only",
    );
    // Migration 15: a delete above the tenant's newest anchor (it has none).
    refused(
        &log,
        "DELETE FROM tenant_audit",
        "not covered by its tenant's prune anchor",
    );
    // A record that is not JSON, or names no tenant.
    refused(
        &log,
        &format!(
            "INSERT INTO tenant_audit SELECT tenant, 3, '{a2}', '{}', at, decision, reason, \
             originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
             arguments_digest, session_id, policy_ids, '{{\"id\":1}}', kind, chain_id \
             FROM tenant_audit WHERE tenant = 'chain-a' AND seq = 2",
            "1".repeat(64)
        ),
        "names another tenant",
    );
    // tenant_checkpoints: a hash not the row's, a seq past the head, no update, no delete.
    refused(
        &log,
        &format!("INSERT INTO tenant_checkpoints VALUES ('chain-a', 2, '{a1}', 'at', 'k', 's')"),
        "another hash",
    );
    refused(
        &log,
        &format!("INSERT INTO tenant_checkpoints VALUES ('chain-a', 3, '{a2}', 'at', 'k', 's')"),
        "another hash",
    );
    refused(
        &log,
        &format!(
            "INSERT INTO tenant_checkpoints VALUES ('chain-a', 0, '{}', 'at', 'k', 's')",
            genesis_v2("chain-a")
        ),
        "another hash",
    );
    exec(
        &log,
        &format!("INSERT INTO tenant_checkpoints VALUES ('chain-a', 2, '{a2}', 'at', 'k', 's')"),
    )
    .unwrap();
    refused(
        &log,
        "UPDATE tenant_checkpoints SET kid = 'x'",
        "append-only",
    );
    refused(
        &log,
        "DELETE FROM tenant_checkpoints",
        "not below its tenant's prune anchor",
    );
    // tenant_audit_anchors: stored only as a prune stores it (tenant_retention_tests.rs).
    refused(
        &log,
        &format!(
            "INSERT INTO tenant_audit_anchors VALUES ('chain-a', 1, '{a1}', 2, '{a2}', NULL, \
             NULL, 'at', 'k', 's', 'done', NULL)"
        ),
        "stored as deleting",
    );
}

/// The genesis checkpoint of a chain never written: the guard takes it at seq 0, at the
/// chain's genesis only.
#[test]
fn a_chain_never_written_is_checkpointed_at_its_genesis() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 1000);
    let a = t("chain-a");
    let cp = log.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!((cp.seq, cp.head_hash.clone()), (0, genesis_v2("chain-a")));
    assert_eq!(log.chain_checkpoints_between(&a, 0, 0).unwrap(), vec![cp]);
    let report = log
        .chain_verify_signed(&a, &checkpoint_keys(&[&issuer]))
        .unwrap();
    assert!(report.ok, "{report:?}");
}

/// A tenant's chain at its bound waits there for the signer, which checkpoints it, and the
/// append is written; the default chain is not held back by it. An anchor put in behind the
/// store's back, with a boundary hash no row has, is found by verify at the row after it.
#[test]
fn a_tenant_chain_waits_at_its_bound_for_its_own_checkpoint() {
    let issuer = issuer();
    let every = 4;
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), every);
    let a = t("chain-a");
    // Past the most entries an ordinary append leaves past the newest checkpoint.
    let limit = ordinary_tail_limit(every) - 1;
    for i in 0..=limit {
        log.chain_append(&a, record(i64::try_from(i).unwrap()), PLAIN)
            .unwrap();
    }
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, limit + 1);
    assert!(
        log.chain_checkpoint_covering(&a, 1).unwrap().is_some(),
        "the append past the bound waited for a checkpoint of A"
    );
    log.append(record(100)).unwrap();
    assert!(log.checkpoints_between(0, u64::MAX).unwrap().is_empty());

    // An anchor row, which the guard keeps out, put there behind the store's back.
    exec(
        &log,
        &format!(
            "DROP TRIGGER tenant_audit_anchors_insert; \
             INSERT INTO tenant_audit_anchors VALUES ('chain-a', 1, '{}', 2, 'h', NULL, NULL, \
             'at', 'k', 's', 'done', NULL)",
            "0".repeat(64)
        ),
    )
    .unwrap();
    let r = log.chain_verify(&a).unwrap();
    assert!(!r.ok, "{r:?}");
    assert_eq!(
        (r.first_bad_seq, r.unauthenticated_start),
        (Some(2), Some(1))
    );
}

/// How far a chain is signed is told by its anchors too, the newest of what there is.
#[test]
fn an_anchor_tells_how_far_a_chain_is_signed() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 1000);
    let a = t("chain-a");
    let signed = || log.tenant_chain_signed(&a).unwrap().signed_through;
    assert_eq!(signed(), None);
    for i in 0..2 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!(signed(), Some(2));
    for i in 2..5 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    // An anchor row, which the guard keeps out, put there behind the store's back.
    exec(
        &log,
        &format!(
            "DROP TRIGGER tenant_audit_anchors_insert; \
             INSERT INTO tenant_audit_anchors VALUES ('chain-a', 3, '{}', 4, 'h', NULL, NULL, \
             'at', 'k', 's', 'done', NULL)",
            "0".repeat(64)
        ),
    )
    .unwrap();
    assert_eq!(signed(), Some(3));
}

/// Each method refuses the default tenant: its chain is the log itself.
#[test]
fn the_default_tenant_has_no_tenant_chain() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let d = TenantId::default_tenant();
    assert!(is_not_served(&log.chain_append(&d, record(0), PLAIN)));
    assert!(is_not_served(&log.chain_head(&d)));
    assert!(is_not_served(&log.chain_verify(&d)));
    assert_eq!(log.head().unwrap(), None);
    assert_eq!(
        one(&log, "SELECT CAST(count(*) AS TEXT) FROM chain_meta"),
        "0"
    );
}

/// The second layer of a tenant's filtered and indexed reads: a row in A's part of
/// `tenant_audit` whose record is B's (written past the guard, as a writer of the file can)
/// is an error of each read, never an answer. The statements are what the conformance cases
/// test; this pins the check behind them.
#[test]
fn a_row_of_another_tenant_in_a_tenants_rows_is_no_answer_of_its_reads() {
    use crate::query::{EntryFilter, Order};
    let log = SqliteAudit::open_in_memory().unwrap();
    let (a, b) = (t("chain-a"), t("chain-b"));
    let r = record(0).with_kind(attenuo_core::RecordKind::Exchange);
    let id = r.id.to_string();
    log.chain_append(&a, record(1), PLAIN).unwrap();
    log.chain_append(&b, record(2), PLAIN).unwrap();
    log.chain_append(&b, r.clone(), PLAIN).unwrap();
    exec(&log, "DROP TRIGGER tenant_audit_chain").unwrap();
    exec(&log, &copy_row("chain-b", 2, "chain-a", 2, "'x'")).unwrap();
    let corrupt = |r: Result<String, AuditError>| {
        assert!(
            matches!(r, Err(AuditError::Corrupt { seq: 2, .. })),
            "{r:?}"
        );
    };
    let all = EntryFilter::default();
    corrupt(
        log.chain_entries_matching(&a, 1, 10, &all, Order::Ascending, 10)
            .map(|e| format!("{e:?}")),
    );
    corrupt(
        log.chain_entry_by_record_id(&a, &id)
            .map(|e| format!("{e:?}")),
    );
    corrupt(
        log.chain_first_entry_after(&a, 1, r.kind, &r.tool, &r.decision)
            .map(|e| format!("{e:?}")),
    );
    let chain_id = r.chain_id.clone().unwrap();
    let leases: Vec<&attenuo_core::LeaseId> = r.leases.iter().collect();
    corrupt(
        log.chain_issuance_records(&a, &chain_id, &leases)
            .map(|e| format!("{e:?}")),
    );
    let mut act = record(3).with_kind(attenuo_core::RecordKind::Admin);
    act.decision = attenuo_core::Decision::Allow;
    log.chain_append(&b, act.clone(), PLAIN).unwrap();
    exec(&log, &copy_row("chain-b", 3, "chain-a", 3, "'x'")).unwrap();
    let newest = log.chains_newest_admin(&[b.clone(), a.clone()], &act.tool, 5);
    assert!(
        matches!(newest, Err(AuditError::Corrupt { seq: 3, .. })),
        "{newest:?}"
    );
    // B's own reads are untouched.
    assert_eq!(
        log.chain_entry_by_record_id(&b, &id)
            .unwrap()
            .map(|e| e.seq),
        Some(2)
    );
}

/// The tenant statements read the same columns as the default chain's, and look a record id
/// up by the expression of the record id index.
#[test]
fn the_tenant_read_statements_read_the_entry_columns() {
    let columns = super::log::ENTRY_COLUMNS
        .split_whitespace()
        .collect::<String>();
    for sql in super::tenant_chain::READ_STATEMENTS {
        assert!(
            sql.split_whitespace()
                .collect::<String>()
                .contains(&columns),
            "{sql}"
        );
        assert!(sql.contains("tenant = ?1"), "{sql}");
        let of_table = sql.replace(" INDEXED BY tenant_audit_admin_idx", "");
        assert!(of_table.contains("FROM tenant_audit WHERE"), "{sql}");
        assert!(sql.contains("n.tenant = ?1"), "{sql}");
    }
    assert!(super::tenant_chain::READ_STATEMENTS[3].contains(super::schema::RECORD_ID_EXPR));
}

/// The newest admin records of a chain are found through their index, whose conditions the
/// statement has.
#[test]
fn the_newest_admin_records_are_read_by_index() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let plan = log.with_connection(|c| {
        let sql = format!("EXPLAIN QUERY PLAN {}", super::tenant_chain::NEWEST_ADMIN);
        let mut stmt = c.prepare(&sql).unwrap();
        let args = rusqlite::params!["t", "tool", 1];
        let rows = stmt.query_map(args, |r| r.get::<_, String>(3)).unwrap();
        Ok(rows.map(Result::unwrap).collect::<Vec<_>>().join("; "))
    });
    let plan = plan.unwrap();
    let by_index = "tenant_audit USING INDEX tenant_audit_admin_idx (tenant=? AND tool=?";
    assert!(plan.contains(by_index), "{plan}");
    assert!(!plan.contains("TEMP B-TREE"), "{plan}");
}

/// The heads the single-writer latch remembers hold the platform chain's head with the
/// tenants': left out, the first platform record after a start reads as one another process
/// wrote, and latches the store.
#[test]
fn the_heads_the_latch_remembers_hold_the_platform_chain() {
    let log = SqliteAudit::open_in_memory().unwrap();
    let a = log.chain_append(&t("chain-a"), record(1), PLAIN).unwrap();
    let platform = TenantId::platform();
    let p = log.chain_append(&platform, record(2), PLAIN).unwrap();
    let p = log.chain_append(&platform, record(3), PLAIN).unwrap_or(p);
    let heads = log
        .with_connection(|c| super::tenant_chain::tenant_heads(c))
        .unwrap();
    assert_eq!(heads.get(&platform), Some(&(p.seq, p.entry_hash.clone())));
    assert_eq!(heads.get(&t("chain-a")), Some(&(a.seq, a.entry_hash)));
    assert_eq!(heads.len(), 2, "{heads:?}");
}
