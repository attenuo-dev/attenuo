//! A tenant's prune on SQLite (ADR-0039 section 6, point 13; plan PR 5, part 5c): each guard
//! of migration 15 refusing what it is there for, per tenant; a version 1 anchor refused for a
//! tenant's chain and reported by verify; and the prune of one tenant leaving another's rows.

use std::sync::{Arc, Mutex};

use attenuo_core::TenantId;

use super::log::SqliteAudit;
use super::signer_tests::{
    let_a_pass_reach_its_hook, limits, noting_log, prune_record,
    the_second_of_two_prunes_waits_for_the_firsts_anchor,
    the_second_of_two_prunes_waits_when_a_pass_signed_the_firsts_record, wait_seen,
};
use super::tests::{checkpoint_keys, issuer, record};
use crate::chain::ChainRef;
use crate::chain_engine::PruneTx;
use crate::chains::AuditChainsIn;
use crate::checkpoint::Anchor;
use crate::error::AuditError;
use crate::pending::ChainOptions;
use crate::prune::AnchorState;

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

/// A log signing every two entries, with `n` entries on each of `tenants`' chains, settled.
fn chains(tenants: &[&TenantId], n: i64) -> (attenuo_token::Issuer, SqliteAudit) {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2);
    log.start_checkpoint_signer();
    for i in 0..n {
        for t in tenants {
            log.chain_append(t, record(i), PLAIN).unwrap();
        }
    }
    for t in tenants {
        log.chain_settle_checkpoints(t).unwrap();
    }
    (issuer, log)
}

/// An anchor row of `tenant` as SQL values, from `fields`.
fn anchor_row(tenant: &str, fields: &str) -> String {
    format!("INSERT INTO tenant_audit_anchors VALUES ('{tenant}', {fields})")
}

/// Each guard of migration 15 refuses what it is there for, and only for its own tenant: an
/// anchor stored any way but as a prune stores it; a delete above its tenant's anchor (another
/// tenant's anchor does not cover it); a checkpoint at the boundary; an anchor changed in any
/// field but `state` and `shipped_at`, moved back from done, or deleted.
#[test]
fn the_prune_guards_refuse_each_change_they_are_for() {
    let (a, b) = (t("chain-a"), t("chain-b"));
    let (_issuer, log) = chains(&[&a, &b], 4);
    let h = |tenant: &str, seq: u64| {
        one(
            &log,
            &format!(
                "SELECT entry_hash FROM tenant_audit WHERE tenant = '{tenant}' AND seq = {seq}"
            ),
        )
    };
    let (a2, a3, a4) = (h("chain-a", 2), h("chain-a", 3), h("chain-a", 4));
    // Not deleting, or shipped already.
    refused(
        &log,
        &anchor_row(
            "chain-a",
            &format!("2, '{a2}', 4, '{a4}', NULL, NULL, 'at', 'k', 's', 'done', NULL"),
        ),
        "stored as deleting",
    );
    refused(
        &log,
        &anchor_row(
            "chain-a",
            &format!("2, '{a2}', 4, '{a4}', NULL, NULL, 'at', 'k', 's', 'deleting', 'x'"),
        ),
        "stored as deleting",
    );
    // A prune record that is not the tenant's head, or not its row.
    refused(
        &log,
        &anchor_row(
            "chain-a",
            &format!("2, '{a2}', 3, '{a3}', NULL, NULL, 'at', 'k', 's', 'deleting', NULL"),
        ),
        "prune record is its tenant's head",
    );
    refused(
        &log,
        &anchor_row(
            "chain-a",
            &format!("2, '{a2}', 4, '{a3}', NULL, NULL, 'at', 'k', 's', 'deleting', NULL"),
        ),
        "prune record is its tenant's head",
    );
    // B's head is not A's prune record, though both are at seq 4.
    refused(
        &log,
        &anchor_row(
            "chain-a",
            &format!(
                "2, '{a2}', 4, '{}', NULL, NULL, 'at', 'k', 's', 'deleting', NULL",
                h("chain-b", 4)
            ),
        ),
        "prune record is its tenant's head",
    );
    // A boundary at or past the prune record, or naming a previous anchor there is none of.
    refused(
        &log,
        &anchor_row(
            "chain-a",
            &format!("4, '{a4}', 4, '{a4}', NULL, NULL, 'at', 'k', 's', 'deleting', NULL"),
        ),
        "boundary is past the newest anchor",
    );
    refused(
        &log,
        &anchor_row(
            "chain-a",
            &format!("2, '{a2}', 4, '{a4}', 1, NULL, 'at', 'k', 's', 'deleting', NULL"),
        ),
        "boundary is past the newest anchor",
    );
    // A boundary with no checkpoint (3), or with another hash.
    refused(
        &log,
        &anchor_row(
            "chain-a",
            &format!("3, '{a3}', 4, '{a4}', NULL, NULL, 'at', 'k', 's', 'deleting', NULL"),
        ),
        "a row with a checkpoint",
    );
    refused(
        &log,
        &anchor_row(
            "chain-a",
            &format!("2, '{a3}', 4, '{a4}', NULL, NULL, 'at', 'k', 's', 'deleting', NULL"),
        ),
        "a row with a checkpoint",
    );
    // A real prune of A through 2.
    let ra = log.chain_retention(&a).unwrap();
    ra.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !ra.prune_step(100).unwrap().done {}
    assert_eq!(
        one(
            &log,
            "SELECT group_concat(seq) FROM (SELECT seq FROM tenant_audit WHERE tenant = 'chain-a' ORDER BY seq)"
        ),
        "3,4,5"
    );
    // Above A's anchor, and any row of B (A's anchor covers none of B's rows).
    refused(
        &log,
        "DELETE FROM tenant_audit WHERE tenant = 'chain-a' AND seq = 3",
        "not covered by its tenant's prune anchor",
    );
    refused(
        &log,
        "DELETE FROM tenant_audit WHERE tenant = 'chain-b' AND seq = 1",
        "not covered by its tenant's prune anchor",
    );
    // The checkpoint at the boundary stays; B's checkpoints are not below any anchor of B.
    refused(
        &log,
        "DELETE FROM tenant_checkpoints WHERE tenant = 'chain-a' AND seq = 2",
        "not below its tenant's prune anchor",
    );
    refused(
        &log,
        "DELETE FROM tenant_checkpoints WHERE tenant = 'chain-b' AND seq = 2",
        "not below its tenant's prune anchor",
    );
    // The anchor: no other field changes, done stays done, never deleted.
    for change in [
        "signature = 'x'",
        "kid = 'x'",
        "through_hash = 'x'",
        "tenant = 'chain-b'",
        "state = 'deleting'",
    ] {
        refused(
            &log,
            &format!("UPDATE tenant_audit_anchors SET {change} WHERE tenant = 'chain-a'"),
            "changes only its state and shipped_at",
        );
    }
    exec(
        &log,
        "UPDATE tenant_audit_anchors SET shipped_at = 'then' WHERE tenant = 'chain-a'",
    )
    .unwrap();
    refused(
        &log,
        "UPDATE tenant_audit_anchors SET shipped_at = 'later' WHERE tenant = 'chain-a'",
        "changes only its state and shipped_at",
    );
    refused(&log, "DELETE FROM tenant_audit_anchors", "is refused");
    // A second anchor of A must name the first one.
    log.chain_append(&a, record(9), PLAIN).unwrap();
    log.chain_settle_checkpoints(&a).unwrap();
    let a6 = h("chain-a", 6);
    refused(
        &log,
        &anchor_row(
            "chain-a",
            &format!("4, '{a4}', 6, '{a6}', NULL, NULL, 'at', 'k', 's', 'deleting', NULL"),
        ),
        "names the newest anchor as the previous one",
    );
}

/// An anchor that is not a version 2 anchor of the tenant is refused before it is stored, and
/// one whose signature is over the version 1 payload (the default chain's) is reported by the
/// signed verify of the tenant's chain.
#[test]
fn a_version_1_anchor_is_refused_and_reported() {
    let a = t("chain-a");
    let (issuer, log) = chains(&[&a], 4);
    let keys = checkpoint_keys(&[&issuer]);
    let chain = ChainRef::of(&a);
    // Refused before it is stored, with a store fault from no trigger: the prune's own check.
    let head = log.chain_head(&a).unwrap().unwrap();
    let v1 = Anchor::sign(
        &issuer.detached_signer(),
        2,
        &head.entry_hash,
        4,
        &head.entry_hash,
        None,
        None,
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();
    let r = log.with_connection(|c| {
        let tx = c.unchecked_transaction()?;
        let mut ttx = super::tenant_chain::TenantTx::new(&tx, &chain).unwrap();
        Ok(ttx.insert_anchor(&v1, AnchorState::Deleting))
    });
    assert!(matches!(r, Ok(Err(AuditError::ChainNotServed(_)))), "{r:?}");

    // A real prune, then its anchor signed again over the version 1 payload.
    let ra = log.chain_retention(&a).unwrap();
    let out = ra
        .prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !ra.prune_step(100).unwrap().done {}
    assert!(log.chain_verify_signed(&a, &keys).unwrap().ok);
    let x = &out.anchor.anchor;
    let v1 = Anchor::sign(
        &issuer.detached_signer(),
        x.through_seq,
        &x.through_hash,
        x.prune_seq,
        &x.prune_entry_hash,
        x.previous_through_seq,
        x.archive_sha256.clone(),
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();
    exec(
        &log,
        &format!(
            "DROP TRIGGER tenant_audit_anchors_update; \
             UPDATE tenant_audit_anchors SET signature = '{}', at = '{}' WHERE tenant = 'chain-a'",
            v1.signature, v1.at
        ),
    )
    .unwrap();
    let report = log.chain_verify_signed(&a, &keys).unwrap();
    assert!(!report.ok, "a version 1 anchor verified: {report:?}");
}

/// A pass that runs between the commit of a prune of a tenant's chain and the prune's own
/// hooks hands the checkpoint at the prune record to the hook after the anchor, and once, as
/// on the default chain.
#[test]
fn a_pass_during_a_tenant_prune_ships_the_prune_records_checkpoint_after_the_anchor() {
    let a = t("chain-a");
    let issuer = issuer();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (s1, s2, s3) = (seen.clone(), seen.clone(), seen.clone());
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 2)
            .with_checkpoint_hook(move |cp| {
                s1.lock().unwrap().push(format!("checkpoint {}", cp.seq));
            })
            .with_anchor_hook(move |an| {
                s2.lock().unwrap().push(format!("anchor {}", an.prune_seq));
            }),
    );
    log.start_checkpoint_signer();
    // One entry past the boundary, so that the prune signs a "before" checkpoint and its
    // record is at the next boundary, which a pass signs with no caller asking for the chain.
    for i in 0..3 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
        if i == 1 {
            wait_seen(&seen, "checkpoint 2");
        }
    }
    let seqs = |log: &SqliteAudit, a: &TenantId| -> Vec<u64> {
        let cps = log.chain_checkpoints_between(a, 0, 100).unwrap();
        cps.iter().map(|c| c.seq).collect()
    };
    let (paused, chain) = (log.clone(), a.clone());
    log.on_next_prune_committed(move || {
        paused.inner.signer.wake();
        let_a_pass_reach_its_hook(
            || seqs(&paused, &chain).contains(&4),
            || s3.lock().unwrap().iter().any(|s| s == "checkpoint 4"),
        );
    });
    let out = log
        .chain_retention(&a)
        .unwrap()
        .prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    assert_eq!(out.anchor.anchor.prune_seq, 4);
    wait_seen(&seen, "checkpoint 4");
    assert_eq!(seqs(&log, &a), [2, 3, 4]);
    assert_eq!(
        *seen.lock().unwrap(),
        ["checkpoint 2", "checkpoint 3", "anchor 4", "checkpoint 4"]
    );
}

/// The "before" checkpoint of a prune of a tenant's chain waits for the anchor of the prune it
/// follows, as on the default chain.
#[test]
fn a_tenant_prunes_before_checkpoint_waits_for_the_anchor_of_the_prune_it_follows() {
    let a = t("chain-a");
    let issuer = issuer();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (s1, s2) = (seen.clone(), seen.clone());
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_checkpoint_hook(move |cp| {
            s1.lock().unwrap().push(format!("checkpoint {}", cp.seq));
        })
        .with_anchor_hook(move |an| {
            s2.lock().unwrap().push(format!("anchor {}", an.prune_seq));
        });
    log.start_checkpoint_signer();
    for i in 0..10 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
        if i == 3 {
            wait_seen(&seen, "checkpoint 4");
        }
    }
    wait_seen(&seen, "checkpoint 8");
    let retention = log.chain_retention(&a).unwrap();
    the_second_of_two_prunes_waits_for_the_firsts_anchor(
        &log,
        &seen,
        |through| {
            while retention.prune_step(100).unwrap().through_seq.is_some() {}
            retention
                .prune_through_expecting(
                    through,
                    None,
                    &Default::default(),
                    &limits(),
                    &prune_record,
                )
                .unwrap();
        },
        || {
            let cps = log.chain_checkpoints_between(&a, 0, 100).unwrap();
            cps.iter().map(|c| c.seq).collect()
        },
    );
}

/// The anchors of two prunes of a tenant's chain go in order also when a pass signed the first
/// prune's record, as on the default chain.
#[test]
fn two_tenant_prunes_ship_their_anchors_in_order_when_a_pass_signed_the_firsts_record() {
    let a = t("chain-a");
    let (log, seen) = noting_log();
    for i in 0..10 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
        if i == 3 {
            wait_seen(&seen, "checkpoint 4");
        }
    }
    wait_seen(&seen, "checkpoint 8");
    let retention = log.chain_retention(&a).unwrap();
    the_second_of_two_prunes_waits_when_a_pass_signed_the_firsts_record(
        &log,
        &seen,
        |through| {
            while retention.prune_step(100).unwrap().through_seq.is_some() {}
            retention
                .prune_through_expecting(
                    through,
                    None,
                    &Default::default(),
                    &limits(),
                    &prune_record,
                )
                .unwrap();
        },
        || {
            // The record is at no boundary: a pass serves the chain when it is asked for.
            let signer = &log.inner.signer;
            signer.ask_chains(std::slice::from_ref(&a), None);
            signer.wake();
        },
        || {
            let cps = log.chain_checkpoints_between(&a, 0, 100).unwrap();
            cps.iter().map(|c| c.seq).collect()
        },
        || retention.pruned_through().unwrap(),
    );
}
