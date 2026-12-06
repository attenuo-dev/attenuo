//! Shipping a tenant's chain on Postgres (ADR-0039 section 6; plan PR 5, part 5c): the
//! delivery rows of a tenant's checkpoints and anchors, read by the chain they name only and
//! held by the guard of schema 15 to a checkpoint or anchor of that chain; and a key the
//! keys file dropped (a key with a ceiling) counts for nothing on a tenant's chain, whatever
//! the seq, while the rollback check still compares the sink's checkpoint with the row.

use attenuo_audit::postgres::{judge_reference, DeliveryKind, Reference};
use attenuo_audit::{AuditChainsIn, AuditLog, ChainOptions, ChainRef};
use attenuo_core::TenantId;

use crate::audit::{issuer, keys, limits, prune_record};
use crate::cluster::Bare;
use crate::common::record;
use crate::replication::{checkpointed, led_log};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn t(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// A key the keys file dropped has a ceiling (the default chain's newest checkpoint it
/// signed). On a tenant's chain it counts for nothing at any seq, below the ceiling too: a
/// delivery row it signs, a checkpoint and an anchor. The rollback check compares the sink's
/// checkpoint with the row at its seq with no ceiling, as it reads the sink's (with the keys
/// of the start), so a healthy idle tenant chain stays a pass.
#[test]
fn a_dropped_key_counts_for_nothing_on_a_tenant_chain() {
    let Some(db) = Bare::new("a_dropped_key_counts_for_nothing_on_a_tenant_chain") else {
        return;
    };
    let (dropped, current) = (issuer(), issuer());
    let (mut lease, log) = led_log(&db, "sink-a", &dropped);
    // The default chain past every seq acme's chain reaches here, so that each of acme's is
    // below the dropped key's ceiling.
    let (first, _) = checkpointed(&log, 20);
    let acme = t("acme");
    let chain = ChainRef::of(&acme);
    for i in 0..6 {
        log.chain_append(&acme, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&acme).unwrap();
    let ra = log.chain_retention(&acme).unwrap();
    ra.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    log.chain_settle_checkpoints(&acme).unwrap();
    let cps = log.chain_checkpoints_between(&acme, 1, 100).unwrap();
    let cp = cps.last().expect("a tenant checkpoint").clone();
    // Renewed, so that a slow run is not cut off by the self-fence.
    lease.tick().unwrap();
    assert!(log
        .record_delivery_in(&chain, DeliveryKind::Checkpoint, cp.seq, &cp.head_hash)
        .unwrap());
    assert_eq!(log.delivered_through_in(&chain).unwrap(), Some(cp.seq));
    assert!(ra.newest_anchor().unwrap().is_some(), "acme's anchor");

    log.set_checkpoint_signer(current.detached_signer())
        .unwrap();
    log.trust_checkpoint_keys(&keys(&current)).unwrap();
    assert_eq!(
        log.checkpoint_trust().ceiling(&dropped.key_id()),
        Some(first)
    );
    assert!(cp.seq < first);

    assert_eq!(
        log.delivered_through_in(&chain).unwrap(),
        None,
        "a tenant delivery a dropped key signs counted"
    );
    assert_eq!(
        log.chain_checkpoints_between(&acme, 1, 100).unwrap(),
        Vec::new(),
        "a tenant checkpoint a dropped key signs counted"
    );
    assert_eq!(
        ra.newest_anchor().unwrap(),
        None,
        "a tenant anchor a dropped key signs counted"
    );

    // The rollback check: the row at the sink's seq is the sink's checkpoint.
    let view = log.rollback_view_in(&chain, Some(cp.seq)).unwrap();
    assert_eq!(
        view.checkpoint_at_reference,
        Some((cp.head_hash.clone(), cp.signature.clone()))
    );
    let reference = Reference {
        seq: cp.seq,
        head_hash: cp.head_hash.clone(),
        signature: cp.signature.clone(),
    };
    assert_eq!(judge_reference(&view, Ok(Some(&reference)), true), Ok(()));
}

/// The delivery rows of a chain are that chain's only: the default chain's reads pass over a
/// tenant's rows and a tenant's pass over the default chain's and another tenant's, at
/// different seqs, so that a read that took the wrong rows would show a seq it has none of.
#[test]
fn delivery_rows_are_read_by_the_chain_they_name() {
    let Some(db) = Bare::new("delivery_rows_are_read_by_the_chain_they_name") else {
        return;
    };
    let key = issuer();
    let (_lease, log) = led_log(&db, "sink-a", &key);
    let (acme, beta) = (t("acme"), t("beta"));
    let (first, first_hash) = checkpointed(&log, 4);
    assert!(log
        .record_delivery(DeliveryKind::Checkpoint, first, &first_hash)
        .unwrap());
    for i in 0..12 {
        log.chain_append(&acme, record(i), PLAIN).unwrap();
    }
    for i in 0..8 {
        log.chain_append(&beta, record(20 + i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&acme).unwrap();
    log.chain_settle_checkpoints(&beta).unwrap();
    let newest = |tenant: &TenantId| {
        log.chain_checkpoints_between(tenant, 1, 100)
            .unwrap()
            .pop()
            .unwrap()
    };
    let (a, b) = (newest(&acme), newest(&beta));
    assert!(a.seq != first && b.seq != first && a.seq != b.seq);
    for (tenant, cp) in [(&acme, &a), (&beta, &b)] {
        assert!(log
            .record_delivery_in(
                &ChainRef::of(tenant),
                DeliveryKind::Checkpoint,
                cp.seq,
                &cp.head_hash
            )
            .unwrap());
    }
    let seqs = |rows: Vec<attenuo_audit::postgres::Delivery>| -> Vec<(u64, Option<String>)> {
        rows.into_iter().map(|d| (d.seq, d.chain)).collect()
    };
    assert_eq!(
        seqs(log.deliveries(DeliveryKind::Checkpoint).unwrap()),
        vec![(first, None)]
    );
    assert_eq!(
        seqs(
            log.deliveries_in(&ChainRef::of(&acme), DeliveryKind::Checkpoint)
                .unwrap()
        ),
        vec![(a.seq, Some("acme".into()))]
    );
    assert_eq!(log.delivered_through().unwrap(), Some(first));
    assert_eq!(
        log.delivered_through_in(&ChainRef::of(&acme)).unwrap(),
        Some(a.seq)
    );
    assert_eq!(
        log.delivered_through_in(&ChainRef::of(&beta)).unwrap(),
        Some(b.seq)
    );
}

/// The delivery guard of schema 15 holds a tenant's delivery row to a checkpoint or an anchor
/// of the tenant it names: the superuser of the tests (whom no row-level security holds) may
/// not record, for beta, acme's checkpoint or anchor, which acme's own row may name.
#[test]
fn a_delivery_names_a_checkpoint_and_an_anchor_of_its_own_chain() {
    let Some(db) = Bare::new("a_delivery_names_a_checkpoint_and_an_anchor_of_its_own_chain") else {
        return;
    };
    let key = issuer();
    let (lease, log) = led_log(&db, "sink-a", &key);
    let me = lease.node_id().to_string();
    let (acme, beta) = (t("acme"), t("beta"));
    for i in 0..6 {
        log.chain_append(&acme, record(i), PLAIN).unwrap();
    }
    log.chain_append(&beta, record(10), PLAIN).unwrap();
    log.chain_settle_checkpoints(&acme).unwrap();
    let ra = log.chain_retention(&acme).unwrap();
    ra.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    let anchor = ra.newest_anchor().unwrap().expect("acme's anchor").anchor;
    let cp = log
        .chain_checkpoints_between(&acme, 1, 100)
        .unwrap()
        .pop()
        .unwrap();
    let insert = |kind: &str, seq: u64, digest: &str, chain: &str| {
        db.sql(&format!(
            "INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
             signature, delivered_at, chain) VALUES ('{kind}', {seq}, '{digest}', 'sink-a', 1, \
             '{me}', 'k', 's', now(), '{chain}')"
        ))
    };
    let e = insert("checkpoint", cp.seq, &cp.head_hash, "beta")
        .expect_err("beta's row names acme's checkpoint")
        .to_string();
    assert!(
        e.contains("names no stored checkpoint of tenant beta"),
        "{e}"
    );
    let e = insert("anchor", anchor.through_seq, &anchor.through_hash, "beta")
        .expect_err("beta's row names acme's anchor")
        .to_string();
    assert!(e.contains("names no stored anchor of tenant beta"), "{e}");
    insert("checkpoint", cp.seq, &cp.head_hash, "acme").unwrap();
    insert("anchor", anchor.through_seq, &anchor.through_hash, "acme").unwrap();
}

/// Plan PR 7: the delivery rows of a tenant's chain are signed by the node's key, not by the
/// tenant's (the node records what its sink delivered). A tenant's prune plan reads them under
/// the node's trust, as its prune does: with acme under a key of its own, the plan sees what
/// the sink delivered of acme's chain.
#[test]
fn a_tenant_prune_plan_reads_its_delivery_rows_under_the_node_key() {
    let Some(db) = Bare::new("a_tenant_prune_plan_reads_its_delivery_rows_under_the_node_key")
    else {
        return;
    };
    let (node, own) = (issuer(), issuer());
    let (mut lease, log) = led_log(&db, "sink-a", &node);
    log.chains_require_own_keys();
    let acme = t("acme");
    let chain = ChainRef::of(&acme);
    log.chain_set_signer(&acme, Some(own.detached_signer()))
        .unwrap();
    for i in 0..8 {
        log.chain_append(&acme, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&acme).unwrap();
    let cp = log
        .chain_checkpoints_between(&acme, 1, 100)
        .unwrap()
        .last()
        .expect("a checkpoint of acme")
        .clone();
    assert_eq!(cp.kid, own.key_id());
    lease.tick().unwrap();
    assert!(log
        .record_delivery_in(&chain, DeliveryKind::Checkpoint, cp.seq, &cp.head_hash)
        .unwrap());
    let plan = log
        .chain_retention(&acme)
        .unwrap()
        .prune_plan(
            attenuo_audit::PlanBound::Through(cp.seq),
            &attenuo_audit::PruneLimits {
                sink: Some(attenuo_audit::SinkProgress {
                    degraded: false,
                    delivered_through: None,
                }),
                ..limits()
            },
        )
        .unwrap();
    assert_eq!(plan.guards.sink_delivered_through, Some(cp.seq), "{plan:?}");
    assert!(!plan.guards.sink_degraded, "{plan:?}");
    // The anchor of a prune, once its delivery row is written, is shipped in the plan too.
    let ra = log.chain_retention(&acme).unwrap();
    ra.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    let anchor = ra.newest_anchor().unwrap().expect("acme's anchor").anchor;
    lease.tick().unwrap();
    assert!(log
        .record_delivery_in(
            &chain,
            DeliveryKind::Anchor,
            anchor.through_seq,
            &anchor.through_hash
        )
        .unwrap());
    let plan = ra
        .prune_plan(
            attenuo_audit::PlanBound::Through(cp.seq),
            &attenuo_audit::PruneLimits {
                sink: Some(attenuo_audit::SinkProgress {
                    degraded: false,
                    delivered_through: None,
                }),
                ..limits()
            },
        )
        .unwrap();
    assert!(!plan.guards.anchor_undelivered, "{plan:?}");
}
